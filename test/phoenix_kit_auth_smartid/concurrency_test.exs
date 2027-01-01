defmodule PhoenixKitAuthSmartID.ConcurrencyTest do
  # Real concurrency needs real, separate connections: the SQL sandbox would
  # serialise everything on one connection and prove nothing. So this module
  # runs the repo in :auto mode, commits real rows and removes them again.
  use ExUnit.Case, async: false

  import Ecto.Query

  alias Ecto.Adapters.SQL.Sandbox
  alias PhoenixKit.Activity.Entry
  alias PhoenixKit.Settings.Setting
  alias PhoenixKit.Users.Auth
  alias PhoenixKit.Users.Roles
  alias PhoenixKitAuthSmartID.Admin
  alias PhoenixKitAuthSmartID.Attempts
  alias PhoenixKitAuthSmartID.DataCase
  alias PhoenixKitAuthSmartID.Identities
  alias PhoenixKitAuthSmartID.Limits
  alias PhoenixKitAuthSmartID.Links
  alias PhoenixKitAuthSmartID.Registrations
  alias PhoenixKitAuthSmartID.Schemas.Attempt
  alias PhoenixKitAuthSmartID.Schemas.Counter
  alias PhoenixKitAuthSmartID.Schemas.LinkedIdentity
  alias PhoenixKitAuthSmartID.Schemas.Registration
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Test.Repo
  alias PhoenixKitAuthSmartID.Test.StubClient
  alias PhoenixKitAuthSmartID.Web.Watch
  alias PhoenixKitAuthSmartID.WebCase

  @moduletag :integration
  @moduletag :capture_log
  @contenders 12

  setup do
    Sandbox.mode(Repo, :auto)
    # what the test before this one has switched on is still cached
    PhoenixKit.Cache.clear(:settings)
    # a changed setting is an entry of core's activity log, with no account to find it by
    entries = Repo.all(from(e in Entry, select: e.uuid))

    on_exit(fn ->
      DataCase.mails_sent()
      Sandbox.mode(Repo, :auto)
      Repo.delete_all(from(e in Entry, where: e.uuid not in ^entries))
      Repo.delete_all(from(a in Attempt, where: like(a.sid_session_id, "concurrency-%")))
      Repo.delete_all(from(c in Counter, where: c.day == ^far_day()))
      Sandbox.mode(Repo, :manual)
    end)

    :ok
  end

  test "a refused link does not poison the transaction of the caller" do
    {:ok, first} = register("savepoint-first")
    {:ok, second} = register("savepoint-second")
    identity = DataCase.identity_fixture()

    on_exit(fn ->
      Sandbox.mode(Repo, :auto)

      Repo.delete_all(
        from(u in PhoenixKit.Users.Auth.User, where: u.uuid in ^[first.uuid, second.uuid])
      )
    end)

    assert {:ok, {:linked, {:error, :linked_to_other_user}, still_usable}} =
             Repo.transaction(fn ->
               {:ok, _} = PhoenixKitAuthSmartID.Identities.link(first, identity, :demo)
               refused = PhoenixKitAuthSmartID.Identities.link(second, identity, :demo)
               # a statement after the refusal only works when the transaction is alive
               {:linked, refused,
                Repo.aggregate(PhoenixKitAuthSmartID.Schemas.LinkedIdentity, :count)}
             end)

    assert still_usable >= 1
  end

  # The profile page links with no transaction open. The sandbox keeps one open
  # around every other test, so only here does a statement that needs one fail as
  # it does on a site.
  describe "linking with no transaction of the caller" do
    setup do
      {:ok, first} = register("no-transaction-first")
      {:ok, second} = register("no-transaction-second")
      PhoenixKit.Cache.clear(:settings)
      {:ok, _} = PhoenixKitAuthSmartID.enable_system()
      :ok = Settings.set_method_enabled(:smart_id, true)

      on_exit(fn ->
        Sandbox.mode(Repo, :auto)
        users = [first.uuid, second.uuid]
        Repo.delete_all(from(u in Auth.User, where: u.uuid in ^users))

        Repo.delete_all(
          from(s in PhoenixKit.Settings.Setting, where: like(s.key, "auth_smartid_%"))
        )

        PhoenixKit.Cache.clear(:settings)
      end)

      refute Repo.in_transaction?()
      %{first: first, second: second, identity: DataCase.identity_fixture()}
    end

    test "link/3 links, and refuses an identity that is taken", context do
      %{first: first, second: second, identity: identity} = context

      assert {:ok, link} = Identities.link(first, identity, :demo)
      assert link.user_uuid == first.uuid
      assert {:error, :already_linked} = Identities.link(first, identity, :demo)
      assert {:error, :linked_to_other_user} = Identities.link(second, identity, :demo)
      assert [%{user_uuid: holder}] = links_of([first, second])
      assert holder == first.uuid
    end

    test "a link attempt of the profile page is completed, repeated and refused", context do
      %{first: first, second: second, identity: identity} = context

      assert {:ok, :linked, _} = complete_link(first, identity)
      assert {:ok, :refreshed, _} = complete_link(first, identity)
      assert {:error, :linked_to_other_user} = complete_link(second, identity)
      assert [%{user_uuid: holder} = link] = links_of([first, second])
      assert holder == first.uuid
      assert :ok = Links.unlink(first.uuid, link.uuid, impersonated: false)
      assert [] = links_of([first, second])
    end
  end

  # Core locks the row of the account and then ends its sessions. An identity that was judged
  # before must not be stored after: nothing would count it any more.
  describe "a link that is being stored while core ends the sessions" do
    setup do
      {:ok, user} = register("link-meets-end")
      PhoenixKit.Cache.clear(:settings)
      {:ok, _} = PhoenixKitAuthSmartID.enable_system()
      :ok = Settings.set_method_enabled(:smart_id, true)

      on_exit(fn ->
        Sandbox.mode(Repo, :auto)
        Repo.delete_all(from(u in Auth.User, where: u.uuid == ^user.uuid))
        Repo.delete_all(from(s in Setting, where: like(s.key, "auth_smartid_%")))
        PhoenixKit.Cache.clear(:settings)
      end)

      %{user: user}
    end

    test "waits for it, and is refused", %{user: user} do
      test = self()

      core =
        Task.async(fn ->
          Repo.transaction(fn ->
            Repo.one!(
              from(u in Auth.User,
                where: u.uuid == ^user.uuid,
                select: u.uuid,
                lock: "FOR NO KEY UPDATE"
              )
            )

            send(test, :locked)
            receive do: (:sessions_may_end -> :ok)
            Repo.delete_all(from(t in Auth.UserToken, where: t.user_uuid == ^user.uuid))
          end)
        end)

      assert_receive :locked, 5_000
      link = Task.async(fn -> complete_link(user, DataCase.identity_fixture()) end)

      assert waits_for_a_lock?(link), "the identity was stored without a look at the account"
      send(core.pid, :sessions_may_end)
      Task.await(core)

      assert {:error, :stale_session} = Task.await(link)
      assert links_of([user]) == []
    end
  end

  # Core asks in a process, and on a connection, of its own, which the sandbox has none of.
  describe "core ends every way into an account" do
    setup do
      {:ok, _} = start_supervised(PhoenixKit.ModuleRegistry)
      assert PhoenixKitAuthSmartID in PhoenixKit.ModuleRegistry.all_modules()
      {:ok, user} = register("ways-in")
      {:ok, user} = Auth.admin_confirm_user(user)
      {:ok, other} = register("ways-in-other")

      on_exit(fn ->
        Sandbox.mode(Repo, :auto)
        Repo.delete_all(from(u in Auth.User, where: u.uuid in ^[user.uuid, other.uuid]))
      end)

      {:ok, _} = Identities.link(user, DataCase.identity_fixture(), :demo)
      {:ok, _} = Identities.link(other, DataCase.identity_fixture(), :demo)
      %{user: user, other: other}
    end

    test "the identity goes with them, and the account counts as its holder's alone", context do
      %{user: user, other: other} = context
      refute PhoenixKitAuthSmartID.enabled?()

      assert {:ok, user} = Auth.confirm_user_from_external_proof(user, reset_credentials: true)

      assert Auth.email_proof(user).exclusive
      assert [%{user_uuid: holder}] = links_of([user, other])
      assert holder == other.uuid
    end

    # The other order of "waits for it, and is refused", with core's own locks: the identity
    # is stored after the module has answered `:end`, and stays. Core sees it.
    test "one that is stored between the end and core's lock is found by core", context do
      %{user: user} = context
      PhoenixKit.Cache.clear(:settings)
      {:ok, _} = PhoenixKitAuthSmartID.enable_system()
      :ok = Settings.set_method_enabled(:smart_id, true)

      on_exit(fn ->
        Sandbox.mode(Repo, :auto)
        Repo.delete_all(from(s in Setting, where: like(s.key, "auth_smartid_%")))
        PhoenixKit.Cache.clear(:settings)
      end)

      test = self()

      link =
        Task.async(fn ->
          Repo.transaction(fn ->
            stored = complete_link(user, DataCase.identity_fixture())
            send(test, :stored)
            receive do: (:commit -> stored)
          end)
        end)

      assert_receive :stored, 5_000

      core =
        Task.async(fn ->
          Auth.confirm_user_from_external_proof(user, reset_credentials: true)
        end)

      assert waits_for_a_lock?(core)
      send(link.pid, :commit)
      assert {:ok, {:ok, :linked, shown}} = Task.await(link)

      assert {:ok, user} = Task.await(core)
      refute Auth.email_proof(user).exclusive
      assert [%{uuid: uuid}] = links_of([user])
      assert uuid == shown.uuid
    end

    test "a password reset ends none, and is no proof while one is connected", context do
      %{user: user} = context
      password = "another-password-1234567"

      assert {:ok, user} =
               Auth.reset_user_password(
                 user,
                 %{password: password, password_confirmation: password},
                 proves_address: true
               )

      refute Auth.email_proof(user).exclusive
      assert [_still_there] = links_of([user])
    end
  end

  # The setting, core's history of it and the entry of the audit.
  describe "switching registration with no transaction of the caller" do
    setup do
      PhoenixKit.Cache.clear(:settings)
      settings = Repo.all(from(s in Setting, select: {s.key, s.value}))
      {:ok, owner} = register("registration-switch")
      {:ok, _} = Roles.grant_owner(owner)

      on_exit(fn ->
        Sandbox.mode(Repo, :auto)
        Repo.delete_all(from(u in Auth.User, where: u.uuid == ^owner.uuid))
        Repo.delete_all(from(s in Setting, where: s.key not in ^Enum.map(settings, &elem(&1, 0))))

        for {key, value} <- settings,
            do: Repo.update_all(from(s in Setting, where: s.key == ^key), set: [value: value])

        PhoenixKit.Cache.clear(:settings)
      end)

      :ok = Settings.set_method_enabled(:smart_id, true)
      {:ok, _} = PhoenixKit.Settings.update_setting("auth_smartid_environment", "prod")
      refute Repo.in_transaction?()
      %{owner: owner}
    end

    test "writes the switch and says who brought it live", %{owner: owner} do
      set = &Admin.set_registration_enabled(owner.uuid, :smart_id, &1, impersonated: false)

      for enabled <- [false, true] do
        assert :ok = set.(enabled)
        PhoenixKit.Cache.clear(:settings)
        assert Settings.registration_switch(:smart_id) == {:ok, enabled}
      end

      assert [%{metadata: %{"method" => "smart_id"}}] =
               Repo.all(
                 from(e in Entry,
                   where:
                     e.action == "auth_smartid.registration_enabled_in_production" and
                       e.actor_uuid == ^owner.uuid
                 )
               )
    end
  end

  # The whole path of the profile: the click, the answer of the phone while no page is
  # there, and the page that comes back.
  describe "a link that is completed after a return, with no transaction of the caller" do
    setup do
      start_supervised!(%{
        id: :stub,
        start: {StubClient, :start_link, [%{keys: PhoenixKitAuthSmartID.TestPki.keys()}]}
      })

      start_supervised!(%{
        id: :stub_mobile_id,
        start:
          {PhoenixKitAuthSmartID.Test.StubMobileIdClient, :start_link,
           [%{keys: PhoenixKitAuthSmartID.TestPki.keys()}]}
      })

      {:ok, user} = register("return-link")
      today = Date.utc_today()
      settings = Repo.all(from(s in PhoenixKit.Settings.Setting, select: s.key))
      site_url = Repo.get_by(PhoenixKit.Settings.Setting, key: "site_url")
      counted = Repo.all(from(c in Counter, where: c.day == ^today))

      on_exit(fn ->
        Sandbox.mode(Repo, :auto)
        Repo.delete_all(from(a in Attempt, where: a.user_uuid == ^user.uuid))

        Repo.delete_all(from(u in Auth.User, where: u.uuid == ^user.uuid))
        if counted == [], do: Repo.delete_all(from(c in Counter, where: c.day == ^today))
        Repo.delete_all(from(s in PhoenixKit.Settings.Setting, where: s.key not in ^settings))

        if site_url do
          Repo.update_all(from(s in PhoenixKit.Settings.Setting, where: s.key == "site_url"),
            set: [value: site_url.value]
          )
        end

        PhoenixKit.Cache.clear(:settings)
      end)

      PhoenixKit.Cache.clear(:settings)
      {:ok, _} = WebCase.prepare()
      refute Repo.in_transaction?()
      %{user: user}
    end

    test "each session has its attempt, and completes its own only", %{user: user} do
      [one, two] =
        for _ <- 1..2 do
          [
            method: :smart_id,
            host: "www.example.com",
            ip: "198.51.100.77",
            impersonated: false,
            session_token: Auth.generate_user_session_token(user)
          ]
        end

      assert {:ok, uuid} = Links.start(user.uuid, one)
      assert Repo.get!(Attempt, uuid).binding_hash == Attempts.binding_hash(one[:session_token])
      assert Links.open_attempt(user.uuid, one).uuid == uuid
      refute Links.open_attempt(user.uuid, two)

      WebCase.stop_pollers()
      :ok = Attempts.record_link_verified(Repo.get!(Attempt, uuid), DataCase.identity_fixture())

      assert %{status: :verified} = Links.open_attempt(user.uuid, one)
      assert {:error, :unknown_attempt} = Links.complete(uuid, user.uuid, two)
      assert {:ok, :linked, _} = Links.complete(uuid, user.uuid, one)
      refute Links.open_attempt(user.uuid, one)
      assert [_link] = links_of([user])
    end

    test "a Mobile-ID start is its session's too", %{user: user} do
      :ok = Settings.set_method_enabled(:mobile_id, true)

      [one, two] =
        for _ <- 1..2 do
          [
            method: :mobile_id,
            host: "www.example.com",
            ip: "198.51.100.79",
            impersonated: false,
            phone: DataCase.phone_fixture(),
            code: DataCase.personal_code_fixture(),
            session_token: Auth.generate_user_session_token(user)
          ]
        end

      assert {:ok, uuid} = Links.start(user.uuid, one)
      assert {:ok, other} = Links.start(user.uuid, two)
      assert uuid != other

      for {opts, uuid} <- [{one, uuid}, {two, other}] do
        row = Repo.get!(Attempt, uuid)
        assert {row.method, row.intent, row.user_uuid} == {:mobile_id, :link, user.uuid}
        assert row.binding_hash == Attempts.binding_hash(opts[:session_token])
        assert Links.open_attempt(user.uuid, opts).uuid == uuid
      end

      WebCase.stop_pollers()
      identity = DataCase.identity_fixture(method: :mobile_id)
      :ok = Attempts.record_link_verified(Repo.get!(Attempt, uuid), identity)

      assert {:error, :unknown_attempt} = Links.complete(uuid, user.uuid, two)
      assert {:ok, :linked, _} = Links.complete(uuid, user.uuid, one)
      assert [%{method: :mobile_id}] = links_of([user])
      # the other session's request waits on, untouched
      assert %{status: :pending} = Repo.get!(Attempt, other)
    end

    test "what its session cancels is gone although it was confirmed", %{user: user} do
      opts = [
        method: :smart_id,
        host: "www.example.com",
        ip: "198.51.100.78",
        impersonated: false,
        session_token: Auth.generate_user_session_token(user)
      ]

      {:ok, uuid} = Links.start(user.uuid, opts)
      WebCase.stop_pollers()
      :ok = Attempts.record_link_verified(Repo.get!(Attempt, uuid), DataCase.identity_fixture())

      :ok = Links.cancel(uuid, user.uuid, Keyword.delete(opts, :session_token))
      assert %{status: :verified} = Links.open_attempt(user.uuid, opts)

      :ok = Links.cancel(uuid, user.uuid, opts)
      refute Links.open_attempt(user.uuid, opts)
      assert {:error, :unknown_attempt} = Links.complete(uuid, user.uuid, opts)
      assert [] = links_of([user])
    end
  end

  # What the page does when the poller reports a verified link attempt.
  defp complete_link(user, identity) do
    token = Auth.generate_user_session_token(user)

    session =
      DataCase.session_fixture(
        session_id: "concurrency-link-#{System.unique_integer([:positive])}"
      )

    {:ok, attempt} =
      Attempts.create(session, %{
        binding_hash: Attempts.binding_hash(token),
        environment: :demo,
        intent: :link,
        user: user
      })

    :ok = Attempts.record_link_verified(attempt, identity)

    Links.complete(attempt.uuid, user.uuid,
      method: :smart_id,
      impersonated: false,
      session_token: token
    )
  end

  # `false` once the task has ended without having had to wait.
  defp waits_for_a_lock?(task, tries \\ 500) do
    waiting =
      Repo.query!("""
      SELECT count(*) FROM pg_stat_activity
      WHERE datname = current_database() AND wait_event_type = 'Lock'
      """)

    cond do
      waiting.rows != [[0]] ->
        true

      tries == 0 or not Process.alive?(task.pid) ->
        false

      true ->
        receive after: (10 -> waits_for_a_lock?(task, tries - 1))
    end
  end

  defp links_of(users) do
    Repo.all(from(l in LinkedIdentity, where: l.user_uuid in ^Enum.map(users, & &1.uuid)))
  end

  # an account that may connect an identity: its address is confirmed
  defp register(label) do
    {:ok, user} =
      Auth.register_user(
        %{
          "email" => "#{label}-#{System.unique_integer([:positive])}@example.com",
          "password" => "password1234567"
        },
        nil,
        first_owner: :deny
      )

    Auth.admin_confirm_user(user)
  end

  defp far_day, do: ~D[2099-01-01]

  defp race(fun) do
    parent = self()

    tasks =
      for i <- 1..@contenders do
        Task.async(fn ->
          send(parent, {:ready, self()})

          receive do
            :go -> fun.(i)
          end
        end)
      end

    for _ <- tasks, do: assert_receive({:ready, _}, 5_000)
    for task <- tasks, do: send(task.pid, :go)
    Enum.map(tasks, &Task.await(&1, 10_000))
  end

  # Outside the sandbox, whose own transaction would keep what a lost one of the function
  # does not: the delete of the old row and the insert of the new one are one step.
  test "a sign-in that cannot be kept for the e-mail step leaves the earlier one as it was" do
    hash = Attempts.binding_hash("concurrency-registration")
    on_exit(fn -> delete_registrations(hash) end)

    result = %{
      "identity_hash" => "v1:" <> String.duplicate("a", 64),
      "environment" => "demo",
      "given_name" => "FIRST"
    }

    refute Repo.in_transaction?()
    assert {:ok, %{uuid: kept}} = Registrations.begin(result, hash, "/back")

    # the column is NOT NULL: the insert fails after the delete
    assert_raise Postgrex.Error, fn ->
      Registrations.begin(%{result | "identity_hash" => nil}, hash, "/back")
    end

    assert [%Registration{uuid: ^kept, given_name: "FIRST"}] =
             Repo.all(from(r in Registration, where: r.binding_hash == ^hash))
  end

  # Two browsers tabs that finish at once: whichever loses gets an error or replaces, and
  # one row is left either way.
  test "of many sign-ins of one browser that end at once one registration is left" do
    hash = Attempts.binding_hash("concurrency-registrations")
    on_exit(fn -> delete_registrations(hash) end)

    result = %{
      "identity_hash" => "v1:" <> String.duplicate("b", 64),
      "environment" => "demo"
    }

    results =
      1..@contenders
      |> Task.async_stream(fn _ -> Registrations.begin(result, hash, nil) end,
        max_concurrency: @contenders,
        timeout: 30_000
      )
      |> Enum.map(fn {:ok, answer} -> answer end)

    assert Enum.any?(results, &match?({:ok, _}, &1))
    assert Enum.all?(results, &(match?({:ok, _}, &1) or match?({:error, %Ecto.Changeset{}}, &1)))
    assert Repo.aggregate(from(r in Registration, where: r.binding_hash == ^hash), :count) == 1
  end

  defp delete_registrations(hash) do
    Sandbox.mode(Repo, :auto)
    Repo.delete_all(from(r in Registration, where: r.binding_hash == ^hash))
  end

  test "of many concurrent presentations of one finish token exactly one gets the attempt" do
    session = DataCase.session_fixture(session_id: "concurrency-token")
    binding = "concurrency-binding-#{System.unique_integer([:positive])}"

    {:ok, attempt} = Attempts.create(session, %{binding: binding, environment: :demo})

    {:ok, token} =
      Attempts.record_verified(attempt, %PhoenixKitAuthSmartID.Identity{
        canonical: "PNOEE-39999999999",
        country: "EE",
        certificate_level: "QUALIFIED",
        environment: :demo
      })

    results = race(fn _ -> Attempts.consume_finish_token(token, binding) end)

    assert Enum.count(results, &match?({:ok, %Attempt{}}, &1)) == 1
    assert Enum.count(results, &(&1 == {:error, :unknown_token})) == @contenders - 1
    assert Repo.aggregate(from(a in Attempt, where: a.uuid == ^attempt.uuid), :count) == 0
  end

  defp verified_login(binding) do
    session =
      DataCase.session_fixture(
        session_id: "concurrency-return-#{System.unique_integer([:positive])}"
      )

    {:ok, attempt} = Attempts.create(session, %{binding: binding, environment: :demo})
    {:ok, token} = Attempts.record_verified(attempt, DataCase.identity_fixture())
    token
  end

  test "of many pages that read one confirmed sign-in exactly one gets a new token" do
    binding = "concurrency-binding-#{System.unique_integer([:positive])}"
    old = verified_login(binding)
    refute Repo.in_transaction?()
    row = Attempts.get_verified_login(Attempts.binding_hash(binding), :smart_id)

    results = race(fn _ -> Attempts.renew_finish_token(row) end)

    assert [{:ok, new}] = Enum.filter(results, &match?({:ok, _}, &1))
    assert Enum.count(results, &(&1 == {:error, :not_verified})) == @contenders - 1
    assert {:error, :unknown_token} = Attempts.consume_finish_token(old, binding)
    assert {:ok, %Attempt{}} = Attempts.consume_finish_token(new, binding)
  end

  test "a new token and the presentation of the old one never both succeed" do
    for _ <- 1..10 do
      binding = "concurrency-binding-#{System.unique_integer([:positive])}"
      old = verified_login(binding)
      hash = Attempts.binding_hash(binding)

      results =
        race(fn
          1 -> Attempts.consume_finish_token(old, binding)
          _ -> Watch.confirmed_token(hash, :smart_id)
        end)

      signed_in = match?({:ok, %Attempt{}}, hd(results))
      tokens = for {:ok, token} when is_binary(token) <- results, do: token
      later = Enum.map(tokens, &Attempts.consume_finish_token(&1, binding))
      completed = Enum.count(later, &match?({:ok, _}, &1))

      # each page reads for itself here, so a token can be replaced again: one is alive
      assert completed + if(signed_in, do: 1, else: 0) == 1
    end
  end

  test "a cancelled sign-in leaves nothing, whichever comes first, the cancel or the answer" do
    for _ <- 1..10 do
      hash = Attempts.binding_hash("concurrency-#{System.unique_integer([:positive])}")

      session =
        DataCase.session_fixture(
          session_id: "concurrency-cancel-#{System.unique_integer([:positive])}"
        )

      {:ok, attempt} = Attempts.create(session, %{binding_hash: hash, environment: :demo})
      identity = DataCase.identity_fixture()
      refute Repo.in_transaction?()

      [cancelled | recorded] =
        race(fn
          1 -> Attempts.cancel_login(attempt.uuid, hash)
          _ -> Attempts.record_verified(attempt, identity)
        end)

      assert cancelled == :ok
      assert Enum.count(recorded, &match?({:ok, _}, &1)) <= 1
      refute Repo.get(Attempt, attempt.uuid)
      assert Watch.confirmed_token(hash, :smart_id) == :none
    end
  end

  test "of many concurrent claims exactly one is told that it used the cap up" do
    now = DateTime.new!(far_day(), ~T[12:00:00.000000], "Etc/UTC")
    cap = 5

    results = race(fn _ -> Limits.claim_session(:demo, :smart_id, cap: cap, now: now) end)

    assert Enum.count(results, &(&1 == {:ok, :cap_reached})) == 1
    assert Enum.count(results, &(&1 == {:ok, :open})) == cap - 1
    assert Enum.count(results, &(&1 == {:error, :daily_cap_reached})) == @contenders - cap
  end

  test "of many concurrent session reservations exactly the cap succeeds" do
    now = DateTime.new!(far_day(), ~T[12:00:00.000000], "Etc/UTC")
    cap = 5

    results = race(fn _ -> Limits.reserve_session(:demo, :smart_id, cap: cap, now: now) end)

    assert Enum.count(results, &(&1 == :ok)) == cap
    assert Enum.count(results, &(&1 == {:error, :daily_cap_reached})) == @contenders - cap
    assert Limits.used_today(:demo, :smart_id, now) == cap
  end
end
