defmodule PhoenixKitAuthSmartID.Web.RegisterCommittedTest do
  # The e-mail step of a first sign-in as it runs on a site: no sandbox, every process
  # has a connection of its own, and what is written is committed. The sandbox keeps one
  # transaction open around a test, which hides both a statement that needs one and what
  # a rollback leaves behind. Every row is removed again.
  use ExUnit.Case, async: false

  import Ecto.Query
  import ExUnit.CaptureLog
  import Phoenix.ConnTest
  import Phoenix.LiveViewTest
  import PhoenixKitAuthSmartID.DataCase
  import PhoenixKitAuthSmartID.Test.Mailer, only: [use_mailer: 1, release: 2]
  import PhoenixKitAuthSmartID.WebCase

  alias Ecto.Adapters.SQL
  alias Ecto.Adapters.SQL.Sandbox
  alias PhoenixKit.Activity.Entry
  alias PhoenixKit.Settings
  alias PhoenixKit.Settings.Setting
  alias PhoenixKit.Users.Auth
  alias PhoenixKit.Users.Permissions
  alias PhoenixKit.Users.Role
  alias PhoenixKit.Users.Roles
  alias PhoenixKit.Utils.Routes
  alias PhoenixKitAuthSmartID.Attempts
  alias PhoenixKitAuthSmartID.Registrations
  alias PhoenixKitAuthSmartID.Schemas.Attempt
  alias PhoenixKitAuthSmartID.Schemas.Counter
  alias PhoenixKitAuthSmartID.Schemas.LinkedIdentity
  alias PhoenixKitAuthSmartID.Schemas.Registration
  alias PhoenixKitAuthSmartID.Test.FailingRead
  alias PhoenixKitAuthSmartID.Test.Repo
  alias PhoenixKitAuthSmartID.Test.StubClient
  alias PhoenixKitAuthSmartID.WebCase

  @endpoint PhoenixKitAuthSmartID.Test.Endpoint
  @moduletag :integration
  @moduletag :capture_log

  @register "/users/smart-id/register"
  @refused "smart-id-registration-refused"
  @mailbox "smart-id-check-mailbox"

  setup_all do
    WebCase.prepare_all()
  end

  setup do
    Sandbox.mode(Repo, :auto)

    kept =
      for schema <- [Auth.User, Entry, Attempt, Registration, Role], do: {schema, uuids(schema)}

    settings = Repo.all(from(s in Setting, select: {s.key, s.value}))

    on_exit(fn ->
      mails_sent()
      Sandbox.mode(Repo, :auto)

      for {schema, rows} <- kept,
          do: Repo.delete_all(from(r in schema, where: r.uuid not in ^rows))

      Repo.delete_all(from(s in Setting, where: s.key not in ^Enum.map(settings, &elem(&1, 0))))

      for {key, value} <- settings,
          do: Repo.update_all(from(s in Setting, where: s.key == ^key), set: [value: value])

      PhoenixKit.Cache.clear(:settings)
      Sandbox.mode(Repo, :manual)
    end)

    PhoenixKit.Cache.clear(:settings)
    WebCase.prepare()
    owner_fixture()
    refute Repo.in_transaction?()
    :ok
  end

  defp uuids(schema), do: Repo.all(from(r in schema, select: r.uuid))

  # A browser whose verified identity is linked to nobody, at the e-mail form.
  defp reach_form do
    ip = unique_ip()
    {browser, binding, _to} = start_browser(build_conn(), "", ip)
    identity = identity_fixture(given_name: "ZEPHYRINELLE", surname: "QUILLFEATHER")

    finish =
      smart_path("/users/smart-id/finish") <> "?token=" <> verified_token(binding, identity)

    page = browser |> get(finish) |> shown_page()
    assert html_response(page, 200) =~ "smart-id-register-form"
    %{conn: page |> recycle() |> with_peer(ip), binding: binding}
  end

  defp submit(%{conn: conn}, address),
    do: post(conn, smart_path(@register), %{"email" => address})

  defp click(%{conn: conn}, token),
    do: get(conn, smart_path(@register <> "/confirm") <> "?token=" <> token)

  defp row(%{binding: binding}),
    do: Repo.get_by(Registration, binding_hash: Attempts.binding_hash(binding))

  defp address, do: "committed-#{System.unique_integer([:positive])}@example.com"

  defp token_of(mail) do
    [_, token] = Regex.run(~r/register\/confirm\?token=([A-Za-z0-9_-]+)/, mail.text_body)
    token
  end

  defp asked_for_link(state) do
    address = address()
    assert html_response(submit(state, address), 200) =~ @mailbox
    mails_sent()
    assert_received {:email, mail}
    {token_of(mail), address}
  end

  defp let_the_interval_pass(state) do
    past = DateTime.add(DateTime.utc_now(), -Registrations.mail_interval_seconds() - 1, :second)

    Repo.update_all(from(r in Registration, where: r.uuid == ^row(state).uuid),
      set: [mail_sent_at: past]
    )
  end

  defp assert_signed_in(response, address) do
    assert redirected_to(response)
    assert %{uuid: uuid} = Auth.get_user_by_email(address)
    token = Plug.Conn.get_session(response, :user_token)
    assert Auth.get_user_by_session_token(token).uuid == uuid
    assert [_link] = Repo.all(from(l in LinkedIdentity, where: l.user_uuid == ^uuid))
  end

  defp assert_refused(response, address) do
    assert html_response(response, 400) =~ @refused
    refute Plug.Conn.get_session(response, :user_token)
    refute Auth.get_user_by_email(address)
  end

  describe "the reply does not wait for the mail" do
    test "of a free, a taken confirmed and a taken unconfirmed address" do
      use_mailer(:block)
      {:ok, _} = Settings.update_setting("require_email_confirmation", "true")

      for {address, mailed?} <- [
            {address(), true},
            {confirmed_user_fixture().email, true},
            {user_fixture().email, false}
          ] do
        state = reach_form()
        assert html_response(submit(state, address), 200) =~ @mailbox
        assert row(state).mail_sent_at

        # That the mail was still held at the reply shows in how it ends now.
        if mailed? do
          assert_receive {:delivering, task, _mail}
          release(task, :error)
          mails_sent()
          refute row(state).mail_sent_at
        else
          mails_sent()
          refute_received {:delivering, _task, _mail}
        end
      end
    end

    test "and a mail that fails late does not end the link of a newer one" do
      use_mailer(:block)
      state = reach_form()
      address = address()

      submit(state, address)
      assert_receive {:delivering, old, _mail}
      let_the_interval_pass(state)
      submit(state, address)
      assert_receive {:delivering, new, mail}

      release(new, :ok)
      release(old, :raise)
      mails_sent()

      assert_signed_in(click(state, token_of(mail)), address)
    end
  end

  describe "the link and the account are written together" do
    test "a database error leaves the link usable, and the second click makes the account" do
      state = reach_form()
      {token, address} = asked_for_link(state)
      before = row(state)

      {response, log} =
        with_log(fn -> with_failing_insert(fn -> click(state, token) end) end)

      assert_refused(response, address)
      # and the page says so, instead of sending the person to start again
      assert response.resp_body =~ "smart-id-link-kept"
      assert row(state) == before
      assert log =~ "register confirmation failed (Postgrex.Error)"

      for value <- [token, address, "ZEPHYRINELLE", "QUILLFEATHER"],
          do: refute(log =~ value)

      assert_signed_in(click(state, token), address)
      refute row(state)
    end

    # `SignUp.check/3` answers "unreadable" when it cannot tell who the Owners are.
    test "an error that a check has swallowed is no refusal by rule either" do
      state = reach_form()
      {token, address} = asked_for_link(state)
      roles = table("phoenix_kit_user_role_assignments")

      put_back = fn ->
        sql("ALTER TABLE IF EXISTS #{roles}_away RENAME TO phoenix_kit_user_role_assignments")
      end

      on_exit(put_back)

      sql("ALTER TABLE #{roles} RENAME TO phoenix_kit_user_role_assignments_away")
      {response, log} = with_log(fn -> click(state, token) end)
      put_back.()

      assert_refused(response, address)
      assert response.resp_body =~ "smart-id-link-kept"
      assert log =~ "register confirmation failed (rolled_back)"
      assert row(state)
      assert_signed_in(click(state, token), address)
    end

    test "a refusal by rule spends it: before the account, and inside its creation" do
      closed = fn click ->
        {:ok, _} = Settings.update_setting("allow_registration", "false")
        response = click.()
        {:ok, _} = Settings.update_setting("allow_registration", "true")
        response
      end

      method_closed = fn click ->
        key = "auth_smartid_method_smart_id_registration_enabled"
        {:ok, _} = Settings.update_setting(key, "false")
        response = click.()
        {:ok, _} = Settings.update_setting(key, "true")
        response
      end

      for {category, refusal} <- [
            {"registration_closed", closed},
            {"registration_closed", method_closed},
            {"privileged_in_demo", &with_a_privileged_default_role/1}
          ] do
        state = reach_form()
        {token, address} = asked_for_link(state)

        {response, log} = with_info_log(fn -> refusal.(fn -> click(state, token) end) end)
        assert_refused(response, address)
        assert response.resp_body =~ "smart-id-link-refused"
        assert log =~ "register confirmation refused (#{category})"
        refute row(state)

        assert_refused(click(state, token), address)
      end
    end

    # The read may fail with nothing wrong with the transaction (a cache that is restarted),
    # so the link must not depend on Postgres refusing the commit.
    test "nor is a setting that could not be read, whichever it is" do
      cold = fn state, token ->
        fn ->
          PhoenixKit.Cache.clear(:settings)
          click(state, token)
        end
      end

      other = reach_form()
      {token, _address} = asked_for_link(other)
      {_response, keys} = FailingRead.reads(cold.(other, token))

      decisive =
        for {key, n} <- Enum.with_index(keys, 1), FailingRead.decisive?(key), do: {key, n}

      state = reach_form()
      {token, address} = asked_for_link(state)

      ends =
        for {key, nth} <- decisive do
          {response, log} = with_log(fn -> FailingRead.fail(nth, cold.(state, token)) end)

          assert response.status in [400, 404], key
          assert row(state), key
          refute Auth.get_user_by_email(address), key
          {key, response.status, log =~ "register confirmation failed (rolled_back)"}
        end

      # the gate of the route answers 404; behind it nothing is refused by rule
      assert {"auth_smartid_enabled", 404, false} in ends
      for {key, 400, rolled_back?} <- ends, do: assert(rolled_back?, key)

      for key <-
            ~w(auth_smartid_allowed_hosts auth_smartid_environment allow_registration
                    auth_smartid_method_smart_id_registration_enabled enable_organization_accounts),
          do: assert({key, 400, true} in ends, key)

      assert_signed_in(click(state, token), address)
    end

    # The row of the link is locked until the account is there: a lookup in between would
    # keep every other click on that link waiting, each with a connection of the site.
    test "the click asks no resolver about the address, the form has" do
      Process.register(self(), __MODULE__)
      state = reach_form()
      {token, address} = with_resolver(:mail_host, fn -> asked_for_link(state) end)
      assert_received {:lookup, "example.com"}

      response = with_resolver(:no_mail_host, fn -> click(state, token) end)

      refute_received {:lookup, _}
      assert_signed_in(response, address)
    end

    test "an address whose domain takes no mail is refused at the form, and the log says so" do
      Process.register(self(), __MODULE__)
      state = reach_form()

      {response, log} =
        with_info_log(fn ->
          with_resolver(:no_mail_host, fn ->
            post(state.conn, smart_path(@register), %{"email" => "somebody@example.com"})
          end)
        end)

      assert html_response(response, 422) =~ "smart-id-register-form"
      assert log =~ ~r/PhoenixKitAuthSmartID: register refused \(no_mail_host\)$/m
      assert_received {:lookup, "example.com"}
    end

    test "of many clicks at once one makes the account, and the others are refused" do
      state = reach_form()
      {token, address} = asked_for_link(state)
      parent = self()

      clicks =
        for _ <- 1..6 do
          Task.async(fn ->
            send(parent, {:ready, self()})
            receive do: (:go -> click(state, token))
          end)
        end

      for _ <- clicks, do: assert_receive({:ready, _}, 5_000)

      {responses, log} =
        with_info_log(fn ->
          for task <- clicks, do: send(task.pid, :go)
          Task.await_many(clicks, 20_000)
        end)

      assert {[winner], losers} = Enum.split_with(responses, &(&1.status == 302))
      assert_signed_in(winner, address)
      for loser <- losers, do: assert(html_response(loser, 400) =~ @refused)

      # they waited for the first one and found no registration, and did not fail halfway
      assert length(String.split(log, "refused (unknown_registration)")) == length(clicks)
    end
  end

  describe "a sign-in that ends where no account can be made" do
    test "drops the registration that waits in this browser" do
      state = reach_form()
      assert row(state)
      key = "auth_smartid_method_smart_id_registration_enabled"
      {:ok, _} = Settings.update_setting(key, "false")

      identity = identity_fixture(canonical: "PNOEE-39912310000")
      token = verified_token(state.binding, identity)
      answer = get(state.conn, smart_path("/users/smart-id/finish") <> "?token=" <> token)

      assert html_response(answer, 200) =~ "smart-id-unknown-identity"
      refute row(state)
    end
  end

  # drawing the page deletes in one case only: the site has closed registration meanwhile
  describe "the page of the form" do
    test "drawn on a site that has closed registration keeps nothing of the person" do
      state = reach_form()
      {:ok, _} = Settings.update_setting("allow_registration", "false")
      refute Repo.in_transaction?()

      page = get(state.conn, smart_path(@register))

      assert html_response(page, 200) =~ "smart-id-unknown-identity"
      refute row(state)
      refute Plug.Conn.get_session(page, "smart_id_binding")
    end
  end

  describe "\"I already have an account\"" do
    test "deletes the registration and lets go of the browser, and the sign-in connects nothing" do
      state = reach_form()
      {token, address} = asked_for_link(state)
      person = confirmed_user_fixture()
      refute Repo.in_transaction?()

      answer = post(state.conn, smart_path(@register <> "/have-account"), %{})

      assert redirected_to(answer)
      refute row(state)
      refute Plug.Conn.get_session(answer, "smart_id_binding")

      signed_in =
        post(recycle(answer), Routes.path("/users/log-in"), %{
          "user" => %{
            "email_or_username" => person.email,
            "password" => "password1234567",
            "return_to" => Routes.path("/profile/settings/smart-id")
          }
        })

      assert redirected_to(signed_in) == Routes.path("/profile/settings/smart-id")
      assert Repo.all(from(l in LinkedIdentity, where: l.user_uuid == ^person.uuid)) == []
      assert_refused(click(state, token), address)
    end
  end

  describe "\"Cancel\" on a page" do
    setup do
      {:ok, _} = start_supervised(PhoenixKit.ModuleRegistry)
      before = Repo.all(from(c in Counter, select: c.uuid))

      on_exit(fn ->
        Sandbox.mode(Repo, :auto)
        Repo.delete_all(from(c in Counter, where: c.uuid not in ^before))
      end)
    end

    defp sign_in_page do
      {browser, _binding, _to} = start_browser(build_conn())
      {:ok, view, _html} = live(browser, smart_path("/users/smart-id/qr"))
      view
    end

    test "deletes the attempt it shows, and the one that is still being made" do
      refute Repo.in_transaction?()
      ours = fn -> Repo.all(from(a in Attempt, where: like(a.sid_session_id, "stub-%"))) end

      view = sign_in_page()
      view |> element("#smart-id-show-qr") |> render_click()
      settled(view)
      assert [_one] = ours.()
      view |> element("#smart-id-cancel") |> render_click()
      assert ours.() == []

      StubClient.hold(:start, self())
      view |> element("#smart-id-show-qr") |> render_click()
      assert_receive {:stub_waiting, :start, task}, 2_000
      ref = Process.monitor(task)
      view |> element("#smart-id-cancel") |> render_click()
      StubClient.unhold(:start)
      send(task, :release)
      assert_receive {:DOWN, ^ref, :process, _pid, _reason}, 2_000
      assert StubClient.start_count() == 2
      eventually(fn -> ours.() == [] end)
      assert has_element?(view, "#smart-id-show-qr")
    end
  end

  # The insert of the link fails, after the account was written.
  defp with_failing_insert(fun) do
    name = "#{prefix()}.smart_id_test_refuse"
    identities = table("phoenix_kit_auth_smartid_identities")
    drop = fn -> sql("DROP FUNCTION IF EXISTS #{name}() CASCADE") end
    on_exit(drop)

    sql(
      "CREATE FUNCTION #{name}() RETURNS trigger LANGUAGE plpgsql AS " <>
        "$$ BEGIN RAISE EXCEPTION 'no'; END $$"
    )

    sql(
      "CREATE TRIGGER smart_id_test_refuse BEFORE INSERT ON #{identities} " <>
        "FOR EACH ROW EXECUTE FUNCTION #{name}()"
    )

    result = fun.()
    drop.()
    result
  end

  # A new account gets a role that reaches the admin area, which the demo environment
  # refuses when the identity is linked: the account is written by then.
  defp with_a_privileged_default_role(fun) do
    {:ok, role} = Roles.create_role(%{name: "Helper #{System.unique_integer([:positive])}"})
    {:ok, _} = Permissions.grant_permission(role.uuid, "users")
    {:ok, _} = Settings.update_setting("new_user_default_role", role.name)
    result = fun.()
    {:ok, _} = Settings.update_setting("new_user_default_role", "User")
    result
  end

  # Core's check of the address, with an answer that is not DNS's.
  defp with_resolver(answer, fun) do
    names = [:email_domain_check, :email_domain_resolver]
    previous = Map.new(names, &{&1, Application.fetch_env(:phoenix_kit, &1)})

    restore = fn -> Enum.each(previous, &put_env_back/1) end

    on_exit(restore)
    Application.put_env(:phoenix_kit, :email_domain_check, true)
    Application.put_env(:phoenix_kit, :email_domain_resolver, {__MODULE__, answer})
    result = fun.()
    restore.()
    result
  end

  defp put_env_back({name, {:ok, value}}), do: Application.put_env(:phoenix_kit, name, value)
  defp put_env_back({name, :error}), do: Application.delete_env(:phoenix_kit, name)

  @doc false
  def mail_host(domain, _type) do
    send(__MODULE__, {:lookup, domain})
    {:ok, ["mail." <> domain]}
  end

  @doc false
  def no_mail_host(domain, _type) do
    send(__MODULE__, {:lookup, domain})
    {:error, :nxdomain}
  end

  defp with_info_log(fun) do
    level = Logger.level()
    Logger.configure(level: :info)
    on_exit(fn -> Logger.configure(level: level) end)
    result = with_log([level: :info], fun)
    Logger.configure(level: level)
    result
  end

  defp sql(statement), do: SQL.query!(Repo, statement, [], log: false)
end
