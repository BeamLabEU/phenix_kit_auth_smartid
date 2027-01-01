defmodule PhoenixKitAuthSmartID.Web.ReturnedPageTest do
  # The person confirmed on the phone while the page was asleep or changed network: the
  # answer went to a page that is gone, or whose browser is. The page that comes back
  # takes the confirmed attempt up, for as long as it lives and in its own browser
  # (for a link: in its own session) only.
  use PhoenixKitAuthSmartID.WebCase

  import ExUnit.CaptureLog

  alias Ecto.Adapters.SQL
  alias Ecto.Adapters.SQL.Sandbox
  alias PhoenixKit.Users.Auth
  alias PhoenixKit.Users.Auth.UserToken
  alias PhoenixKitAuthSmartID.Links
  alias PhoenixKitAuthSmartID.Schemas.LinkedIdentity
  alias PhoenixKitAuthSmartID.Settings

  # the identity the Smart-ID stub's certificate carries
  @code "40404040009"

  setup do
    {:ok, _} = start_supervised(PhoenixKit.ModuleRegistry)
    :ok = Settings.set_method_enabled(:mobile_id, true)
    {:ok, user: confirmed_user_fixture()}
  end

  # ── both sign-in pages ───────────────────────────────────────────────────

  defp page(:smart_id), do: smart_path("/users/smart-id/qr")
  defp page(:mobile_id), do: smart_path("/users/mobile-id/new")

  defp waiting_id(:smart_id), do: "#smart-id-waiting"
  defp waiting_id(:mobile_id), do: "#mobile-id-waiting"

  defp start(:smart_id), do: "#smart-id-start"
  defp start(:mobile_id), do: "#mobile-id-form"

  defp browser(:smart_id) do
    {browser, _binding, _to} = start_browser(build_conn())
    browser
  end

  defp browser(:mobile_id) do
    build_conn() |> get(smart_path("/users/mobile-id/start")) |> recycle() |> with_peer()
  end

  # A page that waits for the phone, of a person whose identity `user` holds.
  defp waiting(:smart_id, browser, user) do
    {:ok, _} = Identities.link(user, identity_fixture(canonical: "PNOEE-#{@code}"), :demo)
    {:ok, view, _html} = live(browser, page(:smart_id))
    view |> element("#smart-id-show-qr") |> render_click()
    eventually(fn -> has_element?(view, "#smart-id-qr svg") end)
    view
  end

  defp waiting(:mobile_id, browser, user) do
    code = personal_code_fixture()
    {:ok, _} = Identities.link(user, identity_fixture(canonical: "PNOEE-" <> code), :demo)
    {:ok, view, _html} = live(browser, page(:mobile_id))
    view |> form("#mobile-id-form", %{phone: phone_fixture(), code: code}) |> render_submit()
    eventually(fn -> has_element?(view, "#mobile-id-waiting") end)
    view
  end

  defp stub(:smart_id), do: StubClient
  defp stub(:mobile_id), do: StubMobileIdClient

  # The page lives on in the server (a half-open socket) and is told the token; its
  # browser never follows. Returns the address it was sent to.
  defp answer_lost(method, browser, user) do
    dead = waiting(method, browser, user)
    stub(method).approve()
    {path, _flash} = assert_redirect(dead, 3_000)
    assert %{status: :verified} = Repo.one!(Attempt)
    path
  end

  defp returned(method, browser) do
    assert {:error, {:redirect, %{to: path}}} = live(browser, page(method))
    path
  end

  defp token_of(path),
    do: path |> URI.parse() |> Map.fetch!(:query) |> URI.decode_query() |> Map.fetch!("token")

  defp signed_in(conn) do
    token = get_session(conn, :user_token)
    token && Auth.get_user_by_session_token(token)
  end

  for method <- [:smart_id, :mobile_id] do
    describe "#{method}: the sign-in page that comes back" do
      @describetag method: method

      test "takes the confirmed attempt up with a new token, and does not prolong it",
           %{method: method, user: user} do
        browser = browser(method)
        lost = answer_lost(method, browser, user)
        before = Repo.one!(Attempt)

        path = returned(method, browser)

        assert URI.parse(path).path == URI.parse(lost).path
        assert token_of(path) != token_of(lost)
        row = Repo.one!(Attempt)
        assert row.uuid == before.uuid
        assert row.finish_token_hash != before.finish_token_hash
        assert row.expires_at == before.expires_at
        assert stub(method).start_count() == 1
      end

      test "the lost token first: it is dead, and the new one signs in",
           %{method: method, user: user} do
        browser = browser(method)
        lost = answer_lost(method, browser, user)
        path = returned(method, browser)

        refused = get(browser, lost)
        assert refused.status == 400
        refute signed_in(refused)
        assert signed_in(get(browser, path)).uuid == user.uuid
      end

      test "the new token first: it signs in, once, and the lost one is dead",
           %{method: method, user: user} do
        browser = browser(method)
        lost = answer_lost(method, browser, user)
        path = returned(method, browser)

        assert signed_in(get(browser, path)).uuid == user.uuid

        for spent <- [lost, path] do
          refused = get(browser, spent)
          assert refused.status == 400
          refute signed_in(refused)
        end
      end

      test "the lost token spent before the page is back leaves nothing to take up",
           %{method: method, user: user} do
        browser = browser(method)
        lost = answer_lost(method, browser, user)
        assert signed_in(get(browser, lost)).uuid == user.uuid

        assert {:ok, view, _html} = live(browser, page(method))
        assert has_element?(view, start(method))
      end

      test "the first, static render takes nothing", %{method: method, user: user} do
        browser = browser(method)
        answer_lost(method, browser, user)
        before = Repo.one!(Attempt)

        assert browser |> get(page(method)) |> html_response(200)
        assert Repo.one!(Attempt) == before
      end

      test "an attempt whose minute is over is not taken up", %{method: method, user: user} do
        browser = browser(method)
        answer_lost(method, browser, user)
        Repo.update_all(Attempt, set: [expires_at: DateTime.add(DateTime.utc_now(), -1)])

        assert {:ok, view, _html} = live(browser, page(method))
        assert has_element?(view, start(method))
      end

      test "neither another browser nor the page of the other method takes it",
           %{method: method, user: user} do
        browser = browser(method)
        answer_lost(method, browser, user)
        before = Repo.one!(Attempt)
        [other] = [:smart_id, :mobile_id] -- [method]

        for {conn, method} <- [{browser(method), method}, {browser, other}] do
          assert {:ok, view, _html} = live(conn, page(method))
          assert has_element?(view, start(method))
        end

        assert Repo.one!(Attempt) == before
      end

      # Another page got the row between the read and the update: the update meets no row.
      test "the page that loses the race shows its normal start",
           %{method: method, user: user} do
        browser = browser(method)
        answer_lost(method, browser, user)
        skip_every("UPDATE")

        assert {:ok, view, _html} = live(browser, page(method))
        assert has_element?(view, start(method))
      end

      test "an answer recorded while the page was coming back is taken up",
           %{method: method, user: user} do
        browser = browser(method)
        view = waiting(method, browser, user)
        poller = poller_with_unread_answer(stub(method))
        GenServer.stop(view.pid)

        # the poller still has the old page on its list, and does not know this one
        {:ok, again, _html} = live(browser, page(method))
        :sys.resume(poller)

        {path, _flash} = assert_redirect(again, 3_000)
        assert signed_in(get(browser, path)).uuid == user.uuid
      end

      # Two nodes: the poller of the other one was first, so this page's poller fails.
      test "a failure after another node has recorded the answer still signs in",
           %{method: method, user: user} do
        browser = browser(method)
        view = waiting(method, browser, user)
        recorded_elsewhere(method)

        {path, _flash} = assert_redirect(view, 3_000)
        assert signed_in(get(browser, path)).uuid == user.uuid
      end

      test "back from a refused finish it starts nothing by itself",
           %{method: method, user: user} do
        browser = browser(method)
        lost = answer_lost(method, browser, user)
        Repo.delete_all(LinkedIdentity)

        refused = get(browser, lost)
        refute refused.status == 302
        refute signed_in(refused)
        assert Repo.aggregate(Attempt, :count) == 0

        # the refusal took the binding too, so the way on is the start of the method
        back = refused |> recycle() |> with_peer()
        assert {:ok, view, _html} = live(back, page(method))
        refute has_element?(view, waiting_id(method))
        assert stub(method).start_count() == 1
        assert Repo.aggregate(Attempt, :count) == 0
      end

      test "a page that does not wait takes no answer", %{method: method} do
        {:ok, view, _html} = live(browser(method), page(method))
        uuid = Ecto.UUID.generate()

        for message <- [
              {:smart_id, :done, uuid, Attempts.new_callback_value()},
              {:smart_id, :failed, uuid, :failed},
              {:smart_id, :returned, uuid}
            ],
            do: send(view.pid, message)

        assert render(view)
        assert has_element?(view, start(method))
        refute has_element?(view, ".alert-error")
      end
    end
  end

  # The poller of another node records the phone's answer while this node's poller has not
  # read its own yet.
  defp recorded_elsewhere(method) do
    poller = poller_with_unread_answer(stub(method))
    identity = identity_of(method)

    case Repo.one!(Attempt) do
      %{intent: :link} = attempt -> :ok = Attempts.record_link_verified(attempt, identity)
      attempt -> {:ok, _token} = Attempts.record_verified(attempt, identity)
    end

    :sys.resume(poller)
  end

  defp identity_of(:smart_id), do: identity_fixture(canonical: "PNOEE-#{@code}")

  defp identity_of(:mobile_id) do
    [%{national_identity_number: code}] = StubMobileIdClient.start_params()
    identity_fixture(canonical: "PNOEE-" <> code, method: :mobile_id)
  end

  # Every statement of `operation` on the attempts meets no row from now on.
  defp skip_every(operation) do
    SQL.query!(
      Repo,
      "CREATE FUNCTION #{prefix()}.meets_no_row() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$",
      []
    )

    SQL.query!(
      Repo,
      "CREATE TRIGGER meets_no_row BEFORE #{operation} ON #{table("phoenix_kit_auth_smartid_attempts")} " <>
        "FOR EACH ROW EXECUTE FUNCTION #{prefix()}.meets_no_row()",
      []
    )
  end

  # Every `operation` on `table` raises from now on.
  defp raise_on(operation, table) do
    SQL.query!(
      Repo,
      "CREATE FUNCTION #{prefix()}.boom() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'boom'; END $$",
      []
    )

    SQL.query!(
      Repo,
      "CREATE TRIGGER boom BEFORE #{operation} ON #{table(table)} " <>
        "FOR EACH ROW EXECUTE FUNCTION #{prefix()}.boom()",
      []
    )
  end

  # The list of identities cannot be read while `fun` runs.
  defp without_identities(fun) do
    name = "phoenix_kit_auth_smartid_identities"
    Repo.query!("ALTER TABLE #{table(name)} RENAME TO #{name}_away")
    fun.()
    Repo.query!("ALTER TABLE #{table(name <> "_away")} RENAME TO #{name}")
  end

  # ── the profile ──────────────────────────────────────────────────────────

  defp profile, do: Routes.path("/profile/settings/smart-id")
  defp links(user), do: Repo.all(from(l in LinkedIdentity, where: l.user_uuid == ^user.uuid))

  defp connecting(:smart_id, browser) do
    {:ok, view, _html} = live(browser, profile())
    view |> element("#smart-id-connect") |> render_click()
    eventually(fn -> has_element?(view, "#smart-id-qr svg") end)
    view
  end

  defp connecting(:mobile_id, browser) do
    {:ok, view, _html} = live(browser, profile())

    view
    |> form("#mobile-id-connect-form", %{phone: phone_fixture(), code: personal_code_fixture()})
    |> render_submit()

    eventually(fn -> has_element?(view, "#mobile-id-waiting") end)
    view
  end

  # The page is gone before it reads the message that its link is confirmed.
  defp link_lost(method, browser) do
    view = connecting(method, browser)
    :sys.suspend(view.pid)
    stub(method).approve()
    eventually(fn -> match?([%{status: :verified}], Repo.all(Attempt)) end)
    GenServer.stop(view.pid)
  end

  defp signed_in_browser(user), do: build_conn() |> log_in(user) |> with_peer()

  # Another page has taken the attempt that `view` is told of, and has written nothing yet.
  defp lose_race(view) do
    skip_every("DELETE")
    StubClient.approve()
    eventually(fn -> has_element?(view, "#smart-id-connect") end)
  end

  defp second_look_message(view) do
    {ref, :smart_id} = :sys.get_state(view.pid).socket.assigns.second_look
    {:smart_id, :second_look, ref}
  end

  # Now, and not when its time has come.
  defp second_look(view) do
    send(view.pid, second_look_message(view))
    render(view)
  end

  describe "the profile page that comes back" do
    for {method, text} <- [
          smart_id: "Smart-ID connected to your account.",
          mobile_id: "Mobile-ID connected to your account."
        ] do
      test "#{method}: completes the confirmed link and says so", %{user: user} do
        browser = signed_in_browser(user)
        link_lost(unquote(method), browser)
        assert links(user) == []

        {:ok, view, _html} = live(browser, profile())

        assert has_element?(view, "#smart-id-message", unquote(text))
        assert [link] = links(user)
        assert link.method == unquote(method)
        assert has_element?(view, "#smart-id-link-#{link.uuid}")
        assert Repo.aggregate(Attempt, :count) == 0
      end

      test "#{method}: a failure after another node has recorded the answer still connects",
           %{user: user} do
        view = connecting(unquote(method), signed_in_browser(user))
        recorded_elsewhere(unquote(method))

        eventually(fn -> has_element?(view, "#smart-id-message", unquote(text)) end)
        assert [_link] = links(user)
      end

      test "#{method}: an answer recorded while it was coming back is completed",
           %{user: user} do
        browser = signed_in_browser(user)
        view = connecting(unquote(method), browser)
        poller = poller_with_unread_answer(stub(unquote(method)))
        GenServer.stop(view.pid)

        {:ok, again, _html} = live(browser, profile())
        :sys.resume(poller)

        eventually(fn -> has_element?(again, "#smart-id-message", unquote(text)) end)
        assert [_link] = links(user)
      end
    end

    test "the static render completes nothing", %{user: user} do
      browser = signed_in_browser(user)
      link_lost(:smart_id, browser)

      assert browser |> get(profile()) |> html_response(200)
      assert %{status: :verified} = Repo.one!(Attempt)
      assert links(user) == []
    end

    test "an attempt whose minute is over is not completed", %{user: user} do
      browser = signed_in_browser(user)
      link_lost(:smart_id, browser)
      Repo.update_all(Attempt, set: [expires_at: DateTime.add(DateTime.utc_now(), -1)])

      {:ok, view, _html} = live(browser, profile())

      refute has_element?(view, "#smart-id-message")
      assert has_element?(view, "#smart-id-connect")
      assert links(user) == []
    end

    test "another session of the same user neither completes nor spends it", %{user: user} do
      browser = signed_in_browser(user)
      link_lost(:smart_id, browser)

      {:ok, other, _html} = live(signed_in_browser(user), profile())
      refute has_element?(other, "#smart-id-message")
      assert has_element?(other, "#smart-id-connect")
      assert links(user) == []

      {:ok, view, _html} = live(browser, profile())
      assert has_element?(view, "#smart-id-message", "connected")
      assert [_link] = links(user)
    end

    test "a borrowed and a stale session leave it alone", %{user: user} do
      browser = signed_in_browser(user)
      link_lost(:smart_id, browser)
      root = Auth.generate_user_session_token(confirmed_user_fixture())

      borrowed =
        put_session(browser, :pk_session_accounts, [root, get_session(browser, :user_token)])

      {:ok, view, _html} = live(borrowed, profile())
      assert has_element?(view, "#smart-id-refusal", "someone else")

      old = DateTime.add(DateTime.utc_now(), -(Links.fresh_session_minutes() + 1) * 60)

      Repo.update_all(from(t in UserToken, where: t.user_uuid == ^user.uuid),
        set: [inserted_at: old]
      )

      {:ok, view, _html} = live(browser, profile())
      assert has_element?(view, "#smart-id-refusal", "sign out and sign in again")

      assert links(user) == []
      assert %{status: :verified} = Repo.one!(Attempt)
    end

    # The poller ends without a word to `two`, which finds the attempt gone.
    test "nor does a page the poller had not heard of when another one was told", %{user: user} do
      browser = signed_in_browser(user)
      one = connecting(:smart_id, browser)
      poller = poller_with_unread_answer(StubClient)
      {:ok, two, _html} = live(browser, profile())
      :sys.suspend(two.pid)
      :sys.resume(poller)
      eventually(fn -> has_element?(one, "#smart-id-message.alert-success") end)
      :sys.resume(two.pid)

      eventually(fn -> has_element?(two, "#smart-id-message") end)
      assert has_element?(two, "#smart-id-message.alert-success", "connected to your account")
      assert has_element?(two, "#smart-id-connect")
      assert [link] = links(user)
      for view <- [one, two], do: assert(has_element?(view, "#smart-id-link-#{link.uuid}"))
    end

    # The page that was faster may not have written the link yet.
    test "the page that loses the race looks at the list once more", %{user: user} do
      view = connecting(:smart_id, signed_in_browser(user))
      lose_race(view)

      {:ok, link} = Identities.link(user, identity_fixture(), :demo)
      second_look(view)

      assert has_element?(view, "#smart-id-link-#{link.uuid}")
      assert has_element?(view, "#smart-id-message.alert-success", "connected to your account")
    end

    test "the one that comes back and loses it shows its start, and what it finds later", %{
      user: user
    } do
      browser = signed_in_browser(user)
      link_lost(:smart_id, browser)
      skip_every("DELETE")
      {:ok, view, _html} = live(browser, profile())
      refute has_element?(view, "#smart-id-message")
      assert has_element?(view, "#smart-id-connect")

      {:ok, link} = Identities.link(user, identity_fixture(), :demo)
      eventually(fn -> has_element?(view, "#smart-id-link-#{link.uuid}") end)
      assert has_element?(view, "#smart-id-message.alert-success", "connected to your account")
    end

    test "a page that finds nothing at the second look says that it did not work", %{user: user} do
      view = connecting(:smart_id, signed_in_browser(user))
      lose_race(view)
      refute has_element?(view, "#smart-id-message")

      eventually(fn -> has_element?(view, "#smart-id-message.alert-error", "did not work") end)
      assert has_element?(view, "#smart-id-connect")
    end

    test "nor does it keep silent when the list cannot be read by then", %{user: user} do
      view = connecting(:smart_id, signed_in_browser(user))
      lose_race(view)
      Sandbox.mode(Repo, :manual)

      log = capture_log(fn -> second_look(view) end)

      assert has_element?(view, "#smart-id-message.alert-error", "could not be checked")
      assert log =~ "could not be read (DBConnection.OwnershipError)"
    end

    test "a link of the other method, and a sign-in with an old one, are not this attempt's", %{
      user: user
    } do
      {:ok, old} = Identities.link(user, identity_fixture(), :demo)
      view = connecting(:smart_id, signed_in_browser(user))
      lose_race(view)

      {:ok, _} = Identities.link(user, identity_fixture(method: :mobile_id), :demo)
      :ok = Identities.touch(old.identity_hash)
      second_look(view)

      assert has_element?(view, "#smart-id-message.alert-error", "did not work")
    end

    test "what was connected before the click is not this attempt's", %{user: user} do
      {:ok, view, _html} = live(signed_in_browser(user), profile())
      {:ok, _} = Identities.link(user, identity_fixture(), :demo)
      view |> element("#smart-id-connect") |> render_click()
      eventually(fn -> has_element?(view, "#smart-id-qr svg") end)

      lose_race(view)
      second_look(view)

      assert has_element?(view, "#smart-id-message.alert-error", "did not work")
    end

    test "what was connected before stays so when the list cannot be read at the click", %{
      user: user
    } do
      {:ok, _} = Identities.link(user, identity_fixture(), :demo)
      {:ok, view, _html} = live(signed_in_browser(user), profile())

      without_identities(fn -> view |> element("#smart-id-connect") |> render_click() end)
      eventually(fn -> has_element?(view, "#smart-id-qr svg") end)

      lose_race(view)
      second_look(view)
      assert has_element?(view, "#smart-id-message.alert-error", "did not work")
    end

    for step <- [:start, :completion] do
      test "a refusal of the #{step} is told when the list cannot be read after it", %{
        user: user
      } do
        browser = signed_in_browser(user)

        view =
          if unquote(step) == :start,
            do: browser |> live(profile()) |> elem(1),
            else: connecting(:smart_id, browser)

        old = DateTime.add(DateTime.utc_now(), -(Links.fresh_session_minutes() + 1) * 60)
        tokens = from(t in UserToken, where: t.user_uuid == ^user.uuid)
        Repo.update_all(tokens, set: [inserted_at: old])

        log =
          capture_log(fn ->
            without_identities(fn ->
              if unquote(step) == :start,
                do: view |> element("#smart-id-connect") |> render_click(),
                else: StubClient.approve()

              eventually(fn -> has_element?(view, "#smart-id-message") end)
            end)
          end)

        assert has_element?(view, "#smart-id-message.alert-error", "sign out and sign in again")
        assert log =~ "the connected identities could not be read (Postgrex.Error)"
      end
    end

    test "the second look does not take the place of what a removal has said", %{user: user} do
      {:ok, link} = Identities.link(user, identity_fixture(), :demo)
      view = connecting(:smart_id, signed_in_browser(user))
      lose_race(view)
      late = second_look_message(view)

      render_hook(view, "ask_unlink", %{"id" => link.uuid})
      render_hook(view, "confirm_unlink", %{})
      assert has_element?(view, "#smart-id-message.alert-success", "Smart-ID removed.")
      {:ok, found} = Identities.link(user, identity_fixture(method: :mobile_id), :demo)
      send(view.pid, late)

      # it still reads the list
      assert has_element?(view, "#smart-id-link-#{found.uuid}")
      assert has_element?(view, "#smart-id-message.alert-success", "Smart-ID removed.")
    end

    test "the second look only reads the list once the person has started again", %{user: user} do
      view = connecting(:smart_id, signed_in_browser(user))
      lose_race(view)
      late = second_look_message(view)

      StubClient.approve_nobody()
      view |> element("#smart-id-connect") |> render_click()
      eventually(fn -> has_element?(view, "#smart-id-qr svg") end)
      {:ok, link} = Identities.link(user, identity_fixture(method: :mobile_id), :demo)
      send(view.pid, late)

      assert has_element?(view, "#smart-id-link-#{link.uuid}")
      assert has_element?(view, "#smart-id-waiting")
      refute has_element?(view, "#smart-id-message")

      # the new attempt is lost as well: only its own second look speaks
      StubClient.approve()
      eventually(fn -> has_element?(view, "#smart-id-connect") end)
      own = second_look_message(view)
      send(view.pid, late)
      refute has_element?(view, "#smart-id-message")
      send(view.pid, own)
      assert has_element?(view, "#smart-id-message.alert-error", "did not work")
    end

    test "the end of another attempt is not the end of this one", %{user: user} do
      view = connecting(:smart_id, signed_in_browser(user))

      send(view.pid, {:smart_id, :link_verified, Ecto.UUID.generate()})
      send(view.pid, {:smart_id, :failed, Ecto.UUID.generate(), :failed})

      assert has_element?(view, "#smart-id-waiting")
      refute has_element?(view, "#smart-id-message")
    end

    test "a poller that dies without an answer is a failure", %{user: user} do
      view = connecting(:smart_id, signed_in_browser(user))

      [{poller, _}] =
        Registry.lookup(PhoenixKitAuthSmartID.PollerRegistry, Repo.one!(Attempt).uuid)

      Process.exit(poller, :kill)

      eventually(fn -> has_element?(view, "#smart-id-message.alert-error", "did not work") end)
      assert %{status: :pending} = Repo.one!(Attempt)
    end

    # What the poller had to say was said before the page was on its list.
    defp end_in_peace(poller \\ nil) do
      registry = PhoenixKitAuthSmartID.PollerRegistry
      uuid = Repo.one!(Attempt).uuid

      next = fn ->
        case Registry.lookup(registry, uuid) do
          [{pid, _}] when pid != poller -> pid
          _ -> nil
        end
      end

      pid = eventually(next)
      GenServer.stop(pid)
      pid
    end

    test "a poller that ends in peace and leaves the attempt open is no failure: it goes on", %{
      user: user
    } do
      view = connecting(:smart_id, signed_in_browser(user))

      log =
        capture_log(fn ->
          end_in_peace()
          StubClient.approve()
          eventually(fn -> has_element?(view, "#smart-id-message.alert-success") end)
        end)

      refute log =~ "poller of a link attempt stopped"
      assert [_link] = links(user)
      assert StubClient.start_count() == 1
    end

    test "the profile names the button that is there", %{user: user} do
      view = connecting(:smart_id, signed_in_browser(user))
      StubClient.hold(:poll, self())
      assert_receive {:stub_waiting, :poll, task}, 3_000
      approve_in_app()
      StubClient.unhold(:poll)
      end_in_peace()
      send(task, :release)

      eventually(fn -> has_element?(view, "#smart-id-returned") end)
      assert has_element?(view, "#smart-id-returned", "press \"Connect Smart-ID\"")
      assert has_element?(view, "#smart-id-connect", "Connect Smart-ID")
    end

    test "nor is an app-link answer the page did not hear of", %{user: user} do
      view = connecting(:smart_id, signed_in_browser(user))
      StubClient.hold(:poll, self())
      assert_receive {:stub_waiting, :poll, task}, 3_000
      approve_in_app()
      StubClient.unhold(:poll)
      end_in_peace()
      send(task, :release)

      eventually(fn -> has_element?(view, "#smart-id-returned") end)
      refute has_element?(view, "#smart-id-message")
      assert %{status: :pending} = Repo.one!(Attempt)
    end

    test "but it goes on once only", %{user: user} do
      view = connecting(:smart_id, signed_in_browser(user))

      log =
        capture_log(fn ->
          first = end_in_peace()
          end_in_peace(first)
          eventually(fn -> has_element?(view, "#smart-id-message.alert-error") end)
        end)

      assert has_element?(view, "#smart-id-message", "did not work")
      assert log =~ "the poller of a link attempt stopped (normal)"
    end

    test "a refusal the page was not told of, because it was coming back, is a failure", %{
      user: user
    } do
      browser = signed_in_browser(user)
      view = connecting(:smart_id, browser)

      poller =
        poller_with_unread_answer(StubClient, fn -> StubClient.end_with("USER_REFUSED") end)

      GenServer.stop(view.pid)

      {:ok, again, _html} = live(browser, profile())
      :sys.resume(poller)

      eventually(fn -> has_element?(again, "#smart-id-message.alert-error", "did not work") end)
      assert links(user) == []
    end

    test "a completion that raises after the link is there says that it is connected", %{
      user: user
    } do
      view = connecting(:smart_id, signed_in_browser(user))
      {:ok, link} = Identities.link(user, identity_fixture(), :demo)
      raise_on("DELETE", "phoenix_kit_auth_smartid_attempts")

      log =
        capture_log(fn ->
          StubClient.approve()
          eventually(fn -> has_element?(view, "#smart-id-message") end)
        end)

      assert log =~ "link not completed (Postgrex.Error)"
      assert has_element?(view, "#smart-id-message.alert-success", "connected to your account")
      assert has_element?(view, "#smart-id-link-#{link.uuid}")
      assert has_element?(view, "#smart-id-connect")
    end

    test "a completion that meets no database at all ends in the message", %{user: user} do
      view = connecting(:smart_id, signed_in_browser(user))
      %{uuid: uuid} = Repo.one!(Attempt)
      Sandbox.mode(Repo, :manual)

      send(view.pid, {:smart_id, :link_verified, uuid})

      # it may be connected or not: the page must not say either
      assert has_element?(view, "#smart-id-message.alert-error", "could not be checked")
      assert Process.alive?(view.pid)
    end

    test "a link that cannot be written ends in the message, not in a dead page", %{user: user} do
      browser = signed_in_browser(user)
      link_lost(:smart_id, browser)

      raise_on("INSERT", "phoenix_kit_auth_smartid_identities")

      log =
        capture_log(fn ->
          {:ok, view, _html} = live(browser, profile())
          assert has_element?(view, "#smart-id-message.alert-error", "did not work")
        end)

      assert log =~ "link not completed (Postgrex.Error)"
      refute log =~ "boom"
      assert links(user) == []
    end
  end

  # The person sees one page of the two, and it may be either: the one that completes the
  # attempt, or the one that finds it gone. The slower one is held until the other is done.
  describe "two pages of one session, whichever is faster" do
    for first <- [:the_one_that_asked, :the_one_opened_later] do
      test "#{first}: a new link is told on both", %{user: user} do
        pages = two_pages(user, unquote(first))
        {told, _log} = approve_in_turn(pages)

        assert told == [
                 {:info, "Smart-ID connected to your account."},
                 {:info, "Smart-ID connected to your account."}
               ]

        assert [link] = links(user)
        for view <- pages, do: assert(has_element?(view, "#smart-id-link-#{link.uuid}"))
      end

      for held_by <- [:smart_id, :mobile_id] do
        test "#{first}: an identity connected by #{held_by} is told as updated on both", %{
          user: user
        } do
          identity = identity_fixture(canonical: "PNOEE-#{@code}", method: unquote(held_by))
          {:ok, _} = Identities.link(user, identity, :demo)
          {told, _log} = user |> two_pages(unquote(first)) |> approve_in_turn()

          assert [{:info, text}, {:info, text}] = told
          assert text =~ "already connected to your account. Its details were updated."
          assert [_link] = links(user)
        end
      end

      test "#{first}: an identity of another account is a failure on both, and one log line", %{
        user: user
      } do
        other = confirmed_user_fixture()
        {:ok, _} = Identities.link(other, identity_of(:smart_id), :demo)
        {told, log} = user |> two_pages(unquote(first)) |> approve_in_turn()

        assert told == [
                 {:error,
                  "This Smart-ID cannot be connected to your account. It may be connected to " <>
                    "another account of yours: sign in there and remove it, or contact the " <>
                    "site's administrator."},
                 {:error, "Smart-ID did not work. Try again."}
               ]

        assert_one_line(log, "link not completed (linked_to_other_user)", [user, other])
        assert links(user) == []
      end

      test "#{first}: a session that has become too old is a failure on both", %{user: user} do
        pages = two_pages(user, unquote(first))
        old = DateTime.add(DateTime.utc_now(), -(Links.fresh_session_minutes() + 1) * 60)

        Repo.update_all(from(t in UserToken, where: t.user_uuid == ^user.uuid),
          set: [inserted_at: old]
        )

        assert {[{:error, refused}, {:error, failed}], log} = approve_in_turn(pages)
        assert refused =~ "sign out and sign in again"
        assert failed =~ "did not work"
        assert_one_line(log, "link not completed (stale_session)", [user])
        assert links(user) == []
      end

      test "#{first}: a completion that raises is a failure on both", %{user: user} do
        pages = two_pages(user, unquote(first))
        raise_on("INSERT", "phoenix_kit_auth_smartid_identities")

        assert {[{:error, text}, {:error, text}], log} = approve_in_turn(pages)
        assert text =~ "did not work"
        assert_one_line(log, "link not completed (Postgrex.Error)", [user])
      end
    end

    test "what is in the list already is told at once, with no second look", %{user: user} do
      [faster, slower] = two_pages(user, :the_one_that_asked)
      :sys.suspend(slower.pid)
      StubClient.approve()
      told(faster)
      :sys.resume(slower.pid)

      eventually(fn -> not has_element?(slower, "#smart-id-waiting") end)
      assert has_element?(slower, "#smart-id-message.alert-success")
      refute :sys.get_state(slower.pid).socket.assigns.second_look
    end

    # In the order in which they are to complete.
    defp two_pages(user, first) do
      browser = signed_in_browser(user)
      asked = connecting(:smart_id, browser)
      {:ok, later, _html} = live(browser, profile())
      eventually(fn -> has_element?(later, "#smart-id-qr svg") end)
      assert Repo.aggregate(Attempt, :count) == 1
      if first == :the_one_that_asked, do: [asked, later], else: [later, asked]
    end

    defp approve_in_turn([faster, slower]) do
      with_info_log(fn ->
        :sys.suspend(slower.pid)
        StubClient.approve()
        first = told(faster)
        :sys.resume(slower.pid)
        [first, told(slower)]
      end)
    end

    defp told(view) do
      eventually(fn -> has_element?(view, "#smart-id-message") end)
      refute has_element?(view, "#smart-id-waiting")
      message = element(view, "#smart-id-message")
      text = message |> render() |> LazyHTML.from_fragment() |> LazyHTML.text() |> String.trim()
      {if(has_element?(view, "#smart-id-message.alert-success"), do: :info, else: :error), text}
    end

    defp with_info_log(fun) do
      level = Logger.level()
      Logger.configure(level: :info)
      on_exit(fn -> Logger.configure(level: level) end)
      with_log([level: :info], fun)
    end

    defp assert_one_line(log, line, users) do
      assert length(String.split(log, "link not completed")) == 2
      assert log =~ line
      own = log |> String.split("\n") |> Enum.filter(&(&1 =~ "PhoenixKitAuthSmartID"))

      for user <- users,
          value <- [user.uuid, user.email],
          do: refute(Enum.any?(own, &(&1 =~ value)))

      for value <- [@code, "boom"], do: refute(log =~ value)
    end
  end

  describe "two sessions of one user" do
    test "Connect in the second starts an attempt of its own, and both complete", %{user: user} do
      one = connecting(:smart_id, signed_in_browser(user))
      two = connecting(:smart_id, signed_in_browser(user))

      assert StubClient.start_count() == 2
      assert [first, second] = Repo.all(Attempt)
      assert first.binding_hash != second.binding_hash

      StubClient.approve()

      texts =
        for view <- [one, two] do
          eventually(fn -> has_element?(view, "#smart-id-message.alert-success") end)
          view |> element("#smart-id-message") |> render()
        end

      # one identity: the first linked it, the second found it
      assert Enum.count(texts, &(&1 =~ "already connected")) == 1
      assert [_link] = links(user)
      assert Repo.aggregate(Attempt, :count) == 0
    end

    test "a pending link of the other method in one does not refuse the other", %{user: user} do
      one = connecting(:smart_id, signed_in_browser(user))
      two = connecting(:mobile_id, signed_in_browser(user))

      assert has_element?(one, "#smart-id-waiting")
      assert has_element?(two, "#mobile-id-waiting")
      assert {StubClient.start_count(), StubMobileIdClient.start_count()} == {1, 1}
    end

    test "the attempt keeps the hash of its session's token, and the token nowhere", %{user: user} do
      browser = signed_in_browser(user)
      token = get_session(browser, :user_token)
      connecting(:smart_id, browser)

      row = Repo.one!(Attempt)
      assert row.binding_hash == :crypto.hash(:sha256, token)
      refute inspect(Map.from_struct(row), limit: :infinity) =~ inspect(token)
    end
  end
end
