defmodule PhoenixKitAuthSmartID.Web.CallbackLinkTest do
  # The return of the app link for an attempt that connects an identity to an account. It is
  # a GET that carries the session cookie, so whoever can make a browser open an address can
  # make it arrive here: what is attacked is that somebody else's identity is connected to
  # the account that is signed in. The session is read by core's own plugs, from the cookie.
  # A refusal is asserted with its category in the log, so that one check cannot stand in
  # for another.
  use PhoenixKitAuthSmartID.WebCase

  import ExUnit.CaptureLog
  import PhoenixKitAuthSmartID.Test.FailingRead, only: [decisive?: 1, fail: 2, lose: 3, reads: 1]
  import Swoosh.TestAssertions

  alias PhoenixKit.Activity.Entry
  alias PhoenixKit.Modules.Languages
  alias PhoenixKit.Users.Auth
  alias PhoenixKit.Users.Auth.User
  alias PhoenixKit.Users.Auth.UserToken
  alias PhoenixKit.Users.Roles
  alias PhoenixKitAuthSmartID.Links
  alias PhoenixKitAuthSmartID.Schemas.LinkedIdentity
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Test.Endpoint
  alias PhoenixKitAuthSmartID.Web.Flow
  alias PhoenixKitAuthSmartID.Web.LinkWords
  alias PhoenixKitAuthSmartID.Web.Reason
  alias PhoenixKitWeb.Users.Auth, as: UserAuth

  @callback_path "/users/smart-id/callback"
  @host "www.example.com"

  setup do
    previous = Logger.level()
    Logger.configure(level: :info)
    on_exit(fn -> Logger.configure(level: previous) end)
    {:ok, _} = start_supervised(PhoenixKit.ModuleRegistry)
    {:ok, user: confirmed_user_fixture()}
  end

  defp tab, do: Routes.path("/profile/settings/smart-id")

  # the identity of the stub's certificate
  defp identity,
    do: identity_fixture(canonical: "PNOEE-40404040009", given_name: "OK", surname: "TEST")

  defp signed_in(user), do: build_conn() |> log_in(user) |> with_peer()
  defp token(conn), do: get_session(conn, :user_token)

  # The attempt that "Connect Smart-ID" starts for `user` in the session of `browser`.
  defp started(browser, user) do
    {:ok, uuid} =
      Links.start(user.uuid,
        host: @host,
        ip: unique_ip() |> :inet.ntoa() |> to_string(),
        impersonated: false,
        session_token: token(browser)
      )

    stop_pollers()
    Repo.get!(Attempt, uuid)
  end

  defp callback(browser, attempt, overrides \\ %{}) do
    path = app_return(attempt, overrides)
    with_log(fn -> get(browser, path) end)
  end

  defp links(user), do: Repo.all(from(l in LinkedIdentity, where: l.user_uuid == ^user.uuid))
  defp count(schema), do: Repo.aggregate(schema, :count)

  defp sessions,
    do: Repo.all(from(t in UserToken, where: t.context == "session", select: t.token))

  # The profile, with a refusal in its words and nothing connected.
  defp refused_in_profile(conn, text) do
    assert redirected_to(conn) == tab()
    told(conn, :error, text)
    assert count(LinkedIdentity) == 0
    assert count(Attempt) == 0
  end

  defp body(conn) do
    conn
    |> html_response(400)
    |> String.replace(~r/csrf-token" content="[^"]*"/, "")
  end

  # What the person reads on the tab that the browser is sent to: the page's own message,
  # once, and nothing of core's that goes away by itself. Returns the page.
  defp told(conn, kind, text) do
    for core <- [:info, :error, :warning], do: refute(Phoenix.Flash.get(conn.assigns.flash, core))
    {:ok, view, html} = conn |> recycle() |> with_peer() |> live(redirected_to(conn))
    alert = if kind == :info, do: "alert-success", else: "alert-error"

    # `html` is what is drawn before the page is connected
    for drawn <- [html, render(view)] do
      message = drawn |> LazyHTML.from_document() |> LazyHTML.query("#smart-id-message.#{alert}")
      assert message |> LazyHTML.text() |> String.trim() == text

      refute drawn
             |> LazyHTML.from_document()
             |> LazyHTML.query("[id^='flash']")
             |> LazyHTML.text() =~ text
    end

    view
  end

  # The one page, with nothing done, nothing of the session changed and the value dead.
  defp neutral(browser, attempt, category) do
    before = sessions()
    {conn, log} = callback(browser, attempt)

    assert body(conn) == body(get(build_conn(), smart_path(@callback_path))), category
    assert log =~ "callback refused (#{category})"
    assert token(conn) == token(browser)
    assert Enum.sort(sessions()) == Enum.sort(before)
    assert count(LinkedIdentity) == 0
    assert count(Attempt) == 0
    # SK was not even asked
    assert StubClient.poll_count() == 0
    assert get_resp_header(conn, "cache-control") == ["no-store"]
    assert get_resp_header(conn, "referrer-policy") == ["no-referrer"]
    conn
  end

  defp age(token, minutes) do
    {1, _} =
      Repo.update_all(from(t in UserToken, where: t.token == ^token),
        set: [inserted_at: DateTime.add(DateTime.utc_now(), -minutes * 60, :second)]
      )
  end

  describe "the return in the session that asked" do
    test "connects, tells the person as for the code, and the list has it", %{user: user} do
      browser = signed_in(user)
      attempt = started(browser, user)
      assert attempt.binding_hash == Attempts.binding_hash(token(browser))
      assert {attempt.flow, attempt.intent} == {:web2app, :link}
      before = sessions()
      approve_in_app()

      {conn, log} = callback(browser, attempt)

      assert redirected_to(conn) == tab()
      told(conn, :info, "Smart-ID connected to your account.")
      refute log =~ "refused"
      assert [link] = links(user)
      assert link.method == :smart_id
      assert count(Attempt) == 0

      # it is no sign-in: the same session, and no other one
      assert token(conn) == token(browser)
      assert sessions() == before
      assert conn.resp_cookies |> Map.keys() |> Enum.reject(&(&1 =~ "_key")) == []
      assert get_resp_header(conn, "cache-control") == ["no-store"]
      assert get_resp_header(conn, "referrer-policy") == ["no-referrer"]

      mails_sent()

      assert_email_sent(fn mail ->
        mail.to == [{"", user.email}] and mail.text_body =~ "Smart-ID"
      end)

      assert [_entry] =
               Repo.all(
                 from(e in Entry,
                   where: e.action == "auth_smartid.linked" and e.target_uuid == ^user.uuid
                 )
               )

      {:ok, view, _html} = conn |> recycle() |> with_peer() |> live(tab())
      assert has_element?(view, "#smart-id-link-#{link.uuid}", "OK TEST")
      assert render(view) =~ "Smart-ID connected to your account."
    end

    test "an identity that is the person's own already is refreshed", %{user: user} do
      {:ok, _} = Identities.link(user, identity(), :demo)
      browser = signed_in(user)
      attempt = started(browser, user)
      approve_in_app()

      {conn, _log} = callback(browser, attempt)

      assert redirected_to(conn) == tab()
      told(conn, :info, LinkWords.refreshed(:smart_id))
      assert [_link] = links(user)
    end

    test "an identity of somebody else is refused in the words of the profile", %{user: user} do
      holder = user_fixture()
      {:ok, _} = Identities.link(holder, identity(), :demo)
      browser = signed_in(user)
      attempt = started(browser, user)
      approve_in_app()

      {conn, log} = callback(browser, attempt)

      assert redirected_to(conn) == tab()
      told(conn, :error, LinkWords.other_user(:smart_id))
      assert log =~ "callback refused (linked_to_other_user)"
      assert links(user) == []
      assert [_link] = links(holder)
    end

    test "a second time is the one page, and the link stays as it is", %{user: user} do
      browser = signed_in(user)
      attempt = started(browser, user)
      approve_in_app()
      {first, _log} = callback(browser, attempt)
      told(first, :info, "Smart-ID connected to your account.")
      [link] = links(user)
      # the tab has shown the message
      browser = first |> recycle() |> get(tab()) |> recycle()

      {again, log} = callback(browser, attempt)

      assert body(again) == body(get(build_conn(), smart_path(@callback_path)))
      refute again.resp_body =~ "signed in already"
      assert log =~ "callback refused (unknown_callback)"
      assert links(user) == [link]
    end

    test "goes back to the tab in the language it came from", %{user: user} do
      {:ok, _} = Languages.enable_system()
      {:ok, _} = Languages.add_language("de-DE")

      on_exit(fn ->
        Gettext.put_locale(PhoenixKitWeb.Gettext, "en")
        Gettext.put_locale("en")
      end)

      browser = signed_in(user)
      german = Routes.url_prefix() <> "/de/profile/settings/smart-id"
      {:ok, view, _html} = live(browser, german)
      view |> element("#smart-id-connect") |> render_click()
      settled(view)
      attempt = Repo.one!(Attempt)
      assert attempt.initial_callback_url =~ "/de/users/smart-id/callback?"
      approve_in_app()

      {conn, _log} = callback(browser, attempt)

      assert redirected_to(conn) == german
      told(conn, :info, "Smart-ID wurde mit Ihrem Konto verbunden.")
    end
  end

  describe "somebody else's browser, session or account" do
    # The attacker presses "Connect" in their own account, confirms with their own Smart-ID
    # (or gets the victim to), and makes the victim's signed-in browser open the address.
    test "an attacker's address in the victim's browser does nothing, and is dead after it" do
      attacker = confirmed_user_fixture()
      victim = confirmed_user_fixture()
      attackers = signed_in(attacker)
      attempt = started(attackers, attacker)
      approve_in_app()

      neutral(signed_in(victim), attempt, "binding_mismatch")

      {late, log} = callback(attackers, attempt)
      assert html_response(late, 400)
      assert log =~ "callback refused (unknown_callback)"
      assert count(LinkedIdentity) == 0
    end

    test "another session of the same person is not the one that asked", %{user: user} do
      attempt = started(signed_in(user), user)
      approve_in_app()
      neutral(signed_in(user), attempt, "binding_mismatch")
    end

    test "the right session in the stack of the browser, with another account active", %{
      user: user
    } do
      browser = signed_in(user)
      attempt = started(browser, user)
      approve_in_app()
      other = signed_in(confirmed_user_fixture())

      for {root, active} <- [{token(browser), token(other)}, {token(other), token(other)}] do
        stacked =
          other
          |> put_session(:user_token, active)
          |> put_session(:pk_session_accounts, Enum.uniq([root, token(other), token(browser)]))
          |> put_session(:pk_own_tokens, [token(browser), token(other)])

        attempt = if Repo.reload(attempt), do: attempt, else: started(browser, user)
        neutral(stacked, attempt, "binding_mismatch")
      end
    end

    test "a stack without an active account does not stand in for one", %{user: user} do
      browser = signed_in(user)
      attempt = started(browser, user)
      approve_in_app()

      stacked =
        build_conn()
        |> with_session(%{pk_session_accounts: [token(browser)]})
        |> with_peer()

      neutral(stacked, attempt, "binding_mismatch")
    end

    test "a browser that is not signed in", %{user: user} do
      attempt = started(signed_in(user), user)
      approve_in_app()
      neutral(with_session(build_conn()), attempt, "binding_mismatch")
    end

    test "a session that has ended, with its cookie still there", %{user: user} do
      browser = signed_in(user)
      attempt = started(browser, user)
      approve_in_app()
      Repo.delete_all(from(t in UserToken, where: t.token == ^token(browser)))
      neutral(browser, attempt, "wrong_account")
    end

    test "an account that was deactivated meanwhile", %{user: user} do
      browser = signed_in(user)
      attempt = started(browser, user)
      approve_in_app()
      Repo.update_all(from(u in User, where: u.uuid == ^user.uuid), set: [is_active: false])
      neutral(browser, attempt, "wrong_account")
    end

    # The session is right, and the account is asked all the same.
    test "an attempt of another account than the one that is signed in", %{user: user} do
      browser = signed_in(user)
      attempt = started(browser, user)
      approve_in_app()
      other = confirmed_user_fixture()
      Repo.update_all(Attempt, set: [user_uuid: other.uuid])

      neutral(browser, attempt, "wrong_account")
    end

    test "the page speaks of connecting too, and leads on whoever opened it", %{user: user} do
      attempt = started(signed_in(user), user)
      page = signed_in(user) |> neutral(attempt, "binding_mismatch") |> html_response(400)

      assert page =~ "in your profile"
      refute page =~ "signed in already"
      page = LazyHTML.from_document(page)
      way_on = LazyHTML.query(page, "#smart-id-other-browser-continue")
      assert LazyHTML.attribute(way_on, "href") == [Routes.path("/users/log-in")]
    end
  end

  describe "a session that core rebuilds from the remember-me cookie" do
    # What is left of a phone's browser that dropped its session cookie.
    defp remembered(token) do
      name = UserAuth.remember_me_cookie()

      %{resp_cookies: %{^name => %{value: signed}}} =
        build_conn()
        |> Map.put(:secret_key_base, Endpoint.config(:secret_key_base))
        |> put_resp_cookie(name, token, sign: true, max_age: 60)

      put_req_cookie(build_conn(), name, signed)
    end

    test "counts where it is the session that asked", %{user: user} do
      asked = signed_in(user)
      attempt = started(asked, user)
      approve_in_app()

      {conn, _log} = callback(remembered(token(asked)), attempt)

      assert redirected_to(conn) == tab()
      told(conn, :info, "Smart-ID connected to your account.")
      assert [_link] = links(user)
    end

    test "and not where it is another one of the same person", %{user: user} do
      attempt = started(signed_in(user), user)
      approve_in_app()
      other = Auth.generate_user_session_token(user)

      {conn, log} = callback(remembered(other), attempt)

      # core did rebuild a session
      assert token(conn) == other
      assert html_response(conn, 400) =~ "smart-id-other-browser"
      assert log =~ "callback refused (binding_mismatch)"
      assert links(user) == []
    end
  end

  describe "the rules of linking, asked of this request" do
    test "a borrowed session connects nothing", %{user: user} do
      browser = signed_in(user)
      attempt = started(browser, user)
      approve_in_app()
      root = Auth.generate_user_session_token(confirmed_user_fixture())
      borrowed = put_session(browser, :pk_session_accounts, [root, token(browser)])

      {conn, log} = callback(borrowed, attempt)

      refused_in_profile(conn, LinkWords.refusal(:impersonated, :smart_id))
      assert log =~ "callback refused (impersonated)"
      assert StubClient.poll_count() == 0
    end

    test "a session older than the limit connects nothing, and SK is not asked", %{user: user} do
      browser = signed_in(user)
      attempt = started(browser, user)
      approve_in_app()
      age(token(browser), Links.fresh_session_minutes() + 1)

      {conn, log} = callback(browser, attempt)

      refused_in_profile(conn, LinkWords.refusal(:stale_session, :smart_id))
      assert log =~ "callback refused (stale_session)"
      assert StubClient.poll_count() == 0
    end

    # SK can take ten seconds.
    test "a session that grows too old, or an account that gets a role, while SK is asked", %{
      user: user
    } do
      browser = signed_in(user)

      for {change, refusal} <- [
            {fn -> age(token(browser), Links.fresh_session_minutes() + 1) end, :stale_session},
            {fn -> Roles.assign_role(user, "Admin") end, :privileged_in_demo}
          ] do
        attempt = started(browser, user)
        approve_in_app()
        StubClient.hold(:poll, self())
        path = app_return(attempt)
        task = Task.async(fn -> get(browser, path) end)
        assert_receive {:stub_waiting, :poll, waiting}, 3_000
        change.()
        StubClient.unhold(:poll)
        send(waiting, :release)

        refused_in_profile(Task.await(task), LinkWords.refusal(refusal, :smart_id))
        age(token(browser), 0)
      end
    end

    test "a host that leaves the site's list while SK is asked connects nothing", %{user: user} do
      shop = "shop.example.test"
      :ok = Settings.set_allowed_hosts([shop, @host])
      browser = %{signed_in(user) | host: shop}
      attempt = started(browser, user)
      approve_in_app()
      StubClient.hold(:poll, self())
      path = app_return(attempt)
      task = Task.async(fn -> with_log(fn -> get(browser, path) end) end)
      assert_receive {:stub_waiting, :poll, waiting}, 3_000
      :ok = Settings.set_allowed_hosts([@host])
      StubClient.unhold(:poll)
      send(waiting, :release)

      {conn, log} = Task.await(task)
      assert log =~ "callback refused (disabled)"
      assert count(LinkedIdentity) == 0
      assert redirected_to(conn) == tab()

      # the tab is closed on that host: core's page says it instead
      away = %{(conn |> recycle() |> with_peer()) | host: shop} |> get(tab())
      assert redirected_to(away) == Routes.path("/profile/settings")

      assert Phoenix.Flash.get(away.assigns.flash, :error) ==
               LinkWords.refusal(:disabled, :smart_id)
    end

    test "an account that can open the admin area connects nothing in the demo", %{user: user} do
      browser = signed_in(user)
      attempt = started(browser, user)
      approve_in_app()
      {:ok, _} = Roles.assign_role(user, "Admin")

      {conn, log} = callback(browser, attempt)

      refused_in_profile(conn, LinkWords.refusal(:privileged_in_demo, :smart_id))
      assert log =~ "callback refused (privileged_in_demo)"
    end

    test "the environment that the site switched to meanwhile is not the attempt's", %{user: user} do
      browser = signed_in(user)
      attempt = started(browser, user)
      approve_in_app()
      :ok = Settings.set_prod_rp_uuid("11111111-2222-4333-8444-555555555555")
      :ok = Settings.set_prod_rp_name("Shop")
      {:ok, _} = PhoenixKit.Settings.update_setting("auth_smartid_environment", "prod")

      {conn, log} = callback(browser, attempt)

      refused_in_profile(conn, "Smart-ID did not work. Try again.")
      assert log =~ "callback refused (environment_mismatch)"
    end

    test "a method that is off and a host that is not the site's are 404, unspent", %{user: user} do
      browser = signed_in(user)
      attempt = started(browser, user)
      approve_in_app()

      {stranger, _log} = callback(%{browser | host: "evil.example.org"}, attempt)
      assert stranger.status == 404
      :ok = Settings.set_method_enabled(:smart_id, false)
      {off, _log} = callback(browser, attempt)
      assert off.status == 404
      assert Repo.reload(attempt)

      :ok = Settings.set_method_enabled(:smart_id, true)
      {conn, _log} = callback(browser, attempt)
      told(conn, :info, "Smart-ID connected to your account.")
    end
  end

  describe "the answer of the app and of SK" do
    test "a wrong digest costs no call, and says that it did not work", %{user: user} do
      browser = signed_in(user)
      attempt = started(browser, user)
      approve_in_app()

      {conn, log} = callback(browser, attempt, %{"sessionSecretDigest" => "AAAA"})

      refused_in_profile(conn, "Smart-ID did not work. Try again.")
      assert log =~ "callback refused (session_secret_digest_mismatch)"
      assert StubClient.poll_count() == 0
    end

    test "a wrong verifier of the challenge, and an answer by the code, connect nothing", %{
      user: user
    } do
      browser = signed_in(user)

      for {approval, overrides, category} <- [
            {[], %{"userChallengeVerifier" => "wrong"}, "user_challenge_mismatch"},
            {[flow_type: "QR"], %{}, "flow_type_not_offered"},
            {[callback_url: "https://www.example.com/other?value=x"], %{}, "signature_invalid"}
          ] do
        attempt = started(browser, user)
        approve_in_app(approval)

        {conn, log} = callback(browser, attempt, overrides)

        refused_in_profile(conn, "Smart-ID did not work. Try again.")
        assert log =~ "callback refused (#{category})"
      end
    end

    test "how the person or SK ended it is told as on the page", %{user: user} do
      browser = signed_in(user)

      for {result, text} <- [
            {"USER_REFUSED", "The request was cancelled in the Smart-ID app. You can try again."},
            {"TIMEOUT", "The time to confirm in the Smart-ID app ran out. Try again."}
          ] do
        attempt = started(browser, user)
        StubClient.end_with(result)
        {conn, _log} = callback(browser, attempt)
        refused_in_profile(conn, text)
      end
    end

    test "a list of countries that cannot be read refuses, and blames nobody's country", %{
      user: user
    } do
      browser = signed_in(user)

      ask = fn ->
        attempt = started(browser, user)
        approve_in_app()

        fn ->
          PhoenixKit.Cache.clear(:settings)
          get(browser, app_return(attempt))
        end
      end

      {_conn, keys} = reads(ask.())
      Repo.delete_all(LinkedIdentity)
      nth = Enum.find_index(keys, &(&1 == "auth_smartid_allowed_countries")) + 1

      {conn, log} = with_log(fn -> fail(nth, ask.()) end)

      assert log =~ "callback refused (settings_unreadable)"
      refused_in_profile(conn, "Smart-ID is not available right now. Try again later.")
    end

    test "a client that blows up is a failure: nothing was written yet", %{user: user} do
      browser = signed_in(user)
      attempt = started(browser, user)
      StubClient.poll_error(:raise)

      {conn, log} = callback(browser, attempt)

      refused_in_profile(conn, "Smart-ID did not work. Try again.")
      assert log =~ "callback failed (RuntimeError)"
    end

    test "a write whose end is not known is said to be not known", %{user: user} do
      {:ok, _} = Identities.link(user, identity(), :demo)
      browser = signed_in(user)

      for {how, kind} <- [{:raise, "DBConnection.ConnectionError"}, {:exit, "exit"}] do
        attempt = started(browser, user)
        approve_in_app()
        path = app_return(attempt)

        {conn, log} =
          with_log(fn ->
            lose({:update_all, LinkedIdentity}, fn -> get(browser, path) end, how)
          end)

        assert redirected_to(conn) == tab()
        told(conn, :error, LinkWords.unsure(:smart_id))
        assert log =~ "callback failed (#{kind})"
      end
    end
  end

  describe "the word on how it ended" do
    test "stays until the person does something, and is not said twice", %{user: user} do
      browser = signed_in(user)
      attempt = started(browser, user)
      approve_in_app()
      {conn, _log} = callback(browser, attempt)

      # nothing of it is handed on by the page
      view = told(conn, :info, "Smart-ID connected to your account.")
      assert :sys.get_state(view.pid).socket.assigns.flash == %{}

      StubClient.approve_nobody()
      view |> element("#smart-id-connect") |> render_click()
      settled(view)
      refute has_element?(view, "#smart-id-message")

      # the next visit of the browser
      Repo.delete_all(Attempt)
      browser = conn |> recycle() |> with_peer() |> get(tab()) |> recycle() |> with_peer()
      {:ok, view, html} = live(browser, tab())
      refute html =~ "smart-id-message"
      refute has_element?(view, "#smart-id-message")
    end

    # Only the server writes the flash. All the same, the page says nothing but its own words.
    test "is one of the module's own, whatever is in the flash", %{user: user} do
      for value <- [
            "<b>Call this number</b>",
            "Call this number",
            "fresh_session",
            "",
            nil,
            1,
            %{}
          ] do
        flash = %{LinkWords.flash_key() => value}
        browser = user |> signed_in() |> put_session("phoenix_flash", flash)
        {:ok, view, html} = live(browser, tab())
        refute html =~ "smart-id-message"
        refute html =~ "Call this number"
        refute has_element?(view, "#smart-id-message")
      end
    end

    test "is found for everything that can come of an attempt" do
      reasons = for reason <- Reason.all(), do: {:failed, reason, :smart_id}
      refusals = for refusal <- LinkWords.refusals(), do: {:error, refusal}

      for result <-
            [{:ok, :linked, nil}, {:ok, :refreshed, nil}, {:error, :linked_to_other_user}] ++
              refusals do
        expected = LinkWords.message(result, :smart_id)
        assert result |> LinkWords.outcome(:demo) |> LinkWords.told() == expected
      end

      for {:failed, reason, _method} = message <- reasons,
          do: assert(LinkWords.told(Atom.to_string(reason)) == message)

      assert LinkWords.told(LinkWords.outcome(:not_known, :demo)) ==
               {:error, LinkWords.unsure(:smart_id)}
    end
  end

  describe "a return whose attempt cannot be read" do
    # What it was for is not known then, so nobody is told "you are signed in already".
    defp unread(conn) do
      assert html_response(conn, 400) =~ "smart-id-failed-reason"
      refute conn.resp_body =~ Reason.text(:signed_in, :smart_id)
      refute conn.resp_body =~ "smart-id-failed-retry"
      assert conn.resp_body =~ "smart-id-failed-continue"
      assert count(LinkedIdentity) == 0
    end

    test "did not work, with the kind of the error in the log", %{user: user} do
      browser = signed_in(user)
      attempt = started(browser, user)
      approve_in_app()

      for {how, kind} <- [raise: "DBConnection.ConnectionError", exit: "exit"] do
        ask = fn -> get(browser, app_return(attempt)) end
        {conn, log} = with_log(fn -> lose({:delete_all, Attempt}, ask, how) end)
        unread(conn)
        assert log =~ "callback failed (#{kind})"
      end

      # it was not taken, so the app's address still works
      {conn, _log} = callback(browser, attempt)
      assert redirected_to(conn) == tab()
      assert [_link] = links(user)
    end

    test "is not spent while the settings cannot be read", %{user: user} do
      browser = signed_in(user)
      attempt = started(browser, user)

      ask = fn path ->
        fn ->
          PhoenixKit.Cache.clear(:settings)
          get(browser, path)
        end
      end

      # what is read before any value is spent
      {_conn, keys} = reads(ask.(smart_path(@callback_path)))
      decisive = for {key, nth} <- Enum.with_index(keys, 1), decisive?(key), do: nth

      {answers, log} =
        with_log(fn -> for nth <- decisive, do: fail(nth, ask.(app_return(attempt))) end)

      # a read of the gate closes it
      {closed, unread} = Enum.split_with(answers, &(&1.status == 404))
      assert closed != [] and unread != []
      Enum.each(unread, &unread/1)
      assert log =~ "callback refused (settings_unreadable)"
      assert Repo.reload(attempt)
    end
  end

  describe "the intent that is stored decides, and nothing the request brings" do
    # The two bindings are values in the same cookie: one must not stand in for the other.
    test "a link attempt signs nobody in, whatever is in the browser", %{user: user} do
      holder = user_fixture()
      {:ok, _} = Identities.link(holder, identity(), :demo)
      browser = signed_in(user)
      attempt = started(browser, user)
      approve_in_app()

      forged = with_session(build_conn(), %{"smart_id_binding" => token(browser)})
      {conn, log} = callback(forged, attempt)

      assert html_response(conn, 400) =~ "smart-id-other-browser"
      assert log =~ "callback refused (binding_mismatch)"
      refute token(conn)
      assert count(Attempt) == 0
    end

    test "a sign-in attempt connects nothing to the account that is signed in", %{user: user} do
      browser = signed_in(user)

      # its binding is what a link attempt of this session would have
      {:ok, _} =
        Flow.start(%{
          binding_hash: Attempts.binding_hash(token(browser)),
          host: @host,
          ip: "198.51.100.90",
          return_to: nil
        })

      stop_pollers()
      approve_in_app()
      {conn, log} = callback(browser, Repo.one!(Attempt))

      assert html_response(conn, 400) =~ "smart-id-other-browser"
      assert log =~ "callback refused (binding_mismatch)"
      assert count(LinkedIdentity) == 0
      assert token(conn) == token(browser)
    end

    test "a sign-in that this browser started, opened by a person who is signed in, is as before",
         %{user: user} do
      binding = Attempts.new_binding()

      {:ok, _} =
        Flow.start(%{
          binding_hash: Attempts.binding_hash(binding),
          host: @host,
          ip: "198.51.100.91",
          return_to: nil
        })

      stop_pollers()
      approve_in_app()
      browser = user |> signed_in() |> put_session("smart_id_binding", binding)
      {conn, log} = callback(browser, Repo.one!(Attempt))

      assert html_response(conn, 400) =~ "You are signed in already."
      assert log =~ "callback refused (already_signed_in)"
      assert count(LinkedIdentity) == 0
    end
  end
end
