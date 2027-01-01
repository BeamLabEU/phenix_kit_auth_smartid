defmodule PhoenixKitAuthSmartID.Web.CallbackControllerTest do
  # The Web2App return: the browser binding,
  # the single use of the callback value, the two digests, the flow type, the
  # bounded wait for SK, and the end that is finish's. Every refusal is a page and
  # a logged CATEGORY; a test asserts the category too, so that a refusal that
  # comes from an earlier check cannot stand in for the one named.
  use PhoenixKitAuthSmartID.WebCase

  import ExUnit.CaptureLog

  alias Ecto.Adapters.SQL
  alias PhoenixKit.Users.Auth
  alias PhoenixKit.Users.Roles
  alias PhoenixKitAuthSmartID.Schemas.LinkedIdentity
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Web.Flow

  @callback_path "/users/smart-id/callback"
  @failed "Smart-ID did not work. Try again."
  @unavailable "Smart-ID is not available right now. Sign in another way."
  @document_number "PNOEE-40404040009-TEST"
  # the example value of SK's "Callback URLs" page
  @verifier "XtPfaGa8JnGtYrJjboooUf0KfY9sMEHrWFpSQrsUv9c"

  setup do
    previous = Logger.level()
    Logger.configure(level: :debug)
    on_exit(fn -> Logger.configure(level: previous) end)
    :ok
  end

  defp identity,
    do: identity_fixture(canonical: "PNOEE-40404040009", given_name: "OK", surname: "TEST")

  defp linked_user(identity \\ identity()) do
    user = user_fixture()
    {:ok, _} = Identities.link(user, identity, :demo)
    user
  end

  defp browser(binding), do: build_conn() |> with_session(%{"smart_id_binding" => binding})

  # What SK's documentation says, written out here and not taken from the library
  defp challenge(verifier),
    do: :crypto.hash(:sha256, verifier) |> Base.url_encode64(padding: false)

  defp secret_digest(session),
    do:
      session.session_secret
      |> Base.decode64!()
      |> then(&:crypto.hash(:sha256, &1))
      |> Base.url_encode64(padding: false)

  # A Web2App attempt of this browser: the session comes from the stub (which can
  # then answer for it), the row from the module.
  defp web2app_attempt(binding, opts \\ []) do
    value = Attempts.new_callback_value()
    url = Flow.callback_url("www.example.com", value)
    {:ok, config} = Settings.client_config(:demo)

    {:ok, session} =
      StubClient.start_anonymous_device_link_auth(config,
        display_text: "Sign in to www.example.com",
        initial_callback_url: url
      )

    {:ok, attempt} =
      Attempts.create(session, %{
        binding: binding,
        environment: Keyword.get(opts, :environment, :demo),
        callback_value: value,
        return_to: opts[:return_to]
      })

    %{attempt: attempt, session: session, value: value, url: url}
  end

  # The phone answers through the Web2App link, with the user challenge that
  # belongs to `@verifier`.
  defp phone_approves(opts \\ []),
    do:
      StubClient.approve(
        Keyword.merge([flow_type: "Web2App", user_challenge: challenge(@verifier)], opts)
      )

  defp callback(conn, web2app, overrides \\ %{}) do
    params =
      Map.merge(
        %{
          "value" => web2app.value,
          "sessionSecretDigest" => secret_digest(web2app.session),
          "userChallengeVerifier" => @verifier
        },
        overrides
      )
      |> Map.reject(fn {_key, value} -> value == :drop end)

    get(conn, smart_path(@callback_path) <> "?" <> URI.encode_query(params))
  end

  # The conn and what was logged while it was made
  defp logged(fun) do
    parent = self()
    ref = make_ref()
    log = capture_log(fn -> send(parent, {ref, fun.()}) end)

    receive do
      {^ref, result} -> {result, log}
    end
  end

  defp signed_in_as(conn) do
    token = get_session(conn, :user_token)
    token && Auth.get_user_by_session_token(token)
  end

  defp attempts, do: Repo.aggregate(Attempt, :count)

  defp refused(conn, web2app, overrides, status \\ 400) do
    {conn, log} = logged(fn -> callback(conn, web2app, overrides) end)
    assert conn.status == status
    refute signed_in_as(conn)
    {conn, log}
  end

  describe "a callback that answers the sign-in of this browser" do
    test "signs the pre-linked user in through log_in_user, once, never cached, no referrer" do
      user = linked_user()
      binding = Attempts.new_binding()
      web2app = web2app_attempt(binding, return_to: "/phoenix_kit/dashboard")
      phone_approves()

      {conn, log} = logged(fn -> binding |> browser() |> callback(web2app) end)

      assert redirected_to(conn) == "/phoenix_kit/dashboard"
      assert signed_in_as(conn).uuid == user.uuid
      assert get_resp_header(conn, "cache-control") == ["no-store"]
      assert get_resp_header(conn, "referrer-policy") == ["no-referrer"]
      refute log =~ "callback refused"

      # the attempt is spent, the use is recorded on the link, and the binding went
      # with the renewed session
      assert attempts() == 0
      assert Repo.one!(LinkedIdentity).last_used_at
      refute get_session(conn, "smart_id_binding")
    end

    test "the page's own sign-in route is not needed: no finish token is ever minted" do
      linked_user()
      binding = Attempts.new_binding()
      web2app = web2app_attempt(binding)
      phone_approves()

      assert signed_in_as(binding |> browser() |> callback(web2app))
      assert attempts() == 0
    end

    test "a session the app answers a moment late is waited for (the bounded wait)" do
      linked_user()
      binding = Attempts.new_binding()
      web2app = web2app_attempt(binding)
      StubClient.approve_after(2, flow_type: "Web2App", user_challenge: challenge(@verifier))

      conn = binding |> browser() |> callback(web2app)

      assert signed_in_as(conn)
      assert StubClient.poll_count() >= 3
    end
  end

  describe "the browser binding" do
    test "a browser without a session, and one with another binding, get the one page and spend the value" do
      linked_user()

      strangers = [
        build_conn(),
        with_session(build_conn()),
        browser(Attempts.new_binding())
      ]

      for {other, index} <- Enum.with_index(strangers) do
        binding = Attempts.new_binding()
        web2app = web2app_attempt(binding)
        phone_approves()

        {conn, log} = logged(fn -> callback(other, web2app) end)

        assert html_response(conn, 400) =~ "smart-id-other-browser", "case #{index}"
        assert log =~ "callback refused (binding_mismatch)"
        refute signed_in_as(conn)
        assert get_resp_header(conn, "cache-control") == ["no-store"]
        assert get_resp_header(conn, "referrer-policy") == ["no-referrer"]

        # the value is gone at the first request, for the stranger and for the
        # browser the sign-in began in; SK was never asked
        assert attempts() == 0
        assert StubClient.poll_count() == 0

        {again, again_log} = logged(fn -> binding |> browser() |> callback(web2app) end)
        assert html_response(again, 400) =~ "smart-id-other-browser"
        assert again_log =~ "callback refused (unknown_callback)"
        refute signed_in_as(again)
      end
    end

    test "the attacker who started the sign-in cannot use the URL the victim's browser opened first" do
      linked_user()
      attacker = Attempts.new_binding()
      web2app = web2app_attempt(attacker)
      phone_approves()

      # the victim approves in the app and the app opens the URL in the victim's browser
      {victim, _log} = logged(fn -> callback(build_conn(), web2app) end)
      assert html_response(victim, 400) =~ "smart-id-other-browser"

      # the URL, carried over to the attacker's own browser, signs nobody in
      {conn, log} = logged(fn -> attacker |> browser() |> callback(web2app) end)
      assert html_response(conn, 400) =~ "smart-id-other-browser"
      assert log =~ "callback refused (unknown_callback)"
      refute signed_in_as(conn)
      assert StubClient.poll_count() == 0
    end

    test "the page of the wrong browser tells nothing a stranger could use" do
      binding = Attempts.new_binding()
      web2app = web2app_attempt(binding)
      phone_approves()

      body = html_response(callback(browser(Attempts.new_binding()), web2app), 400)

      refute body =~ web2app.value
      refute body =~ "PNOEE"
      assert body =~ "browser"
    end
  end

  describe "the callback value, used once" do
    test "an unknown, malformed or missing value is the same page and consumes nothing" do
      binding = Attempts.new_binding()
      web2app = web2app_attempt(binding)
      phone_approves()
      forged = Attempts.new_callback_value()

      for query <- [
            "value=#{forged}",
            "value=x",
            "value=",
            "value[]=#{forged}",
            "value[a]=b",
            "",
            "sessionSecretDigest=#{secret_digest(web2app.session)}"
          ] do
        {conn, log} =
          logged(fn ->
            binding |> browser() |> get(smart_path(@callback_path) <> "?" <> query)
          end)

        assert html_response(conn, 400) =~ "smart-id-other-browser", "#{query}"
        assert log =~ "callback refused (unknown_callback)"
      end

      assert attempts() == 1
      assert StubClient.poll_count() == 0
    end

    test "a replay of a successful callback signs nobody in" do
      linked_user()
      binding = Attempts.new_binding()
      web2app = web2app_attempt(binding)
      phone_approves()

      first = binding |> browser() |> callback(web2app)
      assert signed_in_as(first)

      {replay, log} = logged(fn -> binding |> browser() |> callback(web2app) end)
      assert html_response(replay, 400) =~ "smart-id-other-browser"
      assert log =~ "callback refused (unknown_callback)"
      refute signed_in_as(replay)
    end

    test "a callback that failed has spent its value too: the right parameters afterwards are refused" do
      binding = Attempts.new_binding()
      web2app = web2app_attempt(binding)
      phone_approves()

      {_conn, _log} = refused(browser(binding), web2app, %{"userChallengeVerifier" => "wrong"})

      {again, _log} = logged(fn -> binding |> browser() |> callback(web2app) end)
      assert html_response(again, 400) =~ "smart-id-other-browser"
      assert attempts() == 0
    end

    test "an attempt whose time is up is not consumed" do
      linked_user()
      binding = Attempts.new_binding()
      web2app = web2app_attempt(binding)
      phone_approves()

      Repo.update_all(Attempt, set: [expires_at: DateTime.add(DateTime.utc_now(), -5, :second)])

      conn = binding |> browser() |> callback(web2app)

      assert html_response(conn, 400) =~ "smart-id-other-browser"
      refute signed_in_as(conn)
      assert StubClient.poll_count() == 0
    end

    test "an attempt that a page's poller has already verified (a QR completion) is not the callback's" do
      linked_user()
      binding = Attempts.new_binding()
      web2app = web2app_attempt(binding)
      phone_approves()

      {:ok, token} = Attempts.record_verified(web2app.attempt, identity())

      conn = binding |> browser() |> callback(web2app)

      assert html_response(conn, 400) =~ "smart-id-other-browser"
      refute signed_in_as(conn)

      # the finish token is untouched: exactly one sign-in comes of the attempt
      finished = binding |> browser() |> get(smart_path("/users/smart-id/finish?token=#{token}"))
      assert signed_in_as(finished)
    end

    test "the callback consumed first leaves the poller nothing to complete" do
      linked_user()
      binding = Attempts.new_binding()
      web2app = web2app_attempt(binding)
      phone_approves()

      assert signed_in_as(binding |> browser() |> callback(web2app))

      assert {:error, :not_pending} = Attempts.record_verified(web2app.attempt, identity())
      assert attempts() == 0
    end
  end

  describe "sessionSecretDigest and userChallengeVerifier" do
    test "a wrong sessionSecretDigest is refused, and the page does not say why" do
      linked_user()
      phone_approves()
      strangers = secret_digest(web2app_attempt(Attempts.new_binding()).session)

      for digest <- [strangers, "AAAA", "", :unchanged] do
        binding = Attempts.new_binding()
        web2app = web2app_attempt(binding)

        digest =
          if digest == :unchanged, do: secret_digest(web2app.session) <> "A", else: digest

        {conn, log} = refused(browser(binding), web2app, %{"sessionSecretDigest" => digest})

        assert html_response(conn, 400) =~ @failed
        assert log =~ "callback refused (session_secret_digest_mismatch)"
      end

      # the digest needs nothing from SK: it is checked before SK is asked, so a
      # wrong one costs no call and holds no connection
      assert StubClient.poll_count() == 0
    end

    test "a missing sessionSecretDigest is refused the same way" do
      binding = Attempts.new_binding()
      web2app = web2app_attempt(binding)
      phone_approves()

      {conn, log} = refused(browser(binding), web2app, %{"sessionSecretDigest" => :drop})

      assert html_response(conn, 400) =~ @failed
      assert log =~ "callback refused (session_secret_digest_mismatch)"
      assert StubClient.poll_count() == 0
    end

    test "a wrong or missing userChallengeVerifier is refused with the one message" do
      linked_user()
      phone_approves()

      for verifier <- ["not-the-verifier", @verifier <> "A", "", :drop] do
        binding = Attempts.new_binding()
        web2app = web2app_attempt(binding)

        {conn, log} =
          refused(browser(binding), web2app, %{"userChallengeVerifier" => verifier})

        assert html_response(conn, 400) =~ @failed
        assert log =~ "callback refused (user_challenge_mismatch)"
      end
    end

    test "a verifier that does not belong to the session's userChallenge is refused though everything else is right" do
      linked_user()
      binding = Attempts.new_binding()
      web2app = web2app_attempt(binding)
      # the phone's challenge was made from ANOTHER verifier
      phone_approves(user_challenge: challenge("a-verifier-the-app-never-sent-0123456789"))

      {_conn, log} = refused(browser(binding), web2app, %{})

      assert log =~ "callback refused (user_challenge_mismatch)"
    end
  end

  describe "a page of the browser that cancelled" do
    test "has ended the attempt: the answer that comes later signs nobody in" do
      linked_user()
      binding = Attempts.new_binding()
      web2app = web2app_attempt(binding)

      # the page takes the attempt up
      {:ok, view, _html} =
        binding |> browser() |> with_peer() |> live(smart_path("/users/smart-id/qr"))

      view |> element("#smart-id-cancel") |> render_click()
      assert attempts() == 0

      phone_approves()
      refused(browser(binding), web2app, %{})
      assert has_element?(view, "#smart-id-show-qr")
    end
  end

  describe "\"Try again\" after an answer that was refused" do
    test "goes on to where the sign-in was to return, on this site only" do
      linked_user()

      for {return_to, expected} <- [
            {"/checkout", "?return_to=%2Fcheckout"},
            {"https://evil.example/", ""},
            {nil, ""}
          ] do
        binding = Attempts.new_binding()
        web2app = web2app_attempt(binding, return_to: return_to)
        phone_approves(flow_type: "QR")
        {conn, _log} = refused(browser(binding), web2app, %{})

        [href] =
          conn.resp_body
          |> LazyHTML.from_document()
          |> LazyHTML.query("#smart-id-failed-retry")
          |> LazyHTML.attribute("href")

        assert href == Routes.path("/users/smart-id/start") <> expected
      end
    end
  end

  describe "the answer of SK" do
    test "a completion that was not by the Web2App link is not the callback's: QR and App2App are refused" do
      linked_user()

      for flow_type <- ["QR", "App2App"] do
        binding = Attempts.new_binding()
        web2app = web2app_attempt(binding)
        phone_approves(flow_type: flow_type)

        {conn, log} = refused(browser(binding), web2app, %{})

        assert html_response(conn, 400) =~ @failed
        assert log =~ "callback refused (flow_type_not_offered)", flow_type
      end
    end

    test "the signature covers the callback URL: a signature over another URL is refused" do
      linked_user()
      binding = Attempts.new_binding()
      web2app = web2app_attempt(binding)

      phone_approves(
        callback_url: Flow.callback_url("www.example.com", Attempts.new_callback_value())
      )

      {_conn, log} = refused(browser(binding), web2app, %{})

      assert log =~ "callback refused (signature_invalid)"
    end

    test "a session that is not complete within the wait is refused, after a bounded wait" do
      binding = Attempts.new_binding()
      web2app = web2app_attempt(binding)

      Application.put_env(
        :phoenix_kit_auth_smartid,
        :test_flow,
        StubClient.flow_config(callback_wait_ms: 120)
      )

      started = System.monotonic_time(:millisecond)
      {conn, log} = refused(browser(binding), web2app, %{})
      elapsed = System.monotonic_time(:millisecond) - started

      assert html_response(conn, 400) =~ @failed
      assert log =~ "callback refused (session_not_complete)"
      assert StubClient.poll_count() >= 1
      assert elapsed < 3_000
    end

    test "a session that ended without a signature is refused, and the page says how it ended" do
      for {result, category, text} <- [
            {"USER_REFUSED", "user_refused",
             "The request was cancelled in the Smart-ID app. You can try again."},
            {"TIMEOUT", "session_timeout",
             "The time to confirm in the Smart-ID app ran out. Try again."},
            {"ACCOUNT_UNUSABLE", "account_unusable",
             "Your Smart-ID account cannot be used. Look in the Smart-ID app or ask SK ID Solutions."},
            {"SOMETHING_NEW", "end_result_not_ok", @failed}
          ] do
        binding = Attempts.new_binding()
        web2app = web2app_attempt(binding)
        StubClient.end_with(result)

        {conn, log} = refused(browser(binding), web2app, %{})

        assert log =~ "callback refused (#{category})"
        refute log =~ result
        page = html_response(conn, 400)
        refute page =~ result
        page = LazyHTML.from_document(page)
        assert page |> LazyHTML.query("#smart-id-failed-reason") |> LazyHTML.text() =~ text

        # a way on: the same method where that can help, the log-in page always
        retry = page |> LazyHTML.query("#smart-id-failed-retry") |> LazyHTML.attribute("href")

        assert retry ==
                 if(category == "account_unusable",
                   do: [],
                   else: [smart_path("/users/smart-id/start")]
                 )

        assert page
               |> LazyHTML.query("#smart-id-failed-another-way")
               |> LazyHTML.attribute("href") == [smart_path("/users/log-in")]
      end
    end

    test "SK that cannot be reached is refused, not a crash" do
      binding = Attempts.new_binding()
      web2app = web2app_attempt(binding)
      StubClient.poll_error(:transport)

      Application.put_env(
        :phoenix_kit_auth_smartid,
        :test_flow,
        StubClient.flow_config(callback_wait_ms: 120)
      )

      {conn, log} = refused(browser(binding), web2app, %{})

      assert html_response(conn, 400) =~ @unavailable
      assert log =~ "callback refused (poll_failed:transport)"
    end

    test "a client that blows up is the one message, and what it carries is not logged" do
      binding = Attempts.new_binding()
      web2app = web2app_attempt(binding)
      StubClient.poll_error(:raise)

      {conn, log} = logged(fn -> binding |> browser() |> callback(web2app) end)

      assert html_response(conn, 400) =~ @failed
      assert log =~ "callback failed (RuntimeError)"
      refute log =~ web2app.value
    end
  end

  describe "the switches and the host" do
    test "the module off, and the method off: 404, never cached, and the attempt stays unspent" do
      linked_user()
      binding = Attempts.new_binding()
      web2app = web2app_attempt(binding)
      phone_approves()

      {:ok, _} = PhoenixKitAuthSmartID.disable_system()
      off = binding |> browser() |> callback(web2app)
      assert off.status == 404
      assert get_resp_header(off, "cache-control") == ["no-store"]
      assert get_resp_header(off, "referrer-policy") == ["no-referrer"]

      {:ok, _} = PhoenixKitAuthSmartID.enable_system()
      :ok = Settings.set_method_enabled(:smart_id, false)
      assert (binding |> browser() |> callback(web2app)).status == 404

      :ok = Settings.set_method_enabled(:smart_id, true)
      assert attempts() == 1
      assert StubClient.poll_count() == 0
      assert signed_in_as(binding |> browser() |> callback(web2app))
    end

    test "a host the site is not served on is 404, and nothing is consumed or asked of SK" do
      linked_user()
      binding = Attempts.new_binding()
      web2app = web2app_attempt(binding)
      phone_approves()

      conn = %{browser(binding) | host: "evil.example.org"}
      stranger = callback(conn, web2app)

      assert stranger.status == 404
      assert get_resp_header(stranger, "cache-control") == ["no-store"]
      assert attempts() == 1
      assert StubClient.poll_count() == 0

      # the right host still works
      assert signed_in_as(binding |> browser() |> callback(web2app))
    end

    test "a list of allowed hosts that does not name this host is 404 as well" do
      binding = Attempts.new_binding()
      web2app = web2app_attempt(binding)
      phone_approves()
      :ok = Settings.set_allowed_hosts(["login.example.test"])

      conn = binding |> browser() |> callback(web2app)

      assert conn.status == 404
      assert attempts() == 1
    end

    test "an attempt verified in production while the site runs in demo: the identity is not let in" do
      # The site runs in demo and its environment is not switched under a pending
      # attempt here; the attempt is the one that differs. It is made in
      # production from the start, with a production relying party, and the phone
      # signs with production's scheme, so it passes every check up to the last
      # one: `SignIn.environment/1` refuses its result.
      linked_user()
      :ok = Settings.set_prod_rp_uuid("11111111-2222-4333-8444-555555555555")
      :ok = Settings.set_prod_rp_name("Shop")
      binding = Attempts.new_binding()
      web2app = web2app_attempt(binding, environment: :prod)
      phone_approves(scheme: "smart-id")

      {conn, log} = logged(fn -> binding |> browser() |> callback(web2app) end)

      assert html_response(conn, 400) =~ @failed
      assert log =~ "callback refused (environment_changed)"
      refute signed_in_as(conn)
      assert attempts() == 0
    end

    test "an attempt of an environment whose relying party is not set up is refused before SK is asked" do
      linked_user()
      binding = Attempts.new_binding()
      web2app = web2app_attempt(binding)
      phone_approves()

      Repo.update_all(Attempt, set: [environment: :prod])

      {conn, log} = logged(fn -> binding |> browser() |> callback(web2app) end)

      assert html_response(conn, 400) =~ @unavailable
      assert log =~ "callback refused (rp_uuid_missing)"
      refute signed_in_as(conn)
      assert StubClient.poll_count() == 0
    end
  end

  describe "the end is finish's" do
    test "a browser that is already signed in is not switched to another account" do
      current = user_fixture()
      target = linked_user()
      binding = Attempts.new_binding()
      web2app = web2app_attempt(binding)
      phone_approves()

      signed_in = build_conn() |> log_in(current) |> put_session("smart_id_binding", binding)
      {conn, log} = logged(fn -> callback(signed_in, web2app) end)

      assert html_response(conn, 400) =~ "You are signed in already."
      assert log =~ "callback refused (already_signed_in)"
      assert signed_in_as(conn).uuid == current.uuid
      refute signed_in_as(conn).uuid == target.uuid
    end

    test "an identity connected to no account gets the page for it and nothing is carried over" do
      binding = Attempts.new_binding()
      web2app = web2app_attempt(binding)
      phone_approves()

      conn = binding |> browser() |> callback(web2app)

      assert html_response(conn, 200) =~ "smart-id-unknown-identity"
      refute signed_in_as(conn)
      refute get_session(conn, "smart_id_binding")
      assert attempts() == 0
    end

    test "an identity connected to no account, on a site that has an Owner, gets the e-mail form and the identity is kept for this browser" do
      owner_fixture()
      binding = Attempts.new_binding()
      web2app = web2app_attempt(binding, return_to: "/phoenix_kit/dashboard")
      phone_approves()

      ended = binding |> browser() |> callback(web2app)
      assert redirected_to(ended) == smart_path("/users/smart-id/register")

      conn = shown_page(ended)
      assert html_response(conn, 200) =~ "smart-id-register-form"
      refute signed_in_as(conn)
      assert get_session(conn, "smart_id_binding") == binding

      assert %{return_to: "/phoenix_kit/dashboard", binding_hash: hash} =
               Repo.one(PhoenixKitAuthSmartID.Schemas.Registration)

      assert hash == Attempts.binding_hash(binding)
      assert attempts() == 0
    end

    test "registration by Smart-ID switched off: the same identity is told it is not connected" do
      owner_fixture()
      :ok = Settings.set_method_enabled(:mobile_id, true)

      for {closed, page} <- [
            {:mobile_id, "smart-id-register-form"},
            {:smart_id, "smart-id-unknown-identity"}
          ] do
        :ok = Settings.set_registration_enabled(closed, false)
        binding = Attempts.new_binding()
        web2app = web2app_attempt(binding)
        phone_approves()
        conn = binding |> browser() |> callback(web2app) |> shown_page()

        assert html_response(conn, 200) =~ page
        refute signed_in_as(conn)
        kept? = page == "smart-id-register-form"
        assert get_session(conn, "smart_id_binding") == if(kept?, do: binding)
        assert Repo.exists?(PhoenixKitAuthSmartID.Schemas.Registration) == kept?
        Repo.delete_all(PhoenixKitAuthSmartID.Schemas.Registration)
        :ok = Settings.set_registration_enabled(closed, true)
      end
    end

    # The same identity each time: it is the one the stub's certificate names.
    test "one answer for an unconnected identity, a deactivated account's and an Admin's, whatever the switch" do
      owner_fixture()

      for registration <- [true, false] do
        :ok = Settings.set_registration_enabled(:smart_id, registration)

        answers =
          for prepare <- [
                fn -> :ok end,
                fn ->
                  user = linked_user()

                  Repo.update_all(from(u in Auth.User, where: u.uuid == ^user.uuid),
                    set: [is_active: false]
                  )
                end,
                fn -> {:ok, _} = Roles.assign_role(linked_user(), "Admin") end
              ] do
            prepare.()
            binding = Attempts.new_binding()
            web2app = web2app_attempt(binding)
            phone_approves()
            ended = binding |> browser() |> callback(web2app)
            # drawn from the registration, so before it is deleted
            conn = shown_page(ended)
            Repo.delete_all(LinkedIdentity)
            Repo.delete_all(PhoenixKitAuthSmartID.Schemas.Registration)

            body =
              conn.resp_body
              |> String.replace(~r/csrf-token" content="[^"]*"/, "")
              |> String.replace(~r/<input name="_csrf_token"[^>]*>/, "")

            session =
              ended |> get_session() |> Map.new(fn {key, value} -> {key, is_nil(value)} end)

            {ended.status, conn.status, body, session}
          end

        assert [{_ended, 200, body, _session}] = Enum.uniq(answers)
        assert body =~ "smart-id-register-form" == registration
      end
    end

    test "an Admin's or an Owner's identity gets the page of an unconnected one during the demo" do
      for grant <- [&Roles.assign_role(&1, "Admin"), &Roles.grant_owner/1] do
        user = linked_user(identity())
        {:ok, _} = grant.(user)
        binding = Attempts.new_binding()
        web2app = web2app_attempt(binding)
        phone_approves()

        {ended, log} = logged(fn -> binding |> browser() |> callback(web2app) end)
        conn = shown_page(ended)

        assert log =~ "callback refused (privileged_in_demo)"
        refute signed_in_as(conn)

        # the reference, in the state the site is in now (once an Owner exists
        # the page of an unconnected identity is the e-mail form): the same
        # identity, linked to nobody
        Repo.delete_all(LinkedIdentity)
        unknown_binding = Attempts.new_binding()
        unknown_web2app = web2app_attempt(unknown_binding)
        phone_approves()
        unknown_end = unknown_binding |> browser() |> callback(unknown_web2app)
        unknown = shown_page(unknown_end)

        assert ended.status == unknown_end.status
        assert page_of(conn) == page_of(unknown)
        assert page_of(conn) != nil

        assert is_nil(get_session(conn, "smart_id_binding")) ==
                 is_nil(get_session(unknown, "smart_id_binding"))

        Repo.delete_all(PhoenixKitAuthSmartID.Schemas.Registration)
      end
    end

    defp page_of(conn),
      do: Regex.run(~r/id="(smart-id-(?:unknown-identity|register))"/, html_response(conn, 200))
  end

  describe "no secret in the log, the page or the answer" do
    defp secrets(web2app) do
      attempt = web2app.attempt

      [
        web2app.value,
        web2app.url,
        secret_digest(web2app.session),
        @verifier,
        challenge(@verifier),
        attempt.session_secret,
        attempt.rp_challenge,
        attempt.session_token,
        attempt.sid_session_id,
        @document_number,
        "40404040009"
      ]
    end

    defp assert_none_of(text, secrets, where) do
      for secret <- secrets, do: refute(text =~ secret, "a secret is in #{where}")
    end

    test "a sign-in logs the request line of the endpoint (the path) and none of the values" do
      linked_user()
      binding = Attempts.new_binding()
      web2app = web2app_attempt(binding)
      phone_approves()

      {conn, log} = logged(fn -> binding |> browser() |> callback(web2app) end)

      # the canary: the endpoint's own request line is there, with the path and
      # no query; core's [RequestTimer] lines have "END GET" and would not satisfy it
      assert log =~ "[info] GET " <> smart_path(@callback_path)
      refute log =~ smart_path(@callback_path) <> "?"
      assert_none_of(log, secrets(web2app), "the log")
      assert_none_of(inspect(conn.resp_headers), secrets(web2app), "the headers")

      assert_none_of(
        inspect(get_session(conn), limit: :infinity),
        secrets(web2app),
        "the session"
      )
    end

    test "every refusal logs and shows none of the values either" do
      phone_approves()

      cases = [
        %{"sessionSecretDigest" => "AAAA"},
        %{"userChallengeVerifier" => "wrong"},
        %{"sessionSecretDigest" => :drop, "userChallengeVerifier" => :drop}
      ]

      for overrides <- cases do
        binding = Attempts.new_binding()
        web2app = web2app_attempt(binding)

        {conn, log} = refused(browser(binding), web2app, overrides)

        assert log =~ "callback refused"
        assert_none_of(log, secrets(web2app), "the log")
        assert_none_of(conn.resp_body, secrets(web2app), "the page")
      end

      # the other browser's page too
      web2app = web2app_attempt(Attempts.new_binding())
      {conn, log} = logged(fn -> callback(build_conn(), web2app) end)
      assert_none_of(log, secrets(web2app), "the log")
      assert_none_of(conn.resp_body, secrets(web2app), "the page")
    end

    test "the attempt struct and the callback URL print without the value" do
      web2app = web2app_attempt(Attempts.new_binding())

      printed = inspect(web2app.attempt, limit: :infinity) <> inspect(web2app.session)

      refute printed =~ web2app.value
      refute printed =~ web2app.url
    end

    test "the callback URL is encrypted in the row and only its hash is the key" do
      web2app = web2app_attempt(Attempts.new_binding())

      %{rows: [[raw, hash]]} =
        SQL.query!(
          Repo,
          "SELECT initial_callback_url, callback_value_hash FROM #{table("phoenix_kit_auth_smartid_attempts")}",
          []
        )

      refute raw =~ web2app.value
      refute raw =~ "example.com"
      {:ok, bytes} = Base.url_decode64(web2app.value, padding: false)
      assert hash == :crypto.hash(:sha256, bytes)
      assert Repo.one!(Attempt).initial_callback_url == web2app.url
    end
  end
end
