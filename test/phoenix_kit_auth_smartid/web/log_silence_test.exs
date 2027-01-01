defmodule PhoenixKitAuthSmartID.Web.LogSilenceTest do
  # What the log may hold, at the level a host may run its Logger at: DEBUG. Ecto logs
  # every query of a repo with its parameters, and a schema's `redact: true`
  # does not reach that log, so a table that holds a session id, a token, an
  # identity hash, a name or an address would print them on every statement.
  # The suite's own config keeps the Logger at :warning (so no other test would
  # see it), and here each whole flow runs at :debug with the stubbed client,
  # and the captured log is searched for every value the flow handled.
  #
  # The values are looked up in every spelling a log line can use (as text,
  # inspected, as bytes, hex, base 64), and for every secret that never reaches
  # the database as it is (a token, a binding) also as the hash the rows keep.
  # What is not asserted away is pinned: the statements of CORE'S tables that
  # still carry an address or a name are listed, so a new one fails here.
  #
  # Nothing inside a captured function reads a table through the test repo:
  # that would log a statement of its own.
  use PhoenixKitAuthSmartID.WebCase

  import PhoenixKitAuthSmartID.AdminFixtures
  import PhoenixKitAuthSmartID.DebugLog
  import PhoenixKitAuthSmartID.Test.Mailer, only: [use_mailer: 1, release: 2]

  alias PhoenixKitAuthSmartID.Admin
  alias PhoenixKitAuthSmartID.Schemas.LinkedIdentity
  alias PhoenixKitAuthSmartID.Schemas.Registration
  alias PhoenixKitAuthSmartID.Test.FailingRead

  @page "/users/smart-id/qr"
  @callback_path "/users/smart-id/callback"
  @register "/users/smart-id/register"
  @confirm "/users/smart-id/register/confirm"
  @verifier "XtPfaGa8JnGtYrJjboooUf0KfY9sMEHrWFpSQrsUv9c"

  # Recognisable and unlike any word of a page or a statement.
  @given "Zephyrinelle"
  @surname "Quillfeatherton"
  @serial "PNOEE-69912120077"

  setup do
    StubClient.sign_as(
      given_name: @given,
      surname: @surname,
      serial: @serial,
      common_name: "#{String.upcase(@surname)},#{String.upcase(@given)}"
    )

    Application.put_env(:phoenix_kit_auth_smartid, :test_flow, StubClient.flow_config())

    {:ok, _} = start_supervised(PhoenixKit.ModuleRegistry)
    # an Owner exists: a public sign-up is allowed on a site that has one
    %{owner: owner_fixture(), identity: person()}
  end

  defp person,
    do: identity_fixture(canonical: @serial, given_name: @given, surname: @surname)

  defp hash_of(identity) do
    {:ok, "v1:" <> hex} = Identities.hash(identity)
    hex
  end

  defp challenge(verifier),
    do: :crypto.hash(:sha256, verifier) |> Base.url_encode64(padding: false)

  defp email, do: "silent-#{System.unique_integer([:positive])}@example.com"

  defp qr_svg(view), do: eventually(fn -> render(view) =~ "<svg" and render(view) end)

  defp click(view, id), do: view |> element(id) |> render_click()

  # The SK session ids and tokens, the secrets of the sessions and the
  # challenge, as the stub handed them out.
  defp session_values do
    for session <- StubClient.sessions(),
        value <- [
          session.session_id,
          session.session_token,
          session.session_secret,
          session.rp_challenge
        ],
        do: value
  end

  # The names and the hash of the person who signs in.
  defp person_values(identity),
    do: [hash_of(identity), identity.given_name, identity.surname]

  defp assert_module_is_silent(log, values) do
    # the canary: the capture holds statements of the host's tables at debug level
    foreign = log |> sql() |> Enum.reject(&(&1 in module_sql(log)))
    assert foreign != [], "no debug-level statement of a core table was captured"

    assert module_sql(log) == [],
           "statements of the module's tables are logged:\n" <> Enum.join(module_sql(log), "\n")

    for value <- values do
      assert carriers(log, value) == [],
             "#{inspect(value)} is carried by #{inspect(carriers(log, value))}"

      refute in_other_lines?(log, value), "#{inspect(value)} is in a log line that is no query"
    end

    # the personal code of the certificate is never in the log, as a code
    refute log =~ String.replace_prefix(@serial, "PNOEE-", "")
  end

  # LiveView logs `MOUNT`, `HANDLE PARAMS` and `HANDLE EVENT` lines with their
  # parameters at debug level, unless the view says `log: false`.
  defp refute_liveview_lines(log) do
    refute log =~ ~r/MOUNT PhoenixKitAuthSmartID/
    refute log =~ ~r/HANDLE (PARAMS|EVENT)[^\n]* in PhoenixKitAuthSmartID/
  end

  defp assert_router_lines_canary(log) do
    # a route without `log: false` prints its parameters at debug: the capture
    # sees the router's lines, so their absence for the credential routes means
    # something
    assert log =~ "Parameters:"
  end

  describe "a QR sign-in that is cancelled" do
    test "while it waits and while it starts, logs no value, at debug level", %{conn: conn} do
      {binding, log} =
        capture(fn ->
          {browser, binding, _to} = start_browser(conn)
          {:ok, view, _html} = live(browser, smart_path(@page))
          click(view, "#smart-id-show-qr")
          qr_svg(view)
          click(view, "#smart-id-cancel")

          StubClient.hold(:start, self())
          click(view, "#smart-id-show-qr")
          assert_receive {:stub_waiting, :start, task}, 2_000
          ref = Process.monitor(task)
          click(view, "#smart-id-cancel")
          StubClient.unhold(:start)
          send(task, :release)
          assert_receive {:DOWN, ^ref, :process, _pid, _reason}, 2_000
          render(view)
          binding
        end)

      assert Repo.all(Attempt) == []
      assert length(StubClient.sessions()) == 2
      refute_liveview_lines(log)

      assert_module_is_silent(
        log,
        [binding, Attempts.binding_hash(binding)] ++ session_values()
      )
    end
  end

  describe "a QR sign-in of a linked account, to the end" do
    test "logs no value of the sign-in, at debug level", %{conn: conn, identity: identity} do
      user = user_fixture()
      {:ok, _link} = Identities.link(user, identity, :demo)

      {{binding, token, signed_in}, log} =
        capture(fn ->
          {browser, binding, _to} = start_browser(conn, "?return_to=%2Fdashboard")
          {:ok, view, _html} = live(browser, smart_path(@page) <> "?return_to=%2Fdashboard")
          click(view, "#smart-id-show-qr")
          qr_svg(view)
          StubClient.approve()
          {path, _flash} = assert_redirect(view, 3_000)
          finished = get(browser, path)
          %{"token" => token} = path |> URI.parse() |> Map.fetch!(:query) |> URI.decode_query()
          {binding, token, get_session(finished, :user_token)}
        end)

      assert signed_in
      assert_router_lines_canary(log)
      refute_liveview_lines(log)

      assert_module_is_silent(
        log,
        person_values(identity) ++
          [binding, Attempts.binding_hash(binding), token, hashed(token)] ++ session_values()
      )

      refute log =~ "Processing with PhoenixKitAuthSmartID.Web.FinishController"
      refute log =~ token
      # the sign-in did happen, so the rows that were written were the ones read
      assert {:ok, %{uuid: uuid}} = Identities.find_user(identity)
      assert uuid == user.uuid
    end
  end

  describe "a sign-in that is refused" do
    test "logs what the refusal is called and no value, at debug level", %{
      conn: conn,
      identity: identity
    } do
      aia = "http://aia.demo.sk.ee/test"

      {binding, log} =
        capture(fn ->
          {browser, binding, _to} = start_browser(conn)
          {:ok, view, _html} = live(browser, smart_path(@page))

          refused = fn start, answer ->
            StubClient.approve_nobody()
            click(view, start)
            qr_svg(view)
            answer.()
            eventually(fn -> has_element?(view, "#smart-id-reason") end)
          end

          refused.("#smart-id-show-qr", fn -> StubClient.end_with("USER_REFUSED") end)
          refused.("#smart-id-retry", fn -> StubClient.end_with("A_NEW_RESULT") end)

          # the certificate is read, and SK's responder does not know it
          fetch = StubClient.ask_responder(aia, status: :not_issued)
          flow = StubClient.flow_config(revocation: nil, ocsp_fetch: fetch)
          Application.put_env(:phoenix_kit_auth_smartid, :test_flow, flow)
          refused.("#smart-id-retry", &StubClient.approve/0)
          binding
        end)

      refute_liveview_lines(log)

      assert_module_is_silent(
        log,
        person_values(identity) ++ [binding, Attempts.binding_hash(binding)] ++ session_values()
      )

      for category <- ~w(user_refused end_result_not_ok ocsp_not_issued),
          do: assert(log =~ "login attempt refused (#{category})")

      # what SK sent is not repeated, only what the module calls it
      refute log =~ "A_NEW_RESULT"
      refute log =~ aia
    end
  end

  describe "a QR sign-in whose page was gone when the phone answered" do
    test "logs neither token, at debug level", %{conn: conn, identity: identity} do
      user = user_fixture()
      {:ok, _link} = Identities.link(user, identity, :demo)

      {{binding, tokens, signed_in}, log} =
        capture(fn ->
          {browser, binding, _to} = start_browser(conn)
          {:ok, view, _html} = live(browser, smart_path(@page))
          click(view, "#smart-id-show-qr")
          qr_svg(view)
          StubClient.approve()
          {lost, _flash} = assert_redirect(view, 3_000)
          {:error, {:redirect, %{to: path}}} = live(browser, smart_path(@page))
          finished = get(browser, path)

          tokens =
            for to <- [lost, path],
                do:
                  to
                  |> URI.parse()
                  |> Map.fetch!(:query)
                  |> URI.decode_query()
                  |> Map.fetch!("token")

          {binding, tokens, get_session(finished, :user_token)}
        end)

      assert signed_in
      refute_liveview_lines(log)

      assert_module_is_silent(
        log,
        person_values(identity) ++
          [binding, Attempts.binding_hash(binding)] ++
          tokens ++ Enum.map(tokens, &hashed/1) ++ session_values()
      )

      for token <- tokens, do: refute(log =~ token)
    end
  end

  describe "the Web2App callback" do
    test "logs no value of the callback, at debug level", %{conn: conn, identity: identity} do
      user = user_fixture()
      {:ok, _link} = Identities.link(user, identity, :demo)

      {{binding, value, digest, signed_in}, log} =
        capture(fn ->
          {browser, binding, _to} = start_browser(conn)
          {:ok, view, _html} = live(browser, smart_path(@page))
          click(view, "#smart-id-show-qr")
          eventually(fn -> has_element?(view, "#smart-id-open-app") end)

          [session] = StubClient.sessions()
          [%{initial_callback_url: url}] = StubClient.start_params()
          value = callback_value(url)
          {:ok, secret} = Base.decode64(session.session_secret)
          digest = :crypto.hash(:sha256, secret) |> Base.url_encode64(padding: false)

          StubClient.approve(flow_type: "Web2App", user_challenge: challenge(@verifier))
          eventually(fn -> has_element?(view, "#smart-id-returned") end)

          query =
            URI.encode_query(%{
              "value" => value,
              "sessionSecretDigest" => digest,
              "userChallengeVerifier" => @verifier
            })

          finished = get(browser, smart_path(@callback_path) <> "?" <> query)
          {binding, value, digest, get_session(finished, :user_token)}
        end)

      assert signed_in
      assert_router_lines_canary(log)
      refute_liveview_lines(log)

      assert_module_is_silent(
        log,
        person_values(identity) ++
          [binding, Attempts.binding_hash(binding), value, hashed(value), digest, @verifier] ++
          session_values()
      )

      refute log =~ "Processing with PhoenixKitAuthSmartID.Web.CallbackController"
    end
  end

  describe "linking from the profile" do
    test "logs no value of the link, at debug level", %{conn: conn, identity: identity} do
      user = confirmed_user_fixture()
      # logged in before the capture: core's insert of the session token is
      # core's, and the module's check of that token (links.ex, a fresh login)
      # is what is looked at here
      conn = conn |> log_in(user) |> with_peer()
      session_token = Plug.Conn.get_session(conn, :user_token)

      {link, log} =
        capture(fn ->
          {:ok, view, _html} = live(conn, Routes.path("/profile/settings/smart-id"))
          click(view, "#smart-id-connect")
          qr_svg(view)
          StubClient.approve()
          eventually(fn -> has_element?(view, "#smart-id-message") end)

          # the events that carry the id of a link
          [_, link] = Regex.run(~r/id="smart-id-unlink-([0-9a-f-]{36})"/, render(view))
          view |> element("#smart-id-unlink-#{link}") |> render_click()
          render_click(view, "cancel_unlink", %{})
          mails_sent()
          link
        end)

      # the module's queries on core's tables are silent as well: the check
      # that the session is fresh reads the token of the person's session
      assert carriers(log, session_token) == []
      refute in_other_lines?(log, session_token)
      assert_router_lines_canary(log)
      refute_liveview_lines(log)

      assert_module_is_silent(
        log,
        [Attempts.binding_hash(session_token)] ++ person_values(identity) ++ session_values()
      )

      refute in_other_lines?(log, link)
      # the link was made, with the names and the hash the log must not show
      assert [%{given_name: @given, surname: @surname}] = Repo.all(LinkedIdentity)
    end
  end

  describe "linking from the profile by the app link" do
    test "connected, opened by somebody else and refused: no value, at debug level", %{
      conn: conn,
      identity: identity
    } do
      user = confirmed_user_fixture()
      browser = conn |> log_in(user) |> with_peer()
      stranger = build_conn() |> log_in(confirmed_user_fixture()) |> with_peer()
      tokens = for conn <- [browser, stranger], do: Plug.Conn.get_session(conn, :user_token)

      {returns, log} =
        capture(fn ->
          for {opened_by, overrides} <- [
                {stranger, %{}},
                {browser, %{"userChallengeVerifier" => "wrong-verifier-of-the-app"}},
                {browser, %{}}
              ] do
            StubClient.approve_nobody()
            {:ok, view, _html} = live(browser, Routes.path("/profile/settings/smart-id"))
            click(view, "#smart-id-connect")
            eventually(fn -> has_element?(view, "#smart-id-open-app") end)
            url = StubClient.start_params() |> Enum.map(& &1.initial_callback_url)
            sessions = StubClient.sessions()

            session =
              Enum.find(sessions, &(&1.initial_callback_url in url and live_link?(view, &1)))

            approve_in_app()
            address = app_return(session, overrides)
            get(opened_by, address)
            GenServer.stop(view.pid)
            mails_sent()
            address |> URI.parse() |> Map.fetch!(:query) |> URI.decode_query() |> Map.values()
          end
        end)

      assert log =~ "callback refused (binding_mismatch)"
      assert log =~ "callback refused (user_challenge_mismatch)"
      refute_liveview_lines(log)
      assert_router_lines_canary(log)

      values = List.flatten(returns)
      hashed = for [value | _] <- returns, byte_size(value) == 43, do: hashed(value)

      assert_module_is_silent(
        log,
        Enum.uniq(values) ++
          hashed ++
          Enum.map(tokens, &Attempts.binding_hash/1) ++
          person_values(identity) ++ session_values()
      )

      for token <- tokens, do: refute(in_other_lines?(log, token))
      refute log =~ "Processing with PhoenixKitAuthSmartID.Web.CallbackController"
      assert [%{given_name: @given, surname: @surname}] = Repo.all(LinkedIdentity)
    end

    defp live_link?(view, session), do: render(view) =~ session.session_token
  end

  describe "linking from the profile, when the page was gone as the phone answered" do
    test "logs no value of the link, at debug level", %{conn: conn, identity: identity} do
      user = confirmed_user_fixture()
      conn = conn |> log_in(user) |> with_peer()
      session_token = Plug.Conn.get_session(conn, :user_token)
      profile = Routes.path("/profile/settings/smart-id")

      {message, log} =
        capture(fn ->
          {:ok, view, _html} = live(conn, profile)
          click(view, "#smart-id-connect")
          qr_svg(view)
          :sys.suspend(view.pid)
          StubClient.approve()
          # the poller ends once it has recorded the answer
          eventually(fn -> Registry.count(PhoenixKitAuthSmartID.PollerRegistry) == 0 end)
          GenServer.stop(view.pid)

          {:ok, again, _html} = live(conn, profile)
          mails_sent()
          again |> element("#smart-id-message") |> render()
        end)

      assert message =~ "connected"
      assert carriers(log, session_token) == []
      refute in_other_lines?(log, session_token)
      refute_liveview_lines(log)

      assert_module_is_silent(
        log,
        [Attempts.binding_hash(session_token)] ++ person_values(identity) ++ session_values()
      )
    end
  end

  describe "the administrator's search by a part of an address" do
    test "logs neither the typed fragment nor the address it finds, at debug level", %{
      identity: identity
    } do
      admin = admin_with_permission()
      user = confirmed_user_fixture()
      {:ok, _link} = Identities.link(user, identity, :demo)
      [local, _domain] = String.split(user.email, "@")

      {found, log} =
        capture(fn -> Admin.search_users(admin.uuid, local, impersonated: false) end)

      # the search did find the account whose address the log must not show
      assert {:ok, [%{user: %{uuid: uuid}}]} = found
      assert uuid == user.uuid
      assert carriers(log, local) == []
      refute in_other_lines?(log, local)
      assert_module_is_silent(log, person_values(identity))
    end
  end

  describe "the e-mail step of a first sign-in" do
    # A browser that signed in with Smart-ID as nobody the site knows: the conn
    # to carry on with, and what the sign-in handled.
    defp reach_form(conn) do
      ip = unique_ip()
      {browser, binding, _to} = start_browser(conn, "", ip)
      {:ok, view, _html} = live(browser, smart_path(@page))
      click(view, "#smart-id-show-qr")
      qr_svg(view)
      StubClient.approve()
      {path, _flash} = assert_redirect(view, 3_000)
      # the end of the sign-in and the page of the form it sends the browser to
      response = browser |> get(path) |> shown_page()
      %{"token" => token} = path |> URI.parse() |> Map.fetch!(:query) |> URI.decode_query()
      {response |> recycle() |> with_peer(ip), binding, token}
    end

    defp mail_token do
      mails_sent()
      assert_received {:email, mail}
      [_, token] = Regex.run(~r/register\/confirm\?token=([A-Za-z0-9_-]+)/, mail.text_body)
      token
    end

    test "a free address: the form, the mail and the link log no value, at debug level", %{
      conn: conn,
      identity: identity
    } do
      address = email()

      {{binding, finish_token, link_token, user_token}, log} =
        capture(fn ->
          {browser, binding, finish_token} = reach_form(conn)
          submitted = post(browser, smart_path(@register), %{"email" => address})
          assert html_response(submitted, 200) =~ "smart-id-check-mailbox"
          link_token = mail_token()

          confirmed =
            get(
              browser,
              smart_path(@confirm) <> "?" <> URI.encode_query(%{"token" => link_token})
            )

          {binding, finish_token, link_token, get_session(confirmed, :user_token)}
        end)

      assert user_token, "the link did not sign the person in"
      assert_router_lines_canary(log)
      refute_liveview_lines(log)

      assert_module_is_silent(
        log,
        [hash_of(identity), binding, Attempts.binding_hash(binding)] ++
          [finish_token, hashed(finish_token), link_token, hashed(link_token)] ++
          session_values()
      )

      # What stays, and is core's: the account is made by core's own functions,
      # and its statements carry what they are given. Pinned, so that a new
      # carrier (or one that goes away) shows. The UPDATE is the confirmation: core's
      # proof of an address names the address.
      assert carrier_labels(log, address) == [
               "INSERT phoenix_kit_users",
               "SELECT phoenix_kit_users",
               "SELECT phoenix_kit_users",
               "SELECT phoenix_kit_users",
               "UPDATE phoenix_kit_users"
             ]

      assert carrier_labels(log, @given) == ["INSERT phoenix_kit_users"]
      assert carrier_labels(log, @surname) == ["INSERT phoenix_kit_users"]

      # the username core derives from the local part of the address, and the
      # lookup that finds it free
      %{username: username} = Repo.get_by!(PhoenixKit.Users.Auth.User, email: address)

      assert carrier_labels(log, username) == [
               "INSERT phoenix_kit_users",
               "SELECT phoenix_kit_users"
             ]

      # ... and one line of core's that is no query: it logs the address of an
      # account that is given its role, at info level
      assert [line] = other_lines_with(log, address)

      assert line =~
               ~r/\[info\] PhoenixKit: User \S+ \(#{Regex.escape(address)}\) assigned user role/

      for value <- [@given, @surname, link_token, binding, finish_token] do
        refute in_other_lines?(log, value), "#{value} is in a line that is no query"
      end

      refute log =~ "Processing with PhoenixKitAuthSmartID.Web.RegisterController"
      # the identity was linked to the new account
      assert {:ok, %{email: ^address}} = Identities.find_user(identity)
    end

    test "registration switched off before and after the form logs no value, at debug level", %{
      conn: conn,
      identity: identity
    } do
      address = email()
      registration = &PhoenixKitAuthSmartID.Settings.set_registration_enabled(:smart_id, &1)

      {handled, log} =
        capture(fn ->
          {browser, binding, finish_token} = reach_form(conn)
          :ok = registration.(false)
          submitted = post(browser, smart_path(@register), %{"email" => address})
          assert html_response(submitted, 200) =~ "smart-id-unknown-identity"

          {_browser, second, second_token} = reach_form(build_conn())
          [binding, finish_token, second, second_token]
        end)

      assert Repo.all(Registration) == []
      refute_liveview_lines(log)

      assert_module_is_silent(
        log,
        [address, hash_of(identity), @given, @surname] ++ handled ++ session_values()
      )

      assert_router_lines_canary(log)
    end

    test "\"I already have an account\" and the page after it log no value, at debug level", %{
      conn: conn,
      identity: identity
    } do
      {handled, log} =
        capture(fn ->
          {browser, binding, finish_token} = reach_form(conn)
          answer = post(browser, smart_path(@register <> "/have-account"), %{})
          assert get_session(answer, "smart_id_binding") == nil
          [binding, finish_token]
        end)

      assert Repo.all(Registration) == []
      assert_module_is_silent(log, person_values(identity) ++ handled ++ session_values())
      assert_router_lines_canary(log)
    end

    test "a submit while a setting cannot be read logs no value, at debug level", %{
      conn: conn,
      identity: identity
    } do
      address = email()

      {{binding, finish_token}, log} =
        capture(fn ->
          {browser, binding, finish_token} = reach_form(conn)

          submit = fn ->
            PhoenixKit.Cache.invalidate(:settings, "allow_registration")
            post(browser, smart_path(@register), %{"email" => address})
          end

          # after three reads of the hosts: the environment, and whether anybody may register
          for how <- [:raise, :exit],
              nth <- [4, 5],
              do: assert(html_response(FailingRead.fail(nth, submit, how), 503))

          {binding, finish_token}
        end)

      assert log =~ "the setting auth_smartid_environment cannot be read (exit)"
      assert log =~ "the setting allow_registration cannot be read"
      assert log =~ "register refused (settings_unreadable)"
      refute_liveview_lines(log)

      assert_module_is_silent(
        log,
        [address, hash_of(identity), binding, Attempts.binding_hash(binding)] ++
          [finish_token, hashed(finish_token), @given, @surname] ++ session_values()
      )
    end

    test "a taken address: the form and the notice log no value of the module, at debug level",
         %{conn: conn, identity: identity} do
      taken = confirmed_user_fixture()

      {{binding, finish_token}, log} =
        capture(fn ->
          {browser, binding, finish_token} = reach_form(conn)
          submitted = post(browser, smart_path(@register), %{"email" => taken.email})
          assert html_response(submitted, 200) =~ "smart-id-check-mailbox"
          mails_sent()
          {binding, finish_token}
        end)

      assert_router_lines_canary(log)
      refute_liveview_lines(log)

      # the notice mail carries the names of the certificate: not the log
      assert_module_is_silent(
        log,
        person_values(identity) ++
          [binding, Attempts.binding_hash(binding), finish_token, hashed(finish_token)] ++
          session_values()
      )

      assert_received {:email, notice}
      assert notice.text_body =~ @given
      # core's lookup of the account by the typed address
      assert carrier_labels(log, taken.email) == ["SELECT phoenix_kit_users"]
      refute in_other_lines?(log, taken.email)
      refute log =~ "Processing with PhoenixKitAuthSmartID.Web.RegisterController"
      assert %Registration{email: email} = Repo.one(Registration)
      assert email == taken.email
    end

    # A mailer may put the whole mail in what it raises, throws or answers, and a task
    # that dies is reported by OTP. The mail carries the link or the names.
    for outcome <- [:raise, :throw, :error, :kill], kind <- [:free, :taken] do
      test "a mail to a #{kind} address that ends with #{outcome} logs its kind only", %{
        conn: conn
      } do
        use_mailer(:block)
        address = if unquote(kind) == :free, do: email(), else: confirmed_user_fixture().email

        {{binding, mail}, log} =
          capture(fn ->
            {browser, binding, _finish_token} = reach_form(conn)
            submitted = post(browser, smart_path(@register), %{"email" => address})
            assert html_response(submitted, 200) =~ "smart-id-check-mailbox"
            assert_receive {:delivering, task, mail}

            if unquote(outcome) == :kill,
              do: Process.exit(task, :kill),
              else: release(task, unquote(outcome))

            mails_sent()
            {binding, mail}
          end)

        in_the_mail =
          case Regex.run(~r/register\/confirm\?token=([A-Za-z0-9_-]+)/, mail.text_body) do
            [_, token] -> [token, hashed(token)]
            nil -> [@given, @surname]
          end

        assert_module_is_silent(log, [binding | in_the_mail])
        refute in_other_lines?(log, address)

        # a task that was killed says nothing and keeps its claim until the interval is over
        assert log =~ "the registration mail not sent" == (unquote(outcome) != :kill)
        assert is_nil(Repo.one(Registration).mail_sent_at) == (unquote(outcome) != :kill)
      end
    end
  end
end
