defmodule PhoenixKitAuthSmartID.Web.SignInLiveTest do
  # The page: nothing paid on mount, one session per click, resume on remount,
  # what each refusal says, no secret in the page.
  use PhoenixKitAuthSmartID.WebCase

  alias PhoenixKitAuthSmartID.Limits
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Web.Flow
  alias PhoenixKitAuthSmartID.Web.Poller

  @page "/users/smart-id/qr"

  defp open(conn, query \\ "") do
    {browser, binding, _to} = start_browser(conn, query)
    {:ok, view, html} = live(browser, smart_path(@page) <> query)
    %{view: view, html: html, browser: browser, binding: binding}
  end

  defp click(view) do
    view |> element("#smart-id-show-qr") |> render_click()
    settled(view)
  end

  defp qr_svg(view), do: eventually(fn -> render(view) =~ "<svg" and render(view) end)

  defp attempt!, do: Repo.one!(Attempt)

  defp signal_entries do
    Repo.aggregate(
      from(e in PhoenixKit.Activity.Entry, where: e.action == "auth_smartid.daily_cap_reached"),
      :count
    )
  end

  describe "mount" do
    test "creates no SK session and no attempt", %{conn: conn} do
      %{view: view, html: html} = open(conn)

      assert html =~ ~s(id="smart-id-show-qr")
      assert has_element?(view, "#smart-id-show-qr")
      refute has_element?(view, "#smart-id-qr")

      assert StubClient.start_count() == 0
      assert Repo.aggregate(Attempt, :count) == 0
    end

    test "a page without a binding says that it did not work and shows a way to start", %{
      conn: conn
    } do
      {:ok, view, _html} = live(conn |> with_session() |> with_peer(), smart_path(@page))

      assert has_element?(view, "#smart-id-error")
      refute has_element?(view, "#smart-id-show-qr")
      assert has_element?(view, "#smart-id-restart")
      assert StubClient.start_count() == 0
    end

    test "the DEMO marker is visible in the demo environment", %{conn: conn} do
      %{view: view} = open(conn)
      assert has_element?(view, "#smart-id-demo-badge", "DEMO")
    end
  end

  describe "the click" do
    test "creates exactly one session, stores the attempt and shows a QR", %{conn: conn} do
      %{view: view, binding: binding} = open(conn)

      click(view)
      html = qr_svg(view)

      assert has_element?(view, "#smart-id-qr svg")
      assert html =~ "<svg"
      assert StubClient.start_count() == 1
      assert [attempt] = Repo.all(Attempt)
      assert attempt.status == :pending
      assert attempt.binding_hash == Attempts.binding_hash(binding)
      assert attempt.environment == :demo
    end

    test "the Smart-ID app is shown the site's host", %{conn: conn} do
      %{view: view} = open(conn)
      click(view)

      assert [%{display_text: text}] = StubClient.start_params()
      assert text == "Sign in to www.example.com"
    end

    test "a second click, and a second tab, resume instead of paying again", %{conn: conn} do
      %{view: view, browser: browser} = open(conn)
      click(view)
      qr_svg(view)

      # a stray click event while the QR is showing
      render_hook(view, "show_qr", %{})
      settled(view)
      assert StubClient.start_count() == 1

      # another tab of the same browser: same binding, same attempt
      {:ok, second, _} = live(browser, smart_path(@page))
      assert has_element?(second, "#smart-id-waiting")
      render_hook(second, "show_qr", %{})
      settled(second)
      qr_svg(second)

      assert StubClient.start_count() == 1
      assert Repo.aggregate(Attempt, :count) == 1
    end

    test "two tabs of one browser that were both idle share one session when both click",
         %{conn: conn} do
      %{view: first, browser: browser} = open(conn)
      {:ok, second, _} = live(browser, smart_path(@page))

      click(first)
      qr_svg(first)
      # the second tab still shows the button: its click must find the attempt
      assert has_element?(second, "#smart-id-show-qr")
      click(second)
      qr_svg(second)

      assert StubClient.start_count() == 1
      assert Repo.aggregate(Attempt, :count) == 1
    end

    test "a remount (reconnect, reload) resumes the attempt and creates no session", %{conn: conn} do
      %{view: view, browser: browser} = open(conn)
      click(view)
      qr_svg(view)
      uuid = attempt!().uuid

      GenServer.stop(view.pid)

      {:ok, again, _html} = live(browser, smart_path(@page))
      assert has_element?(again, "#smart-id-waiting")
      assert qr_svg(again) =~ "<svg"

      assert StubClient.start_count() == 1
      assert attempt!().uuid == uuid
    end

    test "the QR is a fresh image every second and encodes the device link of the stored attempt",
         %{conn: conn} do
      %{view: view} = open(conn)
      click(view)
      first = qr_svg(view)

      second =
        eventually(fn -> (html = render(view)) != first and html =~ "<svg" and html end, 4_000)

      assert second != first

      attempt = attempt!()
      candidates = for elapsed <- 0..6, do: modules(qr_image(attempt, elapsed))

      for html <- [first, second] do
        assert modules(html) in candidates,
               "the QR on the page is not the device link of the stored attempt"
      end
    end
  end

  defp qr_image(attempt, elapsed) do
    {:ok, link} = Poller.device_link(attempt, elapsed)
    Poller.qr_svg(link)
  end

  # The dark modules of a QR image: comparable between the markup the poller
  # produced and the markup the test client gives back.
  defp modules(html) do
    assert [_, path] = Regex.run(~r/<path fill="#000" d="([^"]+)"/, html)
    path
  end

  describe "refusals" do
    @failed "Smart-ID did not work. Try again."
    @unavailable "Smart-ID is not available right now. Sign in another way."

    defp assert_told(view, text) do
      assert has_element?(view, "#smart-id-reason", text)
      assert has_element?(view, "#smart-id-another-way")
      refute has_element?(view, "#smart-id-qr")
      render(view)
    end

    test "SK refuses to create the session", %{conn: conn} do
      %{view: view} = open(conn)
      StubClient.fail_next_start(:unauthorized)
      click(view)

      # the contract of the site, not the visitor: trying again does not help
      assert_told(view, @unavailable)
      refute has_element?(view, "#smart-id-retry")
      assert Repo.aggregate(Attempt, :count) == 0
    end

    test "the environment cannot be used", %{conn: conn} do
      %{view: view} = open(conn)

      Repo.query!(
        "UPDATE #{table("phoenix_kit_settings")} SET value = 'prod' WHERE key = 'auth_smartid_environment'"
      )

      PhoenixKit.Cache.clear(:settings)
      click(view)

      assert_told(view, @unavailable)
      assert StubClient.start_count() == 0
    end

    test "no encryption key: no paid call is made", %{conn: conn} do
      %{view: view} = open(conn)
      previous = Application.get_env(:phoenix_kit, :integrations_encryption_key)
      Application.delete_env(:phoenix_kit, :integrations_encryption_key)
      System.delete_env("INTEGRATIONS_ENCRYPTION_KEY")
      on_exit(fn -> Application.put_env(:phoenix_kit, :integrations_encryption_key, previous) end)

      # `secret_key_base` would be the legacy fallback: keep it from being one
      previous_base = Application.get_env(:phoenix_kit, :secret_key_base)
      Application.delete_env(:phoenix_kit, :secret_key_base)

      on_exit(fn ->
        if previous_base, do: Application.put_env(:phoenix_kit, :secret_key_base, previous_base)
      end)

      click(view)
      assert_told(view, @unavailable)
      assert StubClient.start_count() == 0
    end

    test "the response of a finished session is refused by the verifier, and the page says how it ended" do
      cancelled = "The request was cancelled in the Smart-ID app. You can try again."

      for {opts, text} <- [
            {[end_with: "USER_REFUSED"], cancelled},
            {[end_with: "USER_REFUSED_INTERACTION"], cancelled},
            {[end_with: "TIMEOUT"],
             "The time to confirm in the Smart-ID app ran out. Try again."},
            {[end_with: "WRONG_VC"], @failed},
            {[end_with: "SOMETHING_NEW"], @failed},
            {[approve: [signed_with: "another payload"]], @failed}
          ] do
        %{view: view} = open(build_conn())
        click(view)
        qr_svg(view)

        case opts do
          [end_with: reason] -> StubClient.end_with(reason)
          [approve: response_opts] -> StubClient.approve(response_opts)
        end

        eventually(fn -> has_element?(view, "#smart-id-error") end)
        html = assert_told(view, text)

        assert has_element?(view, "#smart-id-retry")
        # what SK sent, and what a check found, is on no page
        for hint <- ~w(USER_REFUSED TIMEOUT WRONG_VC SOMETHING signature certificate) do
          refute html =~ hint
        end

        # the failed attempt is gone, and "try again" starts a new one
        assert Repo.aggregate(Attempt, :count) == 0
        StubClient.approve_nobody()
        render_click(view, "show_qr", %{})
        settled(view)
        qr_svg(view)
        assert Repo.aggregate(Attempt, :count) == 1
        stop_pollers()
        Repo.delete_all(Attempt)
      end
    end

    test "SK keeps failing to answer the poll", %{conn: conn} do
      Application.put_env(
        :phoenix_kit_auth_smartid,
        :test_flow,
        StubClient.flow_config(poll_ms: 5)
      )

      %{view: view} = open(conn)
      click(view)
      qr_svg(view)
      StubClient.poll_error(:transport)

      eventually(fn -> has_element?(view, "#smart-id-error") end)
      assert_told(view, @unavailable)
      assert has_element?(view, "#smart-id-retry")
    end

    test "an account that cannot be used is not offered to try again", %{conn: conn} do
      for answer <- [
            fn -> StubClient.end_with("DOCUMENT_UNUSABLE") end,
            fn -> StubClient.end_with("ACCOUNT_UNUSABLE") end,
            fn -> StubClient.approve(certificate_level: "ADVANCED") end
          ] do
        StubClient.approve_nobody()
        %{view: view} = open(build_conn())
        click(view)
        qr_svg(view)
        answer.()

        eventually(fn -> has_element?(view, "#smart-id-error") end)

        assert_told(
          view,
          "Your Smart-ID account cannot be used. Look in the Smart-ID app or ask SK ID Solutions."
        )

        refute has_element?(view, "#smart-id-retry")
      end

      _ = conn
    end

    test "an account of a country the site does not accept is told that", %{conn: conn} do
      :ok = Settings.set_allowed_countries(["LV"])
      %{view: view} = open(conn)
      click(view)
      qr_svg(view)
      StubClient.approve()

      eventually(fn -> has_element?(view, "#smart-id-error") end)

      assert_told(
        view,
        "This site does not accept Smart-ID accounts of this country. Sign in another way."
      )

      refute has_element?(view, "#smart-id-retry")
    end
  end

  describe "limits" do
    test "the per-address limit refuses a third session from one address and does not invite to try again",
         %{conn: conn} do
      put_limits(ip_limit: 2)
      ip = unique_ip()

      views =
        for _ <- 1..3 do
          {browser, _binding, _to} = start_browser(build_conn(), "", ip)
          {:ok, view, _} = live(browser, smart_path(@page))
          view
        end

      [one, two, three] = views
      click(one)
      click(two)
      click(three)

      assert StubClient.start_count() == 2
      assert_told(three, @unavailable)
      refute has_element?(three, "#smart-id-retry")
      _ = conn
    end

    test "visitors without a known address share one strict bucket", %{conn: conn} do
      put_limits(unknown_ip_limit: 1)

      # the loopback address of the test conn is a proxy address: no visitor address
      open_unknown = fn ->
        browser = get(conn, smart_path("/users/smart-id/start")) |> recycle()
        {:ok, view, _} = live(browser, smart_path(@page))
        view
      end

      first = open_unknown.()
      second = open_unknown.()
      click(first)
      click(second)

      assert StubClient.start_count() == 1
      assert has_element?(second, "#smart-id-error")
    end

    test "the daily cap: the last session is served, then the button is gone", %{conn: conn} do
      :ok = Settings.set_daily_cap(1)

      %{view: view} = open(conn)
      click(view)
      qr_svg(view)
      assert Limits.used_today(:demo, :smart_id) == 1

      # a new visitor finds the button switched off, with the same message
      %{view: other} = open(build_conn())
      refute has_element?(other, "#smart-id-show-qr")
      assert has_element?(other, "#smart-id-error")

      assert StubClient.start_count() == 1
    end

    test "the owner is told once when the cap is used up, not at every refused click" do
      owner = owner_fixture()
      other = user_fixture()
      :ok = Settings.set_daily_cap(2)

      flow = fn n ->
        Flow.start(%{
          binding_hash: Attempts.binding_hash("cap-#{n}"),
          host: "www.example.com",
          ip: "198.51.100.#{n}",
          return_to: nil
        })
      end

      assert {:ok, _} = flow.(1)
      assert PhoenixKit.Notifications.count_unread(owner.uuid) == 0
      assert signal_entries() == 0

      # the second session uses the cap up: that one tells the owner
      assert {:ok, _} = flow.(2)
      assert PhoenixKit.Notifications.count_unread(owner.uuid) == 1
      assert signal_entries() == 1

      # refused clicks after it say nothing more
      assert {:error, :daily_cap_reached} = flow.(3)
      assert {:error, :daily_cap_reached} = flow.(4)
      assert PhoenixKit.Notifications.count_unread(owner.uuid) == 1
      assert signal_entries() == 1
      assert PhoenixKit.Notifications.count_unread(other.uuid) == 0

      # the signal carries no secret and no identity of anybody
      [entry] = Repo.all(from(e in PhoenixKit.Activity.Entry, where: e.module == "auth_smartid"))
      assert entry.action == "auth_smartid.daily_cap_reached"
      assert entry.metadata["cap"] == 2
      assert entry.metadata["environment"] == "demo"
    end

    test "a cap of zero switches the button off from the start", %{conn: conn} do
      :ok = Settings.set_daily_cap(0)
      %{view: view} = open(conn)

      refute has_element?(view, "#smart-id-show-qr")
      assert has_element?(view, "#smart-id-error")
      assert StubClient.start_count() == 0
    end
  end

  describe "host and text" do
    test "the text of the app falls back to the bare host, and refuses a host that cannot fit" do
      alias PhoenixKitAuthSmartID.Web.Flow

      assert {:ok, "Sign in to shop.example"} = Flow.display_text("Shop.Example:443")
      # the same normalisation as the host list: a trailing dot is the same host
      assert {:ok, "Sign in to shop.example"} = Flow.display_text("Shop.Example.")

      long = String.duplicate("a", 40) <> ".example.com"
      assert {:ok, ^long} = Flow.display_text(long)

      too_long = String.duplicate("a", 61) <> ".example"
      assert :error = Flow.display_text(too_long)
      assert :error = Flow.display_text("bad host")
      assert :error = Flow.display_text("[::1]")
      assert :error = Flow.display_text(nil)
    end

    test "a link attempt says that it connects, and falls back to the bare host like a sign-in" do
      alias PhoenixKitAuthSmartID.Web.Flow

      assert {:ok, "Connect Smart-ID to shop.example"} = Flow.display_text("shop.example", :link)
      assert {:ok, "Sign in to shop.example"} = Flow.display_text("shop.example", :login)

      # "Connect Smart-ID to " takes 20 units: a host of 41 to 60 shows alone
      long = String.duplicate("a", 40) <> ".example.com"
      assert {:ok, ^long} = Flow.display_text(long, :link)
      assert :error = Flow.display_text(String.duplicate("a", 61) <> ".example", :link)
    end

    test "a host that cannot be shown in the app refuses the click with the one message" do
      # the connected page took its host from the URL of the test; use the flow directly
      assert {:error, :display_text} =
               Flow.start(%{
                 binding_hash: Attempts.binding_hash("x"),
                 host: String.duplicate("a", 70) <> ".example",
                 ip: "198.51.100.9",
                 return_to: nil
               })

      assert StubClient.start_count() == 0
    end

    test "a host that is not allowed cannot start a session through the flow either" do
      :ok = Settings.set_allowed_hosts(["login.example.test"])

      assert {:error, :closed} =
               Flow.start(%{
                 binding_hash: Attempts.binding_hash("x"),
                 host: "evil.example",
                 ip: "198.51.100.9",
                 return_to: nil
               })

      assert StubClient.start_count() == 0
    end

    test "a host the site is not served on cannot name itself in the app, whatever the page was opened on",
         %{conn: conn} do
      # the list is empty (the default): the page took the host from the URL
      # the client sent, so a foreign host must not reach the app's text
      assert Settings.allowed_hosts() == {:ok, []}

      %{view: view} = open(%{conn | host: "evil-shop.example"})
      click(view)

      assert has_element?(view, "#smart-id-error")
      refute has_element?(view, "#smart-id-qr")
      assert StubClient.start_params() == []
      assert StubClient.start_count() == 0
      assert Repo.aggregate(Attempt, :count) == 0
      # nothing was charged either: the refusal comes before the limits
      assert Limits.used_today(:demo, :smart_id) == 0
    end

    test "with an empty list only the site's own host (its base URL) may start a session" do
      input = %{
        binding_hash: Attempts.binding_hash("x"),
        ip: "198.51.100.9",
        return_to: nil
      }

      assert {:error, :untrusted_host} = Flow.start(Map.put(input, :host, "evil-shop.example"))
      assert {:error, :untrusted_host} = Flow.start(Map.put(input, :host, "www.example.com.evil"))
      assert StubClient.start_count() == 0

      assert {:ok, _uuid} = Flow.start(Map.put(input, :host, "WWW.Example.com:443"))
      assert StubClient.start_count() == 1
    end

    test "a listed host may start a session even when it is not the base URL's host" do
      :ok = Settings.set_allowed_hosts(["login.example.test"])

      assert {:ok, _uuid} =
               Flow.start(%{
                 binding_hash: Attempts.binding_hash("y"),
                 host: "login.example.test",
                 ip: "198.51.100.10",
                 return_to: nil
               })

      assert [%{display_text: "Sign in to login.example.test"}] = StubClient.start_params()
    end

    test "an over-long return_to is dropped before the paid call", %{conn: conn} do
      %{view: view} =
        open(conn, "?return_to=" <> URI.encode_www_form("/" <> String.duplicate("a", 2100)))

      click(view)
      qr_svg(view)

      assert is_nil(attempt!().return_to)
    end

    test "a return_to of the page is kept on the attempt for log_in_user", %{conn: conn} do
      %{view: view} = open(conn, "?return_to=" <> URI.encode_www_form("/phoenix_kit/dashboard"))
      click(view)
      qr_svg(view)

      assert attempt!().return_to == "/phoenix_kit/dashboard"
    end
  end

  describe "success" do
    test "a verified session redirects the browser to finish with a one-time token", %{conn: conn} do
      %{view: view, binding: binding} = open(conn)
      click(view)
      qr_svg(view)

      StubClient.approve()
      {path, _flash} = assert_redirect(view, 3_000)

      assert %URI{path: finish_path, query: query} = URI.parse(path)
      assert finish_path == smart_path("/users/smart-id/finish")
      assert %{"token" => token} = URI.decode_query(query)
      assert token =~ ~r/\A[A-Za-z0-9_-]{43}\z/

      # the row holds the verified result and the token's hash, never the token
      attempt = attempt!()
      assert attempt.status == :verified

      assert attempt.finish_token_hash ==
               :crypto.hash(:sha256, Base.url_decode64!(token, padding: false))

      assert attempt.result["environment"] == "demo"
      refute inspect(attempt.result) =~ "40404040009"
      assert {:ok, _} = Attempts.consume_finish_token(token, binding)
    end
  end

  describe "secrets stay out of the page" do
    test "the secrets of the SK session are in no assign, no HTML and no cookie session", %{
      conn: conn
    } do
      %{view: view, binding: binding, browser: browser} = open(conn)
      click(view)
      html = qr_svg(view)

      attempt = attempt!()

      secrets = [
        attempt.session_secret,
        attempt.rp_challenge,
        attempt.sid_session_id,
        binding,
        attempt.initial_callback_url,
        callback_value(attempt)
      ]

      assigns =
        inspect(:sys.get_state(view.pid).socket.assigns,
          limit: :infinity,
          printable_limit: :infinity
        )

      cookie_session = inspect(get_session(get(browser, smart_path(@page))), limit: :infinity)

      for secret <- secrets, is_binary(secret) do
        refute html =~ secret, "a secret is in the HTML"
        refute assigns =~ secret, "a secret is in the assigns"
      end

      # The session TOKEN is in the Web2App link by design (the QR carries it the same
      # way, as an image): the browser needs it to hand the link to the app. So it may
      # be in the `href` of the one link, in the attribute value of nothing else, and
      # in no cookie; the assign holds the link, not the token on its own.
      token = attempt.session_token
      page = render(view)
      [link] = Regex.run(~r/id="smart-id-open-app"[^>]*>/, page)
      assert link =~ token
      refute String.replace(page, link, "") =~ token
      refute assigns =~ ":session_token"
      refute inspect(get_session(get(browser, smart_path(@page)))) =~ token

      # the binding lives in the cookie session (it is the browser's own), nothing else of it
      assert cookie_session =~ binding

      for secret <- List.delete(secrets, binding),
          is_binary(secret),
          do: refute(cookie_session =~ secret)
    end

    test "a client that crashes while the poller holds the secrets leaves them out of the log",
         %{conn: conn} do
      import ExUnit.CaptureLog

      %{view: view} = open(conn)
      click(view)
      qr_svg(view)
      attempt = attempt!()

      log =
        capture_log([level: :debug], fn ->
          StubClient.poll_error(:raise)
          eventually(fn -> has_element?(view, "#smart-id-error") end)
        end)

      # the canary: the crashes of the polling tasks were logged at all
      assert log =~ "stub client crashed"

      for secret <- [
            attempt.session_secret,
            attempt.rp_challenge,
            attempt.session_token,
            attempt.sid_session_id
          ] do
        refute log =~ secret
      end
    end

    test "the process state of the poller prints without the secrets", %{conn: conn} do
      %{view: view} = open(conn)
      click(view)
      qr_svg(view)
      attempt = attempt!()
      [{pid, _}] = Registry.lookup(PhoenixKitAuthSmartID.PollerRegistry, attempt.uuid)

      printed = inspect(:sys.get_state(pid), limit: :infinity, printable_limit: :infinity)
      refute printed =~ attempt.session_secret
      refute printed =~ attempt.rp_challenge
      refute printed =~ attempt.session_token
    end
  end

  describe "the process behind the page" do
    test "a poller nobody listens to gives up, and the row of a sign-in stays for the callback",
         %{conn: conn} do
      Application.put_env(
        :phoenix_kit_auth_smartid,
        :test_flow,
        StubClient.flow_config(idle_ms: 50, poll_ms: 20)
      )

      %{view: view} = open(conn)
      click(view)
      qr_svg(view)
      [{pid, _}] = Registry.lookup(PhoenixKitAuthSmartID.PollerRegistry, attempt!().uuid)
      ref = Process.monitor(pid)

      GenServer.stop(view.pid)
      assert_receive {:DOWN, ^ref, _, _, :normal}, 2_000

      # the Smart-ID app being in front of the browser is exactly this case: the
      # callback still needs the row, which expires on its own
      assert %{status: :pending, flow: :web2app} = attempt!()
    end

    test "nor does it remove the row of a link attempt that has the app link" do
      Application.put_env(
        :phoenix_kit_auth_smartid,
        :test_flow,
        StubClient.flow_config(idle_ms: 50, poll_ms: 20)
      )

      user = user_fixture()

      assert {:ok, uuid} =
               Flow.start_link(%{
                 user: user,
                 binding_hash: Attempts.binding_hash("the session"),
                 host: "www.example.com",
                 ip: "198.51.100.20"
               })

      [{pid, _}] = Registry.lookup(PhoenixKitAuthSmartID.PollerRegistry, uuid)
      ref = Process.monitor(pid)

      assert_receive {:DOWN, ^ref, _, _, :normal}, 2_000
      assert %{status: :pending, intent: :link, flow: :web2app} = attempt!()
    end

    test "a poller nobody listens to gives up and removes a row that no callback waits for" do
      Application.put_env(
        :phoenix_kit_auth_smartid,
        :test_flow,
        StubClient.flow_config(idle_ms: 50, poll_ms: 20)
      )

      {:ok, %{uuid: uuid, flow: :qr}} =
        Attempts.create(session_fixture(), %{binding: "code only", environment: :demo})

      {:ok, pid} = Poller.ensure_started(uuid)
      ref = Process.monitor(pid)

      assert_receive {:DOWN, ^ref, _, _, {:shutdown, :refused}}, 2_000
      assert Repo.aggregate(Attempt, :count) == 0
    end

    test "a session approved while no page is there is delivered to the page that comes back",
         %{conn: conn} do
      %{view: view, browser: browser} = open(conn)
      click(view)
      qr_svg(view)
      GenServer.stop(view.pid)

      StubClient.approve()
      uuid = attempt!().uuid
      [{pid, _}] = Registry.lookup(PhoenixKitAuthSmartID.PollerRegistry, uuid)
      # the poller has the verified identity and waits; no token has been minted
      eventually(fn -> :sys.get_state(pid).verified != nil end)
      assert attempt!().status == :pending

      {:ok, again, _} = live(browser, smart_path(@page))
      {path, _flash} = assert_redirect(again, 3_000)
      assert path =~ smart_path("/users/smart-id/finish?token=")
    end

    test "a poller that crashes turns the page to the one message instead of a stale QR",
         %{conn: conn} do
      %{view: view} = open(conn)
      click(view)
      qr_svg(view)
      [{pid, _}] = Registry.lookup(PhoenixKitAuthSmartID.PollerRegistry, attempt!().uuid)

      Process.exit(pid, :kill)

      eventually(fn -> has_element?(view, "#smart-id-error") end)
      refute has_element?(view, "#smart-id-waiting")
      assert has_element?(view, "#smart-id-retry")

      # the row is still there: the retry resumes it with a new poller, nothing is paid again
      render_click(element(view, "#smart-id-retry"))
      assert qr_svg(view) =~ "<svg"
      assert StubClient.start_count() == 1
    end

    test "subscribing to a poller that is not there is an answer, not a crash" do
      assert {:error, :no_attempt} = Poller.subscribe(Ecto.UUID.generate())
    end

    test "after a restart of the node the page restarts the poller from the row", %{conn: conn} do
      %{view: view, browser: browser} = open(conn)
      click(view)
      qr_svg(view)
      GenServer.stop(view.pid)
      stop_pollers()
      assert [] = Registry.lookup(PhoenixKitAuthSmartID.PollerRegistry, attempt!().uuid)

      {:ok, again, _} = live(browser, smart_path(@page))
      assert qr_svg(again) =~ "<svg"
      assert StubClient.start_count() == 1
    end
  end

  defp put_limits(opts) do
    previous = Application.get_env(:phoenix_kit_auth_smartid, PhoenixKitAuthSmartID.Limits)
    Application.put_env(:phoenix_kit_auth_smartid, PhoenixKitAuthSmartID.Limits, opts)

    on_exit(fn ->
      if previous,
        do:
          Application.put_env(:phoenix_kit_auth_smartid, PhoenixKitAuthSmartID.Limits, previous),
        else: Application.delete_env(:phoenix_kit_auth_smartid, PhoenixKitAuthSmartID.Limits)
    end)
  end

  describe "what the page offers around the QR code" do
    test "the language switcher keeps where to return to", %{conn: conn} do
      with_german()
      %{view: view} = open(conn, "?return_to=%2Fcheckout")

      assert [german] = german_links(view)
      assert german =~ "/de" <> @page <> "?return_to=%2Fcheckout"
    end

    test "what appears while waiting is announced, the changing image is not", %{conn: conn} do
      %{view: view} = open(conn)
      # the region is there before there is anything to announce
      assert has_element?(view, "#smart-id-live[aria-live=polite]")

      click(view)
      qr_svg(view)

      assert has_element?(view, "#smart-id-live > #smart-id-waiting")
      assert has_element?(view, "#smart-id-qr[aria-live=off] svg[role=img][aria-label]")
    end
  end
end
