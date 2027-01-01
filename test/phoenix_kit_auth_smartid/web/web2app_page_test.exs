defmodule PhoenixKitAuthSmartID.Web.Web2AppPageTest do
  # ONE SK session for the QR and the "Open Smart-ID app" link, and the page and
  # the callback sharing one attempt: who completes it, and what the other shows.
  use PhoenixKitAuthSmartID.WebCase

  import ExUnit.CaptureLog

  alias PhoenixKit.Users.Auth
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Web.Flow
  alias PhoenixKitAuthSmartID.Web.Poller

  @page "/users/smart-id/qr"
  @verifier "XtPfaGa8JnGtYrJjboooUf0KfY9sMEHrWFpSQrsUv9c"

  defp open(conn) do
    {browser, binding, _to} = start_browser(conn)
    {:ok, view, _html} = live(browser, smart_path(@page))
    %{view: view, browser: browser, binding: binding}
  end

  defp click(view) do
    view |> element("#smart-id-show-qr") |> render_click()
    settled(view)
  end

  defp shown(view) do
    eventually(fn ->
      has_element?(view, "#smart-id-qr svg") and has_element?(view, "#smart-id-open-app")
    end)
  end

  defp attempt!, do: Repo.one!(Attempt)

  defp challenge(verifier),
    do: :crypto.hash(:sha256, verifier) |> Base.url_encode64(padding: false)

  defp callback_request(browser, attempt, overrides \\ %{}) do
    {:ok, secret} = Base.decode64(attempt.session_secret)

    params =
      Map.merge(
        %{
          "value" => callback_value(attempt),
          "sessionSecretDigest" =>
            :crypto.hash(:sha256, secret) |> Base.url_encode64(padding: false),
          "userChallengeVerifier" => @verifier
        },
        overrides
      )

    get(browser, smart_path("/users/smart-id/callback") <> "?" <> URI.encode_query(params))
  end

  defp identity,
    do: identity_fixture(canonical: "PNOEE-40404040009", given_name: "OK", surname: "TEST")

  defp linked_user do
    user = user_fixture()
    {:ok, _} = Identities.link(user, identity(), :demo)
    user
  end

  defp signed_in_as(conn) do
    token = get_session(conn, :user_token)
    token && Auth.get_user_by_session_token(token)
  end

  defp login_start(ip) do
    Flow.start(%{
      binding_hash: Attempts.new_binding() |> Attempts.binding_hash(),
      host: "www.example.com",
      ip: ip,
      return_to: nil
    })
  end

  defp authcode(link), do: link |> String.split("&authCode=") |> List.last()

  defp href(view) do
    view
    |> element("#smart-id-open-app")
    |> render()
    |> LazyHTML.from_fragment()
    |> LazyHTML.attribute("href")
    |> List.first()
  end

  describe "the click creates ONE session that serves both ways in" do
    test "with the callback URL of the trusted host and the hash of its value only", %{conn: conn} do
      %{view: view, binding: binding} = open(conn)
      click(view)
      shown(view)

      assert StubClient.start_count() == 1
      [%{initial_callback_url: url}] = StubClient.start_params()

      path = Routes.path("/users/smart-id/callback", locale: :none)
      assert String.starts_with?(url, "https://www.example.com" <> path <> "?value=")
      assert callback_value(url) =~ ~r/\A[A-Za-z0-9_-]{43}\z/
      assert URI.parse(url).fragment == nil

      attempt = attempt!()
      assert attempt.flow == :web2app
      assert attempt.binding_hash == Attempts.binding_hash(binding)
      assert attempt.initial_callback_url == url

      {:ok, bytes} = Base.url_decode64(callback_value(url), padding: false)
      assert attempt.callback_value_hash == :crypto.hash(:sha256, bytes)
    end

    test "every attempt has a value of its own", %{conn: conn} do
      for _ <- 1..3 do
        %{view: view} = open(conn)
        click(view)
        shown(view)
      end

      values =
        for %{initial_callback_url: url} <- StubClient.start_params(), do: callback_value(url)

      assert length(Enum.uniq(values)) == 3
    end

    test "the host comes from the trusted source, normalised, and a host the site is not served on is refused" do
      assert Flow.callback_url("Shop.Example.Test:8443", "v") ==
               "https://shop.example.test" <>
                 Routes.path("/users/smart-id/callback", locale: :none) <> "?value=v"

      :ok = Settings.set_allowed_hosts(["shop.example.test"])

      input = %{
        binding_hash: Attempts.new_binding() |> Attempts.binding_hash(),
        ip: "198.51.100.30",
        return_to: nil
      }

      assert {:error, :closed} = Flow.start(Map.put(input, :host, "evil.example.org"))
      assert {:ok, _uuid} = Flow.start(Map.put(input, :host, "Shop.Example.Test"))

      assert [%{initial_callback_url: "https://shop.example.test" <> _}] =
               StubClient.start_params()

      assert StubClient.start_count() == 1
    end

    test "a host that is served but not the site's own cannot name itself in the callback URL" do
      input = %{
        binding_hash: Attempts.new_binding() |> Attempts.binding_hash(),
        host: "evil.example.org",
        ip: "198.51.100.31",
        return_to: nil
      }

      assert {:error, :untrusted_host} = Flow.start(input)
      assert StubClient.start_count() == 0
    end
  end

  describe "the page" do
    test "shows the QR and the Open Smart-ID app link of the same session, on every device", %{
      conn: conn
    } do
      %{view: view} = open(conn)
      refute has_element?(view, "#smart-id-open-app")

      click(view)
      shown(view)

      attempt = attempt!()
      link = href(view)

      # LiveView 1.1 disconnects a page whose plain link is followed, 1.2 one with an empty
      # phx-click: a list of no commands is neither
      assert has_element?(view, ~s(#smart-id-open-app[phx-click="[]"]))

      assert {:ok, ^link} = Poller.web2app_link(attempt)
      assert link =~ "deviceLinkType=Web2App"
      refute link =~ "elapsedSeconds"
      assert link =~ "&authCode="
      assert StubClient.start_count() == 1
    end

    test "the link's authCode covers the callback URL, which is not in the link", %{conn: conn} do
      %{view: view} = open(conn)
      click(view)
      shown(view)

      attempt = attempt!()
      link = href(view)

      [unprotected, auth_code] = String.split(link, "&authCode=")

      # SK's "authCode calculation" page, written out here
      payload =
        Enum.join(
          [
            "smart-id-demo",
            "ACSP_V2",
            attempt.rp_challenge,
            Base.encode64(attempt.rp_name),
            "",
            attempt.interactions,
            attempt.initial_callback_url,
            unprotected
          ],
          "|"
        )

      {:ok, key} = Base.decode64(attempt.session_secret)

      assert auth_code ==
               :crypto.mac(:hmac, :sha256, key, payload) |> Base.url_encode64(padding: false)

      for secret <- [
            attempt.session_secret,
            attempt.rp_challenge,
            attempt.initial_callback_url,
            callback_value(attempt),
            "example.com"
          ] do
        refute link =~ secret
      end
    end

    test "a reload shows the same link without paying again", %{conn: conn} do
      %{view: view, browser: browser} = open(conn)
      click(view)
      shown(view)
      first = href(view)
      GenServer.stop(view.pid)

      {:ok, again, _} = live(browser, smart_path(@page))
      shown(again)

      assert href(again) == first
      assert StubClient.start_count() == 1
    end

    test "a link attempt of the profile has both ways in too, of one session" do
      user = user_fixture()

      assert {:ok, uuid} =
               Flow.start_link(%{
                 user: user,
                 binding_hash: Attempts.binding_hash("the session"),
                 host: "www.example.com",
                 ip: "198.51.100.32"
               })

      assert [%{display_text: "Connect Smart-ID to www.example.com", initial_callback_url: url}] =
               StubClient.start_params()

      attempt = attempt!()
      assert {attempt.flow, attempt.intent} == {:web2app, :link}
      assert attempt.initial_callback_url == url

      {:ok, _pid} = Poller.subscribe(uuid)
      assert_receive {:smart_id, :qr, _uuid, _svg}, 2_000
      assert_receive {:smart_id, :web2app, ^uuid, %{url: link}}, 2_000
      assert {:ok, ^link} = Poller.web2app_link(attempt)
    end
  end

  describe "the language of the link" do
    test "a page in another language receives a Web2App link that names it, a page with none says eng" do
      {:ok, uuid} = login_start("198.51.100.33")

      {:ok, _pid} = Poller.subscribe(uuid, "et")
      assert_receive {:smart_id, :web2app, _uuid, %{url: estonian}}, 2_000
      assert estonian =~ "&lang=est&"
      assert estonian =~ "deviceLinkType=Web2App"

      {:ok, _pid} = Poller.subscribe(uuid)
      assert_receive {:smart_id, :web2app, _uuid, %{url: default}}, 2_000
      assert default =~ "&lang=eng&"

      # the language is part of what the authCode covers: the link of another
      # language has another one
      refute authcode(estonian) == authcode(default)
    end

    test "the page hands the language it is rendered in to the link", %{conn: conn} do
      # The page's language is core's: the locale it puts on the page's process
      # from the site's default language.
      previous = Application.get_env(:phoenix_kit, :default_locale)
      Application.put_env(:phoenix_kit, :default_locale, "ru")

      on_exit(fn ->
        if previous,
          do: Application.put_env(:phoenix_kit, :default_locale, previous),
          else: Application.delete_env(:phoenix_kit, :default_locale)
      end)

      %{view: view} = open(conn)
      click(view)
      shown(view)

      assert href(view) =~ "&lang=rus&"
    end

    test "the QR link of the same attempt is not touched by the language" do
      {:ok, uuid} = login_start("198.51.100.34")
      {:ok, _pid} = Poller.subscribe(uuid, "ru")
      assert_receive {:smart_id, :qr, _uuid, _svg}, 2_000

      assert {:ok, qr} = Poller.device_link(attempt!(), 3)
      assert qr =~ "&lang=eng&"
    end
  end

  describe "the page and the callback complete an attempt between them, never twice" do
    test "a QR completion is the page's: one finish token, one sign-in, and the callback of that attempt is dead" do
      user = linked_user()
      %{view: view, browser: browser} = open(conn_for())
      click(view)
      shown(view)
      attempt = attempt!()

      StubClient.approve()
      {path, _flash} = assert_redirect(view, 3_000)
      assert path =~ smart_path("/users/smart-id/finish?token=")

      # the attempt now holds the token; a callback for it is another browser's page
      stranger = callback_request(browser, attempt)
      assert html_response(stranger, 400) =~ "smart-id-other-browser"
      refute signed_in_as(stranger)

      finished = get(browser, path)
      assert signed_in_as(finished).uuid == user.uuid
      assert Repo.aggregate(Attempt, :count) == 0
    end

    test "a Web2App completion is the callback's: the page is told, mints no token, and the callback signs in" do
      user = linked_user()
      %{view: view, browser: browser} = open(conn_for())
      click(view)
      shown(view)
      attempt = attempt!()
      [{poller, _}] = Registry.lookup(PhoenixKitAuthSmartID.PollerRegistry, attempt.uuid)
      ref = Process.monitor(poller)

      StubClient.approve(flow_type: "Web2App", user_challenge: challenge(@verifier))

      # the poller saw the completion, verified nothing and stopped
      assert_receive {:DOWN, ^ref, :process, ^poller, :normal}, 3_000
      eventually(fn -> has_element?(view, "#smart-id-returned") end)
      refute has_element?(view, "#smart-id-qr")
      refute has_element?(view, "#smart-id-open-app")
      assert has_element?(view, "#smart-id-returned-retry")
      refute_redirected(view)

      # no token: the attempt is untouched and still the callback's
      assert %{status: :pending, finish_token_hash: nil} = attempt!()

      signed_in = callback_request(browser, attempt)
      assert signed_in_as(signed_in).uuid == user.uuid
      assert Repo.aggregate(Attempt, :count) == 0

      # and a second try with the same URL signs nobody in
      replay = callback_request(browser, attempt)
      assert html_response(replay, 400) =~ "smart-id-other-browser"
      refute signed_in_as(replay)
    end

    test "a page that was told it must continue elsewhere can start again, which replaces the attempt" do
      %{view: view} = open(conn_for())
      click(view)
      shown(view)
      first = attempt!()

      StubClient.approve(flow_type: "Web2App", user_challenge: challenge(@verifier))
      eventually(fn -> has_element?(view, "#smart-id-returned") end)

      StubClient.approve_nobody()
      render_click(element(view, "#smart-id-returned-retry"))
      shown(view)

      second = attempt!()
      refute second.uuid == first.uuid
      refute second.callback_value_hash == first.callback_value_hash
      assert StubClient.start_count() == 2
      assert Repo.aggregate(Attempt, :count) == 1
    end

    test "goes on with what another tab has started meanwhile, instead of replacing it" do
      %{view: one, browser: browser} = open(conn_for())
      click(one)
      shown(one)
      {:ok, two, _html} = live(browser, smart_path(@page))
      shown(two)
      StubClient.approve(flow_type: "Web2App", user_challenge: challenge(@verifier))
      for view <- [one, two], do: eventually(fn -> has_element?(view, "#smart-id-returned") end)

      StubClient.approve_nobody()
      render_click(element(two, "#smart-id-returned-retry"))
      shown(two)
      live = attempt!()

      render_click(element(one, "#smart-id-returned-retry"))
      shown(one)
      assert attempt!().uuid == live.uuid
      assert href(one) == href(two)
      assert StubClient.start_count() == 2
    end

    test "a start that SK refused does not make the spent attempt worth anything again" do
      %{view: view} = open(conn_for())
      click(view)
      shown(view)
      spent = attempt!()
      StubClient.approve(flow_type: "Web2App", user_challenge: challenge(@verifier))
      eventually(fn -> has_element?(view, "#smart-id-returned") end)

      StubClient.fail_next_start(:transport)
      render_click(element(view, "#smart-id-returned-retry"))
      eventually(fn -> has_element?(view, "#smart-id-error") end)

      StubClient.start_again()
      StubClient.approve_nobody()
      render_click(element(view, "#smart-id-retry"))
      shown(view)
      assert attempt!().uuid != spent.uuid
    end

    test "a callback that comes first signs in; the page that finds the completion afterwards says to continue elsewhere and signs nobody in a second time" do
      linked_user()
      %{view: view, browser: browser} = open(conn_for())
      click(view)
      shown(view)
      attempt = attempt!()

      # the SK session was completed by the app, and the poller of the page has not
      # looked yet: hold its polls, let the callback run first
      StubClient.hold(:poll, self())
      assert_receive {:stub_waiting, :poll, poller_task}, 2_000
      StubClient.unhold(:poll)
      StubClient.approve(flow_type: "Web2App", user_challenge: challenge(@verifier))

      signed_in = callback_request(browser, attempt)
      assert signed_in_as(signed_in)

      # now the page's poll goes on: it finds the completion, the row is gone, and it
      # says "continue in the other tab", not "signed in" and not a stale QR
      send(poller_task, :release)

      eventually(fn ->
        has_element?(view, "#smart-id-returned") or has_element?(view, "#smart-id-error")
      end)

      refute has_element?(view, "#smart-id-qr")
      refute_redirected(view)
      assert Repo.aggregate(Attempt, :count) == 0
    end

    test "a web2app completion on an attempt that never offered it is refused by the verifier" do
      {:ok, config} = Settings.client_config(:demo)
      {:ok, session} = StubClient.start_anonymous_device_link_auth(config, display_text: "x")

      {:ok, %{uuid: uuid, flow: :qr}} =
        Attempts.create(session, %{binding: "code only", environment: :demo})

      {:ok, _pid} = Poller.subscribe(uuid)
      assert_receive {:smart_id, :qr, _uuid, _svg}, 2_000

      log =
        capture_log(fn ->
          StubClient.approve(flow_type: "Web2App", user_challenge: challenge(@verifier))
          assert_receive {:smart_id, :failed, _uuid, :failed}, 3_000
        end)

      assert log =~ "flow_type_not_offered"
      refute_received {:smart_id, :returned, _uuid}
      assert Repo.aggregate(Attempt, :count) == 0
    end
  end

  describe "a flow type this module never offered, on a sign-in attempt" do
    test "an App2App completion is refused by the poller: no token, no redirect, no row" do
      linked_user()
      {:ok, uuid} = login_start("198.51.100.35")

      {:ok, _pid} = Poller.subscribe(uuid)
      assert_receive {:smart_id, :qr, _uuid, _svg}, 2_000
      assert_receive {:smart_id, :web2app, _uuid, _link}, 2_000

      log =
        capture_log([level: :warning], fn ->
          StubClient.approve(flow_type: "App2App", user_challenge: challenge(@verifier))
          assert_receive {:smart_id, :failed, _uuid, :failed}, 3_000
        end)

      assert log =~ "flow_type_not_offered"
      refute_received {:smart_id, :returned, _uuid}
      refute_received {:smart_id, :done, _uuid, _token}
      assert Repo.aggregate(Attempt, :count) == 0
    end
  end

  defp conn_for, do: Phoenix.ConnTest.build_conn()
end
