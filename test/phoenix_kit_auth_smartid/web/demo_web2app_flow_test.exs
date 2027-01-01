defmodule PhoenixKitAuthSmartID.Web.DemoWeb2AppFlowTest do
  # The whole Web2App sign-in against SK's PUBLIC demo environment: the page
  # creates a real session with a callback URL, the "phone" is SK's mock service
  # (a MOCK-Q account that approves at once, handed the Web2App link of the page;
  # the test endpoint is not public, so the mock does not call it: the callback
  # URL it would have called is read back and requested on the test endpoint, the
  # way the app's browser would), the controller asks SK itself and verifies the
  # real response, and a pre-linked plain user is signed in. Public demo values
  # only. Excluded by default; run with `mix test --include demo`.
  use PhoenixKitAuthSmartID.WebCase

  import ExUnit.CaptureLog

  alias PhoenixKit.Users.Auth
  alias PhoenixKitAuthSmartID.Web.Poller

  @moduletag :demo
  @moduletag timeout: 180_000

  @mock "https://sid.demo.sk.ee/mock"
  @page "/users/smart-id/qr"

  setup do
    # no stub: the real client, the real trust anchors, the real clock
    Application.delete_env(:phoenix_kit_auth_smartid, :test_flow)

    # the refusals say their category at the info level
    previous = Logger.level()
    Logger.configure(level: :info)
    on_exit(fn -> Logger.configure(level: previous) end)

    identity =
      identity_fixture(
        canonical: "PNOEE-40404040009",
        country: "EE",
        given_name: "OK",
        surname: "TEST"
      )

    user = user_fixture()
    {:ok, _} = Identities.link(user, identity, :demo)
    %{user: user}
  end

  # The page up to "the phone has the Web2App link": the view, the browser and
  # the callback URL SK would send the browser to.
  defp web2app_round(conn, locale \\ nil) do
    {browser, _binding, _to} = start_browser(conn)
    {:ok, view, _html} = live(browser, smart_path(@page))
    view |> element("#smart-id-show-qr") |> render_click()
    eventually(fn -> has_element?(view, "#smart-id-open-app") end, 10_000)

    attempt = Repo.one!(Attempt)
    {:ok, link} = Poller.web2app_link(attempt, locale)

    mock =
      PhoenixKitAuthSmartID.DemoHttp.post!(@mock <> "/device-link",
        json: %{
          "documentNumber" => "PNOEE-40404040009-MOCK-Q",
          "deviceLink" => link,
          "browserCookie" => "smart_id_test=1",
          "disableCallbackGetRequest" => true
        },
        receive_timeout: 70_000
      )

    assert mock.status == 200

    callback =
      PhoenixKitAuthSmartID.DemoHttp.get!(
        @mock <> "/device-link/callback-url/" <> attempt.session_token,
        params: [timeoutMs: 20_000],
        receive_timeout: 70_000
      )

    assert callback.status == 200
    %{uri: URI.parse(callback.body["callbackUrl"]), browser: browser, view: view}
  end

  defp request(browser, %URI{path: path, query: query}), do: get(browser, path <> "?" <> query)

  defp tamper(%URI{query: query} = uri, key) do
    params = URI.decode_query(query)
    flipped = String.reverse(params[key])
    # a reversed value that happens to be equal would not tamper with anything
    assert flipped != params[key]
    %{uri | query: URI.encode_query(Map.put(params, key, flipped))}
  end

  test "the click, a real demo session, the mock answers through the Web2App link, the callback signs in",
       %{conn: conn, user: user} do
    %{uri: uri, browser: browser, view: view} = web2app_round(conn)

    # SK built the callback URL from the initialCallbackUrl the module sent
    assert uri.host == "www.example.com"
    assert uri.path == Routes.path("/users/smart-id/callback", locale: :none)

    assert Enum.sort(Map.keys(URI.decode_query(uri.query))) ==
             ["sessionSecretDigest", "userChallengeVerifier", "value"]

    # the page, still open, was told that the completion is the callback's
    eventually(fn -> has_element?(view, "#smart-id-returned") end, 30_000)
    assert %{status: :pending, finish_token_hash: nil} = Repo.one!(Attempt)

    conn = request(browser, uri)
    token = get_session(conn, :user_token)
    assert token, "the callback did not sign anybody in"
    assert Auth.get_user_by_session_token(token).uuid == user.uuid

    # nothing of the demo identity is left behind, and the value works no more
    assert Repo.aggregate(Attempt, :count) == 0
    replay = request(browser, uri)
    assert html_response(replay, 400) =~ "smart-id-other-browser"
    refute get_session(replay, :user_token)
  end

  # SK's mock refuses a link whose lang it does not know (a probe with `zzz` left
  # the session without a callback), and SK's fallback page answers each of these
  # codes in its language and any other code in English (probed on smart-id.com),
  # so the mapping of `DeviceLink.lang/1` is checked against the server, not
  # against our own table.
  test "a link in each language of the module is accepted by SK's mock and its answer signs in",
       %{conn: conn, user: user} do
    for locale <- ["et", "lv", "lt", "ru", "de", "fr"] do
      %{uri: uri, browser: browser} = web2app_round(conn, locale)

      conn = request(browser, uri)
      token = get_session(conn, :user_token)
      assert token, "the callback of a #{locale} link did not sign anybody in"
      assert Auth.get_user_by_session_token(token).uuid == user.uuid
    end
  end

  test "a tampered userChallengeVerifier is refused and signs nobody in",
       %{conn: conn} do
    %{uri: uri, browser: browser} = web2app_round(conn)

    log =
      capture_log(fn ->
        send(self(), {:conn, request(browser, tamper(uri, "userChallengeVerifier"))})
      end)

    assert_received {:conn, conn}
    assert log =~ "callback refused (user_challenge_mismatch)"
    assert html_response(conn, 400) =~ "Smart-ID did not work. Try again."
    refute get_session(conn, :user_token)
    assert Repo.aggregate(Attempt, :count) == 0
  end

  test "a tampered sessionSecretDigest is refused and signs nobody in",
       %{conn: conn} do
    %{uri: uri, browser: browser} = web2app_round(conn)

    log =
      capture_log(fn ->
        send(self(), {:conn, request(browser, tamper(uri, "sessionSecretDigest"))})
      end)

    assert_received {:conn, conn}
    assert log =~ "callback refused (session_secret_digest_mismatch)"
    assert html_response(conn, 400) =~ "Smart-ID did not work. Try again."
    refute get_session(conn, :user_token)
  end

  test "the callback opened in another browser is refused and spends the value: the right browser gets nothing afterwards",
       %{conn: conn} do
    %{uri: uri, browser: browser} = web2app_round(conn)

    stranger = request(build_conn() |> with_session(), uri)
    assert html_response(stranger, 400) =~ "smart-id-other-browser"
    refute get_session(stranger, :user_token)
    assert Repo.aggregate(Attempt, :count) == 0

    late = request(browser, uri)
    assert html_response(late, 400) =~ "smart-id-other-browser"
    refute get_session(late, :user_token)
  end
end
