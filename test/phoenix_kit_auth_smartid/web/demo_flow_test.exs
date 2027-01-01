defmodule PhoenixKitAuthSmartID.Web.DemoFlowTest do
  # The whole sign-in against SK's PUBLIC demo environment: the page creates a
  # real demo session through the pinned client, the "phone" is SK's mock
  # service (a MOCK-Q account that approves at once), the real verifier checks
  # the real response, and finish signs a pre-linked plain user in. Public demo
  # values only. Excluded by default; run with `mix test --include demo`.
  use PhoenixKitAuthSmartID.WebCase

  alias PhoenixKit.Users.Auth
  alias PhoenixKitAuthSmartID.Web.Poller

  @moduletag :demo
  @moduletag timeout: 180_000

  @mock "https://sid.demo.sk.ee/mock/device-link"

  setup do
    # no stub: the real client, the real trust anchors, the real clock
    Application.delete_env(:phoenix_kit_auth_smartid, :test_flow)
    :ok
  end

  test "click, real demo session, the mock approves, the page redirects, finish signs in", %{
    conn: conn
  } do
    identity =
      identity_fixture(
        canonical: "PNOEE-40404040009",
        country: "EE",
        given_name: "OK",
        surname: "TEST"
      )

    user = user_fixture()
    {:ok, _} = Identities.link(user, identity, :demo)

    {browser, _binding, _to} = start_browser(conn)
    {:ok, view, _html} = live(browser, smart_path("/users/smart-id/qr"))
    view |> element("#smart-id-show-qr") |> render_click()

    # the QR appears: the poller has the session and renders from the row
    eventually(fn -> render(view) =~ "<svg" end, 10_000)

    attempt = Repo.one!(Attempt)
    assert attempt.environment == :demo
    assert attempt.device_link_base =~ "https://"

    # the phone: scan the QR, that is, hand the device link to the mock
    elapsed = max(DateTime.diff(DateTime.utc_now(), attempt.inserted_at, :second), 0)
    {:ok, link} = Poller.device_link(attempt, elapsed)

    mock =
      PhoenixKitAuthSmartID.DemoHttp.post!(@mock,
        json: %{"documentNumber" => "PNOEE-40404040009-MOCK-Q", "deviceLink" => link},
        receive_timeout: 70_000
      )

    assert mock.status == 200

    {path, _flash} = assert_redirect(view, 60_000)
    assert String.starts_with?(path, smart_path("/users/smart-id/finish?token="))

    finished = get(browser, path)
    token = get_session(finished, :user_token)
    assert token, "finish did not sign anybody in"
    assert Auth.get_user_by_session_token(token).uuid == user.uuid

    # nothing of the demo identity is left behind
    assert Repo.aggregate(Attempt, :count) == 0
  end
end
