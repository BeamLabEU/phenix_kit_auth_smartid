defmodule PhoenixKitAuthSmartID.Web.ProfileLiveDemoTest do
  # Linking from the profile against SK's PUBLIC demo environment: the page
  # creates a real demo session through the pinned client, SK's mock service
  # approves, the real verifier checks the real response and the page links the
  # identity to the signed-in user. Public demo values only. Excluded by
  # default; run with `mix test --include demo`.
  use PhoenixKitAuthSmartID.WebCase

  alias PhoenixKitAuthSmartID.Schemas.LinkedIdentity
  alias PhoenixKitAuthSmartID.Web.Poller

  @moduletag :demo
  @moduletag timeout: 180_000

  @mock "https://sid.demo.sk.ee/mock/device-link"

  setup do
    # no stub: the real client, the real trust anchors, the real clock
    Application.delete_env(:phoenix_kit_auth_smartid, :test_flow)
    :ok
  end

  test "click, real demo session, the mock approves, the page links the identity", %{conn: conn} do
    user = confirmed_user_fixture()
    browser = conn |> log_in(user) |> with_peer()
    tokens = Repo.aggregate(PhoenixKit.Users.Auth.UserToken, :count)

    {:ok, view, _html} = live(browser, Routes.path("/profile/settings/smart-id"))

    view |> element("#smart-id-connect") |> render_click()
    eventually(fn -> render(view) =~ "<svg" end, 10_000)

    attempt = Repo.one!(Attempt)
    assert attempt.intent == :link
    assert attempt.user_uuid == user.uuid
    assert attempt.environment == :demo

    elapsed = max(DateTime.diff(DateTime.utc_now(), attempt.inserted_at, :second), 0)
    {:ok, link} = Poller.device_link(attempt, elapsed)

    mock =
      PhoenixKitAuthSmartID.DemoHttp.post!(@mock,
        json: %{"documentNumber" => "PNOEE-40404040009-MOCK-Q", "deviceLink" => link},
        receive_timeout: 70_000
      )

    assert mock.status == 200

    eventually(fn -> has_element?(view, "#smart-id-message") end, 60_000)
    assert has_element?(view, "#smart-id-message", "connected")

    assert [%LinkedIdentity{given_name: "OK", surname: "TEST", country: "EE", environment: :demo}] =
             Repo.all(from(l in LinkedIdentity, where: l.user_uuid == ^user.uuid))

    # nothing of the demo identity is left behind, and no session was made
    assert Repo.aggregate(Attempt, :count) == 0
    assert Repo.aggregate(PhoenixKit.Users.Auth.UserToken, :count) == tokens
    refute render(view) =~ "40404040009"
  end
end
