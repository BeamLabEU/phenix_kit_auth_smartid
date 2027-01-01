defmodule PhoenixKitAuthSmartID.Web.RevocationFlowTest do
  # The web flow runs the verifier with its revocation check ENABLED, driven by
  # the mode setting (the other web tests leave the check out, see
  # `StubClient.flow_config/1`). The certificates of the stub carry no OCSP
  # address, so a check that runs finds "no responder": refused when enforced,
  # let through (with a warning) only in demo best effort or with the check off.
  use PhoenixKitAuthSmartID.WebCase

  import ExUnit.CaptureLog

  alias PhoenixKitAuthSmartID.Settings

  @page "/users/smart-id/qr"
  @message "Your Smart-ID account cannot be used. Look in the Smart-ID app or ask SK ID Solutions."

  defp checking do
    Application.put_env(
      :phoenix_kit_auth_smartid,
      :test_flow,
      StubClient.flow_config(revocation: nil, poll_ms: 5)
    )
  end

  defp sign_in(conn) do
    {browser, _binding, _to} = start_browser(conn, "")
    {:ok, view, _html} = live(browser, smart_path(@page))
    view |> element("#smart-id-show-qr") |> render_click()
    eventually(fn -> render(view) =~ "<svg" end)
    StubClient.approve()
    view
  end

  test "the default is to enforce: a certificate with no responder is refused",
       %{conn: conn} do
    checking()
    assert Settings.ocsp_mode() == :enforce

    log =
      capture_log(fn ->
        view = sign_in(conn)
        eventually(fn -> has_element?(view, "#smart-id-error") end)
        assert render(view) =~ @message
        refute_redirected(view)
      end)

    assert log =~ "attempt refused (ocsp_no_responder)"
    assert Repo.aggregate(Attempt, :count) == 0
  end

  test "an unreadable or unknown value of the setting is enforce too", %{conn: conn} do
    checking()
    {:ok, _} = PhoenixKit.Settings.update_setting("auth_smartid_ocsp_mode", "whenever")
    assert Settings.ocsp_mode() == :enforce

    capture_log(fn ->
      view = sign_in(conn)
      eventually(fn -> has_element?(view, "#smart-id-error") end)
    end)
  end

  test "in demo, best effort lets a certificate with no responder through", %{conn: conn} do
    checking()
    :ok = Settings.set_ocsp_mode(:best_effort)

    log =
      capture_log(fn ->
        view = sign_in(conn)
        {path, _flash} = assert_redirect(view, 3_000)
        assert path =~ "/users/smart-id/finish"
      end)

    assert log =~ "revocation not checked (ocsp_no_responder)"
  end

  test "in demo, with the check off nobody is asked", %{conn: conn} do
    checking()
    :ok = Settings.set_ocsp_mode(:off)
    view = sign_in(conn)
    {path, _flash} = assert_redirect(view, 3_000)
    assert path =~ "/users/smart-id/finish"
  end
end
