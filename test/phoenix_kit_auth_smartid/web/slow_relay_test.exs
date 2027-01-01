defmodule PhoenixKitAuthSmartID.Web.SlowRelayTest do
  # A mail server that does not answer holds nobody: what the person did is done and
  # shown while the mail about it is still on its way.
  use PhoenixKitAuthSmartID.WebCase

  import PhoenixKitAuthSmartID.AdminFixtures
  import PhoenixKitAuthSmartID.Test.Mailer, only: [use_mailer: 1, release: 2]

  setup do
    {:ok, _} = start_supervised(PhoenixKit.ModuleRegistry)
    user = confirmed_user_fixture()
    use_mailer(:block)
    {:ok, user: user}
  end

  # The mail is held at this moment, by a process that has nothing else to do.
  defp assert_still_held(subject) do
    assert_receive {:delivering, task, mail}
    ref = Process.monitor(task)
    refute_received {:DOWN, ^ref, :process, _pid, _reason}
    release(task, :ok)
    assert_receive {:DOWN, ^ref, :process, _pid, :normal}
    assert mail.subject == subject
  end

  defp link(user) do
    identity = identity_fixture()
    {:ok, link} = Identities.link(user, identity, :demo)
    {identity, link}
  end

  test "connecting and removing in the profile", %{conn: conn, user: user} do
    browser = conn |> log_in(user) |> with_peer()
    {:ok, view, _html} = live(browser, Routes.path("/profile/settings/smart-id"))
    view |> element("#smart-id-connect") |> render_click()
    eventually(fn -> render(view) =~ "<svg" end)
    StubClient.approve()
    eventually(fn -> has_element?(view, "#smart-id-message", "connected") end, 1_500)
    assert_still_held("Smart-ID was connected to your account")

    assert [link] = Identities.list_for_user(user)
    view |> element("#smart-id-unlink-#{link.uuid}") |> render_click()
    view |> element("#smart-id-unlink-modal-confirm") |> render_click()
    assert has_element?(view, "#smart-id-message", "removed")
    assert_still_held("Smart-ID was removed from your account")
  end

  test "removing as an administrator", %{conn: conn, user: user} do
    {_identity, link} = link(user)
    browser = conn |> log_in(admin_with_permission()) |> with_peer()
    {:ok, view, _html} = live(browser, Routes.path("/admin/settings/smart-id"))
    submit_typed(view, form(view, "#smart-id-search-form", search: %{query: user.email}))
    view |> element("#smart-id-admin-unlink-#{link.uuid}") |> render_click()
    render_click(view, "confirm_unlink", %{})
    assert has_element?(view, "#smart-id-admin-message", "The person is told if")
    assert_still_held("An administrator removed Smart-ID from your account")
  end

  test "the first sign-in by the other method", %{conn: conn, user: user} do
    :ok = PhoenixKitAuthSmartID.Settings.set_method_enabled(:mobile_id, true)
    {identity, _link} = link(user)
    {browser, binding, _to} = start_browser(conn)
    token = verified_token(binding, %{identity | method: :mobile_id}, method: :mobile_id)
    signed_in = get(browser, smart_path("/users/mobile-id/finish") <> "?token=" <> token)
    assert get_session(signed_in, :user_token)
    assert_still_held("Mobile-ID was used to sign in to your account")
  end
end
