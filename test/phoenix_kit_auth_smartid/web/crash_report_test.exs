defmodule PhoenixKitAuthSmartID.Web.CrashReportTest do
  # Whatever takes a page down right after a Mobile-ID submit, the crash report OTP
  # writes prints the last message the page received. It must not be the event that
  # carried the phone number and the personal code, nor show the app link, whose address has
  # the token of the SK session in it.
  use PhoenixKitAuthSmartID.WebCase

  import ExUnit.CaptureLog

  alias PhoenixKit.Users.Auth
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Test.StubMobileIdClient
  alias PhoenixKitAuthSmartID.Web.Poller

  setup do
    {:ok, _} = start_supervised(PhoenixKit.ModuleRegistry)
    :ok = Settings.set_method_enabled(:mobile_id, true)
    Process.flag(:trap_exit, true)
    {:ok, phone: phone_fixture(), code: personal_code_fixture()}
  end

  # What the page shows for a refused submit cannot be worked out: the page goes down
  # with the answer, as it would with a layout whose settings cannot be read.
  defp break_failed_view(view) do
    StubMobileIdClient.fail_next_start(:unauthorized)

    :sys.replace_state(view.pid, fn state ->
      put_in(state.socket.assigns.cap_reached?, :not_a_boolean)
    end)
  end

  defp crash_of_submit(view, form, phone, code) do
    break_failed_view(view)
    ref = Process.monitor(view.pid)

    capture_log([level: :debug], fn ->
      try do
        view |> form(form, %{phone: phone, code: code}) |> render_submit()
      catch
        :exit, _ -> :ok
      end

      assert_receive {:DOWN, ^ref, :process, _pid, _reason}, 5_000
      # the report is written by the process that is going down, before it is gone;
      # a synchronous call to the logger lets the handlers finish
      Logger.flush()
    end)
  end

  defp assert_silent(log, phone, code) do
    assert log =~ "Last message", "there is no crash report to judge"

    for typed <- [phone, String.trim_leading(phone, "+"), URI.encode_www_form(phone), code] do
      refute log =~ typed
    end
  end

  test "the sign-in page", %{conn: conn, phone: phone, code: code} do
    started = get(conn, smart_path("/users/mobile-id/start"))

    {:ok, view, _html} =
      started |> recycle() |> with_peer() |> live(smart_path("/users/mobile-id/new"))

    view |> crash_of_submit("#mobile-id-form", phone, code) |> assert_silent(phone, code)
  end

  defp smart_id_page(:sign_in) do
    {browser, _binding, _to} = start_browser(build_conn())
    {:ok, view, _html} = live(browser, smart_path("/users/smart-id/qr"))
    view |> element("#smart-id-show-qr") |> render_click()
    view
  end

  defp smart_id_page(:profile) do
    browser = build_conn() |> log_in(confirmed_user_fixture()) |> with_peer()
    {:ok, view, _html} = live(browser, Routes.path("/profile/settings/smart-id"))
    view |> element("#smart-id-connect") |> render_click()
    view
  end

  defp poller_of(attempt) do
    [{pid, _}] = Registry.lookup(PhoenixKitAuthSmartID.PollerRegistry, attempt.uuid)
    pid
  end

  # No assign can be changed any more.
  defp break_assigns(view) do
    :sys.replace_state(view.pid, fn state ->
      put_in(state.socket.assigns.__changed__, :broken)
    end)
  end

  for page <- [:sign_in, :profile] do
    test "the app link, as the last message and in the assigns: #{page}" do
      view = smart_id_page(unquote(page))
      eventually(fn -> has_element?(view, "#smart-id-open-app") end)
      attempt = Repo.one!(Attempt)
      assert render(view) =~ attempt.session_token

      # OTP prints the state of the page too, where the level of the log is lower
      state = inspect(:sys.get_state(view.pid), limit: :infinity, printable_limit: :infinity)
      assert state =~ "web2app_link:"
      refute state =~ attempt.session_token

      # the message as the poller sends it, to a page that goes down with it
      {:ok, _pid} = Poller.subscribe(attempt.uuid, "et")
      assert_receive {:smart_id, :web2app, _uuid, _link} = message, 2_000
      :sys.suspend(poller_of(attempt))
      break_assigns(view)
      ref = Process.monitor(view.pid)

      log =
        capture_log([level: :debug], fn ->
          send(view.pid, message)
          assert_receive {:DOWN, ^ref, :process, _pid, _reason}, 5_000
          Logger.flush()
        end)

      assert log =~ "Last message"
      assert log =~ ":web2app"
      refute log =~ attempt.session_token
    end
  end

  # A fault of the render that follows the answer, as a layout or a part of the page that
  # cannot be drawn: it comes only when something on the page has changed.
  defp fail_next_render(view) do
    :sys.replace_state(view.pid, fn state -> update_in(state.socket, &broken_render/1) end)
  end

  defp broken_render(socket) do
    Phoenix.LiveView.attach_hook(socket, :fault, :after_render, fn _socket ->
      raise "the page cannot be drawn"
    end)
  end

  defp settings_page do
    {:ok, owner} = Auth.admin_confirm_user(owner_fixture())
    browser = build_conn() |> log_in(owner) |> with_peer()
    {:ok, view, _html} = live(browser, Routes.path("/admin/settings/smart-id"))
    view
  end

  for {form, params, typed} <- [
        {"#smart-id-rp-uuid-form", [rp_uuid: %{value: "6f0c1c52-8a31-4d0b-9f0e-5d3b0a2e7c11"}],
         "6f0c1c52-8a31-4d0b-9f0e-5d3b0a2e7c11"},
        {"#smart-id-mobile-id-rp-uuid-form",
         [rp_uuid: %{value: "0b2f6a1e-9c4d-4f7a-8a3b-1d2e3f4a5b6c"}],
         "0b2f6a1e-9c4d-4f7a-8a3b-1d2e3f4a5b6c"},
        {"#smart-id-prod-rp-name-form", [rp_name: %{value: "Zzprodname"}], "Zzprodname"},
        {"#smart-id-mobile-id-rp-name-form", [rp_name: %{value: "Zzmobilename"}], "Zzmobilename"},
        {"#smart-id-search-form", [search: %{query: "zzsearched@example.com"}], "zzsearched"}
      ] do
    test "the settings page: #{form}" do
      view = settings_page()
      fail_next_render(view)
      ref = Process.monitor(view.pid)

      log =
        capture_log([level: :debug], fn ->
          try do
            view |> form(unquote(form), unquote(Macro.escape(params))) |> render_submit()
          catch
            :exit, _ -> :ok
          end

          assert_receive {:DOWN, ^ref, :process, _pid, _reason}, 5_000
          Logger.flush()
        end)

      assert log =~ "Last message", "there is no crash report to judge"
      assert log =~ "the page cannot be drawn"
      refute log =~ unquote(typed)
    end
  end

  test "the profile tab", %{conn: conn, phone: phone, code: code} do
    user = confirmed_user_fixture()

    {:ok, view, _html} =
      conn |> log_in(user) |> with_peer() |> live(Routes.path("/profile/settings/smart-id"))

    view |> crash_of_submit("#mobile-id-connect-form", phone, code) |> assert_silent(phone, code)
  end
end
