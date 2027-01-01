defmodule PhoenixKitAuthSmartID.Web.QrStartTest do
  # SK is asked for a session in a task, not in the click: the page says that it is
  # starting, ignores further clicks and lives on whatever the task ends in.
  use PhoenixKitAuthSmartID.WebCase

  import ExUnit.CaptureLog

  alias PhoenixKit.Modules.Languages
  alias PhoenixKitAuthSmartID.Limits
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Web.ProfileLive

  defmodule BrokenClient do
    def start_anonymous_device_link_auth(_config, params),
      do: raise("no session for #{params[:display_text]}")
  end

  setup do
    {:ok, _} = start_supervised(PhoenixKit.ModuleRegistry)
    {:ok, user: confirmed_user_fixture()}
  end

  # {the page, its button, what it shows for a failure}
  defp open(:sign_in, _user) do
    {browser, _binding, _to} = start_browser(build_conn())
    {:ok, view, _html} = live(browser, smart_path("/users/smart-id/qr"))
    {view, browser, "#smart-id-show-qr", "#smart-id-error", "show_qr"}
  end

  defp open(:profile, user) do
    browser = build_conn() |> log_in(user) |> with_peer()
    {:ok, view, _html} = live(browser, Routes.path("/profile/settings/smart-id"))
    {view, browser, "#smart-id-connect", "#smart-id-message.alert-error", "connect"}
  end

  defp again(:sign_in, browser), do: live(browser, smart_path("/users/smart-id/qr"))
  defp again(:profile, browser), do: live(browser, Routes.path("/profile/settings/smart-id"))

  defp held_click(view, button) do
    StubClient.hold(:start, self())
    view |> element(button) |> render_click()
    assert_receive {:stub_waiting, :start, task}, 2_000
    task
  end

  defp release(task) do
    StubClient.unhold(:start)
    send(task, :release)
  end

  for page <- [:sign_in, :profile] do
    describe "#{page}" do
      @describetag page: page

      test "the click answers at once, the page says that it is starting", %{
        page: page,
        user: user
      } do
        {view, _browser, button, failure, event} = open(page, user)
        task = held_click(view, button)

        assert has_element?(view, "#smart-id-starting[role=status] .sr-only", "QR")
        refute has_element?(view, button)
        refute has_element?(view, "#mobile-id-starting")

        # further clicks do nothing: neither a task nor a wait for the first
        render_hook(view, event, %{})
        refute_receive {:stub_waiting, :start, _}, 100

        release(task)
        eventually(fn -> has_element?(view, "#smart-id-qr svg") end)
        refute has_element?(view, "#smart-id-starting")
        refute has_element?(view, failure)
        assert StubClient.start_count() == 1
      end

      test "a start that raises is the normal failure, and only its kind is logged", %{
        page: page,
        user: user
      } do
        {view, _browser, button, failure, _event} = open(page, user)
        broken = Keyword.put(StubClient.flow_config(), :client, BrokenClient)
        Application.put_env(:phoenix_kit_auth_smartid, :test_flow, broken)

        log =
          capture_log([level: :debug], fn ->
            view |> element(button) |> render_click()
            eventually(fn -> has_element?(view, failure) end)
          end)

        assert log =~ "start failed (RuntimeError)"
        refute log =~ "no session for"
        refute has_element?(view, "#smart-id-starting")

        # and the next click works
        Application.put_env(:phoenix_kit_auth_smartid, :test_flow, StubClient.flow_config())
        retry = if page == :sign_in, do: "#smart-id-retry", else: button
        view |> element(retry) |> render_click()
        eventually(fn -> has_element?(view, "#smart-id-qr svg") end)
      end

      test "a start that is killed is the normal failure as well", %{page: page, user: user} do
        {view, _browser, button, failure, _event} = open(page, user)
        task = held_click(view, button)

        log =
          capture_log(fn ->
            # LiveView's task lets go of its page before it ends, a killed one cannot
            :sys.replace_state(view.pid, fn state ->
              Process.unlink(task)
              state
            end)

            Process.exit(task, :kill)
            eventually(fn -> has_element?(view, failure) end)
          end)

        assert log =~ "start failed (exit)"
        refute log =~ "killed"
        refute has_element?(view, "#smart-id-starting")
      end

      test "a page that is left while SK is asked blocks nobody", %{page: page, user: user} do
        {view, browser, button, _failure, _event} = open(page, user)
        task = held_click(view, button)
        ref = Process.monitor(task)

        # as LiveView ends a page whose browser has gone (this test is linked to it)
        Process.flag(:trap_exit, true)
        GenServer.stop(view.pid, {:shutdown, :closed})
        assert_receive {:DOWN, ^ref, :process, _pid, _reason}, 2_000
        StubClient.unhold(:start)

        {:ok, next, _html} = again(page, browser)
        next |> element(button) |> render_click()
        eventually(fn -> has_element?(next, "#smart-id-qr svg") end)
        assert Repo.aggregate(Attempt, :count) == 1
      end

      test "an answer the page no longer waits for changes nothing", %{page: page, user: user} do
        {view, _browser, button, _failure, event} = open(page, user)
        task = held_click(view, button)

        :sys.replace_state(view.pid, fn state ->
          put_in(state.socket.assigns.status, :idle)
        end)

        release(task)
        eventually(fn -> Repo.aggregate(Attempt, :count) == 1 end)
        render_async(view)
        refute has_element?(view, "#smart-id-waiting")

        # the session is not lost: the next click goes on with it
        render_hook(view, event, %{})
        eventually(fn -> has_element?(view, "#smart-id-qr svg") end)
        assert StubClient.start_count() == 1
      end
    end
  end

  test "the two methods of the profile do not start at once", %{user: user} do
    :ok = Settings.set_method_enabled(:mobile_id, true)
    {view, _browser, button, _failure, _event} = open(:profile, user)
    task = held_click(view, button)

    render_hook(view, "connect_mobile_id", %{
      "phone" => phone_fixture(),
      "code" => personal_code_fixture()
    })

    release(task)
    eventually(fn -> has_element?(view, "#smart-id-qr svg") end)
    assert StubMobileIdClient.start_count() == 0
  end

  test "a page without a browser binding asks SK for nothing and charges nothing" do
    {:ok, view, _html} = build_conn() |> with_peer() |> live(smart_path("/users/smart-id/qr"))

    render_hook(view, "show_qr", %{})
    settled(view)
    render_hook(view, "show_qr", %{})
    settled(view)

    assert StubClient.start_count() == 0
    assert Repo.aggregate(Attempt, :count) == 0
    assert Limits.used_today(:demo, :smart_id) == 0
    assert has_element?(view, "#smart-id-error")
  end

  # The submit of the form says "starting" in a message of its own, which comes after a
  # click that was already on its way: both events are handled here before that message.
  test "a click that is queued behind a Mobile-ID submit starts nothing", %{user: user} do
    :ok = Settings.set_method_enabled(:mobile_id, true)
    {view, _browser, _button, _failure, _event} = open(:profile, user)
    typed = %{"phone" => phone_fixture(), "code" => personal_code_fixture()}
    test = self()

    :sys.replace_state(view.pid, fn state ->
      {:noreply, submitted} = ProfileLive.handle_event("connect_mobile_id", typed, state.socket)
      {:noreply, clicked} = ProfileLive.handle_event("connect", %{}, submitted)
      # no second task: the session's lock would only make it wait and be refused
      send(test, {:unchanged?, clicked == submitted})
      %{state | socket: clicked}
    end)

    assert_received {:unchanged?, true}

    eventually(fn -> has_element?(view, "#mobile-id-waiting") end)
    assert {StubMobileIdClient.start_count(), StubClient.start_count()} == {1, 0}
  end

  # The language is a matter of the page's process, which the task is not.
  describe "in a German page" do
    setup do
      {:ok, _} = Languages.enable_system()
      {:ok, _} = Languages.add_language("de-DE")

      on_exit(fn ->
        Gettext.put_locale(PhoenixKitWeb.Gettext, "en")
        Gettext.put_locale("en")
      end)
    end

    defp german(path), do: Routes.url_prefix() <> "/de" <> path

    test "the app is given a German text and a German way back" do
      started = get(build_conn(), german("/users/smart-id/start"))
      {:ok, view, _} = started |> recycle() |> with_peer() |> live(german("/users/smart-id/qr"))
      view |> element("#smart-id-show-qr") |> render_click()
      eventually(fn -> has_element?(view, "#smart-id-qr svg") end)

      assert [%{display_text: text, initial_callback_url: url}] = StubClient.start_params()
      assert text == "Bei www.example.com anmelden"
      assert URI.parse(url).path == german("/users/smart-id/callback")
    end

    # a domain whose own language is German has no language in its addresses
    test "the way back is that of the page's domain" do
      started = get(build_conn(), german("/users/smart-id/start"))
      {:ok, view, _} = started |> recycle() |> with_peer() |> live(german("/users/smart-id/qr"))
      test = self()

      :sys.replace_state(view.pid, fn state ->
        Languages.put_request_default_language("de-DE")
        send(test, {:path, Routes.path("/users/smart-id/callback")})
        state
      end)

      assert_received {:path, path}
      assert path != german("/users/smart-id/callback")

      view |> element("#smart-id-show-qr") |> render_click()
      eventually(fn -> has_element?(view, "#smart-id-qr svg") end)
      assert [%{initial_callback_url: url}] = StubClient.start_params()
      assert URI.parse(url).path == path
    end
  end
end
