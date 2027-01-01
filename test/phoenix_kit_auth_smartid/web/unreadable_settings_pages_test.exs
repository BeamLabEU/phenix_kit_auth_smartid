defmodule PhoenixKitAuthSmartID.Web.UnreadableSettingsPagesTest do
  # What people see while the settings cannot be read: the public pages are those of a
  # module that is closed, a page that was open refuses, and the settings page says that it
  # cannot read them and offers nothing that would write over them.
  use PhoenixKitAuthSmartID.WebCase

  import ExUnit.CaptureLog
  import PhoenixKitAuthSmartID.AdminFixtures

  alias Ecto.Adapters.SQL.Sandbox
  alias PhoenixKit.Settings.Setting
  alias PhoenixKitAuthSmartID.Settings

  @uuid "6f0c1c52-8a31-4d0b-9f0e-5d3b0a2e7c11"
  @admin "#smart-id-admin"
  @alert "#smart-id-settings-unreadable"

  setup do
    {:ok, _} = start_supervised(PhoenixKit.ModuleRegistry)
    :ok = Settings.set_method_enabled(:mobile_id, true)
    # the switches are cached by the first page that asks, as on a site that runs
    assert Settings.method_enabled?(:smart_id)
    assert Settings.method_enabled?(:mobile_id)
    :ok
  end

  defp stored,
    do:
      Repo.all(
        from(s in Setting,
          where: like(s.key, "auth_smartid_%"),
          select: {s.key, s.value},
          order_by: s.key
        )
      )

  describe "the public pages" do
    test "answer as those of a closed module", %{conn: conn} do
      user = confirmed_user_fixture()
      settings_unreadable()

      for path <- ~w(
            /users/smart-id/start /users/smart-id/qr /users/smart-id/finish?token=some-token
            /users/smart-id/register /users/mobile-id/start /users/mobile-id/new
          ) do
        assert {path, get(conn, smart_path(path)).status} == {path, 404}
      end

      assert {:error, {:redirect, %{to: to}}} =
               conn |> log_in(user) |> live(Routes.path("/profile/settings/smart-id"))

      assert to == Routes.path("/profile/settings")
    end

    test "that are open already ask SK for nothing", %{conn: conn} do
      user = confirmed_user_fixture()
      browser = conn |> get(smart_path("/users/smart-id/start")) |> recycle() |> with_peer()
      {:ok, sign_in, _html} = live(browser, smart_path("/users/smart-id/qr"))

      {:ok, profile, _html} =
        build_conn()
        |> log_in(user)
        |> with_peer()
        |> live(Routes.path("/profile/settings/smart-id"))

      settings_unreadable()
      sign_in |> element("#smart-id-show-qr") |> render_click()
      settled(sign_in)
      assert has_element?(sign_in, "#smart-id-error")

      profile |> element("#smart-id-connect") |> render_click()
      settled(profile)
      assert has_element?(profile, "#smart-id-message.alert-error")
      assert StubClient.start_count() == 0
    end
  end

  describe "the settings page" do
    defp open(conn, user) do
      {:ok, view, _html} =
        conn |> log_in(user) |> with_peer() |> live(Routes.path("/admin/settings/smart-id"))

      view
    end

    defp assert_offers_nothing(view) do
      assert has_element?(view, @alert)

      # closing the answer of the last action is all that is left to press
      for control <- ["input", "select", "form", "button:not(#smart-id-admin-message-close)"],
          do: refute(has_element?(view, "#{@admin} #{control}"), control)

      refute has_element?(view, "#smart-id-environment")
    end

    test "opens, says so and offers nothing, to an Owner and to an Admin", %{conn: conn} do
      {:ok, _} = PhoenixKit.Settings.update_setting("auth_smartid_environment", "prod")
      users = [confirmed(owner_fixture()), admin_with_permission()]
      settings_unreadable()

      for user <- users, do: conn |> open(user) |> assert_offers_nothing()
    end

    test "that was open writes nothing it showed before, and comes back by itself",
         %{conn: conn} do
      view = open(conn, confirmed(owner_fixture()))
      refute has_element?(view, @alert)
      {:ok, _} = PhoenixKit.Settings.update_setting("auth_smartid_environment", "prod")
      before = stored()

      settings_unreadable()
      submit_typed(view, form(view, "#smart-id-prod-rp-name-form", rp_name: %{value: "Shop"}))
      assert has_element?(view, "#smart-id-admin-message.alert-error", "nothing was changed")
      assert_offers_nothing(view)

      for {event, params} <- [
            {"toggle_module", %{}},
            {"toggle_method", %{}},
            {"toggle_mobile_id", %{}},
            {"toggle_registration", %{"method" => "smart_id"}},
            {"save_ocsp_mode", %{"ocsp" => %{"mode" => "off"}}},
            {"select_environment", %{"environment" => "demo"}},
            {"save_settings",
             %{
               "settings" => %{
                 "hosts" => "",
                 "countries" => "EE",
                 "daily_cap" => "200",
                 "rp_name" => "DEMO"
               }
             }}
          ],
          do: render_hook(view, event, params)

      render_async(view)
      assert_offers_nothing(view)
      assert stored() == before

      settings_readable()
      render_hook(view, "toggle_module", %{})
      refute has_element?(view, @alert)
      assert has_element?(view, "#smart-id-environment", "Production")
      assert has_element?(view, "#smart-id-settings-form")
      # that event was still one of the page that could not read
      assert stored() == before
    end

    test "a UUID that is refused then is in no log", %{conn: conn} do
      view = open(conn, confirmed(owner_fixture()))
      settings_unreadable()

      log =
        capture_log([level: :debug], fn ->
          submit_typed(view, form(view, "#smart-id-rp-uuid-form", rp_uuid: %{value: @uuid}))
        end)

      assert log =~ "the setting auth_smartid_environment cannot be read"
      refute log =~ @uuid
      refute Settings.prod_rp_uuid_set?()
      refute render(view) =~ @uuid
    end

    test "that can read the settings and not the counters says the same", %{conn: conn} do
      view = open(conn, confirmed(owner_fixture()))
      counters = table("phoenix_kit_auth_smartid_counters")
      Repo.query!("ALTER TABLE #{counters} RENAME TO counters_gone")

      log =
        capture_log(fn -> view |> element("#smart-id-switch-mobile-id") |> render_click() end)

      assert log =~ "the settings page could not be read (Postgrex.Error)"
      assert_offers_nothing(view)
    end

    test "that loses the database while it waits says the same", %{conn: conn} do
      view = open(conn, confirmed(owner_fixture()))
      test = self()
      previous = Application.get_env(:phoenix_kit_auth_smartid, :readiness_probe)

      on_exit(fn ->
        Application.put_env(:phoenix_kit_auth_smartid, :readiness_probe, previous)
      end)

      Application.put_env(:phoenix_kit_auth_smartid, :readiness_probe, fn _method ->
        send(test, {:probing, self()})

        receive do
          :go -> {:error, :ocsp_unreachable}
        after
          5_000 -> {:error, :ocsp_unreachable}
        end
      end)

      view |> element("#smart-id-check-readiness") |> render_click()
      assert_receive {:probing, probe}, 5_000

      # no process has a connection from here on; nothing may use the database after it
      Sandbox.mode(Repo, :manual)
      send(probe, :go)
      assert_receive {:probing, probe}, 5_000
      send(probe, :go)

      eventually(fn -> has_element?(view, @alert) end)
      assert_offers_nothing(view)
    end
  end
end
