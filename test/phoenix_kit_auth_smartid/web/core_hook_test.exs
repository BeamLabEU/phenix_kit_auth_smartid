defmodule PhoenixKitAuthSmartID.Web.CoreHookTest do
  # The seam with the core's `sign_in_methods/0` extension point: the module's
  # entry reaches core's sign-in page, and its path is the start route.
  use PhoenixKitAuthSmartID.WebCase

  alias PhoenixKit.ModuleRegistry
  alias PhoenixKit.SignInMethod
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Web.ProfileLive

  setup do
    {:ok, _} = start_supervised(ModuleRegistry)
    :ok
  end

  defp context(overrides \\ %{}),
    do: Map.merge(%{page: :login, host: "localhost", scope: nil}, overrides)

  defp list_methods(context), do: SignInMethod.list(context)

  defp ids(context), do: context |> list_methods() |> Enum.map(& &1.id)

  test "the registry offers the method on the login page, with its label resolved" do
    assert [method] = Enum.filter(list_methods(context()), &(&1.id == "smart-id"))
    assert method.label == "Smart-ID"
    assert method.path == "/users/smart-id/start"
    assert method.icon == "hero-identification"
    assert method.module == PhoenixKitAuthSmartID
  end

  test "on the registration page as well, once a new account can be made" do
    # the demo makes no account on a site without an Owner
    refute "smart-id" in ids(context(%{page: :register}))
    owner_fixture()
    assert "smart-id" in ids(context(%{page: :register}))
  end

  test "not when the module, the method or the host says no" do
    assert "smart-id" in ids(context())

    :ok = Settings.set_allowed_hosts(["login.example.test"])
    refute "smart-id" in ids(context())
    assert "smart-id" in ids(context(%{host: "login.example.test"}))
    :ok = Settings.set_allowed_hosts([])

    :ok = Settings.set_method_enabled(:smart_id, false)
    refute "smart-id" in ids(context())
    :ok = Settings.set_method_enabled(:smart_id, true)

    {:ok, _} = PhoenixKitAuthSmartID.disable_system()
    refute "smart-id" in ids(context())
  end

  test "the path the button links to is the start route of the router, with no locale" do
    [method] = Enum.filter(list_methods(context()), &(&1.id == "smart-id"))
    href = Routes.path(method.path, locale: :none)

    info = Phoenix.Router.route_info(PhoenixKitAuthSmartID.Test.Router, "GET", href, "localhost")
    assert info.plug == PhoenixKitAuthSmartID.Web.StartController
    assert info.plug_opts == :start
    assert info.path_params == %{}
  end

  test "core's login page draws the button, with the prefix and the return_to", %{conn: conn} do
    return_to = "/phoenix_kit/dashboard"

    {:ok, view, _html} =
      live(
        with_session(conn),
        Routes.path("/users/log-in") <> "?return_to=" <> URI.encode_www_form(return_to)
      )

    assert has_element?(view, "#sign-in-method-smart-id", "Smart-ID")

    href =
      view
      |> element("#sign-in-method-smart-id")
      |> render()
      |> LazyHTML.from_fragment()
      |> LazyHTML.attribute("href")
      |> List.first()

    assert href == smart_path("/users/smart-id/start") <> "?return_to=%2Fphoenix_kit%2Fdashboard"
  end

  test "the button follows the switches without a reload of the code", %{conn: conn} do
    :ok = Settings.set_method_enabled(:smart_id, false)
    {:ok, view, _html} = live(with_session(conn), Routes.path("/users/log-in"))
    refute has_element?(view, "#sign-in-method-smart-id")
  end

  test "following the button's link starts the sign-in", %{conn: conn} do
    {:ok, view, _html} = live(with_session(conn), Routes.path("/users/log-in"))

    href =
      view
      |> element("#sign-in-method-smart-id")
      |> render()
      |> LazyHTML.from_fragment()
      |> LazyHTML.attribute("href")
      |> List.first()

    started = get(conn, href)
    assert redirected_to(started) == smart_path("/users/smart-id/qr")
    assert get_session(started, "smart_id_binding")
  end

  describe "the Mobile-ID entry" do
    test "is offered only while its own switch is on, and Smart-ID's is unaffected" do
      refute "mobile-id" in ids(context())
      assert "smart-id" in ids(context())

      :ok = Settings.set_method_enabled(:mobile_id, true)
      assert "mobile-id" in ids(context())
      assert "smart-id" in ids(context())

      :ok = Settings.set_method_enabled(:smart_id, false)
      assert "mobile-id" in ids(context())
      refute "smart-id" in ids(context())
    end

    test "has its label, icon and start path, on both pages" do
      :ok = Settings.set_method_enabled(:mobile_id, true)

      assert [method] = Enum.filter(list_methods(context()), &(&1.id == "mobile-id"))
      assert method.label == "Mobile-ID"
      assert method.path == "/users/mobile-id/start"
      assert method.icon == "hero-device-phone-mobile"
      assert method.module == PhoenixKitAuthSmartID

      owner_fixture()
      assert "mobile-id" in ids(context(%{page: :register}))
    end

    test "not when the module or the host says no" do
      :ok = Settings.set_method_enabled(:mobile_id, true)

      :ok = Settings.set_allowed_hosts(["login.example.test"])
      refute "mobile-id" in ids(context())
      assert "mobile-id" in ids(context(%{host: "login.example.test"}))
      :ok = Settings.set_allowed_hosts([])

      {:ok, _} = PhoenixKitAuthSmartID.disable_system()
      refute "mobile-id" in ids(context())
    end

    test "the path is the start route of the router, with no locale" do
      :ok = Settings.set_method_enabled(:mobile_id, true)
      [method] = Enum.filter(list_methods(context()), &(&1.id == "mobile-id"))
      href = Routes.path(method.path, locale: :none)

      info =
        Phoenix.Router.route_info(PhoenixKitAuthSmartID.Test.Router, "GET", href, "localhost")

      assert info.plug == PhoenixKitAuthSmartID.Web.StartController
      assert info.plug_opts == :start
    end

    test "core's login page draws the button and following it starts the Mobile-ID sign-in",
         %{conn: conn} do
      :ok = Settings.set_method_enabled(:mobile_id, true)
      {:ok, view, _html} = live(with_session(conn), Routes.path("/users/log-in"))
      assert has_element?(view, "#sign-in-method-mobile-id", "Mobile-ID")

      href =
        view
        |> element("#sign-in-method-mobile-id")
        |> render()
        |> LazyHTML.from_fragment()
        |> LazyHTML.attribute("href")
        |> List.first()

      started = get(conn, href)
      assert redirected_to(started) == smart_path("/users/mobile-id/new")
      assert get_session(started, "smart_id_binding")
    end

    test "the profile tab's label follows the switches" do
      assert ProfileLive.tab_label() == "Smart-ID"
      :ok = Settings.set_method_enabled(:mobile_id, true)
      assert ProfileLive.tab_label() == "Smart-ID / Mobile-ID"
    end
  end
end
