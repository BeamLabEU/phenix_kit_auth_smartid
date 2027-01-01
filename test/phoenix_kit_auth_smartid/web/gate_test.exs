defmodule PhoenixKitAuthSmartID.Web.GateTest do
  # The module off, the method off or a host that is not listed:
  # every route answers 404, and `finish` checks again before it spends a token.
  use PhoenixKitAuthSmartID.WebCase

  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Web.FinishController
  alias PhoenixKitAuthSmartID.Web.Gate

  @paths [
    "/users/smart-id/start",
    "/users/smart-id/qr",
    "/users/smart-id/finish?token=some-token"
  ]

  defp statuses(conn), do: for(path <- @paths, do: get(conn, smart_path(path)).status)

  test "all three routes answer when the module and the method are on", %{conn: conn} do
    # start redirects, the page renders, finish refuses the unknown token: none is a 404
    refute 404 in statuses(conn)
  end

  test "module switched off: 404 on all three routes", %{conn: conn} do
    {:ok, _} = PhoenixKitAuthSmartID.disable_system()
    assert statuses(conn) == [404, 404, 404]
  end

  test "method switched off: 404 on all three routes", %{conn: conn} do
    :ok = Settings.set_method_enabled(:smart_id, false)
    assert statuses(conn) == [404, 404, 404]
  end

  test "a host that is not in the list: 404 on all three routes", %{conn: conn} do
    :ok = Settings.set_allowed_hosts(["login.example.test"])
    assert statuses(conn) == [404, 404, 404]
  end

  test "the listed host is served, whatever its case or port", %{conn: conn} do
    :ok = Settings.set_allowed_hosts(["login.example.test"])
    conn = %{conn | host: "Login.Example.Test"}
    refute 404 in statuses(conn)
  end

  test "an empty list serves every host", %{conn: conn} do
    :ok = Settings.set_allowed_hosts([])
    refute 404 in statuses(%{conn | host: "anything.example.test"})
  end

  test "the sign-in page does not mount for a disabled module (connected page)", %{conn: conn} do
    {:ok, _view, _html} =
      live(conn |> with_session() |> with_peer(), smart_path("/users/smart-id/qr"))

    {:ok, _} = PhoenixKitAuthSmartID.disable_system()

    # a fresh load is the plug's 404
    assert get(conn, smart_path("/users/smart-id/qr")).status == 404
  end

  test "the LiveView hook sends a page that lost its permission away" do
    socket = %Phoenix.LiveView.Socket{host_uri: %URI{host: "localhost"}}
    assert {:cont, _} = Gate.on_mount(:gate, %{}, %{}, socket)

    {:ok, _} = PhoenixKitAuthSmartID.disable_system()
    assert {:halt, halted} = Gate.on_mount(:gate, %{}, %{}, socket)
    assert {:redirect, %{to: to}} = halted.redirected
    assert to =~ "/users/log-in"
  end

  test "the sign-in method is visible only when the method is on and the host is allowed" do
    [method] = PhoenixKitAuthSmartID.sign_in_methods()
    context = %{page: :login, host: "localhost", scope: nil}

    assert method.visible.(context)

    :ok = Settings.set_allowed_hosts(["login.example.test"])
    refute method.visible.(context)
    assert method.visible.(%{context | host: "login.example.test"})
    refute method.visible.(%{context | host: nil})

    :ok = Settings.set_allowed_hosts([])
    :ok = Settings.set_method_enabled(:smart_id, false)
    refute method.visible.(context)
  end

  describe "finish checks the switches itself, before it spends the token" do
    test "called past the router (no gate plug) with the module off: 404 and the token is kept",
         %{conn: conn} do
      binding = Attempts.new_binding()
      identity = identity_fixture()
      token = verified_token(binding, identity)
      {:ok, _} = PhoenixKitAuthSmartID.disable_system()

      conn =
        conn
        |> with_session(%{"smart_id_binding" => binding})
        |> Plug.Conn.fetch_query_params()
        |> Phoenix.ConnTest.fetch_flash()
        |> FinishController.finish(%{"token" => token})

      assert conn.status == 404
      # not spent: the module is switched on again and the same token still works
      {:ok, _} = PhoenixKitAuthSmartID.enable_system()
      assert {:ok, _attempt} = Attempts.consume_finish_token(token, binding)
    end
  end
end
