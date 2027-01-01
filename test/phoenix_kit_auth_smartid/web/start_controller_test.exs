defmodule PhoenixKitAuthSmartID.Web.StartControllerTest do
  use PhoenixKitAuthSmartID.WebCase

  @start "/users/smart-id/start"

  test "creates the binding in the session and goes to the page", %{conn: conn} do
    {_browser, binding, to} = start_browser(conn)

    assert is_binary(binding) and byte_size(binding) >= 32
    assert to == smart_path("/users/smart-id/qr")
  end

  test "keeps an existing binding: a second start does not replace it", %{conn: conn} do
    first = get(conn, smart_path(@start))
    binding = get_session(first, "smart_id_binding")

    second = first |> recycle() |> get(smart_path(@start))
    assert get_session(second, "smart_id_binding") == binding
  end

  test "the module sets no cookie of its own: the binding is in the host's session cookie",
       %{conn: conn} do
    conn = get(conn, smart_path("/users/smart-id/start"))

    assert [cookie] = get_resp_header(conn, "set-cookie")
    assert cookie =~ "_smart_id_test_key="
    assert get_session(conn, "smart_id_binding")
  end

  test "a different browser gets a different binding", %{conn: conn} do
    {_, one, _} = start_browser(conn)
    {_, two, _} = start_browser(build_conn())
    assert one != two
  end

  test "nothing about an identity goes into the session, only the binding", %{conn: conn} do
    conn = get(conn, smart_path(@start))
    session = get_session(conn)

    assert Map.has_key?(session, "smart_id_binding")

    smart_keys = for {key, _} <- session, String.contains?(to_string(key), "smart"), do: key
    assert smart_keys == ["smart_id_binding"]
  end

  test "creates no attempt and calls SK not at all", %{conn: conn} do
    start_browser(conn)

    assert Repo.aggregate(Attempt, :count) == 0
    assert StubClient.start_count() == 0
  end

  test "a local return_to is carried to the page", %{conn: conn} do
    {_, _, to} =
      start_browser(conn, "?return_to=" <> URI.encode_www_form("/phoenix_kit/dashboard"))

    assert to == smart_path("/users/smart-id/qr") <> "?return_to=%2Fphoenix_kit%2Fdashboard"
  end

  test "a return_to that is not a local path is dropped, never followed", %{conn: conn} do
    for evil <- ["https://evil.example/", "//evil.example/x", "javascript:alert(1)"] do
      {_, _, to} = start_browser(conn, "?return_to=" <> URI.encode_www_form(evil))
      assert to == smart_path("/users/smart-id/qr")
    end
  end

  test "a signed-in visitor does not start a sign-in", %{conn: conn} do
    user = user_fixture()
    conn = conn |> log_in(user) |> get(smart_path(@start))

    assert redirected_to(conn) != smart_path("/users/smart-id/qr")
    refute get_session(conn, "smart_id_binding")
  end

  test "a signed-in visitor does not get the page either", %{conn: conn} do
    user = user_fixture()
    conn = conn |> log_in(user) |> get(smart_path("/users/smart-id/qr"))

    assert redirected_to(conn) != smart_path("/users/smart-id/qr")
  end
end
