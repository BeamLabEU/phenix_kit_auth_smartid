defmodule PhoenixKitAuthSmartID.Web.StartController do
  @moduledoc """
  `GET /users/smart-id/start` and `GET /users/mobile-id/start`: the targets of
  the sign-in buttons (the route says which method it is for).

  Creates the browser binding in the cookie session if there is none yet, and
  sends the browser on to the sign-in page. No SK session is created here, and
  nothing about an identity is written to the session. A signed-in visitor
  never gets here (`:phoenix_kit_redirect_if_authenticated` runs first).

  `return_to` is untrusted. It is carried to the page only when it is a local
  path (`PhoenixKit.Utils.Routes.return_to_query/1`), and it is only ever
  handed to `PhoenixKitWeb.Users.Auth.log_in_user/4` at the end.
  """

  use Phoenix.Controller, formats: [:html]

  alias PhoenixKit.Utils.Routes
  alias PhoenixKitAuthSmartID.Web.Binding

  def start(conn, params) do
    conn
    |> Binding.ensure()
    |> redirect(to: Routes.path(page(conn)) <> Routes.return_to_query(params["return_to"]))
  end

  defp page(%{private: %{phoenix_kit_auth_smartid_method: :mobile_id}}),
    do: "/users/mobile-id/new"

  defp page(_conn), do: "/users/smart-id/qr"
end
