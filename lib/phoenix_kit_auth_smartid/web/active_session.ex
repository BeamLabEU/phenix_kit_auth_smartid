defmodule PhoenixKitAuthSmartID.Web.ActiveSession do
  @moduledoc """
  The token of the session that acts in this request: the one account that is active in the
  browser now. The accounts that core keeps beside it, to switch to, do not count.

  Read it behind core's `fetch_phoenix_kit_current_user`, which rebuilds a session from the
  remember-me cookie. Core gives the token to a LiveView (`:phoenix_kit_session_token`) and
  has no such reader for a request. This is the one place of the module that knows where the
  token is, and it only reads it.
  """

  import Plug.Conn, only: [get_session: 2]

  @doc "The token, or `nil` for a visitor who is not signed in."
  @spec token(Plug.Conn.t()) :: binary() | nil
  def token(conn) do
    case get_session(conn, :user_token) do
      token when is_binary(token) -> token
      _ -> nil
    end
  end
end
