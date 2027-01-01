defmodule PhoenixKitAuthSmartID.Web.Binding do
  @moduledoc """
  The browser binding: a random value in the cookie session that ties a sign-in
  to the browser that started it. The cookie session is signed,
  not encrypted, so the value is random and means nothing by itself; nothing
  about an identity is ever put there. Only its SHA-256 reaches the database
  (`PhoenixKitAuthSmartID.Attempts.binding_hash/1`).
  """

  import Plug.Conn

  require Logger

  alias PhoenixKitAuthSmartID.Attempts
  alias PhoenixKitAuthSmartID.Registrations

  @session_key "smart_id_binding"

  @doc "The session key (a string: LiveView hands the session over with string keys)."
  @spec session_key() :: String.t()
  def session_key, do: @session_key

  @doc "Creates the binding if the session has none; an existing one is kept."
  @spec ensure(Plug.Conn.t()) :: Plug.Conn.t()
  def ensure(conn) do
    case get_session(conn, @session_key) do
      value when is_binary(value) and value != "" -> conn
      _ -> put_session(conn, @session_key, Attempts.new_binding())
    end
  end

  @doc "The binding of this request's session, or `nil`."
  @spec fetch(Plug.Conn.t()) :: String.t() | nil
  def fetch(conn) do
    case get_session(conn, @session_key) do
      value when is_binary(value) and value != "" -> value
      _ -> nil
    end
  end

  @doc """
  Forgets the verified identity that is kept for the e-mail step of this browser: its row
  and the binding. The binding goes whatever happens to the row, which is worth nothing
  without it. Does not raise.
  """
  @spec forget_identity(Plug.Conn.t()) :: Plug.Conn.t()
  def forget_identity(conn) do
    conn |> fetch() |> discard_registration()
    forget(conn)
  end

  defp discard_registration(binding) do
    Registrations.discard(binding)
  rescue
    error -> log_not_discarded(kind(error))
  catch
    :exit, _reason -> log_not_discarded("exit")
  end

  defp log_not_discarded(kind) do
    Logger.warning("PhoenixKitAuthSmartID: a pending registration could not be deleted (#{kind})")
  end

  # The kind of the exception only: its message can carry data.
  defp kind(%module{}), do: inspect(module)

  @doc "Drops the binding from the session."
  @spec forget(Plug.Conn.t()) :: Plug.Conn.t()
  def forget(conn), do: delete_session(conn, @session_key)
end
