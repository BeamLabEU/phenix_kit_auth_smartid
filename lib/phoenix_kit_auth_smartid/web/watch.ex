defmodule PhoenixKitAuthSmartID.Web.Watch do
  @moduledoc """
  What a LiveView that waits for the phone needs of its attempt's poller
  (`PhoenixKitAuthSmartID.Web.Poller`): subscribe and monitor it, let go of it, cancel,
  name the way it ended without carrying data into the log, and take up a sign-in
  that was confirmed when no page was there to be told. Shared by the pages, so that
  there is one implementation of it.
  """

  require Logger

  alias Phoenix.LiveView.Socket
  alias PhoenixKitAuthSmartID.Attempts
  alias PhoenixKitAuthSmartID.Web.Poller

  @doc """
  Subscribes the calling process to the attempt's poller and monitors it. A
  poller that is gone by now is the same failure as one that dies later: the
  caller says that it did not work and logs the category. `locale` is the language of
  the page, for the Web2App link.
  """
  @spec subscribe(String.t(), String.t() | nil) :: {:ok, reference()} | {:error, String.t()}
  def subscribe(uuid, locale \\ nil) do
    case Poller.subscribe(uuid, locale) do
      {:ok, pid} -> {:ok, Process.monitor(pid)}
      {:error, category} -> {:error, down_category(category)}
    end
  end

  @doc "Stops monitoring (and drops a `:DOWN` already in the mailbox). Always `:ok`."
  @spec release(reference() | nil) :: :ok
  def release(ref) when is_reference(ref) do
    Process.demonitor(ref, [:flush])
    :ok
  end

  def release(_ref), do: :ok

  @doc """
  The person cancels: `delete` takes the row of the attempt away at once
  (`PhoenixKitAuthSmartID.Attempts.cancel_login/2`, `PhoenixKitAuthSmartID.Links.cancel/3`), since
  the poller may be verifying an answer and would record it first, and the poller is told.
  In this order: a page that is not subscribed is obeyed because the row is gone.

  `:error` when the row could not be deleted. The attempt may still be completed then, so
  the page must not look as if it had been cancelled.
  """
  @spec cancel(String.t(), (-> :ok)) :: :ok | :error
  def cancel(uuid, delete) when is_function(delete, 0) do
    delete.()
  rescue
    error -> log_not_cancelled(kind(error))
  catch
    :exit, _reason -> log_not_cancelled("exit")
  after
    Poller.cancel(uuid)
  end

  defp log_not_cancelled(kind) do
    Logger.warning("PhoenixKitAuthSmartID: an attempt could not be cancelled (#{kind})")
    :error
  end

  defp kind(%module{}), do: inspect(module)

  @doc """
  A new finish token for the sign-in of this browser and method that is confirmed and
  not finished: the page that was told the first one is gone. Only a connected page may
  ask, as the first token is dead afterwards (another tab of the browser may hold it).

  `:none` when there is nothing to take up, another page was faster or the database
  cannot be read: it is asked for on the failure path too, and must not raise there.
  """
  @spec confirmed_token(binary() | nil, :smart_id | :mobile_id) :: {:ok, String.t()} | :none
  def confirmed_token(binding_hash, method) do
    with %{} = attempt <- Attempts.get_verified_login(binding_hash, method),
         {:ok, token} <- Attempts.renew_finish_token(attempt) do
      {:ok, token}
    else
      _ -> :none
    end
  rescue
    error -> log_unread(kind(error))
  catch
    :exit, _reason -> log_unread("exit")
  end

  defp log_unread(kind) do
    Logger.warning("PhoenixKitAuthSmartID: a confirmed sign-in could not be looked up (#{kind})")
    :none
  end

  @doc """
  The open attempt of a page that mounts, by `resume`; the page `unread` shows when the
  database cannot be asked: a mount that raises is an empty page.
  """
  @spec resume(Socket.t(), (Socket.t() -> Socket.t()), (Socket.t() -> Socket.t())) :: Socket.t()
  def resume(socket, resume, unread) do
    resume.(socket)
  rescue
    error -> not_resumed(socket, unread, kind(error))
  catch
    :exit, _reason -> not_resumed(socket, unread, "exit")
  end

  defp not_resumed(socket, unread, kind) do
    Logger.warning("PhoenixKitAuthSmartID: an open attempt could not be looked up (#{kind})")
    unread.(socket)
  end

  @doc "The kind of an exit or error only: a crash reason can carry data."
  @spec down_category(term()) :: String.t()
  def down_category(reason) when is_atom(reason), do: Atom.to_string(reason)
  def down_category({reason, _stacktrace}) when is_atom(reason), do: Atom.to_string(reason)
  def down_category(_reason), do: "unknown"
end
