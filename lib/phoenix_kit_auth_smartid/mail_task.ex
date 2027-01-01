defmodule PhoenixKitAuthSmartID.MailTask do
  @moduledoc """
  Hands a mail to core's mailer in a task of its own: a relay can take seconds, and
  nobody waits for it. What a page answers, and how fast, then says nothing about
  whether a mail was sent, and a slow relay holds no page.

  A mail is complete before the task starts (`t:mail/0`): the address, the language,
  the texts and the links are the caller's work, because gettext and
  `PhoenixKit.Utils.Routes` read them from the process and a task has none of that.

  The task lives under `PhoenixKitAuthSmartID.TaskSupervisor` and in memory only. Oban would
  keep the token of a link and the address in the arguments of a job. The price is that a
  restart of the server loses a mail that was on its way.

  A failure is logged by its kind, never by its message, and nothing gets out of the
  task: the report of a crash would print what the mailer was given.
  """

  require Logger

  alias PhoenixKit.Mailer

  @tasks PhoenixKitAuthSmartID.TaskSupervisor

  @typedoc "The arguments of `PhoenixKit.Mailer.send_from_template/4`, `:defaults` as a map."
  @type mail :: {
          template :: String.t(),
          address :: String.t(),
          variables :: %{String.t() => String.t()},
          options :: keyword()
        }

  @doc """
  Sends `mail` in a task. `what` names it in the log. `on_failure` runs when it could not
  be handed to the mailer: an error, a raise, an exit or a throw. It does not run when the
  task itself is killed, as it is when a process that the mailer has linked to it dies:
  nothing is logged then, and what `on_failure` would have given back stays taken (the
  claim of a registration mail, until its interval is over). Always `:ok`, and at once.
  """
  @spec start(String.t(), mail(), (-> term())) :: :ok
  def start(what, mail, on_failure \\ fn -> :ok end) do
    {:ok, _pid} = Task.Supervisor.start_child(@tasks, fn -> run(what, mail, on_failure) end)
    :ok
  catch
    _kind, _reason -> failed(what, :not_started, on_failure)
  end

  defp run(what, mail, on_failure) do
    with {:error, kind} <- guarded(fn -> deliver(mail) end),
         do: failed(what, kind, on_failure)
  end

  defp deliver({template, address, variables, options}) do
    case Mailer.send_from_template(template, address, variables, options) do
      {:ok, _} -> :ok
      {:error, reason} when is_atom(reason) -> {:error, reason}
      _ -> {:error, :delivery_failed}
    end
  end

  defp failed(what, kind, on_failure) do
    Logger.warning("PhoenixKitAuthSmartID: #{what} not sent (#{kind})")

    with {:error, kind} <- guarded(on_failure),
         do: Logger.warning("PhoenixKitAuthSmartID: #{what}: clean-up failed (#{kind})")

    :ok
  end

  defp guarded(fun) do
    fun.()
  rescue
    error -> {:error, module_of(error)}
  catch
    kind, _value -> {:error, kind}
  end

  defp module_of(%module{}), do: inspect(module)
end
