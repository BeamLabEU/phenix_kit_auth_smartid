defmodule PhoenixKitAuthSmartID.Web.StartTask do
  @moduledoc """
  The step that asks SK for a session, taken off the LiveView's own process: SK (or
  another click that holds `PhoenixKitAuthSmartID.Web.FlowLock`) can take longer to answer
  than a browser waits for an event. Used by the QR of both pages and, through
  `PhoenixKitAuthSmartID.Web.MobileIdSubmit`, by the Mobile-ID forms.

  The page shows that it is starting, gets the answer in `handle_async/3` under the name
  `{name, id}` and calls `answered/3` there. One step runs at a time, whichever method it
  is for.

  ## Cancel

  `cancel/2` is for a person who does not want to wait. The task is not killed: SK may
  have the request already, and the attempt may be stored a moment later, where the next
  click would find and resume it. The step is only dropped: `answered/3` has the attempt it
  made discarded and tells the page nothing. The next step may be started at once; it waits
  in its own task until the dropped one is out of the way. One that is cancelled while it
  waits never asks SK.

  An attempt that cannot be discarded (`:kept`) could still be confirmed on the phone, and
  resumed by the next step. So the discard is tried again until it works, and the next step
  waits for that too; the page says meanwhile that the cancel did not work.

  A failure is reported by its kind only: the message of an exception, or the arguments
  of a call, could carry what the step was given.

  The task ends with its page. It has the page's language, which the text in the
  Smart-ID app and the address the app returns to are made in.
  """

  require Logger

  import Phoenix.LiveView, only: [put_private: 3, start_async: 3]

  alias Phoenix.LiveView.Socket
  alias PhoenixKit.Modules.Languages

  @steps :phoenix_kit_auth_smartid_start
  @no_steps %{running: nil, dropped: []}
  @poll_ms 25
  @discard_again_ms 2_000

  # The places of a step's flags, which its task and the task of the next step read.
  @cancelled 1
  @settled 2

  @doc """
  Runs `fun` as the async task `{name, id}`; does nothing while another one runs. `what`
  names the step in the log.
  """
  @spec run(Socket.t(), atom(), String.t(), (-> result)) :: Socket.t()
        when result: {:ok, term()} | {:error, atom()}
  def run(%Socket{} = socket, name, what, fun) do
    if running?(socket), do: socket, else: start(socket, name, what, fun)
  end

  defp start(socket, name, what, fun) do
    language = language()
    step = %{id: make_ref(), flags: :atomics.new(2, [])}
    before = List.first(steps(socket).dropped)

    socket
    |> put_steps(%{steps(socket) | running: step})
    |> start_async({name, step.id}, fn ->
      wait_for(before)
      unless_cancelled(step, fn -> guarded(what, language, fun) end)
    end)
  end

  # What a cancelled step answers reaches no page (`answered/3`).
  defp unless_cancelled(step, fun), do: if(flag?(step, @cancelled), do: :cancelled, else: fun.())

  @doc "Whether a step was started and has been neither answered nor cancelled."
  @spec running?(Socket.t()) :: boolean()
  def running?(%Socket{} = socket), do: steps(socket).running != nil

  @doc """
  The person does not wait for the running step any more. `discard` is given the uuid of
  the attempt it makes, if it makes one; it must not raise
  (`PhoenixKitAuthSmartID.Web.Watch.cancel/2` does not).
  """
  @spec cancel(Socket.t(), (String.t() -> :ok | :error)) :: Socket.t()
  def cancel(%Socket{} = socket, discard) when is_function(discard, 1) do
    case steps(socket) do
      %{running: nil} ->
        socket

      %{running: step, dropped: dropped} ->
        :atomics.put(step.flags, @cancelled, 1)
        put_steps(socket, %{running: nil, dropped: [Map.put(step, :discard, discard) | dropped]})
    end
  end

  @doc """
  The answer of the task `{name, id}` is here:

    * `:current` - the page waits for it;
    * `:dropped` - the step was cancelled, and its attempt, if it made one, is discarded.
      The next step may run;
    * `:kept` - the step was cancelled, but its attempt could not be discarded. This function
      is called again when that has been tried again.
  """
  @spec answered(Socket.t(), {atom(), reference()}, term()) ::
          {:current | :dropped | :kept, Socket.t()}
  def answered(%Socket{} = socket, {_name, id} = task, result) do
    %{running: running, dropped: dropped} = steps(socket)

    case Enum.split_with(dropped, &(&1.id == id)) do
      {[step], others} ->
        if discard(step, result) == :ok do
          :atomics.put(step.flags, @settled, 1)
          {:dropped, put_steps(socket, %{running: running, dropped: others})}
        else
          {:kept, discard_again(socket, task, result)}
        end

      {[], _dropped} ->
        {:current, put_steps(socket, %{running: nil, dropped: dropped})}
    end
  end

  defp discard(step, {:ok, {:ok, uuid}}), do: step.discard.(uuid)
  defp discard(_step, _no_attempt), do: :ok

  defp discard_again(socket, task, {:ok, made}) do
    start_async(socket, task, fn ->
      Process.sleep(@discard_again_ms)
      made
    end)
  end

  defp steps(%Socket{private: private}), do: Map.get(private, @steps, @no_steps)
  defp put_steps(socket, steps), do: put_private(socket, @steps, steps)

  defp flag?(step, flag), do: :atomics.get(step.flags, flag) == 1

  # The steps before that one are settled when it is: it has waited for them itself.
  defp wait_for(nil), do: :ok

  defp wait_for(step) do
    if flag?(step, @settled) do
      :ok
    else
      Process.sleep(@poll_ms)
      wait_for(step)
    end
  end

  # What core keeps on the process of a page, and `Routes.path/1` and gettext read.
  defp language do
    {Gettext.get_locale(PhoenixKitWeb.Gettext), Gettext.get_locale(PhoenixKitAuthSmartID.Gettext),
     Languages.request_default_language()}
  end

  defp put_language({core, own, default}) do
    Gettext.put_locale(PhoenixKitWeb.Gettext, core)
    Gettext.put_locale(PhoenixKitAuthSmartID.Gettext, own)
    Languages.put_request_default_language(default)
  end

  defp guarded(what, language, fun) do
    put_language(language)
    fun.()
  rescue
    error ->
      Logger.warning("PhoenixKitAuthSmartID: #{what} failed (#{kind(error)})")
      {:error, :raised}
  catch
    kind, _value ->
      Logger.warning("PhoenixKitAuthSmartID: #{what} failed (#{kind})")
      {:error, :raised}
  end

  defp kind(%module{}), do: inspect(module)
end
