defmodule PhoenixKitAuthSmartID.Web.MobileIdSubmit do
  @moduledoc """
  The submit of a Mobile-ID form, taken off the LiveView's own process.

  A LiveView that crashes writes the last message it received to the log, and for
  as long as the submit is that message it carries the phone number and the personal
  code that were typed. So the event that carries them does nothing that can fail
  and changes nothing on the page (a page that did not change is not rendered):
  `run/4` hands the values to a task and sends the page a message of its own. What
  the page renders, it renders for that message or for the answer of the task,
  and neither holds what was typed.

  The task is `PhoenixKitAuthSmartID.Web.StartTask`'s, which reports a failure by its kind
  only: the message of an exception, or the arguments of a call, could carry the values.

  The page handles `{:smart_id, :starting}` in `handle_info/2` and
  `{:mobile_id_submit, id}` in `handle_async/3`, and calls `StartTask.answered/3` there.
  """

  alias Phoenix.LiveView.Socket
  alias PhoenixKitAuthSmartID.Web.StartTask

  @doc """
  Runs `fun` with the typed phone number and personal code of `params`. A submit
  while a start of either method runs is ignored. `what` names the step in the log.
  """
  @spec run(Socket.t(), term(), String.t(), (term(), term() -> result)) :: Socket.t()
        when result: {:ok, term()} | {:error, atom()}
  def run(%Socket{} = socket, params, what, fun) do
    if StartTask.running?(socket) do
      socket
    else
      phone = field(params, "phone")
      code = field(params, "code")
      send(self(), {:smart_id, :starting})
      StartTask.run(socket, :mobile_id_submit, what, fn -> fun.(phone, code) end)
    end
  end

  defp field(params, key) when is_map(params), do: Map.get(params, key)
  defp field(_params, _key), do: nil
end
