defmodule PhoenixKitAuthSmartID.Web.CallbackAnswer do
  @moduledoc """
  What SK and the app say of an attempt that the callback of the app link has taken: the same
  for a sign-in (`PhoenixKitAuthSmartID.Web.CallbackController`) and for a link
  (`PhoenixKitAuthSmartID.Web.CallbackLink`), which differ in whom they let come this far and in
  what they do with the result. In order:

    1. `sessionSecretDigest`: it needs only the stored session secret and the URL, nothing
       from SK, so a wrong one costs no SK call;
    2. SK is asked for the session here (the page with the LiveView may be dead while the app
       is in front), for a bounded time, because the answer may not be ready the instant the
       browser returns;
    3. the answer, `userChallengeVerifier`, then the full verifier for the flow type
       `Web2App` and the callback URL exactly as it was sent
       (`PhoenixKitAuthSmartID.Web.Verification`).
  """

  alias PhoenixKitAuthSmartID.Attempts
  alias PhoenixKitAuthSmartID.Overrides
  alias PhoenixKitAuthSmartID.Schemas.Attempt
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Web.Verification

  # How long SK is waited for to report the session complete, and the longest single long
  # poll inside that time.
  @wait_ms 10_000
  @max_poll_ms 5_000
  @min_poll_ms 1_000
  @pause_ms 250

  @doc "The attempt with its verified `:result`. `params` are those of the callback URL."
  @spec verified(Attempt.t(), map()) :: {:ok, Attempt.t()} | {:error, term()}
  def verified(%Attempt{} = attempt, params) do
    with :ok <-
           Verification.verify_session_secret_digest(attempt, params["sessionSecretDigest"]),
         {:ok, response} <- answer(attempt),
         {:ok, identity} <-
           Verification.verify_web2app_answer(attempt, response, params["userChallengeVerifier"]),
         {:ok, result} <- Attempts.verified_result(attempt, identity),
         do: {:ok, %{attempt | result: result}}
  end

  defp answer(attempt) do
    client = Overrides.flow_option(:client, PhoenixKitAuthSmartID.Client)
    wait_ms = Overrides.flow_option(:callback_wait_ms, @wait_ms)

    with {:ok, config} <- Settings.client_config(attempt.environment) do
      await(client, config, attempt.sid_session_id, now_ms() + wait_ms)
    end
  end

  # No transaction and no connection is held while SK answers. A session that is
  # still running, or a call that failed, is asked again until the time is up.
  defp await(client, config, session_id, deadline) do
    started = now_ms()
    timeout = (deadline - started) |> max(@min_poll_ms) |> min(@max_poll_ms)

    case client.get_session_status(config, session_id, timeout) do
      {:ok, %{state: "RUNNING"}} -> retry(client, config, session_id, deadline, started, nil)
      {:ok, %{response: response}} -> {:ok, response}
      {:error, category} -> retry(client, config, session_id, deadline, started, category)
    end
  end

  defp retry(client, config, session_id, deadline, started, last_error) do
    cond do
      now_ms() >= deadline and last_error == nil ->
        {:error, :session_not_complete}

      now_ms() >= deadline ->
        {:error, {:poll_failed, last_error}}

      true ->
        Process.sleep(max(@pause_ms - (now_ms() - started), 0))
        await(client, config, session_id, deadline)
    end
  end

  defp now_ms, do: System.monotonic_time(:millisecond)
end
