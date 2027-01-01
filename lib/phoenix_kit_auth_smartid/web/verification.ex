defmodule PhoenixKitAuthSmartID.Web.Verification do
  @moduledoc """
  The one place that runs `PhoenixKitAuthSmartID.Verifier` on the answer SK gave for
  a stored attempt: the poller of a page (QR completions) and the Web2App
  callback (`PhoenixKitAuthSmartID.Web.CallbackAnswer`) both go through it, so
  the expectation, the clock and the trust set are the same in both.

  The poller accepts the flow type `QR` only; the callback accepts `Web2App`
  only and adds the two checks that need what the app put in the callback URL:
  `sessionSecretDigest` and `userChallengeVerifier`, in the
  order of SK's "Response verification" page (the digest first, before SK is
  asked at all, the answer checked before the user challenge, the rest of the
  verification last).

  Every failure is an atom naming the category, for the log.
  """

  alias PhoenixKitAuthSmartID.Attempts
  alias PhoenixKitAuthSmartID.Identity
  alias PhoenixKitAuthSmartID.Overrides
  alias PhoenixKitAuthSmartID.Schemas.Attempt
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Verifier
  alias PhoenixKitAuthSmartID.Verifier.EndResult

  @doc """
  Verifies `response` for `attempt`, accepting the flow types in
  `opts[:flow_types]` (default `["QR"]`). A Mobile-ID attempt goes to
  `PhoenixKitAuthSmartID.Verifier.verify_mobile_id/4` (it has no flow types).
  """
  @spec verify(Attempt.t(), term(), keyword()) :: {:ok, Identity.t()} | {:error, atom()}
  def verify(attempt, response, opts \\ [])

  def verify(%Attempt{method: :mobile_id} = attempt, response, _opts) do
    clock = Overrides.flow_option(:clock, &DateTime.utc_now/0)

    with {:ok, expectation} <- Attempts.expectation(attempt) do
      Verifier.verify_mobile_id(response, expectation, clock, verifier_opts(:mobile_id_trust))
    end
  end

  def verify(%Attempt{} = attempt, response, opts) do
    clock = Overrides.flow_option(:clock, &DateTime.utc_now/0)

    with {:ok, expectation} <- Attempts.expectation(attempt, Keyword.take(opts, [:flow_types])) do
      Verifier.verify(response, expectation, clock, verifier_opts(:trust))
    end
  end

  # What every verification is given besides the answer: the trust set a test
  # replaces (`trust_key`), and how revocation is checked. The mode comes from
  # the setting, and the verifier forces enforcement in production whatever it
  # says; `:skip` and `:fetch` are test seams of `PhoenixKitAuthSmartID.Overrides`.
  defp verifier_opts(trust_key) do
    trust =
      case Overrides.flow_option(trust_key, nil) do
        nil -> []
        trust -> [trust: trust]
      end

    [revocation: revocation()] ++ trust
  end

  defp revocation do
    case Overrides.flow_option(:revocation, nil) do
      :skip ->
        :skip

      nil ->
        [mode: Settings.ocsp_mode()] ++ fetch()

      keyword when is_list(keyword) ->
        keyword ++ fetch()
    end
  end

  defp fetch do
    seam(:ocsp_fetch, :fetch) ++ seam(:crl_fetch, :crl_fetch)
  end

  defp seam(flow_key, key) do
    case Overrides.flow_option(flow_key, nil) do
      nil -> []
      fun -> [{key, fun}]
    end
  end

  @doc """
  The first check of a Web2App return, which needs nothing from SK: the
  `sessionSecretDigest` of the callback URL against the stored session secret.
  """
  @spec verify_session_secret_digest(Attempt.t(), term()) :: :ok | {:error, atom()}
  def verify_session_secret_digest(%Attempt{} = attempt, session_secret_digest),
    do: Verifier.verify_session_secret_digest(attempt.session_secret, session_secret_digest)

  @doc """
  The rest of a Web2App return, once the digest is checked: the answer is a
  complete one, the `userChallengeVerifier` of the callback URL matches its
  `userChallenge`, then the full verification for the flow type `Web2App`.
  """
  @spec verify_web2app_answer(Attempt.t(), term(), term()) ::
          {:ok, Identity.t()} | {:error, atom()}
  def verify_web2app_answer(%Attempt{} = attempt, response, user_challenge_verifier) do
    with :ok <- answered(response),
         :ok <-
           Verifier.verify_user_challenge(user_challenge_verifier, user_challenge(response)) do
      verify(attempt, response, flow_types: ["Web2App"])
    end
  end

  @doc """
  A refusal reason as the log may carry it: a category name only (a failed poll
  is `poll_failed:<atom>`), never data of a response.
  """
  @spec category(term()) :: String.t()
  def category({:poll_failed, category}) when is_atom(category), do: "poll_failed:#{category}"
  def category(reason) when is_atom(reason), do: Atom.to_string(reason)
  def category(_reason), do: "unknown"

  defp answered(%{"state" => "COMPLETE", "result" => %{"endResult" => "OK"}}), do: :ok

  defp answered(%{"state" => "COMPLETE", "result" => %{"endResult" => result}}),
    do: {:error, EndResult.category(:smart_id, result)}

  defp answered(%{"state" => "COMPLETE"}), do: {:error, :end_result_not_ok}
  defp answered(%{"state" => _other}), do: {:error, :session_not_complete}
  defp answered(_response), do: {:error, :malformed_response}

  defp user_challenge(%{"signature" => %{"userChallenge" => challenge}}), do: challenge
  defp user_challenge(_response), do: nil
end
