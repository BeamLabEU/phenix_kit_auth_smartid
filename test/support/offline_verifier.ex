defmodule PhoenixKitAuthSmartID.Test.OfflineVerifier do
  @moduledoc false
  # `PhoenixKitAuthSmartID.Verifier` with the revocation check left out, for the
  # tests of the OTHER checks: their certificates are recorded or generated,
  # carry no live OCSP responder, and are judged at a clock that is not now. The
  # check itself is exercised in `revocation_test.exs`, `verifier_revocation_test.exs`
  # and the `:demo` tests, which talk to SK's demo responders. Leaving it out
  # is said by name in every file that uses this module (`alias ..., as: Verifier`).

  alias PhoenixKitAuthSmartID.Verifier

  def verify(response, expected, clock, opts \\ []),
    do: Verifier.verify(response, expected, clock, Keyword.put_new(opts, :revocation, :skip))

  def verify_mobile_id(response, expected, clock, opts \\ []),
    do:
      Verifier.verify_mobile_id(
        response,
        expected,
        clock,
        Keyword.put_new(opts, :revocation, :skip)
      )

  defdelegate verify_session_secret_digest(secret, digest), to: Verifier
  defdelegate verify_user_challenge(verifier, challenge), to: Verifier
end
