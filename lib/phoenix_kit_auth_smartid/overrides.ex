defmodule PhoenixKitAuthSmartID.Overrides do
  @moduledoc false
  # Test seams (a verifier `:trust` set, a client `:base_url` and `:cacerts`)
  # replace what production pins down in code. They are honoured only when the
  # package was COMPILED with `config :phoenix_kit_auth_smartid,
  # allow_test_overrides: true`, which this repository's own config sets for
  # the test environment only. Runtime configuration cannot switch them on.

  @allowed Application.compile_env(:phoenix_kit_auth_smartid, :allow_test_overrides, false)

  @spec allowed?(term()) :: boolean()
  def allowed?(flag \\ @allowed), do: flag == true

  @doc """
  A test seam of the sign-in flow (`PhoenixKitAuthSmartID.Web.*`), read from
  `config :phoenix_kit_auth_smartid, :test_flow` (a keyword list) only when the
  package was compiled with the flag; otherwise always `default`.

  Keys: `:client` (the module standing in for `PhoenixKitAuthSmartID.Client`),
  `:trust` (a verifier trust set), `:clock` (a zero-arity function), `:tls_clock` (the same
  for the dates of the TLS pins, which TLS holds against the clock of the machine), `:poll_ms`
  (the pause between polls and QR refreshes), `:idle_ms` and `:pool_timeout`
  (how long `PhoenixKitAuthSmartID.Client` waits for a pooled connection) and
  `:request_timeout` (the bound on a whole client call, ms) and
  `:callback_wait_ms` (how long the Web2App callback waits for SK to report the
  session complete, ms), `:mobile_id_client` and `:mobile_id_trust` (the same
  two for Mobile-ID), `:mobile_id_poll_timeout_ms` (the `timeoutMs` of a
  Mobile-ID long poll) and `:failure_floor_ms` (the least time a Mobile-ID
  attempt takes to report a failure) and `:expiry_signal_store` (the function
  that writes what the expiry signal last told, of one argument), `:ocsp_fetch`
  and `:crl_fetch` (the stand-ins for the HTTP calls of the revocation check). This is
  the ONLY place the key is read.
  """
  @spec flow_option(atom(), term(), term()) :: term()
  def flow_option(key, default, flag \\ @allowed) do
    if allowed?(flag) do
      :phoenix_kit_auth_smartid
      |> Application.get_env(:test_flow, [])
      |> Keyword.get(key, default)
    else
      default
    end
  end

  @doc """
  The function that stands in for the whole OCSP probe of the production
  readiness check (`PhoenixKitAuthSmartID.Readiness`): it takes the method and
  answers like `PhoenixKitAuthSmartID.Revocation.probe/2`. A test seam read from
  `config :phoenix_kit_auth_smartid, :readiness_probe` under the same compile flag;
  `nil` otherwise, which means the real probe. The suite's own config sets one
  that refuses, so that no test can reach SK's production responder by
  forgetting to stub it. (A probe that succeeds cannot be built offline: the
  answer must be signed by SK's production CA. The probe itself is tested
  against generated responders, with the demo CA, in `revocation_test.exs`.)
  """
  @spec readiness_probe(term()) :: (atom() -> {:ok, term()} | {:error, atom()}) | nil
  def readiness_probe(flag \\ @allowed) do
    if allowed?(flag), do: Application.get_env(:phoenix_kit_auth_smartid, :readiness_probe)
  end
end
