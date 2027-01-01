defmodule PhoenixKitAuthSmartID.Revocation do
  @moduledoc """
  Whether an authentication certificate has been revoked: the step of both
  verifiers (`PhoenixKitAuthSmartID.Verifier`) that runs after the certificate chain
  has been accepted.

  ## What SK's documentation says

  Smart-ID, RP API v3, "Response verification"
  (<https://sk-eid.github.io/smart-id-documentation/rp-api/response_verification.html>):
  "Verify that the certificate has not been revoked. This check should be performed
  using the Online Certificate Status Protocol (OCSP), utilizing the Authority
  Information Access (AIA) extension within the certificate to locate the OCSP
  responder URL. If OCSP fails or is unavailable, Certificate Revocation List (CRL)
  checking should be used as a fallback."

  Mobile-ID, MID REST API (<https://github.com/SK-EID/MID>, 3.3.6): the
  verification list names "not expired" and "signed by trusted certificate
  authority" and no revocation check, and 5.1 says "MID-REST doesn't perform any
  OCSP requests". The old DDS service did OCSP during authentication and MID
  does not (DDS-to-MID migration table), so a relying party that wants revocation
  has to ask itself. This module does, for both methods.

  ## What is done

  For the end-entity certificate: an OCSP request (nonce, SHA-1 `CertID`, the
  only hash SK supports) to the responder named in the certificate's own AIA, one
  request per sign-in, and `PhoenixKitAuthSmartID.Ocsp.verify_response/4` judges the
  answer. Nothing is cached: SK's responders send no `nextUpdate`, so there is
  nothing to bound a cache by.

  The URL is taken from a certificate that has already chained to our anchors, and is
  still restricted: `http`/`https`, each on its own default port only (no
  `http://host:443/`), no credentials, and only a host of SK's OCSP service for the
  environment (`aia.sk.ee`, `ocsp.sk.ee`; for the demo `aia.demo.sk.ee`,
  `demo.sk.ee`). Redirects are not followed.

  ## Modes

    * `:enforce` - anything but `good` refuses the sign-in, an unreachable
      responder included (fail closed). The only mode of `:prod`, whatever the
      caller asks for: the mode setting cannot loosen production.
    * `:best_effort` (demo only) - a responder that cannot be reached, that
      answers `unavailable`, or that does not know the certificate (SK says its
      demo AIA responders do not know every demo certificate) lets the sign-in
      through, with a warning that names the category. A certificate that is
      REVOKED, one that SK says it never issued, or an answer that fails any check
      (signature, nonce, age, serial), still refuses it.
    * `:off` (demo only) - no check.

  The issuing CA is checked first, against the CRL of the root above it
  (`PhoenixKitAuthSmartID.Crl`): SK's OCSP service for CAs (`ocsp.sk.ee`) is open to
  registered IP addresses only, but each issuing CA names its root's free CRL in
  its own certificate. The anchors for it come from the `:anchors` option (the
  verifier passes the trust set's). The same modes apply: a list that cannot be
  fetched is `:crl_unreachable` (production and `:enforce` refuse; demo
  `:best_effort` lets it through with a warning), and a list that fails any
  check, or names the CA, always refuses.

  ## Errors

  Atoms: the `ocsp_*` ones of `PhoenixKitAuthSmartID.Ocsp`, plus `ocsp_revoked`,
  `ocsp_not_issued` (a revocation too: SK has no record of the certificate, which its demo
  says of every certificate that was not uploaded to it), `ocsp_unknown`,
  `ocsp_unreachable` and `ocsp_no_responder`, and the `crl_*` ones of
  `PhoenixKitAuthSmartID.Crl`.
  """

  require Logger

  alias PhoenixKitAuthSmartID.Crl
  alias PhoenixKitAuthSmartID.Ocsp
  alias PhoenixKitAuthSmartID.Ocsp.Transport
  alias PhoenixKitAuthSmartID.Overrides
  alias PhoenixKitAuthSmartID.Trust

  @type mode :: :enforce | :best_effort | :off
  @type environment :: :demo | :prod
  @type method :: :smart_id | :mobile_id

  @hosts %{
    prod: ["aia.sk.ee", "ocsp.sk.ee"],
    demo: ["aia.demo.sk.ee", "demo.sk.ee"]
  }

  # A scheme only with its own default port: `http://host:443/` is refused.
  @schemes_and_ports [{"http", 80}, {"https", 443}]

  # What a demo `:best_effort` lets through: the service could not say, or
  # does not know the certificate. Never an answer that failed a check.
  @soft [
    :ocsp_unreachable,
    :ocsp_not_successful,
    :ocsp_no_responder,
    :ocsp_unknown,
    :crl_unreachable
  ]

  @doc "The modes a setting may name."
  @spec modes() :: [mode()]
  def modes, do: [:enforce, :best_effort, :off]

  @doc """
  Checks `cert_der`, issued by `issuer_der`. Options (`:environment` and `:now`
  are required):

    * `:environment` - `:demo` or `:prod`
    * `:now` - the injected clock (a `DateTime`)
    * `:mode` - see the moduledoc (default `:enforce`; ignored in `:prod`)
    * `:anchors` - the trust anchors (DER) of the verification: the issuing CA is
      checked against the CRL of the one that issued it (`PhoenixKitAuthSmartID.Crl`)
    * `:fetch` - a `(url, request_der -> {:ok, binary} | {:error, atom})`
      standing in for the HTTP call. A test seam: honoured only in a build
      compiled with `allow_test_overrides: true`; elsewhere it gives
      `{:error, :bad_revocation}`.
    * `:crl_fetch` and `:crl_cache` - the same seam for the CRL of the issuing CA
      (`(url -> {:ok, binary} | {:error, atom})`) and the name of the memory its
      verified lists are kept in; see `PhoenixKitAuthSmartID.Crl.check_issuer/3`.
  """
  @spec check(binary(), binary(), keyword()) :: :ok | {:error, atom()}
  def check(cert_der, issuer_der, opts) when is_binary(cert_der) and is_binary(issuer_der) do
    environment = Keyword.fetch!(opts, :environment)

    with {:ok, fetch} <- fetcher(opts),
         {:ok, mode} <- mode(environment, Keyword.get(opts, :mode, :enforce)) do
      run(mode, environment, cert_der, issuer_der, fetch, Keyword.fetch!(opts, :now), opts)
    end
  end

  defp run(:off, _environment, _cert, _issuer, _fetch, _now, _opts), do: :ok

  # The issuing CA first (its list is free and kept), then the certificate.
  defp run(mode, environment, cert_der, issuer_der, fetch, now, opts) do
    with :ok <- issuing_ca(mode, environment, issuer_der, now, opts) do
      case ask(environment, cert_der, issuer_der, fetch, now) do
        {:ok, :good} -> :ok
        {:ok, :revoked} -> {:error, :ocsp_revoked}
        {:ok, :not_issued} -> {:error, :ocsp_not_issued}
        {:ok, :unknown} -> leniently(mode, :ocsp_unknown)
        {:error, reason} -> leniently(mode, reason)
      end
    end
  end

  defp issuing_ca(mode, environment, issuer_der, now, opts) do
    case Crl.check_issuer(
           issuer_der,
           Keyword.get(opts, :anchors, []),
           crl_options(environment, now, opts)
         ) do
      :ok -> :ok
      {:error, reason} -> leniently(mode, reason)
    end
  end

  defp crl_options(environment, now, opts) do
    [environment: environment, now: now] ++
      for {from, to} <- [crl_fetch: :fetch, crl_cache: :cache],
          Keyword.has_key?(opts, from),
          do: {to, Keyword.fetch!(opts, from)}
  end

  defp leniently(:best_effort, reason) when reason in @soft do
    Logger.warning("PhoenixKitAuthSmartID: revocation not checked (#{reason}); demo, best effort")
    :ok
  end

  defp leniently(_mode, reason), do: {:error, reason}

  defp ask(environment, cert_der, issuer_der, fetch, now) do
    with {:ok, url} <- responder_url(environment, cert_der),
         {:ok, serial} <- Ocsp.serial(cert_der) do
      exchange(url, issuer_der, serial, fetch, now)
    end
  end

  defp exchange(url, issuer_der, serial, fetch, now) do
    with {:ok, %{request: request, nonce: nonce}} <- Ocsp.request(issuer_der, serial),
         {:ok, response} <- fetch_response(fetch, url, request) do
      Ocsp.verify_response(response, %{issuer: issuer_der, serial: serial, nonce: nonce}, now)
    end
  end

  # The fetcher is a seam and must not be able to crash a sign-in: whatever it
  # does wrong is "unreachable".
  defp fetch_response(fetch, url, request) do
    case fetch.(url, request) do
      {:ok, response} when is_binary(response) -> {:ok, response}
      _ -> {:error, :ocsp_unreachable}
    end
  rescue
    _ -> {:error, :ocsp_unreachable}
  catch
    _kind, _value -> {:error, :ocsp_unreachable}
  end

  @doc """
  The first responder URL of the certificate that SK's OCSP service for
  `environment` may be reached at, or `{:error, :ocsp_no_responder}`.
  """
  @spec responder_url(environment(), binary()) :: {:ok, String.t()} | {:error, :ocsp_no_responder}
  def responder_url(environment, cert_der) do
    case Enum.find(Ocsp.responder_urls(cert_der), &allowed_url?(environment, &1)) do
      nil -> {:error, :ocsp_no_responder}
      url -> {:ok, url}
    end
  end

  @doc false
  @spec allowed_url?(environment(), String.t()) :: boolean()
  def allowed_url?(environment, url) do
    case {Map.fetch(@hosts, environment), URI.parse(url)} do
      {{:ok, hosts}, %URI{scheme: scheme, host: host, port: port} = uri}
      when scheme in ["http", "https"] and is_binary(host) ->
        uri.userinfo == nil and uri.fragment == nil and {scheme, port} in @schemes_and_ports and
          String.downcase(host) in hosts

      _ ->
        false
    end
  end

  # ── the readiness probe ──────────────────────────────────────────────────

  @doc """
  One real OCSP exchange, to tell whether the responder of `environment` can be
  reached and its answers verified: a request for a serial number that SK never
  issued, under the bundled issuing CA of `method`. ANY valid answer (`good`,
  `unknown`, `not_issued` or `revoked`) proves it; the result is the verdict. Then
  the same issuing CA is checked against the CRL of its root (`PhoenixKitAuthSmartID.Crl`),
  which must be fetched, verified and not name it: the other half of what a
  sign-in needs from SK. Production is never contacted by a test of this
  package, which passes `:fetch` and `:crl_fetch`.

  Options: `:method` (default `:smart_id`), `:now` (default the system clock),
  `:fetch`, `:crl_fetch` and `:crl_cache` (as for `check/3`) and `:priv_dir` (as
  for `PhoenixKitAuthSmartID.Trust`).
  """
  @spec probe(environment(), keyword()) :: {:ok, Ocsp.verdict()} | {:error, atom()}
  def probe(environment, opts \\ []) do
    method = Keyword.get(opts, :method, :smart_id)
    now = Keyword.get_lazy(opts, :now, &DateTime.utc_now/0)

    with {:ok, fetch} <- fetcher(opts),
         {:ok, %{issuer: issuer, url: url}} <-
           Trust.ocsp_probe(environment, opts_for(opts, method)),
         {:ok, %{anchors: anchors}} <- Trust.get(environment, opts_for(opts, method)),
         true <- allowed_url?(environment, url) || {:error, :ocsp_no_responder},
         {:ok, verdict} <- exchange(url, issuer, probe_serial(), fetch, now),
         :ok <-
           Crl.check_issuer(issuer, anchors, crl_options(environment, now, opts)) do
      {:ok, verdict}
    else
      {:error, _} = error -> error
      _ -> {:error, :ocsp_no_responder}
    end
  end

  defp opts_for(opts, method), do: [method: method] ++ Keyword.take(opts, [:priv_dir])

  # 120 random bits: never an issued serial
  defp probe_serial, do: :crypto.strong_rand_bytes(15) |> :binary.decode_unsigned()

  # ── internals ────────────────────────────────────────────────────────────

  defp mode(:prod, _requested), do: {:ok, :enforce}
  defp mode(:demo, mode) when mode in [:enforce, :best_effort, :off], do: {:ok, mode}
  defp mode(_environment, _mode), do: {:error, :bad_revocation}

  defp fetcher(opts) do
    case Keyword.fetch(opts, :fetch) do
      :error -> {:ok, &Transport.fetch/2}
      {:ok, fun} when is_function(fun, 2) -> if Overrides.allowed?(), do: {:ok, fun}, else: bad()
      {:ok, _} -> bad()
    end
  end

  defp bad, do: {:error, :bad_revocation}
end
