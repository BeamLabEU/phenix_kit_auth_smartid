defmodule PhoenixKitAuthSmartID.Verifier do
  @moduledoc """
  Verification of a Smart-ID authentication session response (RP API v3,
  ACSP_V2): the only place that can produce a `PhoenixKitAuthSmartID.Identity`.

  `verify/4` takes the decoded `GET /v3/session/{id}` response, the data stored
  for the attempt (`PhoenixKitAuthSmartID.Verifier.Expectation`) and a clock, and
  returns `{:ok, %Identity{}}` or `{:error, reason}`. It has no hidden inputs: no
  system clock, no system trust store (the only file access is reading the
  bundled certificates from `priv/certs`), and it never raises on malformed
  input. Its one use of the network is the last check, the revocation status of
  the certificate (`PhoenixKitAuthSmartID.Revocation`: one OCSP request to SK's
  responder, and the CRL of the root above the issuing CA, kept in memory), which
  it cannot skip: see the `:revocation` option.

  The checks, in this order:

    * state `COMPLETE`, end result `OK`, protocol `ACSP_V2`, `cert` and
      `signature` present;
    * `flowType` is one of the flow types offered in this attempt, the hash
      algorithm is the requested one (when the expectation says which) and the
      interaction type used is one of those offered; the values that go into the
      signed payload have the documented shape;
    * `cert.certificateLevel` is `QUALIFIED`;
    * the end-entity certificate chains, through an allowed issuer, to OUR
      anchors for the environment; all validity periods checked against the
      injected clock;
    * the certificate profile: both Smart-ID policy OIDs, `digitalSignature` key
      usage, and the purpose in either of the two forms SK issued (since April 2025 and
      before, see `PhoenixKitAuthSmartID.Verifier.Certificate.check_profile/1`);
    * signature parameters from the allowlist, then the RSA-PSS signature over
      the payload rebuilt from the stored attempt data and the scheme name of
      the environment;
    * identity from `serialNumber`, `givenName`, `surname`, `C` only: type
      `PNO`, the country in the code equals `C`, `C` is allowed;
    * the certificate has not been revoked (OCSP, last, so that every offline
      check has passed before SK's responder is asked about a certificate).

  For Web2App the two digest checks are separate functions,
  `verify_session_secret_digest/2` and `verify_user_challenge/2`. They follow the
  documented formulas, and the `:demo` tests hold that SK's demo environment
  produces values that match them.

  `verify_mobile_id/4` is the same for a Mobile-ID response (see there).

  Every failure is an atom, which callers may log as a category
  (`PhoenixKitAuthSmartID.Verifier.EndResult` has those of SK's own end results). What a
  person is told of it is for `PhoenixKitAuthSmartID.Web.Reason`.
  """

  alias PhoenixKitAuthSmartID.DeviceLink
  alias PhoenixKitAuthSmartID.Identity
  alias PhoenixKitAuthSmartID.IdentityHash
  alias PhoenixKitAuthSmartID.Overrides
  alias PhoenixKitAuthSmartID.Revocation
  alias PhoenixKitAuthSmartID.Trust
  alias PhoenixKitAuthSmartID.Verifier.Certificate
  alias PhoenixKitAuthSmartID.Verifier.EndResult
  alias PhoenixKitAuthSmartID.Verifier.Expectation
  alias PhoenixKitAuthSmartID.Verifier.MobileIdExpectation
  alias PhoenixKitAuthSmartID.Verifier.MobileIdSignature
  alias PhoenixKitAuthSmartID.Verifier.Signature
  alias PhoenixKitAuthSmartID.Verifier.Subject

  @type clock :: DateTime.t() | (-> DateTime.t())
  @type reason :: atom()

  @doc """
  Verifies a session response.

  `clock` is a `DateTime` or a zero-arity function returning one. Options:

    * `:trust` - a trust set (`%{anchors: [der], issuers: [der]}`) to use
      instead of `PhoenixKitAuthSmartID.Trust.get/1`. A test seam: it is honoured
      only in a build compiled with `allow_test_overrides: true` (this
      repository's test environment); anywhere else passing it gives
      `{:error, :bad_trust}`, so production can never verify against anchors
      other than the fingerprint-checked bundled ones.
    * `:revocation` - how the revocation check runs: a keyword list for
      `PhoenixKitAuthSmartID.Revocation.check/3` (`:mode`, `:fetch`, `:crl_fetch`, `:crl_cache`), by default
      `[]`, which is `mode: :enforce`: any answer but `good`, an unreachable
      responder included, refuses the certificate. `:skip` leaves the check out
      and, like `:trust`, is honoured only in a build compiled with
      `allow_test_overrides: true` (elsewhere `{:error, :bad_revocation}`).
  """
  @spec verify(term(), Expectation.t(), clock(), keyword()) ::
          {:ok, Identity.t()} | {:error, reason()}
  def verify(response, expected, clock, opts \\ [])

  def verify(response, %Expectation{} = expected, clock, opts) do
    with {:ok, now} <- now(clock),
         :ok <- check_response(response),
         :ok <- check_fields(response),
         :ok <- check_flow_type(response, expected),
         :ok <- check_hash_requested(response, expected),
         :ok <- check_interaction_offered(response, expected),
         :ok <- check_level(response),
         {:ok, trust} <- trust(expected, :smart_id, opts),
         {:ok, der} <- decode_certificate(response),
         {:ok, cert} <- Certificate.decode(der),
         {:ok, issuer} <-
           Certificate.validate_chain_issuer(der, trust, now, tolerate_issuer_key_usage: true),
         :ok <- Certificate.check_profile(cert),
         {:ok, key} <- Certificate.rsa_public_key(cert),
         :ok <- verify_signature(response, expected, key),
         {:ok, attributes} <- Certificate.subject_attributes(cert),
         {:ok, subject} <- Subject.identity(attributes, expected.allowed_countries),
         :ok <- check_revocation(der, issuer, trust, expected.environment, now, opts) do
      {:ok, build_identity(subject, response, expected)}
    end
  rescue
    _ -> {:error, :malformed_response}
  catch
    _kind, _value -> {:error, :malformed_response}
  end

  def verify(_response, _expected, _clock, _opts), do: {:error, :malformed_response}

  # The revocation status of the end-entity certificate, last: SK's responder
  # is asked only about a certificate every other check has accepted. The issuing
  # CA is checked in the same step, against the CRL of the trust anchor above it.
  defp check_revocation(der, issuer, trust, environment, now, opts) do
    case Keyword.get(opts, :revocation, []) do
      :skip ->
        if Overrides.allowed?(), do: :ok, else: {:error, :bad_revocation}

      revocation when is_list(revocation) ->
        Revocation.check(
          der,
          issuer,
          Keyword.merge(revocation, environment: environment, now: now, anchors: trust.anchors)
        )

      _ ->
        {:error, :bad_revocation}
    end
  end

  defp now(%DateTime{} = now), do: {:ok, now}
  defp now(fun) when is_function(fun, 0), do: now(fun.())
  defp now(_), do: {:error, :bad_clock}

  defp check_response(%{"state" => state}) when state != "COMPLETE",
    do: {:error, :session_not_complete}

  defp check_response(%{"result" => %{"endResult" => result}}) when result != "OK",
    do: {:error, EndResult.category(:smart_id, result)}

  defp check_response(%{"signatureProtocol" => protocol}) when protocol != "ACSP_V2",
    do: {:error, :bad_signature_protocol}

  defp check_response(%{
         "state" => "COMPLETE",
         "result" => %{"endResult" => "OK"},
         "signatureProtocol" => "ACSP_V2",
         "interactionTypeUsed" => used,
         "cert" => %{"value" => cert, "certificateLevel" => level},
         "signature" =>
           %{
             "value" => value,
             "serverRandom" => server_random,
             "userChallenge" => user_challenge,
             "flowType" => flow
           } = signature
       })
       when is_binary(used) and is_binary(cert) and is_binary(level) and is_binary(value) and
              is_binary(server_random) and is_binary(user_challenge) and is_binary(flow) and
              is_map(signature),
       do: :ok

  defp check_response(_), do: {:error, :malformed_response}

  # The values that are joined with "|" into the signed payload, and the signature
  # itself, must have the documented shape and a bounded size.
  @server_random ~r/\A[A-Za-z0-9+\/]{24,512}={0,2}\z/
  @user_challenge ~r/\A[A-Za-z0-9_-]{22,128}\z/

  defp check_fields(%{
         "interactionTypeUsed" => used,
         "signature" => %{"serverRandom" => random, "userChallenge" => challenge}
       }) do
    if Regex.match?(@server_random, random) and Regex.match?(@user_challenge, challenge) and
         Regex.match?(~r/\A[A-Za-z0-9]{1,64}\z/, used),
       do: :ok,
       else: {:error, :malformed_response}
  end

  defp check_flow_type(%{"signature" => %{"flowType" => flow}}, %Expectation{flow_types: offered}) do
    if flow in offered, do: :ok, else: {:error, :flow_type_not_offered}
  end

  defp check_hash_requested(_response, %Expectation{hash_algorithm: nil}), do: :ok

  defp check_hash_requested(
         %{"signature" => %{"signatureAlgorithmParameters" => %{"hashAlgorithm" => hash}}},
         %Expectation{hash_algorithm: hash}
       ),
       do: :ok

  defp check_hash_requested(_response, _expected), do: {:error, :hash_algorithm_mismatch}

  # The interaction type the user used must be one of those we offered. The
  # types are read from the stored `interactions` string, the very string that
  # was sent.
  defp check_interaction_offered(%{"interactionTypeUsed" => used}, %Expectation{
         interactions: interactions
       }) do
    if used in offered_interaction_types(interactions),
      do: :ok,
      else: {:error, :interaction_not_offered}
  end

  defp offered_interaction_types(interactions) do
    with {:ok, json} <- Base.decode64(interactions),
         {:ok, list} when is_list(list) <- JSON.decode(json) do
      for %{"type" => type} when is_binary(type) <- list, do: type
    else
      _ -> []
    end
  end

  defp check_level(%{"cert" => %{"certificateLevel" => "QUALIFIED"}}), do: :ok
  defp check_level(_), do: {:error, :certificate_level_not_qualified}

  defp trust(%{environment: env}, method, opts) do
    case Keyword.fetch(opts, :trust) do
      {:ok, %{anchors: _, issuers: _} = trust} ->
        if Overrides.allowed?(), do: {:ok, trust}, else: {:error, :bad_trust}

      {:ok, _} ->
        {:error, :bad_trust}

      :error ->
        load_trust(env, method)
    end
  end

  defp load_trust(env, method) do
    case Trust.get(env, method: method) do
      {:ok, trust} -> {:ok, trust}
      {:error, _} -> {:error, :trust_unavailable}
    end
  end

  defp decode_certificate(%{"cert" => %{"value" => value}}), do: decode_certificate(value)

  defp decode_certificate(value) when is_binary(value) do
    case Base.decode64(value) do
      {:ok, der} when byte_size(der) > 0 -> {:ok, der}
      _ -> {:error, :bad_certificate}
    end
  end

  defp decode_certificate(_value), do: {:error, :bad_certificate}

  defp verify_signature(response, %Expectation{environment: env} = expected, key) do
    Signature.verify(response, expected, DeviceLink.scheme_name(env), key)
  end

  defp build_identity(subject, %{"cert" => %{"certificateLevel" => level}}, %Expectation{
         environment: env
       }) do
    %Identity{
      canonical: subject.canonical,
      country: subject.country,
      given_name: subject.given_name,
      surname: subject.surname,
      certificate_level: level,
      environment: env
    }
  end

  @max_certificate_chars 16_384
  @max_signature_chars 2_048

  @doc """
  Verifies a Mobile-ID authentication response (`GET /authentication/session/{id}`
  answer) against what was sent. Same contract as `verify/4`: never raises, one
  atom per failure. Options: `:trust` and `:revocation`, as for `verify/4`.

  The checks, in this order:

    1. state `COMPLETE`, result `OK`, the signature object and the certificate
       present and of a bounded size;
    2. the end-entity certificate chains, through an allowed issuer, to OUR
       Mobile-ID anchors for the environment (validity periods against the
       injected clock);
    3. the Mobile-ID certificate profile (NCP+ and an SK Mobile-ID policy,
       `digitalSignature` and not `nonRepudiation`);
    4. the signature over EXACTLY the hash that was sent, with the algorithm
       that the stored hash type and the key of the certificate give;
    5. the identity of the certificate: `serialNumber` is `PNO<CC>-<code>`
       with its prefix, the country is allowed, and the identity is the one
       that was typed (`:expected_identity_hash`, compared in constant time);
    6. the certificate has not been revoked (OCSP, last; the `:revocation`
       option of `verify/4` is the same here).
  """
  @spec verify_mobile_id(term(), MobileIdExpectation.t(), clock(), keyword()) ::
          {:ok, Identity.t()} | {:error, reason()}
  def verify_mobile_id(response, expected, clock, opts \\ [])

  def verify_mobile_id(response, %MobileIdExpectation{} = expected, clock, opts) do
    with {:ok, now} <- now(clock),
         {:ok, signature} <- check_mobile_id_response(response),
         {:ok, trust} <- trust(expected, :mobile_id, opts),
         {:ok, der} <- decode_certificate(response["cert"]),
         {:ok, cert} <- Certificate.decode(der),
         {:ok, issuer} <-
           Certificate.validate_chain_issuer(der, trust, now, tolerate_issuer_key_usage: true),
         :ok <- Certificate.check_mobile_id_profile(cert),
         {:ok, key} <- Certificate.signature_key(cert),
         :ok <-
           MobileIdSignature.verify(
             signature["value"],
             signature["algorithm"],
             expected.hash,
             expected.hash_type,
             key
           ),
         {:ok, attributes} <- Certificate.subject_attributes(cert),
         {:ok, subject} <-
           Subject.identity(attributes, expected.allowed_countries, require_pno: true),
         :ok <- check_entered_identity(subject, expected),
         :ok <- check_revocation(der, issuer, trust, expected.environment, now, opts) do
      {:ok, build_mobile_id_identity(subject, expected)}
    end
  rescue
    _ -> {:error, :malformed_response}
  catch
    _kind, _value -> {:error, :malformed_response}
  end

  def verify_mobile_id(_response, _expected, _clock, _opts), do: {:error, :malformed_response}

  defp check_mobile_id_response(%{"state" => state}) when state != "COMPLETE",
    do: {:error, :session_not_complete}

  defp check_mobile_id_response(%{"result" => result}) when result != "OK",
    do: {:error, EndResult.category(:mobile_id, result)}

  defp check_mobile_id_response(%{
         "state" => "COMPLETE",
         "result" => "OK",
         "cert" => cert,
         "signature" => %{"value" => value, "algorithm" => algorithm} = signature
       })
       when is_binary(cert) and byte_size(cert) in 1..@max_certificate_chars and
              is_binary(value) and byte_size(value) in 1..@max_signature_chars and
              is_binary(algorithm),
       do: {:ok, signature}

  defp check_mobile_id_response(_response), do: {:error, :malformed_response}

  # The certificate must be of exactly the person that was typed: the keyed hash
  # of its identity equals the stored one. The typed code is not kept anywhere.
  defp check_entered_identity(subject, %MobileIdExpectation{} = expected) do
    case IdentityHash.compute(expected.environment, subject.canonical, expected.identity_key) do
      {:ok, actual} -> compare(expected.expected_identity_hash, actual, :identity_mismatch)
      {:error, _} -> {:error, :identity_mismatch}
    end
  end

  defp build_mobile_id_identity(subject, %MobileIdExpectation{environment: env}) do
    %Identity{
      canonical: subject.canonical,
      country: subject.country,
      given_name: subject.given_name,
      surname: subject.surname,
      certificate_level: "MOBILE_ID",
      environment: env,
      method: :mobile_id
    }
  end

  @doc """
  Web2App check: the callback's `sessionSecretDigest` must equal
  `Base64URL(SHA-256(Base64-decode(sessionSecret)))` (no padding).
  """
  @spec verify_session_secret_digest(String.t(), String.t()) ::
          :ok | {:error, :session_secret_digest_mismatch}
  def verify_session_secret_digest(session_secret, digest)
      when is_binary(session_secret) and is_binary(digest) do
    case Base.decode64(session_secret) do
      {:ok, secret} when byte_size(secret) > 0 ->
        compare(
          Base.url_encode64(:crypto.hash(:sha256, secret), padding: false),
          digest,
          :session_secret_digest_mismatch
        )

      _ ->
        {:error, :session_secret_digest_mismatch}
    end
  end

  def verify_session_secret_digest(_, _), do: {:error, :session_secret_digest_mismatch}

  @doc """
  Web2App check: `Base64URL(SHA-256(userChallengeVerifier))` (no padding) from
  the callback must equal the `userChallenge` of the response's signature
  object.
  """
  @spec verify_user_challenge(String.t(), String.t()) ::
          :ok | {:error, :user_challenge_mismatch}
  def verify_user_challenge(verifier, user_challenge)
      when is_binary(verifier) and verifier != "" and is_binary(user_challenge) do
    compare(
      Base.url_encode64(:crypto.hash(:sha256, verifier), padding: false),
      user_challenge,
      :user_challenge_mismatch
    )
  end

  def verify_user_challenge(_, _), do: {:error, :user_challenge_mismatch}

  defp compare(expected, actual, error) do
    if byte_size(expected) == byte_size(actual) and :crypto.hash_equals(expected, actual),
      do: :ok,
      else: {:error, error}
  end
end
