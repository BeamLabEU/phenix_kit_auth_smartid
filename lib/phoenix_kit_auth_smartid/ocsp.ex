defmodule PhoenixKitAuthSmartID.Ocsp do
  @moduledoc """
  The Online Certificate Status Protocol (RFC 6960), the part a relying party
  needs: build a request for one certificate and judge the answer. Pure: no
  network, no system clock, no system trust store; `ocsp/transport.ex`
  carries the bytes and `PhoenixKitAuthSmartID.Revocation` decides what a verdict
  means for a sign-in.

  ## The request

  One `CertID` with SHA-1 (the only hash SK's responders support) and a fresh
  16-byte nonce. SK's responders echo the nonce (`ocsp.sk.ee`: "Supported
  extensions: OCSP Nonce"); a response without the echo is refused.

  ## The response, and what refuses it

  `verify_response/4` takes the answer, what was asked (`issuer`, `serial`,
  `nonce`) and the injected clock, and answers `{:ok, :good | :revoked |
  :not_issued | :unknown}` only when ALL of these hold; the order is the order of the checks:

    1. the response is well formed, `successful`, of the basic type;
    2. its signer is authorized for the issuing CA that validated the
       end-entity certificate: the CA itself, or a delegated responder whose
       certificate was ISSUED BY that CA (signature checked with the CA's key),
       is in period at the clock, carries the OCSP-signing extended key usage
       and `id-pkix-ocsp-nocheck`. A responder certificate is never pinned
       (SK rotates them every month) and the system store is never consulted;
    3. the signature over the response data is valid under the signer's key, with
       a SHA-2 algorithm (RSA PKCS#1 v1.5 or ECDSA); it is checked over the bytes
       that were received, not over a re-encoding;
    4. it has no critical extension that is not known here (RFC 5280, 4.2): the nonce and
       the extended revocation are, in the response; none is in a single response. The
       certificate of a delegated responder is held to the same;
    5. the response is for exactly one certificate, and it is the one asked about
       (hash, issuer name hash, issuer key hash and serial);
    6. the nonce extension equals the one that was sent;
    7. `thisUpdate` is not in the future (beyond a small clock skew), is no older
       than `:max_age` seconds, and `nextUpdate`, when there is one, has not
       passed by more than the same clock skew (300 seconds by default; the
       `:skew` option). SK's responders send no `nextUpdate`, so the age bound is what
       keeps an answer fresh; the nonce is what makes it an answer to THIS ask.
       `producedAt` is not judged: these two say all that it could.

  What `good` means for a sign-in is for the caller: `revoked`, `not_issued` and
  `unknown` are verdicts, not errors, because the readiness probe asks about a serial
  that SK never issued and wants to see that a valid answer comes back.

  `not_issued` is a revocation too: the "revoked" that RFC 6960 (2.2) has for a certificate
  the responder has no record of having been issued, revoked at 1970-01-01T00:00:00Z for the
  reason `certificateHold`. With another time or reason it is an ordinary revocation. SK's
  demo responder says it of every certificate it was never given. The extended-revoke
  extension, which RFC 6960 (4.4.8) wants in such an answer, is not asked for: SK's demo
  sends it for `EID-Q 2024E` and leaves it out for its other issuing CAs (asked on
  2026-12-23).

  ## Errors

  Every failure is an atom beginning with `ocsp_`; none carries data.
  """

  alias PhoenixKitAuthSmartID.Ocsp.Der
  alias PhoenixKitAuthSmartID.Verifier.Certificate

  @sha1 {1, 3, 14, 3, 2, 26}
  @id_pkix_ocsp_basic {1, 3, 6, 1, 5, 5, 7, 48, 1, 1}
  @id_pkix_ocsp_nonce {1, 3, 6, 1, 5, 5, 7, 48, 1, 2}
  @id_pkix_ocsp_extended_revoke {1, 3, 6, 1, 5, 5, 7, 48, 1, 9}
  @id_pkix_ocsp_nocheck {1, 3, 6, 1, 5, 5, 7, 48, 1, 5}
  @id_kp_ocsp_signing {1, 3, 6, 1, 5, 5, 7, 3, 9}
  @id_pe_authority_info_access {1, 3, 6, 1, 5, 5, 7, 1, 1}
  @id_ad_ocsp {1, 3, 6, 1, 5, 5, 7, 48, 1}
  @oid_ext_key_usage {2, 5, 29, 37}
  # basicConstraints, keyUsage and the two a responder is recognised by
  @responder_extensions [
    {2, 5, 29, 19},
    {2, 5, 29, 15},
    @oid_ext_key_usage,
    @id_pkix_ocsp_nocheck
  ]

  # signature algorithm OID => {hash, key family}
  @signature_algorithms %{
    {1, 2, 840, 113_549, 1, 1, 11} => {:sha256, :rsa},
    {1, 2, 840, 113_549, 1, 1, 12} => {:sha384, :rsa},
    {1, 2, 840, 113_549, 1, 1, 13} => {:sha512, :rsa},
    {1, 2, 840, 10_045, 4, 3, 2} => {:sha256, :ec},
    {1, 2, 840, 10_045, 4, 3, 3} => {:sha384, :ec},
    {1, 2, 840, 10_045, 4, 3, 4} => {:sha512, :ec}
  }

  @nonce_bytes 16
  # An answer is made for this very ask (the nonce), so a few minutes are
  # generous; the skew is how far a responder's clock may run ahead of ours.
  @max_age_seconds 600
  @skew_seconds 300

  @type verdict :: :good | :revoked | :not_issued | :unknown
  @type cert_id :: tuple()
  @type asked :: %{issuer: binary(), serial: non_neg_integer(), nonce: binary()}

  @doc "Seconds an answer may be old (`thisUpdate` to the clock) by default."
  @spec max_age_seconds() :: pos_integer()
  def max_age_seconds, do: @max_age_seconds

  @doc """
  The request for the certificate with `serial` issued by `issuer_der`, as
  `{:ok, %{request: der, nonce: binary, serial: integer}}`. The nonce is random
  unless given (tests).
  """
  @spec request(binary(), non_neg_integer(), binary()) ::
          {:ok, %{request: binary(), nonce: binary(), serial: non_neg_integer()}}
          | {:error, :ocsp_bad_certificate}
  def request(issuer_der, serial, nonce \\ :crypto.strong_rand_bytes(@nonce_bytes))
      when is_integer(serial) and serial >= 0 and is_binary(nonce) do
    with {:ok, cert_id} <- cert_id(issuer_der, serial) do
      extension =
        {:TBSRequest_requestExtensions_SEQOF, @id_pkix_ocsp_nonce, false,
         <<4, byte_size(nonce)>> <> nonce}

      request =
        {:OCSPRequest,
         {:TBSRequest, :asn1_DEFAULT, :asn1_NOVALUE, [{:Request, cert_id, :asn1_NOVALUE}],
          [extension]}, :asn1_NOVALUE}

      {:ok,
       %{request: :public_key.der_encode(:OCSPRequest, request), nonce: nonce, serial: serial}}
    end
  rescue
    _ -> {:error, :ocsp_bad_certificate}
  end

  @doc "The serial number of a certificate."
  @spec serial(binary()) :: {:ok, non_neg_integer()} | {:error, :ocsp_bad_certificate}
  def serial(cert_der) do
    {:Certificate, tbs, _alg, _sig} = :public_key.pkix_decode_cert(cert_der, :plain)
    {:ok, elem(tbs, 2)}
  rescue
    _ -> {:error, :ocsp_bad_certificate}
  end

  @doc """
  The OCSP responder URLs of a certificate (the `id-ad-ocsp` entries of its
  Authority Information Access extension), in the order they are listed.
  """
  @spec responder_urls(binary()) :: [String.t()]
  def responder_urls(cert_der) do
    with {:ok, cert} <- Certificate.decode(cert_der),
         {:ok, descriptions} when is_list(descriptions) <-
           Certificate.extension_value(cert, @id_pe_authority_info_access) do
      for {:AccessDescription, @id_ad_ocsp, {:uniformResourceIdentifier, url}} <- descriptions,
          is_list(url),
          do: List.to_string(url)
    else
      _ -> []
    end
  rescue
    _ -> []
  end

  defp cert_id(issuer_der, serial) do
    {:Certificate, tbs, _alg, _sig} = :public_key.pkix_decode_cert(issuer_der, :plain)
    {:SubjectPublicKeyInfo, _algorithm, key_bits} = elem(tbs, 7)

    {:ok,
     {:CertID, {:CertID_hashAlgorithm, @sha1, {:asn1_OPENTYPE, <<5, 0>>}},
      :crypto.hash(:sha, :public_key.der_encode(:Name, elem(tbs, 6))),
      :crypto.hash(:sha, key_bits), serial}}
  rescue
    _ -> {:error, :ocsp_bad_certificate}
  end

  # ── the response ─────────────────────────────────────────────────────────

  @doc """
  Judges `response_der` (see the moduledoc for the list of checks). Options:
  `:max_age` (seconds, default #{@max_age_seconds}) and `:skew` (seconds,
  default #{@skew_seconds}).
  """
  @spec verify_response(binary(), asked(), DateTime.t(), keyword()) ::
          {:ok, verdict()} | {:error, atom()}
  def verify_response(response_der, asked, %DateTime{} = now, opts \\ [])
      when is_binary(response_der) and is_map(asked) do
    with {:ok, basic} <- basic_response(response_der),
         {:ok, parts} <- split(basic),
         {:ok, signer_key} <- signer_key(parts, asked.issuer, now),
         :ok <- check_signature(parts, signer_key),
         :ok <- check_extensions(parts),
         {:ok, single} <- single_response(parts, asked),
         :ok <- check_nonce(parts, asked.nonce),
         :ok <- check_freshness(single, now, opts) do
      status(single)
    end
  rescue
    _ -> {:error, :ocsp_malformed}
  catch
    _kind, _value -> {:error, :ocsp_malformed}
  end

  # OCSPResponse -> the bytes of the BasicOCSPResponse inside
  defp basic_response(response_der) do
    case :public_key.der_decode(:OCSPResponse, response_der) do
      {:OCSPResponse, :successful, {:ResponseBytes, @id_pkix_ocsp_basic, basic}}
      when is_binary(basic) ->
        {:ok, basic}

      {:OCSPResponse, :successful, _other} ->
        {:error, :ocsp_malformed}

      {:OCSPResponse, _unsuccessful, _} ->
        {:error, :ocsp_not_successful}
    end
  end

  # The raw pieces the checks need (the bytes that were signed, the responder's
  # identity as sent, the certificates as sent) next to the decoded records.
  defp split(basic) do
    with {:BasicOCSPResponse, data, {_, algorithm, _}, signature, _certs} <-
           :public_key.der_decode(:BasicOCSPResponse, basic),
         {:ok, [tbs, _algorithm, _signature | optional]} <- Der.elements(basic),
         {:ok, tbs_children} <- Der.children(tbs.value),
         {:ok, responder} <- responder_id(tbs_children),
         {:ok, certificates} <- certificates(optional) do
      {:ok,
       %{
         data: data,
         signed: tbs.whole,
         algorithm: algorithm,
         signature: signature,
         responder: responder,
         certificates: certificates
       }}
    else
      _ -> {:error, :ocsp_malformed}
    end
  end

  # [0] version (optional), then [1] byName or [2] byKey
  defp responder_id([%{tag: 0xA0} | rest]), do: responder_id(rest)

  defp responder_id([%{tag: 0xA1, value: value} | _]) do
    with {:ok, %{whole: name}, <<>>} <- Der.read(value), do: {:ok, {:name, name}}
  end

  defp responder_id([%{tag: 0xA2, value: value} | _]) do
    with {:ok, %{tag: 0x04, value: hash}, <<>>} <- Der.read(value), do: {:ok, {:key, hash}}
  end

  defp responder_id(_), do: :error

  # [0] EXPLICIT SEQUENCE OF Certificate, optional
  defp certificates([]), do: {:ok, []}

  defp certificates([%{tag: 0xA0, value: value}]) do
    with {:ok, [%{tag: 0x30, value: list}]} <- Der.children(value),
         {:ok, elements} <- Der.children(list) do
      {:ok, Enum.map(elements, & &1.whole)}
    end
  end

  defp certificates(_), do: :error

  # ── who signed it ────────────────────────────────────────────────────────

  # The key the response signature has to verify under: the issuing CA's own, or
  # that of a responder certificate the CA issued. Never anything else.
  defp signer_key(%{responder: id, certificates: certificates}, issuer_der, now) do
    with {:ok, issuer_key} <- public_key(issuer_der) do
      cond do
        names?(issuer_der, id) ->
          {:ok, issuer_key}

        responder = Enum.find(certificates, &names?(&1, id)) ->
          authorized_responder(responder, issuer_der, issuer_key, now)

        true ->
          {:error, :ocsp_bad_responder}
      end
    end
  end

  defp authorized_responder(responder_der, issuer_der, issuer_key, now) do
    with true <- issued_by?(responder_der, issuer_der),
         true <- verifies?(responder_der, elem(issuer_key, 1)),
         {:ok, cert} <- Certificate.decode(responder_der),
         :ok <- Certificate.check_time(cert, now),
         true <- signing_responder?(cert),
         :ok <- check_responder_extensions(cert),
         {:ok, key} <- public_key(responder_der) do
      {:ok, key}
    else
      {:error, :ocsp_critical_extension} = refused -> refused
      _ -> {:error, :ocsp_bad_responder}
    end
  end

  # A delegated responder may sign only as such (RFC 6960 4.2.2.2) and, having no
  # revocation of its own to look up, must say so (`id-pkix-ocsp-nocheck`).
  defp signing_responder?(cert) do
    match?({:ok, _}, Certificate.extension_value(cert, @id_pkix_ocsp_nocheck)) and
      match?(
        {:ok, ekus} when is_list(ekus),
        Certificate.extension_value(cert, @oid_ext_key_usage)
      ) and
      @id_kp_ocsp_signing in elem(Certificate.extension_value(cert, @oid_ext_key_usage), 1)
  end

  defp check_responder_extensions({:OTPCertificate, tbs, _algorithm, _signature}) do
    {:OTPTBSCertificate, _, _, _, _, _, _, _, _, _, extensions} = tbs

    if unknown_critical?(extensions, @responder_extensions),
      do: {:error, :ocsp_critical_extension},
      else: :ok
  end

  defp issued_by?(cert_der, issuer_der), do: :public_key.pkix_is_issuer(cert_der, issuer_der)

  defp verifies?(cert_der, key), do: :public_key.pkix_verify(cert_der, key)

  # Does the certificate carry the identity the response names (byName: its
  # subject, as the bytes it holds; byKey: the SHA-1 of its public key)?
  defp names?(cert_der, {:name, name}) do
    {:Certificate, tbs, _alg, _sig} = :public_key.pkix_decode_cert(cert_der, :plain)
    :public_key.der_encode(:Name, elem(tbs, 6)) == name
  rescue
    _ -> false
  end

  defp names?(cert_der, {:key, hash}) do
    {:Certificate, tbs, _alg, _sig} = :public_key.pkix_decode_cert(cert_der, :plain)
    {:SubjectPublicKeyInfo, _algorithm, key_bits} = elem(tbs, 7)
    :crypto.hash(:sha, key_bits) == hash
  rescue
    _ -> false
  end

  # `{family, key}` as `:public_key.verify/4` and `pkix_verify/2` take it
  defp public_key(cert_der) do
    with {:ok, cert} <- Certificate.decode(cert_der),
         {:ok, key} <- Certificate.signature_key(cert) do
      case key do
        {:rsa, rsa} -> {:ok, {:rsa, rsa}}
        {:ec, point, params, _size} -> {:ok, {:ec, {{:ECPoint, point}, params}}}
      end
    else
      _ -> {:error, :ocsp_bad_responder}
    end
  end

  defp check_signature(%{algorithm: algorithm} = parts, {family, key}) do
    case Map.fetch(@signature_algorithms, algorithm) do
      {:ok, {hash, ^family}} ->
        if :public_key.verify(parts.signed, hash, parts.signature, key),
          do: :ok,
          else: {:error, :ocsp_bad_signature}

      _ ->
        {:error, :ocsp_bad_signature}
    end
  end

  # ── what it says ─────────────────────────────────────────────────────────

  defp check_extensions(%{data: {:ResponseData, _v, _id, _produced, responses, extensions}}) do
    known = [@id_pkix_ocsp_nonce, @id_pkix_ocsp_extended_revoke]
    singles = Enum.map(responses, fn {:SingleResponse, _, _, _, _, own} -> own end)

    if unknown_critical?(extensions, known) or Enum.any?(singles, &unknown_critical?(&1, [])),
      do: {:error, :ocsp_critical_extension},
      else: :ok
  end

  defp unknown_critical?(:asn1_NOVALUE, _known), do: false

  defp unknown_critical?(extensions, known) do
    Enum.any?(extensions, fn {:Extension, oid, critical, _} -> critical and oid not in known end)
  end

  defp single_response(%{data: {:ResponseData, _v, _id, _produced, responses, _ext}}, asked) do
    with {:ok, {:CertID, {_, algorithm, _}, name_hash, key_hash, serial}} <-
           cert_id(asked.issuer, asked.serial),
         [
           {:SingleResponse, {:CertID, {_, ^algorithm, _}, ^name_hash, ^key_hash, ^serial}, _, _,
            _, _} = single
         ] <-
           responses do
      {:ok, single}
    else
      _ -> {:error, :ocsp_cert_id_mismatch}
    end
  end

  defp check_nonce(%{data: {:ResponseData, _v, _id, _produced, _responses, extensions}}, nonce) do
    sent = <<4, byte_size(nonce)>> <> nonce

    with extensions when is_list(extensions) <- extensions,
         {:Extension, _oid, _critical, value} <-
           Enum.find(extensions, &match?({:Extension, @id_pkix_ocsp_nonce, _, _}, &1)),
         true <- value == sent or value == nonce do
      :ok
    else
      _ -> {:error, :ocsp_nonce_mismatch}
    end
  end

  defp check_freshness({:SingleResponse, _id, _status, this, next, _ext}, now, opts) do
    max_age = Keyword.get(opts, :max_age, @max_age_seconds)
    skew = Keyword.get(opts, :skew, @skew_seconds)

    with {:ok, this} <- time(this) do
      age = DateTime.diff(now, this, :second)

      cond do
        age < -skew -> {:error, :ocsp_not_yet_valid}
        age > max_age -> {:error, :ocsp_stale}
        true -> check_next_update(next, this, now, skew)
      end
    end
  end

  defp check_next_update(:asn1_NOVALUE, _this, _now, _skew), do: :ok

  defp check_next_update(next, this, now, skew) do
    with {:ok, next} <- time(next) do
      cond do
        DateTime.compare(next, this) == :lt -> {:error, :ocsp_malformed}
        DateTime.diff(now, next, :second) > skew -> {:error, :ocsp_stale}
        true -> :ok
      end
    end
  end

  defp time(chars) when is_list(chars) do
    case Certificate.parse_time({:generalTime, chars}) do
      {:ok, _} = ok -> ok
      _ -> {:error, :ocsp_malformed}
    end
  end

  defp time(_), do: {:error, :ocsp_malformed}

  defp status({:SingleResponse, _id, {:good, _}, _this, _next, _ext}), do: {:ok, :good}

  defp status({:SingleResponse, _id, {:revoked, info}, _this, _next, _ext}),
    do: {:ok, if(never_issued?(info), do: :not_issued, else: :revoked)}

  defp status({:SingleResponse, _id, {:unknown, _}, _this, _next, _ext}), do: {:ok, :unknown}
  defp status(_), do: {:error, :ocsp_malformed}

  # RFC 6960, 2.2: see the moduledoc.
  defp never_issued?({:RevokedInfo, revoked_at, :certificateHold}),
    do: time(revoked_at) == {:ok, ~U[1970-01-01 00:00:00Z]}

  defp never_issued?(_info), do: false
end
