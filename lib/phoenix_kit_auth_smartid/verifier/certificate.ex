defmodule PhoenixKitAuthSmartID.Verifier.Certificate do
  @moduledoc """
  Certificate-level checks of the verifier: decoding, validity against an
  injected clock, chain building against our own trust set, the Smart-ID
  authentication profile, and the subject attributes.

  Everything here is pure. Nothing reads the system clock or the system trust
  store.
  """

  require Record

  Record.defrecordp(
    :tbs,
    :OTPTBSCertificate,
    Record.extract(:OTPTBSCertificate, from_lib: "public_key/include/public_key.hrl")
  )

  Record.defrecordp(
    :otp_cert,
    :OTPCertificate,
    Record.extract(:OTPCertificate, from_lib: "public_key/include/public_key.hrl")
  )

  Record.defrecordp(
    :extension,
    :Extension,
    Record.extract(:Extension, from_lib: "public_key/include/public_key.hrl")
  )

  Record.defrecordp(
    :spki,
    :OTPSubjectPublicKeyInfo,
    Record.extract(:OTPSubjectPublicKeyInfo, from_lib: "public_key/include/public_key.hrl")
  )

  Record.defrecordp(
    :basic_constraints,
    :BasicConstraints,
    Record.extract(:BasicConstraints, from_lib: "public_key/include/public_key.hrl")
  )

  Record.defrecordp(
    :policy_information,
    :PolicyInformation,
    Record.extract(:PolicyInformation, from_lib: "public_key/include/public_key.hrl")
  )

  # Both policy OIDs must be present. 1.3.6.1.4.1.10015.17.2 is SK's Smart-ID
  # QUALIFIED policy (10015.17.1 is the ADVANCED one) and is what separates a
  # qualified certificate from an advanced one here. 0.4.0.2042.1.2 is ETSI
  # NCP+ (EN 319 411-1), not QCP-n-qscd; the recorded SK certificates carry
  # exactly these two OIDs and no qcStatements extension.
  @smart_id_policy {1, 3, 6, 1, 4, 1, 10_015, 17, 2}
  @ncp_plus_policy {0, 4, 0, 2042, 1, 2}
  # What SK's response verification asks of a Smart-ID authentication certificate, one of:
  # its own extended key usage (issued since April 2025), or `id-kp-clientAuth` together
  # with the two encipherment usages (issued before, valid for three years).
  @smart_id_auth_eku {1, 3, 6, 1, 4, 1, 62_306, 5, 7, 0}
  @client_auth_eku {1, 3, 6, 1, 5, 5, 7, 3, 2}
  @client_auth_usages [:keyEncipherment, :dataEncipherment]

  # Mobile-ID authentication certificates: ETSI NCP+ plus one of SK's own policies.
  # 10015.1.3: ESTEID-SK 2015 (SK's profile for the documents of the Republic of Estonia,
  # v8.6, 2.2.3, and the Estonian trusted list); 10015.3.1.3: the same of SK's test CA;
  # 10015.18.1: EID-SK 2016 and EID-Q 2021E, in both environments. The ID card of ESTEID-SK
  # 2015 (10015.1.1) is no Mobile-ID certificate and is not here.
  @mobile_id_policies [
    {1, 3, 6, 1, 4, 1, 10_015, 1, 3},
    {1, 3, 6, 1, 4, 1, 10_015, 3, 1, 3},
    {1, 3, 6, 1, 4, 1, 10_015, 18, 1}
  ]

  # byte length of one coordinate, by the OID of the named curve
  @curve_sizes %{
    {1, 2, 840, 10_045, 3, 1, 7} => 32,
    {1, 3, 132, 0, 34} => 48,
    {1, 3, 132, 0, 35} => 66
  }

  @oid_key_usage {2, 5, 29, 15}
  @oid_basic_constraints {2, 5, 29, 19}
  @oid_certificate_policies {2, 5, 29, 32}
  @oid_ext_key_usage {2, 5, 29, 37}

  @oid_country {2, 5, 4, 6}
  @oid_surname {2, 5, 4, 4}
  @oid_serial_number {2, 5, 4, 5}
  @oid_given_name {2, 5, 4, 42}

  @type otp :: tuple()

  @doc "Decodes a DER certificate into the OTP record form."
  @spec decode(binary()) :: {:ok, otp()} | {:error, :bad_certificate}
  def decode(der) when is_binary(der) do
    {:ok, :public_key.pkix_decode_cert(der, :otp)}
  rescue
    _ -> {:error, :bad_certificate}
  end

  def decode(_), do: {:error, :bad_certificate}

  @doc "Validity period as `{not_before, not_after}` in UTC."
  @spec validity(otp()) :: {:ok, {DateTime.t(), DateTime.t()}} | {:error, :bad_certificate}
  def validity(otp_cert(tbsCertificate: tbs(validity: {:Validity, not_before, not_after}))) do
    with {:ok, from} <- parse_time(not_before),
         {:ok, to} <- parse_time(not_after) do
      {:ok, {from, to}}
    end
  end

  @doc """
  Checks that `now` lies within the validity period (bounds inclusive).
  """
  @spec check_time(otp(), DateTime.t()) ::
          :ok | {:error, :certificate_expired | :certificate_not_yet_valid | :bad_certificate}
  def check_time(cert, %DateTime{} = now) do
    with {:ok, {from, to}} <- validity(cert) do
      cond do
        DateTime.compare(now, from) == :lt -> {:error, :certificate_not_yet_valid}
        DateTime.compare(now, to) == :gt -> {:error, :certificate_expired}
        true -> :ok
      end
    end
  end

  @doc """
  Builds the chain `anchor -> allowed issuer -> end-entity` from OUR trust set
  and validates it with `:public_key.pkix_path_validation/3`: signatures,
  issuer names, `CA:TRUE`, `keyCertSign`, path length. Validity periods of all
  three certificates are checked against `now`, not against the system clock, those of
  the CAs first: `:issuer_expired` is one of them, `:certificate_expired` the end-entity
  certificate.

  The system clock only enters through OTP, which reports an out-of-period
  certificate as `cert_expired`; that single verdict is waved through here and
  replaced by the explicit check against `now`.

  `trust` is `%{anchors: [der], issuers: [der]}` (see `PhoenixKitAuthSmartID.Trust`).

  Option `:tolerate_issuer_key_usage` (default `false`): OTP refuses an issuing
  CA that has an extended key usage (OCSP signing, client authentication,
  e-mail protection) but a key usage of `keyCertSign, cRLSign` only, which is
  what `ESTEID-SK 2015` and `EID-SK 2016` are. With the option that one finding
  is waved through, and only for a certificate that is byte for byte the issuer
  of this path (never for the end-entity certificate).
  """
  @spec validate_chain(
          binary(),
          %{anchors: [binary()], issuers: [binary()]},
          DateTime.t(),
          keyword()
        ) ::
          :ok
          | {:error,
             :untrusted_chain
             | :issuer_expired
             | :certificate_expired
             | :certificate_not_yet_valid}
  def validate_chain(leaf_der, trust, now, opts \\ []) do
    with {:ok, _issuer} <- validate_chain_issuer(leaf_der, trust, now, opts), do: :ok
  end

  @doc """
  `validate_chain/4`, answering with the issuing CA (DER) that the accepted path
  went through, which is the certificate the revocation check of the
  end-entity certificate needs.
  """
  @spec validate_chain_issuer(
          binary(),
          %{anchors: [binary()], issuers: [binary()]},
          DateTime.t(),
          keyword()
        ) ::
          {:ok, binary()}
          | {:error,
             :untrusted_chain
             | :issuer_expired
             | :certificate_expired
             | :certificate_not_yet_valid}
  def validate_chain_issuer(leaf_der, trust, now, opts \\ [])

  def validate_chain_issuer(
        leaf_der,
        %{anchors: anchors, issuers: issuers},
        %DateTime{} = now,
        opts
      ) do
    candidates =
      for issuer <- issuers,
          issued_by?(leaf_der, issuer),
          anchor <- anchors,
          issued_by?(issuer, anchor),
          do: {anchor, issuer}

    case candidates do
      [] -> {:error, :untrusted_chain}
      _ -> first_valid_path(candidates, leaf_der, now, opts)
    end
  end

  defp first_valid_path(candidates, leaf_der, now, opts) do
    results =
      Enum.map(candidates, fn {anchor, issuer} ->
        validate_path(anchor, issuer, leaf_der, now, opts)
      end)

    Enum.find(results, &match?({:ok, _}, &1)) || List.first(results)
  end

  defp validate_path(anchor, issuer, leaf_der, now, opts) do
    case path_validation(anchor, issuer, leaf_der, opts) do
      {:ok, _} ->
        with :ok <- cas_in_period(now, [anchor, issuer]),
             :ok <- all_in_period(now, [leaf_der]),
             do: {:ok, issuer}

      _ ->
        {:error, :untrusted_chain}
    end
  end

  defp path_validation(anchor, issuer, leaf_der, opts) do
    :public_key.pkix_path_validation(anchor, [issuer, leaf_der],
      verify_fun: path_verify_fun(tolerated_issuer(issuer, opts))
    )
  rescue
    _ -> {:error, :path_validation_crashed}
  end

  # The decoded issuer whose key usage finding is tolerated, or `nil`.
  defp tolerated_issuer(issuer_der, opts) do
    if Keyword.get(opts, :tolerate_issuer_key_usage, false),
      do: :public_key.pkix_decode_cert(issuer_der, :otp)
  end

  defp path_verify_fun(tolerated) do
    {fn
       _cert, {:bad_cert, :cert_expired}, state ->
         {:valid, state}

       cert, {:bad_cert, {:key_usage_mismatch, _}}, state when cert == tolerated ->
         {:valid, state}

       _cert, {:bad_cert, reason}, _state ->
         {:fail, {:bad_cert, reason}}

       _cert, {:extension, _}, state ->
         {:unknown, state}

       _cert, :valid, state ->
         {:valid, state}

       _cert, :valid_peer, state ->
         {:valid, state}
     end, :ok}
  end

  # An expired CA is ours to replace; the person can do nothing about it.
  defp cas_in_period(now, ders) do
    with {:error, :certificate_expired} <- all_in_period(now, ders), do: {:error, :issuer_expired}
  end

  defp all_in_period(now, ders) do
    Enum.reduce_while(ders, :ok, fn der, :ok ->
      with {:ok, cert} <- decode(der),
           :ok <- check_time(cert, now) do
        {:cont, :ok}
      else
        {:error, :bad_certificate} -> {:halt, {:error, :untrusted_chain}}
        {:error, _} = error -> {:halt, error}
      end
    end)
  end

  defp issued_by?(cert_der, issuer_der) do
    :public_key.pkix_is_issuer(cert_der, issuer_der)
  rescue
    _ -> false
  end

  @doc """
  Checks the Smart-ID authentication profile of an end-entity certificate:

    * not a CA;
    * both Smart-ID policy OIDs present;
    * key usage `digitalSignature`;
    * the purpose, one of the two that SK's documentation allows: the extended key usage
      `1.3.6.1.4.1.62306.5.7.0` (issued since April 2025), or `clientAuth` with the key
      usages `keyEncipherment` and `dataEncipherment` as well (issued before). SK tells
      them apart by these fields, not by the date, and so does this check.

  Mobile-ID certificates of `EID-SK 2016`, which issued for both methods, are refused by
  the policies.
  """
  @spec check_profile(otp()) ::
          :ok
          | {:error,
             :leaf_is_ca
             | :policy_mismatch
             | :key_usage_mismatch
             | :extended_key_usage_mismatch}
  def check_profile(cert) do
    exts = extensions(cert)

    cond do
      ca?(exts) -> {:error, :leaf_is_ca}
      not policies?(exts) -> {:error, :policy_mismatch}
      not key_usage?(exts) -> {:error, :key_usage_mismatch}
      true -> check_purpose(ext_key_usages(exts), key_usages(exts))
    end
  end

  defp check_purpose(ekus, usages) do
    cond do
      @smart_id_auth_eku in ekus -> :ok
      @client_auth_eku not in ekus -> {:error, :extended_key_usage_mismatch}
      Enum.all?(@client_auth_usages, &(&1 in usages)) -> :ok
      true -> {:error, :key_usage_mismatch}
    end
  end

  defp extensions(otp_cert(tbsCertificate: tbs(extensions: exts))) when is_list(exts), do: exts
  defp extensions(_), do: []

  @doc """
  The decoded value of the extension `oid` of a certificate (`{:ok, value}`), or
  `:error` when it has none.
  """
  @spec extension_value(otp(), tuple()) :: {:ok, term()} | :error
  def extension_value(cert, oid) do
    case find_ext(extensions(cert), oid) do
      {:ok, _} = found -> found
      _ -> :error
    end
  end

  defp find_ext(exts, oid) do
    Enum.find_value(exts, fn
      extension(extnID: ^oid, extnValue: value) -> {:ok, value}
      _ -> nil
    end)
  end

  defp ca?(exts) do
    case find_ext(exts, @oid_basic_constraints) do
      {:ok, basic_constraints(cA: true)} -> true
      _ -> false
    end
  end

  defp policies?(exts) do
    case find_ext(exts, @oid_certificate_policies) do
      {:ok, list} when is_list(list) ->
        oids = for policy_information(policyIdentifier: oid) <- list, do: oid
        @smart_id_policy in oids and @ncp_plus_policy in oids

      _ ->
        false
    end
  end

  defp key_usage?(exts), do: :digitalSignature in key_usages(exts)

  defp key_usages(exts), do: list_ext(exts, @oid_key_usage)
  defp ext_key_usages(exts), do: list_ext(exts, @oid_ext_key_usage)

  defp list_ext(exts, oid) do
    case find_ext(exts, oid) do
      {:ok, values} when is_list(values) -> values
      _ -> []
    end
  end

  @doc """
  Checks the Mobile-ID authentication profile of an end-entity certificate: not
  a CA; the ETSI NCP+ policy and one of SK's Mobile-ID policies present; key
  usage `digitalSignature` and NOT `nonRepudiation` (a certificate that makes a
  qualified signature must never be accepted as a login). No extended key usage
  is required: SK's Mobile-ID certificates carry none.
  """
  @spec check_mobile_id_profile(otp()) ::
          :ok | {:error, :leaf_is_ca | :policy_mismatch | :key_usage_mismatch}
  def check_mobile_id_profile(cert) do
    exts = extensions(cert)

    cond do
      ca?(exts) -> {:error, :leaf_is_ca}
      not mobile_id_policies?(exts) -> {:error, :policy_mismatch}
      not key_usage?(exts) -> {:error, :key_usage_mismatch}
      non_repudiation?(exts) -> {:error, :key_usage_mismatch}
      true -> :ok
    end
  end

  defp mobile_id_policies?(exts) do
    case find_ext(exts, @oid_certificate_policies) do
      {:ok, list} when is_list(list) ->
        oids = for policy_information(policyIdentifier: oid) <- list, do: oid
        @ncp_plus_policy in oids and Enum.any?(@mobile_id_policies, &(&1 in oids))

      _ ->
        false
    end
  end

  defp non_repudiation?(exts) do
    usages = key_usages(exts)
    :nonRepudiation in usages or :contentCommitment in usages
  end

  @doc """
  The public key of the certificate as a signature check needs it:
  `{:rsa, key}` or `{:ec, point, params, size}` where `size` is the byte length
  of one coordinate of the curve (P-256, P-384 or P-521 only). Any other key
  type or curve is rejected.
  """
  @spec signature_key(otp()) ::
          {:ok, {:rsa, tuple()} | {:ec, binary(), tuple(), pos_integer()}}
          | {:error, :unsupported_key_type}
  def signature_key(otp_cert(tbsCertificate: tbs(subjectPublicKeyInfo: info))) do
    case info do
      spki(subjectPublicKey: {:RSAPublicKey, _, _} = rsa) ->
        {:ok, {:rsa, rsa}}

      spki(
        algorithm: {:PublicKeyAlgorithm, _oid, {:namedCurve, curve} = params},
        subjectPublicKey: {:ECPoint, point}
      )
      when is_binary(point) ->
        case Map.fetch(@curve_sizes, curve) do
          {:ok, size} -> {:ok, {:ec, point, params, size}}
          :error -> {:error, :unsupported_key_type}
        end

      _ ->
        {:error, :unsupported_key_type}
    end
  end

  def signature_key(_), do: {:error, :unsupported_key_type}

  @doc "The RSA public key of the certificate; any other key type is rejected."
  @spec rsa_public_key(otp()) :: {:ok, tuple()} | {:error, :unsupported_key_type}
  def rsa_public_key(
        otp_cert(tbsCertificate: tbs(subjectPublicKeyInfo: spki(subjectPublicKey: key)))
      ) do
    case key do
      {:RSAPublicKey, _, _} = rsa -> {:ok, rsa}
      _ -> {:error, :unsupported_key_type}
    end
  end

  @doc """
  The subject attributes the identity is taken from, as lists of strings
  (so that duplicates stay visible): `serial`, `country`, `given_name`,
  `surname`. The common name is deliberately not returned.
  """
  @spec subject_attributes(otp()) ::
          {:ok,
           %{
             serial: [String.t()],
             country: [String.t()],
             given_name: [String.t()],
             surname: [String.t()]
           }}
          | {:error, :bad_subject}
  def subject_attributes(otp_cert(tbsCertificate: tbs(subject: {:rdnSequence, rdns}))) do
    attributes = for rdn <- rdns, {:AttributeTypeAndValue, oid, value} <- rdn, do: {oid, value}

    with {:ok, serial} <- collect(attributes, @oid_serial_number),
         {:ok, country} <- collect(attributes, @oid_country),
         {:ok, given_name} <- collect(attributes, @oid_given_name),
         {:ok, surname} <- collect(attributes, @oid_surname) do
      {:ok, %{serial: serial, country: country, given_name: given_name, surname: surname}}
    end
  end

  def subject_attributes(_), do: {:error, :bad_subject}

  defp collect(attributes, oid) do
    attributes
    |> Enum.filter(fn {attr_oid, _} -> attr_oid == oid end)
    |> Enum.reduce_while({:ok, []}, fn {_, value}, {:ok, acc} ->
      case attribute_string(value) do
        {:ok, string} -> {:cont, {:ok, [string | acc]}}
        :error -> {:halt, {:error, :bad_subject}}
      end
    end)
    |> case do
      {:ok, strings} -> {:ok, Enum.reverse(strings)}
      error -> error
    end
  end

  # OTP decodes some attributes (country, serialNumber) to a bare charlist and
  # the rest to a tagged ASN.1 string.
  defp attribute_string({:utf8String, value}) when is_binary(value), do: valid_string(value)

  defp attribute_string({tag, value})
       when tag in [:printableString, :ia5String, :teletexString] and is_list(value),
       do: attribute_string(value)

  defp attribute_string(value) when is_list(value) do
    valid_string(List.to_string(value))
  rescue
    _ -> :error
  end

  defp attribute_string(_), do: :error

  defp valid_string(value) do
    if String.valid?(value), do: {:ok, value}, else: :error
  end

  @doc false
  @spec parse_time(term()) :: {:ok, DateTime.t()} | {:error, :bad_certificate}
  def parse_time({:utcTime, chars}) when is_list(chars) do
    case chars do
      [y1, y2 | rest] ->
        yy = List.to_integer([y1, y2])
        year = if yy >= 50, do: 1900 + yy, else: 2000 + yy
        build_time(year, rest)

      _ ->
        {:error, :bad_certificate}
    end
  rescue
    _ -> {:error, :bad_certificate}
  end

  def parse_time({:generalTime, [y1, y2, y3, y4 | rest]}) do
    build_time(List.to_integer([y1, y2, y3, y4]), rest)
  rescue
    _ -> {:error, :bad_certificate}
  end

  def parse_time(_), do: {:error, :bad_certificate}

  defp build_time(year, [mo1, mo2, d1, d2, h1, h2, mi1, mi2, s1, s2, ?Z]) do
    with {:ok, date} <- Date.new(year, List.to_integer([mo1, mo2]), List.to_integer([d1, d2])),
         {:ok, time} <-
           Time.new(
             List.to_integer([h1, h2]),
             List.to_integer([mi1, mi2]),
             List.to_integer([s1, s2])
           ),
         {:ok, dt} <- DateTime.new(date, time, "Etc/UTC") do
      {:ok, dt}
    else
      _ -> {:error, :bad_certificate}
    end
  end

  defp build_time(_year, _rest), do: {:error, :bad_certificate}
end
