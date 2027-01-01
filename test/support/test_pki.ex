defmodule PhoenixKitAuthSmartID.TestPki do
  @moduledoc false
  # A throwaway PKI for tests: root -> intermediate -> end-entity, with
  # everything the tests need to vary (subject, extensions, validity, key
  # type), plus a signer that builds Smart-ID-shaped session responses with an
  # INDEPENDENT implementation of the documented ACSP_V2 payload formula (so a
  # mistake in the library's payload code is not mirrored here).
  #
  # Never used for anything but tests; the keys are generated per test run.

  require Record

  @hrl "public_key/include/public_key.hrl"
  Record.defrecordp(:tbs, :OTPTBSCertificate, Record.extract(:OTPTBSCertificate, from_lib: @hrl))
  Record.defrecordp(:otp_cert, :OTPCertificate, Record.extract(:OTPCertificate, from_lib: @hrl))
  Record.defrecordp(:extension, :Extension, Record.extract(:Extension, from_lib: @hrl))

  Record.defrecordp(
    :basic_constraints,
    :BasicConstraints,
    Record.extract(:BasicConstraints, from_lib: @hrl)
  )

  Record.defrecordp(
    :policy_information,
    :PolicyInformation,
    Record.extract(:PolicyInformation, from_lib: @hrl)
  )

  @smart_id_policy {1, 3, 6, 1, 4, 1, 10_015, 17, 2}
  @ncp_plus_policy {0, 4, 0, 2042, 1, 2}
  @smart_id_eku {1, 3, 6, 1, 4, 1, 62_306, 5, 7, 0}
  @client_auth_eku {1, 3, 6, 1, 5, 5, 7, 3, 2}

  def smart_id_policy, do: @smart_id_policy
  def ncp_plus_policy, do: @ncp_plus_policy
  def smart_id_eku, do: @smart_id_eku
  def client_auth_eku, do: @client_auth_eku

  @doc "Generates the three keys once; reuse them across certificates."
  def keys do
    %{
      root: :public_key.generate_key({:namedCurve, :secp256r1}),
      intermediate: :public_key.generate_key({:namedCurve, :secp256r1}),
      leaf: :public_key.generate_key({:rsa, 2048, 65_537}),
      ec_leaf: :public_key.generate_key({:namedCurve, :secp256r1}),
      ec384_leaf: :public_key.generate_key({:namedCurve, :secp384r1})
    }
  end

  @doc """
  Builds `%{root: der, intermediate: der, leaf: der, crl: der}` for the given keys
  (`crl` is a list of the root that names nobody, good through 2001; the issuing
  CA names `default_crl_url/0` for it).

  Options:

    * `:validity` - `{not_before, not_after}` as `DateTime`s for ALL three
      certificates (default: 2001-01-01 .. 2002-01-01, wholly in the past);
      `:root_validity`, `:intermediate_validity` and `:leaf_validity` override it
      per certificate
    * `:intermediate_extensions` - extensions of the issuing CA (default: CA:TRUE,
      pathlen 0, keyCertSign)
    * `:root_extensions` / `:intermediate_extensions` - extension lists of the
      CA certificates (default: `ca_extensions(nil)` and `ca_extensions(0)`)
    * `:leaf_key` - key of the end-entity certificate (default: the RSA key)
    * `:leaf_signer` - key that signs the end-entity certificate (default: the
      intermediate's, pass another key to forge)
    * `:subject` - list of `{oid, string}` for the leaf (default: a valid
      Estonian subject)
    * `:leaf_extensions` - extension list for the leaf (default: a valid
      Smart-ID authentication profile, see `leaf_extensions/1`)
  """
  def chain(keys, opts \\ []) do
    default = Keyword.get(opts, :validity, default_validity())
    root_validity = Keyword.get(opts, :root_validity, default)
    intermediate_validity = Keyword.get(opts, :intermediate_validity, default)
    leaf_validity = Keyword.get(opts, :leaf_validity, default)
    subject = Keyword.get(opts, :subject, subject())
    leaf_exts = Keyword.get(opts, :leaf_extensions, leaf_extensions())
    leaf_key = Keyword.get(opts, :leaf_key, keys.leaf)
    leaf_signer = Keyword.get(opts, :leaf_signer, keys.intermediate)

    intermediate_exts =
      Keyword.get(opts, :intermediate_extensions, ca_extensions(0) ++ [crl_extension()])

    root_exts = Keyword.get(opts, :root_extensions, ca_extensions(nil))

    root_name = name([{{2, 5, 4, 3}, "Test Root"}])
    inter_name = name([{{2, 5, 4, 3}, "Test Issuing CA"}])

    root =
      sign(
        build_tbs(1, root_name, root_name, root_validity, keys.root, root_exts),
        keys.root
      )

    intermediate =
      sign(
        build_tbs(
          2,
          root_name,
          inter_name,
          intermediate_validity,
          keys.intermediate,
          intermediate_exts
        ),
        keys.root
      )

    leaf =
      sign(
        build_tbs(3, inter_name, name(subject), leaf_validity, leaf_key, leaf_exts),
        leaf_signer
      )

    %{root: root, intermediate: intermediate, leaf: leaf, crl: crl(keys, default_crl_period())}
  end

  @default_crl_url "http://c.sk.ee/test_root.crl"

  @doc "The address the issuing CA of `chain/2` names as its CRL (unless its extensions are replaced)."
  def default_crl_url, do: @default_crl_url

  defp crl_extension, do: crl_distribution_point_extension(@default_crl_url)

  # a list that is good for the whole of the default validity of the chains
  defp default_crl_period,
    do: [this_update: ~U[2001-01-02 00:00:00Z], next_update: ~U[2001-12-31 00:00:00Z]]

  def default_validity, do: {~U[2001-01-01 00:00:00Z], ~U[2002-01-01 00:00:00Z]}

  @doc """
  One more end-entity certificate under the issuing CA of every `chain/2` of
  these `keys` (the same names and keys, so one trust set verifies all of them).
  Options: `:key` (default the RSA leaf key), `:subject`, `:extensions`
  (default `mid_leaf_extensions/0`), `:validity`, `:signer`.
  """
  def leaf(keys, opts \\ []) do
    key = Keyword.get(opts, :key, keys.leaf)
    signer = Keyword.get(opts, :signer, keys.intermediate)
    subject = Keyword.get(opts, :subject, subject())
    extensions = Keyword.get_lazy(opts, :extensions, &mid_leaf_extensions/0)
    validity = Keyword.get(opts, :validity, default_validity())

    sign(
      build_tbs(
        3,
        name([{{2, 5, 4, 3}, "Test Issuing CA"}]),
        name(subject),
        validity,
        key,
        extensions
      ),
      signer
    )
  end

  def subject(overrides \\ []) do
    base = [
      country: "EE",
      serial: "PNOEE-40404040009",
      given_name: "OK",
      surname: "TEST",
      common_name: "TEST,OK"
    ]

    merged = Keyword.merge(base, overrides)

    [
      {{2, 5, 4, 6}, merged[:country]},
      {{2, 5, 4, 3}, merged[:common_name]},
      {{2, 5, 4, 4}, merged[:surname]},
      {{2, 5, 4, 42}, merged[:given_name]},
      {{2, 5, 4, 5}, merged[:serial]}
    ]
    |> Enum.reject(fn {_, value} -> is_nil(value) end)
  end

  @doc "An extension with a raw DER value, e.g. one the verifier does not know."
  def extension(oid, critical?, der_value),
    do: extension(extnID: oid, critical: critical?, extnValue: der_value)

  @doc "The default leaf extensions: a valid Smart-ID authentication profile."
  def leaf_extensions(opts \\ []) do
    policies = Keyword.get(opts, :policies, [@smart_id_policy, @ncp_plus_policy])
    key_usage = Keyword.get(opts, :key_usage, [:digitalSignature])
    ekus = Keyword.get(opts, :ekus, [@smart_id_eku])
    ca? = Keyword.get(opts, :ca, false)
    extra = Keyword.get(opts, :extra, [])

    extra ++
      [
        extension(
          extnID: {2, 5, 29, 19},
          critical: false,
          extnValue: basic_constraints(cA: ca?, pathLenConstraint: :asn1_NOVALUE)
        ),
        extension(extnID: {2, 5, 29, 15}, critical: true, extnValue: key_usage),
        extension(
          extnID: {2, 5, 29, 32},
          critical: false,
          extnValue: for(oid <- policies, do: policy_information(policyIdentifier: oid))
        ),
        extension(extnID: {2, 5, 29, 37}, critical: false, extnValue: ekus)
      ]
  end

  @mid_policy {1, 3, 6, 1, 4, 1, 10_015, 18, 1}
  # ESTEID-SK 2015: the number production writes, and the one of SK's test CA
  @mid_policy_2015 {1, 3, 6, 1, 4, 1, 10_015, 1, 3}
  @mid_policy_2015_demo {1, 3, 6, 1, 4, 1, 10_015, 3, 1, 3}
  # the ID card of the same CA
  @id_card_policy {1, 3, 6, 1, 4, 1, 10_015, 1, 1}

  def mid_policy, do: @mid_policy
  def mid_policy_2015, do: @mid_policy_2015
  def mid_policy_2015_demo, do: @mid_policy_2015_demo
  def id_card_policy, do: @id_card_policy

  @doc """
  The default leaf extensions of a Mobile-ID certificate: the policies of
  EID-SK 2016 / EID-Q 2021E, `digitalSignature` and no extended key usage.
  Options: `:policies`, `:key_usage`, `:ca`, `:extra`.
  """
  def mid_leaf_extensions(opts \\ []) do
    leaf_extensions(Keyword.merge([policies: [@mid_policy, @ncp_plus_policy], ekus: nil], opts))
    |> Enum.reject(&match?(extension(extnID: {2, 5, 29, 37}, extnValue: nil), &1))
  end

  @doc "A CRL Distribution Points extension that names `url`."
  def crl_distribution_point_extension(url) do
    extension(
      extnID: {2, 5, 29, 31},
      critical: false,
      extnValue: [
        {:DistributionPoint, {:fullName, [{:uniformResourceIdentifier, String.to_charlist(url)}]},
         :asn1_NOVALUE, :asn1_NOVALUE}
      ]
    )
  end

  @doc """
  The DER of a CRL of the root of `chain/2` (its name is "Test Root"). Options:
  `:revoked` (serial numbers, default none), `:this_update` and `:next_update`
  (`DateTime`s around the clock of the test chains; `nil` leaves `nextUpdate`
  out), `:signer` (a key, default the root's: pass another to forge), `:issuer`
  (an issuer name as a list of `{oid, string}`), `:extensions` (a list of
  `{oid, critical?, der_value}`, default none).
  """
  def crl(keys, opts \\ []) do
    this_update = Keyword.get(opts, :this_update, ~U[2001-05-01 00:00:00Z])
    next_update = Keyword.get(opts, :next_update, ~U[2001-07-01 00:00:00Z])
    signer = Keyword.get(opts, :signer, keys.root)
    issuer = name(Keyword.get(opts, :issuer, [{{2, 5, 4, 3}, "Test Root"}]))
    algorithm = {:AlgorithmIdentifier, {1, 2, 840, 10_045, 4, 3, 2}, :asn1_NOVALUE}

    revoked =
      case Keyword.get(opts, :revoked, []) do
        [] ->
          :asn1_NOVALUE

        serials ->
          for serial <- serials,
              do:
                {:TBSCertList_revokedCertificates_SEQOF, serial,
                 {:generalTime, time(this_update)}, :asn1_NOVALUE}
      end

    extensions =
      case Keyword.get(opts, :extensions, []) do
        [] -> :asn1_NOVALUE
        list -> for {oid, critical?, value} <- list, do: {:Extension, oid, critical?, value}
      end

    tbs =
      {:TBSCertList, :v2, algorithm, issuer, {:generalTime, time(this_update)},
       if(next_update, do: {:generalTime, time(next_update)}, else: :asn1_NOVALUE), revoked,
       extensions}

    signature = :public_key.sign(:public_key.der_encode(:TBSCertList, tbs), :sha256, signer)
    :public_key.der_encode(:CertificateList, {:CertificateList, tbs, algorithm, signature})
  end

  def ca_extensions(path_length) do
    [
      extension(
        extnID: {2, 5, 29, 19},
        critical: true,
        extnValue: basic_constraints(cA: true, pathLenConstraint: path_length || :asn1_NOVALUE)
      ),
      extension(extnID: {2, 5, 29, 15}, critical: true, extnValue: [:keyCertSign, :cRLSign])
    ]
  end

  defp name(attributes) do
    {:rdnSequence,
     for {oid, value} <- attributes do
       [{:AttributeTypeAndValue, oid, attribute_value(oid, value)}]
     end}
  end

  # country and serialNumber are PrintableString (decoded to a charlist by OTP),
  # the rest UTF8String, like in the SK certificates.
  defp attribute_value({2, 5, 4, n}, value) when n in [5, 6], do: String.to_charlist(value)
  defp attribute_value(_oid, value), do: {:utf8String, value}

  defp build_tbs(serial, issuer, subject, {from, to}, key, extensions) do
    tbs(
      version: :v3,
      serialNumber: serial,
      signature: signature_algorithm(key),
      issuer: issuer,
      validity: {:Validity, {:generalTime, time(from)}, {:generalTime, time(to)}},
      subject: subject,
      subjectPublicKeyInfo: spki(key),
      issuerUniqueID: :asn1_NOVALUE,
      subjectUniqueID: :asn1_NOVALUE,
      extensions: extensions
    )
  end

  # The signature algorithm of a certificate is the one of the ISSUER's key. All
  # CAs here are EC, so every certificate is signed with ecdsa-with-SHA256.
  defp signature_algorithm(_subject_key),
    do: {:SignatureAlgorithm, {1, 2, 840, 10_045, 4, 3, 2}, :asn1_NOVALUE}

  defp spki({:ECPrivateKey, _, _, params, public, _}) do
    {:OTPSubjectPublicKeyInfo, {:PublicKeyAlgorithm, {1, 2, 840, 10_045, 2, 1}, params},
     {:ECPoint, public}}
  end

  defp spki({:RSAPrivateKey, _, modulus, exponent, _, _, _, _, _, _, _}) do
    {:OTPSubjectPublicKeyInfo, {:PublicKeyAlgorithm, {1, 2, 840, 113_549, 1, 1, 1}, :NULL},
     {:RSAPublicKey, modulus, exponent}}
  end

  defp sign(tbs, issuer_key), do: :public_key.pkix_sign(tbs, issuer_key)

  defp time(%DateTime{} = dt),
    do: dt |> Calendar.strftime("%Y%m%d%H%M%S") |> Kernel.<>("Z") |> String.to_charlist()

  def rsa_public_key({:RSAPrivateKey, _, modulus, exponent, _, _, _, _, _, _, _}),
    do: {:RSAPublicKey, modulus, exponent}

  @doc "A fresh trust set for a chain built by `chain/2`."
  def trust(%{root: root, intermediate: intermediate}),
    do: %{anchors: [root], issuers: [intermediate]}

  @doc """
  Builds a session response for `leaf_der`, signed with `leaf_key`, from the
  stored attempt data. This is a second, test-side copy of the ACSP_V2 payload
  formula written by the same author as `Verifier.Signature`, so it catches
  drift between the two but not a mistake they share; the recorded SK
  responses (which SK itself signed) are what check the formula.

  Options: `:hash` (`"SHA-512"`), `:salt_length`, `:scheme` (`"smart-id-demo"`),
  `:flow_type` (`"QR"`), `:callback_url`, `:user_challenge` (default random; a
  Web2App test derives it from the `userChallengeVerifier` it will present),
  `:interaction_type_used`,
  `:certificate_level`, `:signature_algorithm_parameters` (replaces the whole
  object), `:signed_with` (a different payload to sign, for forgeries).
  """
  def response(leaf_der, leaf_key, attempt, opts \\ []) do
    hash_name = Keyword.get(opts, :hash, "SHA-512")
    {hash, hash_len} = hash_info(hash_name)
    salt = Keyword.get(opts, :salt_length, hash_len)
    scheme = Keyword.get(opts, :scheme, "smart-id-demo")
    flow = Keyword.get(opts, :flow_type, "QR")
    used = Keyword.get(opts, :interaction_type_used, "displayTextAndPIN")
    server_random = Base.encode64(:crypto.strong_rand_bytes(18))

    user_challenge =
      Keyword.get_lazy(opts, :user_challenge, fn ->
        Base.url_encode64(:crypto.strong_rand_bytes(32), padding: false)
      end)

    callback =
      if flow in ["Web2App", "App2App"], do: Keyword.fetch!(opts, :callback_url), else: ""

    payload =
      Enum.join(
        [
          scheme,
          "ACSP_V2",
          server_random,
          attempt.rp_challenge,
          user_challenge,
          Base.encode64(attempt.rp_name),
          "",
          Base.encode64(:crypto.hash(:sha256, attempt.interactions)),
          used,
          callback,
          flow
        ],
        "|"
      )

    value =
      :public_key.sign(Keyword.get(opts, :signed_with, payload), hash, leaf_key,
        rsa_padding: :rsa_pkcs1_pss_padding,
        rsa_pss_saltlen: salt,
        rsa_mgf1_md: hash
      )

    params =
      Keyword.get(opts, :signature_algorithm_parameters, %{
        "hashAlgorithm" => hash_name,
        "maskGenAlgorithm" => %{
          "algorithm" => "id-mgf1",
          "parameters" => %{"hashAlgorithm" => hash_name}
        },
        "saltLength" => salt,
        "trailerField" => "0xbc"
      })

    %{
      "state" => "COMPLETE",
      "result" => %{"endResult" => "OK", "documentNumber" => "PNOEE-40404040009-TEST"},
      "signatureProtocol" => "ACSP_V2",
      "interactionTypeUsed" => used,
      "cert" => %{
        "value" => Base.encode64(leaf_der),
        "certificateLevel" => Keyword.get(opts, :certificate_level, "QUALIFIED")
      },
      "signature" => %{
        "value" => Base.encode64(value),
        "serverRandom" => server_random,
        "userChallenge" => user_challenge,
        "flowType" => flow,
        "signatureAlgorithm" => "rsassa-pss",
        "signatureAlgorithmParameters" => params
      }
    }
  end

  @doc """
  A Mobile-ID session answer for `leaf_der`, signed with `leaf_key` over `hash`
  (a pre-hashed digest, as the phone signs it). ECDSA signatures are `r || s`
  with both halves left-padded to the size of the curve (an independent
  implementation of the encoding; the recorded SK answers check the format).

  Options: `:result` (`"OK"`), `:state` (`"COMPLETE"`), `:algorithm` (derived
  from the hash type and the key), `:signed_over` (another digest to sign, for
  forgeries), `:signature_transform` (a function on the raw signature bytes).
  """
  def mid_response(leaf_der, leaf_key, hash, hash_type, opts \\ []) do
    digest = Keyword.get(opts, :signed_over, hash)
    {kind, size} = key_kind(leaf_key)

    raw =
      case kind do
        :ec ->
          der = :public_key.sign({:digest, digest}, hash_type, leaf_key)
          {:"ECDSA-Sig-Value", r, s} = :public_key.der_decode(:"ECDSA-Sig-Value", der)
          <<r::unsigned-size(size * 8), s::unsigned-size(size * 8)>>

        :rsa ->
          :public_key.sign({:digest, digest}, hash_type, leaf_key)
      end

    raw = Keyword.get(opts, :signature_transform, & &1).(raw)

    algorithm =
      Keyword.get_lazy(opts, :algorithm, fn ->
        "SHA" <>
          bits(hash_type) <> "With" <> if(kind == :ec, do: "EC", else: "RSA") <> "Encryption"
      end)

    %{
      "state" => Keyword.get(opts, :state, "COMPLETE"),
      "result" => Keyword.get(opts, :result, "OK"),
      "signature" => %{"value" => Base.encode64(raw), "algorithm" => algorithm},
      "cert" => Base.encode64(leaf_der),
      "time" => "2001-06-01T12:00:00",
      "traceId" => "0123456789abcdef"
    }
  end

  defp key_kind({:ECPrivateKey, _, _, {:namedCurve, curve}, _, _}) do
    size =
      case curve do
        {1, 2, 840, 10_045, 3, 1, 7} -> 32
        :secp256r1 -> 32
        {1, 3, 132, 0, 10} -> 32
        {1, 3, 132, 0, 34} -> 48
        :secp384r1 -> 48
      end

    {:ec, size}
  end

  defp key_kind({:RSAPrivateKey, _, _, _, _, _, _, _, _, _, _}), do: {:rsa, nil}

  defp bits(:sha256), do: "256"
  defp bits(:sha384), do: "384"
  defp bits(:sha512), do: "512"

  defp hash_info("SHA-256"), do: {:sha256, 32}
  defp hash_info("SHA-384"), do: {:sha384, 48}
  defp hash_info("SHA-512"), do: {:sha512, 64}
  defp hash_info("SHA-1"), do: {:sha, 20}
end
