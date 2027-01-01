defmodule PhoenixKitAuthSmartID.Test.OcspResponder do
  @moduledoc false
  # A throwaway OCSP responder for tests: builds the DER of an OCSP response
  # over a `TestPki` issuing CA, with everything the tests vary (status, times,
  # nonce, who signs and with what, what the response says it is about). The
  # bytes are assembled here from the ASN.1 records and plain DER, apart from
  # `PhoenixKitAuthSmartID.Ocsp`, whose parser reads them back.

  alias PhoenixKitAuthSmartID.TestPki

  @sha1 {1, 3, 14, 3, 2, 26}
  @ocsp_basic {1, 3, 6, 1, 5, 5, 7, 48, 1, 1}
  @ocsp_nonce {1, 3, 6, 1, 5, 5, 7, 48, 1, 2}
  @ocsp_nocheck {1, 3, 6, 1, 5, 5, 7, 48, 1, 5}
  @ocsp_extended_revoke {1, 3, 6, 1, 5, 5, 7, 48, 1, 9}
  @ocsp_signing {1, 3, 6, 1, 5, 5, 7, 3, 9}
  @id_ad_ocsp {1, 3, 6, 1, 5, 5, 7, 48, 1}
  @aia {1, 3, 6, 1, 5, 5, 7, 1, 1}

  @sha256_rsa {1, 2, 840, 113_549, 1, 1, 11}
  @sha256_ecdsa {1, 2, 840, 10_045, 4, 3, 2}
  @sha1_rsa {1, 2, 840, 113_549, 1, 1, 5}

  @doc "An Authority Information Access extension naming `url` as the OCSP responder."
  def aia_extension(url) do
    TestPki.extension(
      @aia,
      false,
      [{:AccessDescription, @id_ad_ocsp, {:uniformResourceIdentifier, String.to_charlist(url)}}]
    )
  end

  @doc """
  A delegated responder certificate under the issuing CA of `keys` (see
  `TestPki.leaf/2`), for the RSA key `responder_key`. Options: `:validity`,
  `:signer` (a key that is not the CA's, to forge), `:ekus` (default OCSP
  signing), `:nocheck` (default `true`), `:extensions` (more of them, as
  `{oid, critical}`).
  """
  def responder_certificate(keys, responder_key, opts \\ []) do
    nocheck = if Keyword.get(opts, :nocheck, true), do: [nocheck_extension()], else: []
    ekus = Keyword.get(opts, :ekus, [@ocsp_signing])

    extensions =
      nocheck ++
        [
          TestPki.extension({2, 5, 29, 19}, true, {:BasicConstraints, false, :asn1_NOVALUE}),
          TestPki.extension({2, 5, 29, 15}, true, [:digitalSignature]),
          TestPki.extension({2, 5, 29, 37}, false, ekus)
        ] ++
        for {oid, critical} <- Keyword.get(opts, :extensions, []) do
          TestPki.extension(oid, critical, <<5, 0>>)
        end

    TestPki.leaf(keys,
      key: responder_key,
      subject:
        TestPki.subject(
          common_name: "Test OCSP Responder",
          surname: nil,
          given_name: nil,
          serial: nil
        ),
      extensions: extensions,
      validity: Keyword.get(opts, :validity, TestPki.default_validity()),
      signer: Keyword.get(opts, :signer, keys.intermediate)
    )
  end

  defp nocheck_extension, do: TestPki.extension(@ocsp_nocheck, false, <<5, 0>>)

  @doc """
  A `:fetch` function (see `PhoenixKitAuthSmartID.Revocation.check/3`) that answers
  the request it is given as a responder would, with `response/1` and these
  `opts` (`:serial` and `:nonce` are taken from the request, so a test may
  override them to lie). It tells the calling test process what was asked:
  `{:ocsp_asked, url, serial}`.
  """
  def fetcher(opts) do
    test = self()

    fn url, request ->
      {serial, nonce} = asked(request)
      send(test, {:ocsp_asked, url, serial})
      {:ok, response(Keyword.merge([serial: serial, nonce: nonce], opts))}
    end
  end

  @doc "The serial and the nonce of a request."
  def asked(request) do
    {:OCSPRequest, {:TBSRequest, _, _, [{:Request, {:CertID, _, _, _, serial}, _}], [extension]},
     _} = :public_key.der_decode(:OCSPRequest, request)

    {:Extension, _oid, _critical, <<4, 16, nonce::binary>>} = extension
    {serial, nonce}
  end

  @doc """
  The DER of an OCSP response. Options (all but `:issuer` and `:serial` have a
  default that makes a valid answer signed by the issuing CA itself):

    * `:issuer` - the issuing CA (DER), `:serial` - what is asked about
    * `:nonce` - the nonce to echo (`nil`: no nonce extension), marked critical with
      `critical_nonce: true`
    * `:status` - `:good` (default), `:revoked`, `:unknown`, or `:not_issued`: revoked
      as RFC 6960 has it for a certificate that was never issued, which `:revoked_at`,
      `:revocation_reason` and `:extended_revoke` change one by one
    * `:this_update`, `:next_update` (`nil`: none), `:produced_at` - `DateTime`s
    * `:signer` - `{key, certificate_der_or_nil}`: the key that signs, and the
      delegated responder certificate to send and to name (`nil`: the CA itself,
      named by its subject)
    * `:responder_id` - `:by_name` (default) or `:by_key`
    * `:algorithm` - `:sha256_rsa`, `:sha256_ecdsa` (the default for an EC key) or `:sha1_rsa`
    * `:certificate_serial` - the serial the response says it is about (to lie)
    * `:include_certificate` - send the responder certificate (default `true`)
    * `:response_status` - `:successful` (default) or e.g. `:tryLater`
    * `:response_extensions`, `:single_extensions` - `{oid, critical}` to add to the
      extensions of the response, and of every single response
    * `:count` - how many single responses (default 1)
    * `:tamper` - `fn tbs_der -> tbs_der end` applied AFTER the signature was made
  """
  def response(opts) do
    issuer = Keyword.fetch!(opts, :issuer)
    serial = Keyword.fetch!(opts, :serial)
    {key, responder_der} = Keyword.fetch!(opts, :signer)
    named = responder_der || issuer
    this_update = Keyword.fetch!(opts, :this_update)

    data = response_data(opts, issuer, serial, named, this_update)
    tbs = :public_key.der_encode(:ResponseData, data)
    algorithm = algorithm(Keyword.get(opts, :algorithm), key)
    signature = sign(tbs, algorithm, key)
    tbs = Keyword.get(opts, :tamper, & &1).(tbs)

    basic = basic(tbs, algorithm, signature, certificates(opts, responder_der))

    case Keyword.get(opts, :response_status, :successful) do
      :successful ->
        :public_key.der_encode(
          :OCSPResponse,
          {:OCSPResponse, :successful, {:ResponseBytes, @ocsp_basic, basic}}
        )

      other ->
        :public_key.der_encode(:OCSPResponse, {:OCSPResponse, other, :asn1_NOVALUE})
    end
  end

  defp response_data(opts, issuer, serial, named, this_update) do
    produced = Keyword.get(opts, :produced_at, this_update)

    {:ResponseData, :asn1_DEFAULT,
     responder_id(Keyword.get(opts, :responder_id, :by_name), named), time(produced),
     singles(opts, issuer, serial, this_update), extensions(opts)}
  end

  defp singles(opts, issuer, serial, this_update) do
    certificate_serial = Keyword.get(opts, :certificate_serial, serial)
    next = Keyword.get(opts, :next_update)

    single =
      {:SingleResponse, cert_id(issuer, certificate_serial),
       status(Keyword.get(opts, :status, :good), this_update, opts), time(this_update),
       if(next, do: time(next), else: :asn1_NOVALUE),
       opts |> added(:single_extensions) |> optional()}

    List.duplicate(single, Keyword.get(opts, :count, 1))
  end

  defp status(:good, _, _opts), do: {:good, :NULL}
  defp status(:unknown, _, _opts), do: {:unknown, :NULL}
  defp status(:revoked, at, _opts), do: {:revoked, {:RevokedInfo, time(at), :asn1_NOVALUE}}

  defp status(:not_issued, _at, opts) do
    {:revoked,
     {:RevokedInfo, time(Keyword.get(opts, :revoked_at, ~U[1970-01-01 00:00:00Z])),
      Keyword.get(opts, :revocation_reason, :certificateHold)}}
  end

  defp extensions(opts) do
    nonce =
      case Keyword.get(opts, :nonce) do
        nil ->
          []

        nonce ->
          [
            {:Extension, @ocsp_nonce, Keyword.get(opts, :critical_nonce, false),
             <<4, byte_size(nonce)>> <> nonce}
          ]
      end

    extended =
      if Keyword.get(opts, :extended_revoke, opts[:status] == :not_issued),
        do: [{:Extension, @ocsp_extended_revoke, false, <<5, 0>>}],
        else: []

    optional(nonce ++ extended ++ added(opts, :response_extensions))
  end

  defp added(opts, place) do
    for {oid, critical} <- Keyword.get(opts, place, []),
        do: {:Extension, oid, critical, <<5, 0>>}
  end

  defp optional([]), do: :asn1_NOVALUE
  defp optional(extensions), do: extensions

  defp cert_id(issuer_der, serial) do
    {:Certificate, tbs, _alg, _sig} = :public_key.pkix_decode_cert(issuer_der, :plain)
    {:SubjectPublicKeyInfo, _algorithm, key_bits} = elem(tbs, 7)

    {:CertID, {:CertID_hashAlgorithm, @sha1, {:asn1_OPENTYPE, <<5, 0>>}},
     :crypto.hash(:sha, :public_key.der_encode(:Name, elem(tbs, 6))),
     :crypto.hash(:sha, key_bits), serial}
  end

  defp responder_id(:by_name, cert_der) do
    {:Certificate, tbs, _alg, _sig} = :public_key.pkix_decode_cert(cert_der, :plain)
    {:byName, elem(tbs, 6)}
  end

  defp responder_id(:by_key, cert_der) do
    {:Certificate, tbs, _alg, _sig} = :public_key.pkix_decode_cert(cert_der, :plain)
    {:SubjectPublicKeyInfo, _algorithm, key_bits} = elem(tbs, 7)
    {:byKey, :crypto.hash(:sha, key_bits)}
  end

  defp algorithm(nil, {:ECPrivateKey, _, _, _, _, _}), do: @sha256_ecdsa
  defp algorithm(nil, {:RSAPrivateKey, _, _, _, _, _, _, _, _, _, _}), do: @sha256_rsa
  defp algorithm(:sha256_rsa, _), do: @sha256_rsa
  defp algorithm(:sha256_ecdsa, _), do: @sha256_ecdsa
  defp algorithm(:sha1_rsa, _), do: @sha1_rsa

  defp sign(tbs, @sha1_rsa, key), do: :public_key.sign(tbs, :sha, key)
  defp sign(tbs, _algorithm, key), do: :public_key.sign(tbs, :sha256, key)

  defp certificates(opts, responder_der) do
    if responder_der && Keyword.get(opts, :include_certificate, true),
      do: [responder_der],
      else: []
  end

  # BasicOCSPResponse assembled by hand, so that the signed bytes are exactly the
  # ones that are sent (and a test can change them afterwards).
  defp basic(tbs, algorithm, signature, certificates) do
    parameters = if algorithm == @sha256_ecdsa, do: <<>>, else: <<5, 0>>
    algorithm_der = tlv(0x30, tlv(0x06, oid_body(algorithm)) <> parameters)
    body = tbs <> algorithm_der <> tlv(0x03, <<0>> <> signature)

    case certificates do
      [] -> tlv(0x30, body)
      list -> tlv(0x30, body <> tlv(0xA0, tlv(0x30, Enum.join(list))))
    end
  end

  defp oid_body(oid) do
    [first, second | rest] = Tuple.to_list(oid)
    :erlang.list_to_binary([first * 40 + second | Enum.flat_map(rest, &base128/1)])
  end

  defp base128(n) do
    groups =
      case Enum.reverse(
             Stream.unfold(n, fn
               0 -> nil
               v -> {rem(v, 128), div(v, 128)}
             end)
             |> Enum.to_list()
           ) do
        [] -> [0]
        groups -> groups
      end

    {init, [last]} = Enum.split(groups, -1)
    Enum.map(init, &(&1 + 128)) ++ [last]
  end

  defp tlv(tag, content), do: <<tag>> <> length_bytes(byte_size(content)) <> content

  defp length_bytes(n) when n < 128, do: <<n>>

  defp length_bytes(n) do
    bytes = :binary.encode_unsigned(n)
    <<0x80 + byte_size(bytes)>> <> bytes
  end

  defp time(%DateTime{} = dt),
    do: dt |> Calendar.strftime("%Y%m%d%H%M%S") |> Kernel.<>("Z") |> String.to_charlist()
end
