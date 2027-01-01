defmodule PhoenixKitAuthSmartID.OcspTest do
  use ExUnit.Case, async: true

  alias PhoenixKitAuthSmartID.Ocsp
  alias PhoenixKitAuthSmartID.Test.OcspResponder
  alias PhoenixKitAuthSmartID.TestPki
  alias PhoenixKitAuthSmartID.Trust

  @now ~U[2001-06-01 12:00:00Z]
  @nonce <<1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16>>
  @url "http://aia.demo.sk.ee/test"

  setup_all do
    keys = TestPki.keys()

    chain =
      TestPki.chain(keys,
        leaf_extensions: TestPki.leaf_extensions(extra: [OcspResponder.aia_extension(@url)])
      )

    responder_key = :public_key.generate_key({:rsa, 2048, 65_537})

    {:ok, serial} = Ocsp.serial(chain.leaf)

    %{
      keys: keys,
      chain: chain,
      responder_key: responder_key,
      serial: serial,
      issuer: chain.intermediate
    }
  end

  defp asked(ctx, nonce \\ @nonce), do: %{issuer: ctx.issuer, serial: ctx.serial, nonce: nonce}

  # A valid answer signed by the issuing CA itself, with what a test changes.
  defp answer(ctx, overrides \\ []) do
    [
      issuer: ctx.issuer,
      serial: ctx.serial,
      nonce: @nonce,
      this_update: @now,
      signer: {ctx.keys.intermediate, nil}
    ]
    |> Keyword.merge(overrides)
    |> OcspResponder.response()
  end

  defp judge(response, ctx, now \\ @now), do: Ocsp.verify_response(response, asked(ctx), now)

  defp delegated(ctx) do
    {ctx.responder_key, OcspResponder.responder_certificate(ctx.keys, ctx.responder_key)}
  end

  describe "the request" do
    test "carries the SHA-1 CertID of the issuer and serial and the nonce", ctx do
      assert {:ok, %{request: request, nonce: @nonce, serial: serial}} =
               Ocsp.request(ctx.issuer, ctx.serial, @nonce)

      assert serial == ctx.serial
      assert {:OCSPRequest, tbs, :asn1_NOVALUE} = :public_key.der_decode(:OCSPRequest, request)
      assert {:TBSRequest, _, :asn1_NOVALUE, [{:Request, cert_id, _}], [extension]} = tbs
      assert {:CertID, {_, {1, 3, 14, 3, 2, 26}, _}, name_hash, key_hash, ^serial} = cert_id
      assert byte_size(name_hash) == 20 and byte_size(key_hash) == 20

      assert {:Extension, {1, 3, 6, 1, 5, 5, 7, 48, 1, 2}, _, <<4, 16, @nonce::binary>>} =
               extension
    end

    test "uses a fresh random nonce each time", ctx do
      {:ok, a} = Ocsp.request(ctx.issuer, ctx.serial)
      {:ok, b} = Ocsp.request(ctx.issuer, ctx.serial)
      assert byte_size(a.nonce) == 16
      refute a.nonce == b.nonce
    end

    test "a certificate that is not a certificate gives an atom" do
      assert {:error, :ocsp_bad_certificate} = Ocsp.request("not a certificate", 3)
    end

    test "the serial and the responder URLs come from the certificate", ctx do
      assert {:ok, 3} = Ocsp.serial(ctx.chain.leaf)
      assert Ocsp.responder_urls(ctx.chain.leaf) == [@url]
      assert Ocsp.responder_urls(ctx.chain.intermediate) == []
      assert Ocsp.responder_urls("garbage") == []
    end
  end

  describe "an answer signed by the issuing CA" do
    test "good", ctx do
      assert {:ok, :good} = judge(answer(ctx), ctx)
    end

    test "revoked", ctx do
      assert {:ok, :revoked} = judge(answer(ctx, status: :revoked), ctx)
    end

    test "unknown", ctx do
      assert {:ok, :unknown} = judge(answer(ctx, status: :unknown), ctx)
    end

    # the extension is there for one issuing CA of SK's demo (EID-Q 2024E) and not for the others
    test "a certificate that was never issued: revoked on hold since 1970, with the extension of RFC 6960 or without it",
         ctx do
      for extended <- [true, false] do
        assert {:ok, :not_issued} =
                 judge(answer(ctx, status: :not_issued, extended_revoke: extended), ctx)
      end
    end

    test "one mark missing is an ordinary revocation", ctx do
      for mark <- [
            [revoked_at: ~U[1970-01-01 00:00:01Z]],
            [revoked_at: @now],
            [revocation_reason: :asn1_NOVALUE],
            [revocation_reason: :keyCompromise]
          ] do
        assert {mark, {:ok, :revoked}} ==
                 {mark, judge(answer(ctx, [status: :not_issued] ++ mark), ctx)}
      end
    end

    test "the mark of extended revocation alone changes no other answer", ctx do
      for status <- [:good, :revoked, :unknown] do
        assert {:ok, ^status} = judge(answer(ctx, status: status, extended_revoke: true), ctx)
      end
    end

    test "a certificate that was never issued is said only by an answer that passes every check",
         ctx do
      for {overrides, error} <- [
            {[nonce: <<9::128>>], :ocsp_nonce_mismatch},
            {[certificate_serial: 99], :ocsp_cert_id_mismatch},
            {[this_update: DateTime.add(@now, -3_600)], :ocsp_stale},
            {[signer: {ctx.keys.root, nil}], :ocsp_bad_signature}
          ] do
        assert {:error, ^error} = judge(answer(ctx, [status: :not_issued] ++ overrides), ctx)
      end
    end

    test "named by its key as well as by its name", ctx do
      assert {:ok, :good} = judge(answer(ctx, responder_id: :by_key), ctx)
    end
  end

  describe "an answer signed by a delegated responder" do
    test "is accepted when the CA issued it, it is in period and it may sign OCSP", ctx do
      assert {:ok, :good} = judge(answer(ctx, signer: delegated(ctx)), ctx)
      assert {:ok, :good} = judge(answer(ctx, signer: delegated(ctx), responder_id: :by_key), ctx)
    end

    test "is refused when its certificate was not sent", ctx do
      response = answer(ctx, signer: delegated(ctx), include_certificate: false)
      assert {:error, :ocsp_bad_responder} = judge(response, ctx)
    end

    test "is refused when the CA did not sign its certificate", ctx do
      forged =
        OcspResponder.responder_certificate(ctx.keys, ctx.responder_key, signer: ctx.keys.root)

      response = answer(ctx, signer: {ctx.responder_key, forged})
      assert {:error, :ocsp_bad_responder} = judge(response, ctx)
    end

    test "is refused when its certificate has expired, or is not valid yet", ctx do
      expired =
        OcspResponder.responder_certificate(ctx.keys, ctx.responder_key,
          validity: {~U[2001-01-01 00:00:00Z], ~U[2001-05-01 00:00:00Z]}
        )

      early =
        OcspResponder.responder_certificate(ctx.keys, ctx.responder_key,
          validity: {~U[2001-07-01 00:00:00Z], ~U[2001-12-01 00:00:00Z]}
        )

      for certificate <- [expired, early] do
        response = answer(ctx, signer: {ctx.responder_key, certificate})
        assert {:error, :ocsp_bad_responder} = judge(response, ctx)
      end
    end

    test "is refused when its certificate may not sign OCSP responses", ctx do
      no_eku =
        OcspResponder.responder_certificate(ctx.keys, ctx.responder_key,
          ekus: [{1, 3, 6, 1, 5, 5, 7, 3, 2}]
        )

      response = answer(ctx, signer: {ctx.responder_key, no_eku})
      assert {:error, :ocsp_bad_responder} = judge(response, ctx)
    end

    test "is refused when its certificate lacks id-pkix-ocsp-nocheck", ctx do
      checked = OcspResponder.responder_certificate(ctx.keys, ctx.responder_key, nocheck: false)
      response = answer(ctx, signer: {ctx.responder_key, checked})
      assert {:error, :ocsp_bad_responder} = judge(response, ctx)
    end

    test "is refused when an end-entity certificate of the CA signs without being a responder",
         ctx do
      # the leaf of the chain is issued by the CA and is in period, but has no OCSP signing purpose
      response = answer(ctx, signer: {ctx.keys.leaf, ctx.chain.leaf})
      assert {:error, :ocsp_bad_responder} = judge(response, ctx)
    end
  end

  describe "the signature" do
    test "an answer signed with another key than the one it names is refused", ctx do
      response = answer(ctx, signer: {ctx.keys.root, nil})
      assert {:error, :ocsp_bad_signature} = judge(response, ctx)
    end

    test "a delegated answer signed with a key that is not the responder's is refused", ctx do
      {_key, certificate} = delegated(ctx)
      other = :public_key.generate_key({:rsa, 2048, 65_537})
      response = answer(ctx, signer: {other, certificate})
      assert {:error, :ocsp_bad_signature} = judge(response, ctx)
    end

    test "a change to the signed data after signing is refused", ctx do
      tamper = fn tbs ->
        # the last byte of the data belongs to the nonce extension
        size = byte_size(tbs) - 1
        <<head::binary-size(size), last>> = tbs
        <<head::binary, Bitwise.bxor(last, 1)>>
      end

      assert {:error, :ocsp_bad_signature} = judge(answer(ctx, tamper: tamper), ctx)
    end

    test "a SHA-1 signature is refused", ctx do
      response =
        answer(ctx,
          signer:
            {ctx.responder_key, OcspResponder.responder_certificate(ctx.keys, ctx.responder_key)},
          algorithm: :sha1_rsa
        )

      assert {:error, :ocsp_bad_signature} = judge(response, ctx)
    end

    test "an algorithm that does not fit the responder's key is refused", ctx do
      response = answer(ctx, algorithm: :sha256_rsa)
      assert {:error, :ocsp_bad_signature} = judge(response, ctx)
    end
  end

  describe "the nonce" do
    test "an answer that does not echo ours is refused", ctx do
      response = answer(ctx, nonce: :binary.copy(<<9>>, 16))
      assert {:error, :ocsp_nonce_mismatch} = judge(response, ctx)
    end

    test "an answer with no nonce is refused", ctx do
      assert {:error, :ocsp_nonce_mismatch} = judge(answer(ctx, nonce: nil), ctx)
    end
  end

  # RFC 5280, 4.2: whoever does not know a critical extension must refuse what carries it.
  describe "extensions" do
    @unknown {1, 3, 6, 1, 4, 1, 99_999, 1}
    @extended_revoke {1, 3, 6, 1, 5, 5, 7, 48, 1, 9}

    test "a critical one that is not known is refused, in the response and in the single one",
         ctx do
      for status <- [:good, :revoked, :unknown],
          place <- [:response_extensions, :single_extensions] do
        response = answer(ctx, [{:status, status}, {place, [{@unknown, true}]}])
        assert {:error, :ocsp_critical_extension} = judge(response, ctx), "#{status}, #{place}"
      end
    end

    test "one that is not critical is passed over", ctx do
      for place <- [:response_extensions, :single_extensions] do
        assert {:ok, :good} = judge(answer(ctx, [{place, [{@unknown, false}]}]), ctx)
      end
    end

    test "the two that are known may be critical, in the response only", ctx do
      assert {:ok, :good} = judge(answer(ctx, critical_nonce: true), ctx)

      known = [{@extended_revoke, true}]
      assert {:ok, :good} = judge(answer(ctx, response_extensions: known), ctx)

      assert {:error, :ocsp_critical_extension} =
               judge(answer(ctx, single_extensions: known), ctx)
    end

    test "the certificate of a delegated responder is held to the same", ctx do
      [refused, passed_over] =
        for critical <- [true, false] do
          certificate =
            OcspResponder.responder_certificate(ctx.keys, ctx.responder_key,
              extensions: [{@unknown, critical}]
            )

          judge(answer(ctx, signer: {ctx.responder_key, certificate}), ctx)
        end

      assert refused == {:error, :ocsp_critical_extension}
      assert passed_over == {:ok, :good}

      # what a certificate of somebody else carries is not judged
      forged =
        OcspResponder.responder_certificate(ctx.keys, ctx.responder_key,
          signer: ctx.keys.root,
          extensions: [{@unknown, true}]
        )

      response = answer(ctx, signer: {ctx.responder_key, forged})
      assert {:error, :ocsp_bad_responder} = judge(response, ctx)
    end

    test "they are judged only once the signature is", ctx do
      stranger = :public_key.generate_key({:rsa, 2048, 65_537})

      response =
        answer(ctx, signer: {stranger, nil}, response_extensions: [{@unknown, true}])

      assert {:error, :ocsp_bad_signature} = judge(response, ctx)
    end
  end

  describe "what the answer is about" do
    test "another serial is refused, however good it says it is", ctx do
      response = answer(ctx, certificate_serial: ctx.serial + 1)
      assert {:error, :ocsp_cert_id_mismatch} = judge(response, ctx)
    end

    test "an answer about another issuer is refused", ctx do
      other = TestPki.chain(TestPki.keys()).intermediate
      assert {:error, :ocsp_cert_id_mismatch} = judge(answer(ctx, issuer: other), ctx)
    end

    test "an answer with more than one single response is refused", ctx do
      assert {:error, :ocsp_cert_id_mismatch} = judge(answer(ctx, count: 2), ctx)
    end
  end

  describe "freshness" do
    test "an answer older than the bound is stale", ctx do
      assert {:ok, :good} = judge(answer(ctx), ctx, DateTime.add(@now, 600))
      assert {:error, :ocsp_stale} = judge(answer(ctx), ctx, DateTime.add(@now, 601))
    end

    test "an answer from the future is refused, with a few minutes of skew allowed", ctx do
      future = answer(ctx, this_update: DateTime.add(@now, 600))
      assert {:error, :ocsp_not_yet_valid} = judge(future, ctx)

      near = answer(ctx, this_update: DateTime.add(@now, 120))
      assert {:ok, :good} = judge(near, ctx)
    end

    test "a nextUpdate that has passed is stale, though thisUpdate is recent", ctx do
      response =
        answer(ctx, this_update: DateTime.add(@now, -500), next_update: DateTime.add(@now, -400))

      assert {:error, :ocsp_stale} = judge(response, ctx)
    end

    test "a nextUpdate in the future is honoured", ctx do
      response = answer(ctx, next_update: DateTime.add(@now, 3_600))
      assert {:ok, :good} = judge(response, ctx)
    end

    test "a nextUpdate before thisUpdate is malformed", ctx do
      response = answer(ctx, next_update: DateTime.add(@now, -10))
      assert {:error, :ocsp_malformed} = judge(response, ctx)
    end
  end

  describe "an answer that is not an answer" do
    test "a responder that says tryLater is not successful", ctx do
      assert {:error, :ocsp_not_successful} = judge(answer(ctx, response_status: :tryLater), ctx)
    end

    test "garbage is malformed", ctx do
      assert {:error, :ocsp_malformed} = judge("not an ocsp response", ctx)
      assert {:error, :ocsp_malformed} = judge(<<>>, ctx)
      assert {:error, :ocsp_malformed} = judge(binary_part(answer(ctx), 0, 40), ctx)
    end
  end

  describe "answers recorded from SK's responders" do
    @fixtures Path.expand("../fixtures/ocsp", __DIR__)

    defp recorded do
      manifest = @fixtures |> Path.join("manifest.json") |> File.read!() |> JSON.decode!()

      for entry <- manifest["cases"] do
        name = entry["name"]
        environment = String.to_existing_atom(entry["environment"])
        method = String.to_existing_atom(entry["method"])
        {:ok, received_at, 0} = DateTime.from_iso8601(entry["received_at"])
        {:ok, %{url: probe_url}} = Trust.ocsp_probe(environment, method: method)

        issuer =
          [__DIR__, "../../priv/certs", entry["issuer"]]
          |> Path.join()
          |> Path.expand()
          |> File.read!()
          |> :public_key.pem_decode()
          |> hd()
          |> elem(1)

        %{
          name: name,
          url: entry["url"],
          probe_url: probe_url,
          issuer: issuer,
          serial: String.to_integer(entry["serial"], 16),
          nonce: Base.decode16!(entry["nonce"], case: :lower),
          received_at: received_at,
          request: File.read!(Path.join(@fixtures, name <> ".request.der")),
          response: File.read!(Path.join(@fixtures, name <> ".response.der")),
          leaf: entry["leaf"] && File.read!(Path.join(@fixtures, name <> ".leaf.der"))
        }
      end
    end

    test "every answer verifies against the bundled issuing CA, at the time it was received" do
      verdicts =
        for r <- recorded() do
          asked = %{issuer: r.issuer, serial: r.serial, nonce: r.nonce}
          {r.name, Ocsp.verify_response(r.response, asked, DateTime.add(r.received_at, 1))}
        end

      assert Map.new(verdicts) == %{
               "demo_smart_id_good" => {:ok, :good},
               "demo_smart_id_unknown_serial" => {:ok, :not_issued},
               "demo_mobile_id_rsa_eidq2021e" => {:ok, :good},
               "demo_mobile_id_esteid2015" => {:ok, :good},
               "demo_mobile_id_eid2016" => {:ok, :good},
               "prod_smart_id_unknown_serial" => {:ok, :unknown},
               "prod_mobile_id_unknown_serial" => {:ok, :unknown}
             }
    end

    test "the request this module builds is byte for byte the one SK answered" do
      for r <- recorded() do
        assert {:ok, %{request: request}} = Ocsp.request(r.issuer, r.serial, r.nonce)
        assert request == r.request, r.name
      end
    end

    test "the address in a certificate is the one that was asked, and the probe asks one that works" do
      for r <- recorded() do
        if r.leaf, do: assert(r.url in Ocsp.responder_urls(r.leaf), r.name)
      end

      probed = for r <- recorded(), r.url == r.probe_url, do: r.name

      assert Enum.sort(probed) ==
               Enum.sort(
                 ~w(demo_smart_id_good demo_smart_id_unknown_serial demo_mobile_id_rsa_eidq2021e prod_smart_id_unknown_serial prod_mobile_id_unknown_serial)
               )
    end

    test "an answer is refused for another nonce, another serial, a bad signature, and after an hour" do
      for r <- recorded() do
        asked = %{issuer: r.issuer, serial: r.serial, nonce: r.nonce}
        now = DateTime.add(r.received_at, 1)

        assert {:error, :ocsp_nonce_mismatch} =
                 Ocsp.verify_response(r.response, %{asked | nonce: :binary.copy(<<7>>, 16)}, now)

        assert {:error, :ocsp_cert_id_mismatch} =
                 Ocsp.verify_response(r.response, %{asked | serial: r.serial + 1}, now)

        assert {:error, :ocsp_stale} =
                 Ocsp.verify_response(r.response, asked, DateTime.add(r.received_at, 3_600))

        # the signature is the last element but the certificates: change a byte in the middle of the data
        size = byte_size(r.response)
        position = div(size, 3)
        <<head::binary-size(position), byte, tail::binary>> = r.response
        damaged = <<head::binary, Bitwise.bxor(byte, 1), tail::binary>>
        assert {:error, reason} = Ocsp.verify_response(damaged, asked, now)
        assert reason in [:ocsp_bad_signature, :ocsp_malformed, :ocsp_bad_responder], r.name
      end
    end

    test "an answer is refused for an issuer that is not the one that answered" do
      [first, second | _] = recorded()
      asked = %{issuer: second.issuer, serial: first.serial, nonce: first.nonce}

      assert {:error, _} =
               Ocsp.verify_response(first.response, asked, DateTime.add(first.received_at, 1))
    end
  end
end
