defmodule PhoenixKitAuthSmartID.VerifierMobileIdTest do
  # Verifier.verify_mobile_id/4 against (1) the answers SK's public demo
  # environment gave, recorded on 2026-12-20, and (2) a throwaway PKI whose
  # certificates differ from a valid one in exactly one thing each.
  use ExUnit.Case, async: true

  alias PhoenixKitAuthSmartID.Identity
  alias PhoenixKitAuthSmartID.IdentityHash
  alias PhoenixKitAuthSmartID.TestPki
  alias PhoenixKitAuthSmartID.Trust
  # the revocation check is left out here and has tests of its own (see OfflineVerifier)
  alias PhoenixKitAuthSmartID.Test.OfflineVerifier, as: Verifier
  alias PhoenixKitAuthSmartID.Verifier.Certificate
  alias PhoenixKitAuthSmartID.Verifier.MobileIdExpectation

  @fixture "../fixtures/mobile_id/demo_authentications.json"
           |> Path.expand(__DIR__)
           |> File.read!()
           |> JSON.decode!()
  @vectors Map.fetch!(@fixture, "vectors")
  @key :crypto.strong_rand_bytes(32)
  @inside ~U[2001-06-01 12:00:00Z]

  setup_all do
    %{keys: TestPki.keys()}
  end

  defp hash_type("SHA256"), do: :sha256
  defp hash_type("SHA384"), do: :sha384
  defp hash_type("SHA512"), do: :sha512

  defp vector(label), do: Enum.find(@vectors, &(&1["label"] == label)) || flunk("no #{label}")

  defp expectation(canonical, hash, type, overrides \\ []) do
    {:ok, expected} = IdentityHash.compute(:demo, canonical, @key)

    struct!(
      %MobileIdExpectation{
        environment: :demo,
        hash: hash,
        hash_type: type,
        expected_identity_hash: expected,
        identity_key: @key,
        allowed_countries: ["EE", "LT"]
      },
      overrides
    )
  end

  defp recorded_clock(response) do
    {:ok, time, 0} = DateTime.from_iso8601(response["time"] <> "Z")
    time
  end

  defp country_of(code_label),
    do: if(String.starts_with?(code_label, "lt_"), do: "LT", else: "EE")

  defp recorded(label, overrides \\ []) do
    v = vector(label)
    type = hash_type(v["hash_type"])
    canonical = "PNO" <> country_of(label) <> "-" <> v["code"]
    {v["response"], expectation(canonical, Base.decode64!(v["hash"]), type, overrides), v}
  end

  @ok_labels ~w(ee_ecc_sha256 ee_ecc_sha512 lt_ecc_sha256 ee_rsa_sha256 ee_rsa_sha512 ee_new_profile
                ee_eidsk2016 ee_eidq2021e lt_eidq2021e ee_3s)

  describe "the answers SK's demo environment gave" do
    test "every successful one verifies to the identity of its certificate" do
      for label <- @ok_labels do
        {response, expected, v} = recorded(label)

        assert {:ok, %Identity{} = identity} =
                 Verifier.verify_mobile_id(response, expected, recorded_clock(response)),
               label

        assert identity.canonical == "PNO#{country_of(label)}-#{v["code"]}"
        assert identity.country == country_of(label)
        assert identity.method == :mobile_id
        assert identity.environment == :demo
        assert identity.certificate_level == "MOBILE_ID"
      end
    end

    test "the set covers both key types, all three hash types and all three issuers" do
      algorithms =
        for label <- @ok_labels, do: vector(label)["response"]["signature"]["algorithm"]

      assert Enum.sort(Enum.uniq(algorithms)) ==
               Enum.sort([
                 "SHA256WithECEncryption",
                 "SHA384WithECEncryption",
                 "SHA512WithECEncryption",
                 "SHA256WithRSAEncryption",
                 "SHA512WithRSAEncryption"
               ])

      issuers =
        for label <- @ok_labels do
          der = Base.decode64!(vector(label)["response"]["cert"])
          {:ok, set} = Trust.get(:demo, method: :mobile_id)
          Enum.find_index(set.issuers, &:public_key.pkix_is_issuer(der, &1))
        end

      assert Enum.sort(Enum.uniq(issuers)) == [0, 1, 2]
    end

    test "a signature changed in one bit is refused" do
      {response, expected, _} = recorded("ee_ecc_sha256")
      raw = response["signature"]["value"] |> Base.decode64!()
      <<head, rest::binary>> = raw

      forged =
        put_in(
          response,
          ["signature", "value"],
          Base.encode64(<<Bitwise.bxor(head, 1), rest::binary>>)
        )

      assert {:error, :bad_signature} =
               Verifier.verify_mobile_id(forged, expected, recorded_clock(response))
    end

    test "the signature must be over EXACTLY the hash that was sent" do
      {response, expected, _} = recorded("ee_ecc_sha256")
      other = %{expected | hash: :crypto.strong_rand_bytes(32)}

      assert {:error, :bad_signature} =
               Verifier.verify_mobile_id(response, other, recorded_clock(response))

      # one byte of the sent hash differs
      <<first, rest::binary>> = expected.hash
      flipped = %{expected | hash: <<Bitwise.bxor(first, 1), rest::binary>>}

      assert {:error, :bad_signature} =
               Verifier.verify_mobile_id(response, flipped, recorded_clock(response))
    end

    test "an answer to another session's hash (replay of a recorded answer) is refused" do
      {response, expected, _} = recorded("ee_rsa_sha256")
      {_, other, _} = recorded("ee_ecc_sha256")
      # the same person is not even needed: the stored hash of THIS attempt differs
      replay = %{expected | hash: other.hash}

      assert {:error, :bad_signature} =
               Verifier.verify_mobile_id(response, replay, recorded_clock(response))
    end

    test "a certificate swapped for another valid one fails on the signature, not the chain" do
      {response, expected, _} = recorded("ee_ecc_sha256")
      other_cert = vector("ee_eidq2021e")["response"]["cert"]
      swapped = Map.put(response, "cert", other_cert)

      assert {:error, :bad_signature} =
               Verifier.verify_mobile_id(swapped, expected, recorded_clock(response))
    end

    test "the algorithm of the answer must be the one of the stored hash type and the key" do
      {response, expected, _} = recorded("ee_ecc_sha256")

      for algorithm <- [
            "SHA256WithRSAEncryption",
            "SHA512WithECEncryption",
            "SHA1WithECEncryption",
            ""
          ] do
        changed = put_in(response, ["signature", "algorithm"], algorithm)

        assert {:error, :signature_algorithm_mismatch} =
                 Verifier.verify_mobile_id(changed, expected, recorded_clock(response))
      end

      wrong_type = %{expected | hash_type: :sha512}

      assert {:error, :signature_algorithm_mismatch} =
               Verifier.verify_mobile_id(response, wrong_type, recorded_clock(response))
    end

    test "the certificate must be of the person that was typed" do
      {response, _expected, v} = recorded("ee_ecc_sha256")
      hash = Base.decode64!(v["hash"])

      for typed <- [
            "PNOEE-60001019907",
            "PNOEE-60001019916",
            "PNOLT-60001019906",
            "PNOEE-6000101990"
          ] do
        expected = expectation(typed, hash, :sha256)

        assert {:error, :identity_mismatch} =
                 Verifier.verify_mobile_id(response, expected, recorded_clock(response)),
               typed
      end
    end

    test "the identity hash of another environment is not the one of the certificate" do
      {response, expected, _} = recorded("ee_ecc_sha256")
      {:ok, prod_hash} = IdentityHash.compute(:prod, "PNOEE-60001019906", @key)

      assert {:error, :identity_mismatch} =
               Verifier.verify_mobile_id(
                 response,
                 %{expected | expected_identity_hash: prod_hash},
                 recorded_clock(response)
               )
    end

    test "a country that is not allowed is refused" do
      {response, expected, _} = recorded("lt_ecc_sha256")

      assert {:error, :country_not_allowed} =
               Verifier.verify_mobile_id(
                 response,
                 %{expected | allowed_countries: ["EE"]},
                 recorded_clock(response)
               )
    end

    test "the validity of every certificate of the chain is checked against the given clock" do
      {response, expected, _} = recorded("ee_rsa_sha256")
      time = recorded_clock(response)

      assert {:error, :certificate_expired} =
               Verifier.verify_mobile_id(response, expected, DateTime.add(time, 3000 * 86_400))

      assert {:error, :certificate_not_yet_valid} =
               Verifier.verify_mobile_id(response, expected, ~U[2010-01-01 00:00:00Z])
    end

    test "demo certificates never verify as production ones" do
      for label <- @ok_labels do
        {response, expected, _} = recorded(label, environment: :prod)

        assert {:error, :untrusted_chain} =
                 Verifier.verify_mobile_id(response, expected, recorded_clock(response)),
               label
      end
    end

    test "the Smart-ID trust set does not accept a Mobile-ID certificate" do
      {:ok, smart_id_set} = Trust.get(:demo)

      for label <- @ok_labels do
        {response, expected, _} = recorded(label)

        assert {:error, :untrusted_chain} =
                 Verifier.verify_mobile_id(response, expected, recorded_clock(response),
                   trust: smart_id_set
                 ),
               label
      end
    end

    test "each documented failure result is refused as such, whatever else the answer holds" do
      for {label, category} <- [
            {"neg_not_client", :not_mid_client},
            {"neg_delivery", :delivery_error},
            {"neg_cancelled", :user_cancelled},
            {"neg_hash_mismatch", :signature_hash_mismatch},
            {"neg_sim_error", :sim_error},
            {"neg_absent", :phone_absent},
            {"neg_timeout", :session_timeout}
          ] do
        response = vector(label)["response"]
        expected = expectation("PNOEE-60001019906", :crypto.strong_rand_bytes(32), :sha256)

        assert {label, {:error, category}} ==
                 {label, Verifier.verify_mobile_id(response, expected, ~U[2026-12-20 13:00:00Z])}
      end
    end

    test "a failure result with a good signature and certificate attached is still a failure" do
      {response, expected, _} = recorded("ee_ecc_sha256")

      for result <- [
            "TIMEOUT",
            "USER_CANCELLED",
            "NOT_MID_CLIENT",
            "ok",
            "",
            nil,
            %{"endResult" => "OK"}
          ] do
        forged = Map.put(response, "result", result)

        category =
          Map.get(
            %{
              "TIMEOUT" => :session_timeout,
              "USER_CANCELLED" => :user_cancelled,
              "NOT_MID_CLIENT" => :not_mid_client
            },
            result,
            :end_result_not_ok
          )

        assert {result, {:error, category}} ==
                 {result, Verifier.verify_mobile_id(forged, expected, recorded_clock(response))}
      end
    end

    test "a running session is not an answer" do
      {response, expected, _} = recorded("ee_ecc_sha256")

      assert {:error, :session_not_complete} =
               Verifier.verify_mobile_id(
                 Map.put(response, "state", "RUNNING"),
                 expected,
                 recorded_clock(response)
               )
    end
  end

  describe "a certificate that differs from a valid one in one thing" do
    defp scenario(keys, chain_opts \\ [], response_opts \\ [], opts \\ []) do
      key_name = Keyword.get(opts, :key, :ec_leaf)
      type = Keyword.get(opts, :hash_type, :sha256)
      hash = :crypto.hash(type, :crypto.strong_rand_bytes(32))
      leaf_key = Map.fetch!(keys, key_name)

      chain =
        TestPki.chain(
          keys,
          Keyword.merge(
            [
              leaf_key: leaf_key,
              leaf_extensions: TestPki.mid_leaf_extensions(),
              subject: TestPki.subject(serial: "PNOEE-60001019906")
            ],
            chain_opts
          )
        )

      response = TestPki.mid_response(chain.leaf, leaf_key, hash, type, response_opts)
      expected = expectation("PNOEE-60001019906", hash, type)
      %{chain: chain, trust: TestPki.trust(chain), response: response, expected: expected}
    end

    defp run(s, clock \\ @inside),
      do: Verifier.verify_mobile_id(s.response, s.expected, clock, trust: s.trust)

    test "the valid baseline verifies for every key type and hash type", %{keys: keys} do
      for key <- [:ec_leaf, :ec384_leaf, :leaf], type <- [:sha256, :sha384, :sha512] do
        s = scenario(keys, [], [], key: key, hash_type: type)

        assert {:ok, %Identity{canonical: "PNOEE-60001019906", method: :mobile_id}} = run(s),
               "#{key} #{type}"
      end
    end

    test "the identity is hashed in the environment of the attempt", %{keys: keys} do
      s = scenario(keys)
      {:ok, prod_hash} = IdentityHash.compute(:prod, "PNOEE-60001019906", @key)
      prod = %{s.expected | environment: :prod, expected_identity_hash: prod_hash}

      assert {:ok, %Identity{environment: :prod}} =
               Verifier.verify_mobile_id(s.response, prod, @inside, trust: s.trust)

      assert {:error, :identity_mismatch} =
               Verifier.verify_mobile_id(s.response, %{prod | environment: :demo}, @inside,
                 trust: s.trust
               )
    end

    test "ECDSA signatures whose r or s is short (leading zero bytes) still verify", %{keys: keys} do
      for _ <- 1..300 do
        s = scenario(keys)
        assert {:ok, _} = run(s)
      end
    end

    # SK's certificate profile for the documents of ESTEID-SK 2015 (v8.6, 2.2.2 and 2.2.3):
    # the key usages differ by the kind of the key
    test "a certificate of the older ESTEID-SK 2015 is accepted, of production and of the demo",
         %{keys: keys} do
      for policy <- [TestPki.mid_policy_2015(), TestPki.mid_policy_2015_demo()],
          key_usage <- [
            [:digitalSignature, :keyAgreement],
            [:digitalSignature, :keyEncipherment, :dataEncipherment]
          ] do
        extensions =
          TestPki.mid_leaf_extensions(
            policies: [policy, TestPki.ncp_plus_policy()],
            key_usage: key_usage
          )

        assert {:ok, _} = run(scenario(keys, leaf_extensions: extensions)),
               inspect({policy, key_usage})
      end
    end

    test "a signature over another digest is refused", %{keys: keys} do
      s = scenario(keys, [], signed_over: :crypto.hash(:sha256, "something else"))
      assert {:error, :bad_signature} = run(s)

      s = scenario(keys, [], [signed_over: :crypto.hash(:sha256, "something else")], key: :leaf)
      assert {:error, :bad_signature} = run(s)
    end

    test "a signature of the right size by another key is refused", %{keys: keys} do
      s = scenario(keys)
      other = :public_key.generate_key({:namedCurve, :secp256r1})
      forged = TestPki.mid_response(s.chain.leaf, other, s.expected.hash, :sha256)

      assert {:error, :bad_signature} =
               Verifier.verify_mobile_id(forged, s.expected, @inside, trust: s.trust)
    end

    test "a signature of the wrong length is refused, for ECDSA and for RSA", %{keys: keys} do
      for transform <- [
            fn raw -> binary_part(raw, 0, byte_size(raw) - 1) end,
            fn raw -> raw <> <<0>> end,
            fn raw -> <<0, raw::binary>> end,
            fn _raw -> <<0>> end
          ] do
        assert {:error, :bad_signature} =
                 run(scenario(keys, [], signature_transform: transform))

        assert {:error, :bad_signature} =
                 run(scenario(keys, [], [signature_transform: transform], key: :leaf))
      end
    end

    test "an RSA key shorter than 2048 bits is refused", %{keys: keys} do
      small = :public_key.generate_key({:rsa, 1024, 65_537})
      s = scenario(%{keys | leaf: small}, [], [], key: :leaf)
      assert {:error, :bad_signature} = run(s)
    end

    test "a curve that is not P-256, P-384 or P-521 is refused", %{keys: keys} do
      other = :public_key.generate_key({:namedCurve, :secp256k1})
      s = scenario(%{keys | ec_leaf: other})
      assert {:error, :unsupported_key_type} = run(s)
    end

    test "the algorithm string must match the stored hash type and the key type", %{keys: keys} do
      for algorithm <- ["SHA256WithRSAEncryption", "SHA384WithECEncryption", "SHA256WithECDSA"] do
        assert {:error, :signature_algorithm_mismatch} =
                 run(scenario(keys, [], algorithm: algorithm))
      end

      assert {:error, :signature_algorithm_mismatch} =
               run(scenario(keys, [], [algorithm: "SHA256WithECEncryption"], key: :leaf))
    end

    test "a chain from another root is refused", %{keys: keys} do
      s = scenario(keys)
      other = TestPki.chain(TestPki.keys(), leaf_extensions: TestPki.mid_leaf_extensions())

      assert {:error, :untrusted_chain} =
               Verifier.verify_mobile_id(s.response, s.expected, @inside,
                 trust: TestPki.trust(other)
               )
    end

    test "a leaf signed by a key that is not the issuing CA's is refused", %{keys: keys} do
      s = scenario(keys, leaf_signer: TestPki.keys().intermediate)
      assert {:error, :untrusted_chain} = run(s)
    end

    test "an issuing CA that is a leaf of the set (not allowed to issue) does not extend trust",
         %{keys: keys} do
      s =
        scenario(keys,
          intermediate_extensions: [TestPki.extension({2, 5, 29, 15}, true, [:digitalSignature])]
        )

      assert {:error, :untrusted_chain} = run(s)
    end

    test "the certificate of ANOTHER person than the one typed is refused, though chain and signature are valid",
         %{keys: keys} do
      s = scenario(keys, subject: TestPki.subject(serial: "PNOEE-60001019907"))
      assert {:error, :identity_mismatch} = run(s)
    end

    test "a certificate of the same code in another country is another person", %{keys: keys} do
      s = scenario(keys, subject: TestPki.subject(country: "LT", serial: "PNOLT-60001019906"))
      assert {:error, :identity_mismatch} = run(s)
    end

    test "serialNumber and the country attribute must agree", %{keys: keys} do
      s = scenario(keys, subject: TestPki.subject(country: "EE", serial: "PNOLT-60001019906"))
      assert {:error, :country_mismatch} = run(s)
    end

    test "a serial number without the PNO prefix is not completed from the country", %{keys: keys} do
      s = scenario(keys, subject: TestPki.subject(serial: "60001019906"))
      assert {:error, :bad_identity} = run(s)
    end

    test "another identifier type is refused", %{keys: keys} do
      for serial <- ["PASEE-60001019906", "IDCEE-60001019906", "TINEE-60001019906"] do
        s = scenario(keys, subject: TestPki.subject(serial: serial))
        assert {:error, :identity_type_not_allowed} = run(s), serial
      end
    end

    test "a country that is not allowed is refused before anything else about the person", %{
      keys: keys
    } do
      s = scenario(keys, subject: TestPki.subject(country: "LV", serial: "PNOLV-60001019906"))
      assert {:error, :country_not_allowed} = run(s)
    end

    test "a certificate that makes qualified signatures (nonRepudiation) is no login", %{
      keys: keys
    } do
      for usage <- [[:digitalSignature, :nonRepudiation], [:nonRepudiation]] do
        s = scenario(keys, leaf_extensions: TestPki.mid_leaf_extensions(key_usage: usage))
        assert {:error, :key_usage_mismatch} = run(s), inspect(usage)
      end
    end

    test "a certificate without digitalSignature is refused", %{keys: keys} do
      s =
        scenario(keys,
          leaf_extensions: TestPki.mid_leaf_extensions(key_usage: [:keyEncipherment])
        )

      assert {:error, :key_usage_mismatch} = run(s)
    end

    test "the policies must be NCP+ and one of SK's Mobile-ID policies", %{keys: keys} do
      for policies <- [
            [TestPki.mid_policy()],
            [TestPki.ncp_plus_policy()],
            [TestPki.smart_id_policy(), TestPki.ncp_plus_policy()],
            # the ID card, which ESTEID-SK 2015 issues too
            [TestPki.id_card_policy(), TestPki.ncp_plus_policy()],
            []
          ] do
        s = scenario(keys, leaf_extensions: TestPki.mid_leaf_extensions(policies: policies))
        assert {:error, :policy_mismatch} = run(s), inspect(policies)
      end
    end

    test "an end-entity certificate that is a CA is refused", %{keys: keys} do
      s = scenario(keys, leaf_extensions: TestPki.mid_leaf_extensions(ca: true))
      assert {:error, :leaf_is_ca} = run(s)
    end

    test "a Smart-ID authentication certificate is no Mobile-ID certificate", %{keys: keys} do
      s = scenario(keys, leaf_extensions: TestPki.leaf_extensions())
      assert {:error, :policy_mismatch} = run(s)
    end

    test "an issuing CA with an extended key usage and a CA-only key usage is accepted, a leaf like it is not",
         %{keys: keys} do
      # OCSP signing, client authentication, e-mail protection: what SK's
      # ESTEID-SK 2015 and EID-SK 2016 carry
      eku =
        TestPki.extension({2, 5, 29, 37}, false, [
          {1, 3, 6, 1, 5, 5, 7, 3, 9},
          TestPki.client_auth_eku(),
          {1, 3, 6, 1, 5, 5, 7, 3, 4}
        ])

      intermediate_extensions = TestPki.ca_extensions(0) ++ [eku]

      s = scenario(keys, intermediate_extensions: intermediate_extensions)
      assert {:ok, _} = run(s)

      # without the tolerance the very same chain is what OTP refuses
      assert {:error, :untrusted_chain} =
               Certificate.validate_chain(s.chain.leaf, s.trust, @inside)

      assert :ok =
               Certificate.validate_chain(s.chain.leaf, s.trust, @inside,
                 tolerate_issuer_key_usage: true
               )

      # a leaf with the same pair of extensions is not waved through
      leaf_like_ca =
        scenario(keys,
          leaf_extensions:
            TestPki.mid_leaf_extensions(
              key_usage: [:digitalSignature, :keyCertSign],
              extra: [eku]
            )
        )

      assert {:error, :untrusted_chain} = run(leaf_like_ca)
    end

    test "malformed answers are refused with an atom and never raise", %{keys: keys} do
      s = scenario(keys)

      for garbage <- [
            nil,
            [],
            "x",
            %{},
            %{"state" => "COMPLETE"},
            %{"state" => "COMPLETE", "result" => "OK"},
            %{"state" => "COMPLETE", "result" => "OK", "cert" => 5, "signature" => %{}},
            Map.put(s.response, "cert", "!!not base64!!"),
            Map.put(s.response, "cert", Base.encode64("not a certificate")),
            Map.put(s.response, "cert", String.duplicate("A", 20_000)),
            put_in(s.response, ["signature", "value"], "!!"),
            put_in(s.response, ["signature", "value"], String.duplicate("A", 3000)),
            put_in(s.response, ["signature", "algorithm"], nil),
            Map.put(s.response, "signature", "x")
          ] do
        assert {:error, reason} =
                 Verifier.verify_mobile_id(garbage, s.expected, @inside, trust: s.trust)

        assert is_atom(reason)
      end

      assert {:error, :malformed_response} = Verifier.verify_mobile_id(s.response, :nope, @inside)

      assert {:error, :bad_clock} =
               Verifier.verify_mobile_id(s.response, s.expected, "now", trust: s.trust)
    end

    test "the trust option is honoured only where the seam is on, as for Smart-ID", %{keys: keys} do
      s = scenario(keys)

      assert {:error, :bad_trust} =
               Verifier.verify_mobile_id(s.response, s.expected, @inside, trust: :all)
    end

    test "the expectation prints neither the hash nor the identity key" do
      expected = expectation("PNOEE-60001019906", "SECRETHASHBYTES0123456789012345", :sha256)
      printed = inspect(expected, limit: :infinity)

      refute printed =~ "SECRETHASHBYTES"
      refute printed =~ "v1:"
      refute printed =~ Base.encode64(@key)
      refute printed =~ inspect(@key)
    end
  end
end
