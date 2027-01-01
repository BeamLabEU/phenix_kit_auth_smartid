defmodule PhoenixKitAuthSmartID.VerifierSyntheticTest do
  # Certificates the recordings cannot provide: a throwaway PKI (see
  # PhoenixKitAuthSmartID.TestPki) whose validity lies wholly in the past, with every
  # part of the Smart-ID profile and the subject varied one at a time.
  use ExUnit.Case, async: true

  alias PhoenixKitAuthSmartID.TestPki
  # the revocation check is left out here and has tests of its own (see OfflineVerifier)
  alias PhoenixKitAuthSmartID.Test.OfflineVerifier, as: Verifier
  alias PhoenixKitAuthSmartID.Verifier.Certificate
  alias PhoenixKitAuthSmartID.Verifier.Expectation

  @inside ~U[2001-06-01 12:00:00Z]

  setup_all do
    %{keys: TestPki.keys()}
  end

  defp expectation(overrides \\ []) do
    struct!(
      %Expectation{
        environment: :demo,
        rp_challenge: Base.encode64(:crypto.strong_rand_bytes(64)),
        interactions: Base.encode64(~s([{"type":"displayTextAndPIN","displayText60":"Log in"}])),
        rp_name: "DEMO",
        flow_types: ["QR"],
        allowed_countries: ["EE", "LV", "LT"]
      },
      overrides
    )
  end

  # chain + signed response in one go; `chain_opts` vary the PKI, `response_opts`
  # the response.
  defp scenario(keys, chain_opts \\ [], response_opts \\ [], exp \\ nil) do
    chain = TestPki.chain(keys, chain_opts)
    exp = exp || expectation()
    leaf_key = Keyword.get(response_opts, :signing_key, keys.leaf)

    response =
      TestPki.response(chain.leaf, leaf_key, exp, Keyword.delete(response_opts, :signing_key))

    %{chain: chain, trust: TestPki.trust(chain), response: response, expectation: exp}
  end

  # the authentication profile SK used until April 2025
  defp old_profile(overrides \\ []) do
    TestPki.leaf_extensions(
      Keyword.merge(
        [
          key_usage: [:digitalSignature, :keyEncipherment, :dataEncipherment],
          ekus: [TestPki.client_auth_eku()]
        ],
        overrides
      )
    )
  end

  defp run(s, clock \\ @inside),
    do: Verifier.verify(s.response, s.expectation, clock, trust: s.trust)

  describe "baseline" do
    test "the synthetic valid chain verifies at a time inside its (past) validity", %{keys: keys} do
      s = scenario(keys)
      assert {:ok, identity} = run(s)
      assert identity.canonical == "PNOEE-40404040009"
      assert identity.given_name == "OK" and identity.surname == "TEST"
    end

    test "wall clock independence: the chain expired in 2002 and still verifies for a clock in 2001",
         %{keys: keys} do
      s = scenario(keys)
      # OTP's own check would reject every certificate of this chain today.
      assert {:error, {:bad_cert, :cert_expired}} =
               :public_key.pkix_path_validation(
                 s.chain.root,
                 [s.chain.intermediate, s.chain.leaf],
                 []
               )

      assert {:ok, _} = run(s)
    end

    test "the same chain is refused for a clock after it expired, including the real now", %{
      keys: keys
    } do
      s = scenario(keys)
      # all three end together: the CA is named first
      assert {:error, :issuer_expired} = run(s, ~U[2002-01-01 00:00:01Z])
      assert {:error, :issuer_expired} = run(s, DateTime.utc_now())
      assert {:error, :certificate_not_yet_valid} = run(s, ~U[2000-12-31 23:59:59Z])
      assert {:ok, _} = run(s, ~U[2001-01-01 00:00:00Z])
      assert {:ok, _} = run(s, ~U[2002-01-01 00:00:00Z])
    end

    test "each certificate of the chain has its own validity checked", %{keys: keys} do
      # Leaf alone short, the CAs long.
      long = {~U[2000-01-01 00:00:00Z], ~U[2030-01-01 00:00:00Z]}
      short = {~U[2001-01-01 00:00:00Z], ~U[2001-02-01 00:00:00Z]}

      for {opts, expected} <- [
            {[root_validity: short, intermediate_validity: long, leaf_validity: long],
             :issuer_expired},
            {[root_validity: long, intermediate_validity: short, leaf_validity: long],
             :issuer_expired},
            {[root_validity: long, intermediate_validity: long, leaf_validity: short],
             :certificate_expired}
          ] do
        s = scenario(keys, opts)
        assert {:ok, _} = run(s, ~U[2001-01-15 00:00:00Z])
        assert {:error, ^expected} = run(s, ~U[2001-03-01 00:00:00Z])
      end

      later = {~U[2001-03-01 00:00:00Z], ~U[2030-01-01 00:00:00Z]}

      for opts <- [
            [root_validity: later, intermediate_validity: long, leaf_validity: long],
            [root_validity: long, intermediate_validity: later, leaf_validity: long],
            [root_validity: long, intermediate_validity: long, leaf_validity: later]
          ] do
        s = scenario(keys, opts)
        assert {:error, :certificate_not_yet_valid} = run(s, ~U[2001-02-01 00:00:00Z])
      end
    end
  end

  describe "chain" do
    test "a leaf not signed by the allowed issuer is refused", %{keys: keys} do
      rogue = :public_key.generate_key({:namedCurve, :secp256r1})
      s = scenario(keys, leaf_signer: rogue)
      assert {:error, :untrusted_chain} = run(s)
    end

    test "an attacker's own CA with the same names is refused", %{keys: keys} do
      attacker = %{TestPki.keys() | leaf: keys.leaf}
      forged = scenario(attacker)
      honest = scenario(keys)

      # Attacker chain presented against the honest trust set.
      assert {:error, :untrusted_chain} =
               Verifier.verify(forged.response, forged.expectation, @inside, trust: honest.trust)
    end

    test "a critical extension nobody here knows makes the chain untrusted", %{keys: keys} do
      critical = TestPki.extension({1, 3, 6, 1, 4, 1, 99_999, 1}, true, <<5, 0>>)
      harmless = TestPki.extension({1, 3, 6, 1, 4, 1, 99_999, 1}, false, <<5, 0>>)

      # the same extension, not critical: accepted; critical: refused
      assert {:ok, _} =
               run(scenario(keys, leaf_extensions: TestPki.leaf_extensions(extra: [harmless])))

      assert {:error, :untrusted_chain} =
               run(scenario(keys, leaf_extensions: TestPki.leaf_extensions(extra: [critical])))
    end

    test "path length constraints on the CAs", %{keys: keys} do
      # SK's issuing CAs say pathLen 0 (the default of the synthetic chain, so
      # every other test here runs with it): nothing may sit between the issuer
      # and the leaf. The verifier validates exactly anchor -> issuer -> leaf, a
      # leaf that is itself a CA is refused (:leaf_is_ca above) and a leaf not
      # signed by the issuer is refused (the rogue-signer test), so there is no
      # CA below the issuer whose path length could be exceeded.
      assert {:ok, _} = run(scenario(keys, intermediate_extensions: TestPki.ca_extensions(0)))

      # What OTP does with a TRUST ANCHOR that says pathLen 0 above an issuing
      # CA: it accepts the chain. RFC 5280 6.1 takes the anchor as an input, not
      # as a certificate to validate, so its own basic constraints are not
      # applied. This is pinned here as a fact, not as a wish: the anchors are
      # our own fingerprint-checked files, and SK's roots carry no pathLen (the
      # issuing CAs have 0).
      assert {:ok, _} = run(scenario(keys, root_extensions: TestPki.ca_extensions(0)))
    end

    test "a trust set without the root, or without the issuer, refuses", %{keys: keys} do
      s = scenario(keys)

      for trust <- [%{s.trust | anchors: []}, %{s.trust | issuers: []}] do
        assert {:error, :untrusted_chain} =
                 Verifier.verify(s.response, s.expectation, @inside, trust: trust)
      end
    end

    test "an issuing CA that is not a CA, or may not sign certificates, is refused", %{keys: keys} do
      not_a_ca = [
        {:Extension, {2, 5, 29, 19}, true, {:BasicConstraints, false, :asn1_NOVALUE}},
        {:Extension, {2, 5, 29, 15}, true, [:keyCertSign, :cRLSign]}
      ]

      no_key_cert_sign = [
        {:Extension, {2, 5, 29, 19}, true, {:BasicConstraints, true, 0}},
        {:Extension, {2, 5, 29, 15}, true, [:digitalSignature]}
      ]

      # Valid until 2099 so that OTP's own (wall-clock) validation reaches the
      # CA checks instead of stopping at an expired certificate.
      long = {~U[2020-01-01 00:00:00Z], ~U[2099-01-01 00:00:00Z]}
      clock = ~U[2030-01-01 00:00:00Z]

      for {exts, otp_reason} <- [
            {not_a_ca, :missing_basic_constraint},
            {no_key_cert_sign, :invalid_key_usage}
          ] do
        s = scenario(keys, validity: long, intermediate_extensions: exts)

        # The reason, from OTP itself: it is the CA checks that refuse these.
        assert {:error, {:bad_cert, ^otp_reason}} =
                 :public_key.pkix_path_validation(
                   s.chain.root,
                   [s.chain.intermediate, s.chain.leaf],
                   []
                 )

        assert {:error, :untrusted_chain} = run(s, clock)
      end

      # Control: with proper CA extensions the same scenario verifies.
      ok = scenario(keys, validity: long, intermediate_extensions: TestPki.ca_extensions(0))

      assert {:ok, _} =
               :public_key.pkix_path_validation(
                 ok.chain.root,
                 [ok.chain.intermediate, ok.chain.leaf],
                 []
               )

      assert {:ok, _} = run(ok, clock)
    end

    test "a CA-flagged leaf is refused", %{keys: keys} do
      s = scenario(keys, leaf_extensions: TestPki.leaf_extensions(ca: true))
      assert {:error, :leaf_is_ca} = run(s)
    end
  end

  describe "certificate profile" do
    test "each of the two policy OIDs is required", %{keys: keys} do
      for policies <- [
            [TestPki.smart_id_policy()],
            [TestPki.ncp_plus_policy()],
            [],
            [{2, 5, 29, 32, 0}]
          ] do
        s = scenario(keys, leaf_extensions: TestPki.leaf_extensions(policies: policies))
        assert {:error, :policy_mismatch} = run(s), "policies #{inspect(policies)}"
      end
    end

    test "a missing certificatePolicies extension is refused", %{keys: keys} do
      exts = Enum.reject(TestPki.leaf_extensions(), &(elem(&1, 1) == {2, 5, 29, 32}))
      assert {:error, :policy_mismatch} = run(scenario(keys, leaf_extensions: exts))
    end

    test "key usage must include digitalSignature", %{keys: keys} do
      for usage <- [[], [:keyEncipherment], [:nonRepudiation], [:keyAgreement, :dataEncipherment]] do
        s = scenario(keys, leaf_extensions: TestPki.leaf_extensions(key_usage: usage))
        assert {:error, :key_usage_mismatch} = run(s), "key usage #{inspect(usage)}"
      end
    end

    test "digitalSignature among other usages is fine", %{keys: keys} do
      s =
        scenario(keys,
          leaf_extensions: TestPki.leaf_extensions(key_usage: [:digitalSignature, :keyAgreement])
        )

      assert {:ok, _} = run(s)
    end

    test "the profile from before April 2025 is accepted: clientAuth with all three key usages",
         %{keys: keys} do
      s = scenario(keys, leaf_extensions: old_profile())
      assert {:ok, identity} = run(s)
      assert identity.canonical == "PNOEE-40404040009"
    end

    test "clientAuth without each of the three key usages is refused", %{keys: keys} do
      all = [:digitalSignature, :keyEncipherment, :dataEncipherment]

      for usage <- [[:digitalSignature] | Enum.map(all, &List.delete(all, &1))] do
        s = scenario(keys, leaf_extensions: old_profile(key_usage: usage))
        assert {:error, _} = run(s), "key usage #{inspect(usage)}"

        {:ok, cert} = Certificate.decode(s.chain.leaf)
        assert {:error, :key_usage_mismatch} = Certificate.check_profile(cert)
      end
    end

    test "the old profile does not stand in for the policies", %{keys: keys} do
      for policies <- [
            [TestPki.ncp_plus_policy()],
            [TestPki.smart_id_policy()],
            # Mobile-ID's own, and the policy of a non-qualified Smart-ID
            [TestPki.mid_policy(), TestPki.ncp_plus_policy()],
            [{1, 3, 6, 1, 4, 1, 10_015, 17, 1}, {0, 4, 0, 2042, 1, 1}]
          ] do
        s = scenario(keys, leaf_extensions: old_profile(policies: policies))
        assert {:error, :policy_mismatch} = run(s), "policies #{inspect(policies)}"
      end
    end

    test "a certificate for signatures is refused, whichever extended key usage it claims", %{
      keys: keys
    } do
      # SK's certificate for signatures: nonRepudiation alone, policies 10015.17.2 and
      # QCP-n-qscd, no extended key usage
      qcp = {0, 4, 0, 194_112, 1, 2}

      signing =
        TestPki.leaf_extensions(
          policies: [TestPki.smart_id_policy(), qcp],
          key_usage: [:nonRepudiation],
          ekus: []
        )

      assert {:error, :policy_mismatch} = run(scenario(keys, leaf_extensions: signing))

      # clientAuth without digitalSignature is refused by OTP's path validation already
      for {eku, reason} <- [
            {TestPki.client_auth_eku(), :untrusted_chain},
            {TestPki.smart_id_eku(), :key_usage_mismatch}
          ] do
        exts = TestPki.leaf_extensions(key_usage: [:nonRepudiation], ekus: [eku])
        s = scenario(keys, leaf_extensions: exts)
        assert {:error, ^reason} = run(s)

        {:ok, cert} = Certificate.decode(s.chain.leaf)
        assert {:error, :key_usage_mismatch} = Certificate.check_profile(cert)
      end
    end

    test "an issuing CA like EID-SK 2016 is accepted, and a leaf like it is not", %{keys: keys} do
      # the CA has an extended key usage and a key usage of a CA only, which OTP's
      # path validation refuses by itself
      eku =
        TestPki.extension({2, 5, 29, 37}, false, [
          {1, 3, 6, 1, 5, 5, 7, 3, 9},
          TestPki.client_auth_eku(),
          {1, 3, 6, 1, 5, 5, 7, 3, 4}
        ])

      ca = TestPki.ca_extensions(0) ++ [eku]

      s = scenario(keys, intermediate_extensions: ca, leaf_extensions: old_profile())
      assert {:ok, _} = run(s)

      assert {:error, :untrusted_chain} =
               Certificate.validate_chain(s.chain.leaf, s.trust, @inside)

      # a Mobile-ID certificate of that same CA is no Smart-ID one
      mobile_id =
        scenario(keys,
          intermediate_extensions: ca,
          leaf_extensions: TestPki.mid_leaf_extensions()
        )

      assert {:error, :policy_mismatch} = run(mobile_id)

      leaf_like_ca =
        scenario(keys,
          leaf_extensions: old_profile(key_usage: [:digitalSignature, :keyCertSign])
        )

      assert {:error, :untrusted_chain} = run(leaf_like_ca)
    end

    test "no extended key usage at all is refused", %{keys: keys} do
      exts = Enum.reject(TestPki.leaf_extensions(), &(elem(&1, 1) == {2, 5, 29, 37}))
      assert {:error, :extended_key_usage_mismatch} = run(scenario(keys, leaf_extensions: exts))

      assert {:error, :extended_key_usage_mismatch} =
               run(scenario(keys, leaf_extensions: TestPki.leaf_extensions(ekus: [])))
    end

    test "the Smart-ID EKU next to clientAuth is accepted", %{keys: keys} do
      s =
        scenario(keys,
          leaf_extensions:
            TestPki.leaf_extensions(ekus: [TestPki.client_auth_eku(), TestPki.smart_id_eku()])
        )

      assert {:ok, _} = run(s)
    end

    test "SK's Mobile-ID certificates are valid SK certificates but not Smart-ID authentication certificates" do
      for der <- mobile_id_certs() do
        {:ok, cert} = Certificate.decode(der)
        assert {:error, :policy_mismatch} = Certificate.check_profile(cert)
        # They are RSA/EC end-entity certificates with a proper subject; only the
        # profile tells them apart from a Smart-ID certificate.
        assert {:ok, %{serial: ["PNOEE-" <> _]}} = Certificate.subject_attributes(cert)
      end
    end

    test "the Mobile-ID certificate's missing Smart-ID EKU is a failure of its own", %{keys: keys} do
      # Same policies as a Smart-ID certificate, but the Mobile-ID shape of
      # key usage and no Smart-ID EKU: the EKU check is the one that must bite.
      s =
        scenario(keys,
          leaf_extensions: TestPki.leaf_extensions(ekus: [{1, 3, 6, 1, 4, 1, 10_015, 1, 3}])
        )

      assert {:error, :extended_key_usage_mismatch} = run(s)
    end
  end

  describe "allowlist reached before the signature" do
    test "a SHA-1 signature with honest parameters is refused by the allowlist, not by luck", %{
      keys: keys
    } do
      s = scenario(keys, [], hash: "SHA-1")
      assert {:error, :hash_not_allowed} = run(s)
    end

    test "SHA-256, SHA-384 and SHA-512 with their own salt length verify", %{keys: keys} do
      for hash <- ["SHA-256", "SHA-384", "SHA-512"] do
        assert {:ok, _} = run(scenario(keys, [], hash: hash))
      end
    end

    test "a properly signed message with a non-matching salt length is refused", %{keys: keys} do
      assert {:error, :salt_length_not_allowed} = run(scenario(keys, [], salt_length: 20))

      assert {:error, :salt_length_not_allowed} =
               run(scenario(keys, [], hash: "SHA-256", salt_length: 64))
    end

    test "the scheme name of production in a demo response is refused", %{keys: keys} do
      assert {:error, :signature_invalid} = run(scenario(keys, [], scheme: "smart-id"))
    end

    test "a signature made over another payload is refused", %{keys: keys} do
      assert {:error, :signature_invalid} =
               run(scenario(keys, [], signed_with: "something else entirely"))
    end

    test "a signature by another RSA key is refused", %{keys: keys} do
      other = :public_key.generate_key({:rsa, 2048, 65_537})
      assert {:error, :signature_invalid} = run(scenario(keys, [], signing_key: other))
    end

    test "an EC end-entity key is refused", %{keys: keys} do
      ec = :public_key.generate_key({:namedCurve, :secp256r1})
      s = scenario(keys, [leaf_key: ec], [])
      assert {:error, :unsupported_key_type} = run(s)
    end
  end

  describe "identity from the subject only" do
    defp subject_run(keys, overrides) do
      run(scenario(keys, subject: TestPki.subject(overrides)))
    end

    test "the canonical form comes from serialNumber and C", %{keys: keys} do
      assert {:ok, %{canonical: "PNOLV-040404-10003", country: "LV"}} =
               subject_run(keys, country: "LV", serial: "PNOLV-040404-10003")
    end

    test "the common name is never used, even if it looks like an identity", %{keys: keys} do
      assert {:ok, %{canonical: "PNOEE-40404040009"}} =
               subject_run(keys, common_name: "PNOEE-11111111111")

      assert {:error, :bad_identity} =
               subject_run(keys, serial: nil, common_name: "PNOEE-40404040009")
    end

    test "a bare code is completed from C", %{keys: keys} do
      assert {:ok, %{canonical: "PNOEE-40404040009"}} = subject_run(keys, serial: "40404040009")
    end

    test "a country in the code different from C is refused", %{keys: keys} do
      assert {:error, :country_mismatch} =
               subject_run(keys, country: "EE", serial: "PNOLV-040404-10003")

      assert {:error, :country_mismatch} =
               subject_run(keys, country: "LV", serial: "PNOEE-40404040009")
    end

    test "other identifier types are refused", %{keys: keys} do
      assert {:error, :identity_type_not_allowed} = subject_run(keys, serial: "PASEE-AB123456")
      assert {:error, :identity_type_not_allowed} = subject_run(keys, serial: "IDCEE-40404040009")
      assert {:error, :identity_type_not_allowed} = subject_run(keys, serial: "TINEE-40404040009")
    end

    test "a country that is not allowed is refused", %{keys: keys} do
      assert {:error, :country_not_allowed} =
               subject_run(keys, country: "FI", serial: "PNOFI-010170-123A")
    end

    test "missing and duplicated attributes", %{keys: keys} do
      assert {:error, :bad_identity} = subject_run(keys, serial: nil)
      assert {:error, :bad_identity} = subject_run(keys, country: nil)

      # A certificate without a given name is fine; the name is optional.
      assert {:ok, %{given_name: nil, surname: "TEST"}} = subject_run(keys, given_name: nil)
    end

    test "duplicate serialNumber attributes are refused", %{keys: keys} do
      subject = TestPki.subject() ++ [{{2, 5, 4, 5}, "PNOEE-11111111111"}]
      assert {:error, :bad_identity} = run(scenario(keys, subject: subject))
    end

    test "non-ASCII names come through as UTF-8", %{keys: keys} do
      assert {:ok, %{given_name: "MARY ÄNN", surname: "O’CONNEŽ-ŠUSLIK TESTNUMBER"}} =
               subject_run(keys, given_name: "MARY ÄNN", surname: "O’CONNEŽ-ŠUSLIK TESTNUMBER")
    end
  end

  describe "shape and level on a synthetic response" do
    test "level downgrade and flow type", %{keys: keys} do
      assert {:error, :certificate_level_not_qualified} =
               run(scenario(keys, [], certificate_level: "ADVANCED"))

      s =
        scenario(keys, [],
          flow_type: "Web2App",
          callback_url: "https://rp.example.com/cb?value=x"
        )

      assert {:error, :flow_type_not_offered} = run(s)
    end

    test "Web2App: the callback URL of the attempt is part of the signed payload", %{keys: keys} do
      callback = "https://rp.example.com/cb?value=x"
      exp = expectation(flow_types: ["Web2App"], callback_url: callback)

      s = scenario(keys, [], [flow_type: "Web2App", callback_url: callback], exp)
      assert {:ok, _} = run(s)

      other = %{s | expectation: %{exp | callback_url: callback <> "2"}}
      assert {:error, :signature_invalid} = run(other)

      missing = %{s | expectation: %{exp | callback_url: nil}}
      assert {:error, :callback_missing} = run(missing)
    end
  end

  describe "a real certificate of the profile from before April 2025" do
    # Published by SK in the tests of its own Java client (MIT licence,
    # src/test/resources/test-certs/auth-pnolv-020100-29990-mock-q.crt): a test person,
    # issued by TEST of EID-SK 2016 on 2023-01-03.
    @clock ~U[2026-12-23 12:00:00Z]

    setup do
      pem =
        "../fixtures/old_profile/smart_id_test_eid_sk_2016.pem"
        |> Path.expand(__DIR__)
        |> File.read!()

      [{:Certificate, der, :not_encrypted}] = :public_key.pem_decode(pem)
      {:ok, cert} = Certificate.decode(der)
      %{der: der, cert: cert}
    end

    test "chains to TEST of EID-SK 2016, and only with the tolerance for that CA", %{der: der} do
      # the demo set of Mobile-ID is the one that holds this CA
      {:ok, trust} = PhoenixKitAuthSmartID.Trust.get(:demo, method: :mobile_id)

      assert :ok =
               Certificate.validate_chain(der, trust, @clock, tolerate_issuer_key_usage: true)

      assert {:error, :untrusted_chain} = Certificate.validate_chain(der, trust, @clock)
    end

    test "key usage, extended key usage, key and subject are what the verifier reads", %{
      cert: cert
    } do
      # SK's test CA writes a policy number of its test range; production writes 10015.17.2
      # (certificate profile 4.8, 2.2.3). It is the only thing that differs.
      assert {:error, :policy_mismatch} = Certificate.check_profile(cert)
      assert :ok = cert |> with_production_policy() |> Certificate.check_profile()

      assert {:ok, {:RSAPublicKey, _, _}} = Certificate.rsa_public_key(cert)

      assert {:ok, %{serial: ["PNOLV-020100-29990"], country: ["LV"]}} =
               Certificate.subject_attributes(cert)
    end

    defp with_production_policy({:OTPCertificate, tbs, algorithm, signature}) do
      last = tuple_size(tbs) - 1
      extensions = Enum.map(elem(tbs, last), &production_policy/1)
      refute extensions == elem(tbs, last)

      {:OTPCertificate, put_elem(tbs, last, extensions), algorithm, signature}
    end

    defp production_policy({:Extension, {2, 5, 29, 32} = oid, critical?, policies}) do
      {:Extension, oid, critical?,
       Enum.map(policies, fn
         {:PolicyInformation, {1, 3, 6, 1, 4, 1, 10_015, 3, 17, 2}, qualifiers} ->
           {:PolicyInformation, TestPki.smart_id_policy(), qualifiers}

         other ->
           other
       end)}
    end

    defp production_policy(extension), do: extension
  end

  defp mobile_id_certs do
    "../fixtures/mobile_id/demo_certs.json"
    |> Path.expand(__DIR__)
    |> File.read!()
    |> JSON.decode!()
    |> Map.fetch!("certs")
    |> Enum.map(&Base.decode64!(&1["cert"]))
  end
end
