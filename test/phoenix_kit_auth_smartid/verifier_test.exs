defmodule PhoenixKitAuthSmartID.VerifierTest do
  use ExUnit.Case, async: true

  alias PhoenixKitAuthSmartID.Fixtures
  alias PhoenixKitAuthSmartID.Identity
  alias PhoenixKitAuthSmartID.Trust
  # the revocation check is left out here and has tests of its own (see OfflineVerifier)
  alias PhoenixKitAuthSmartID.Test.OfflineVerifier, as: Verifier
  alias PhoenixKitAuthSmartID.Verifier.Certificate
  alias PhoenixKitAuthSmartID.Verifier.Signature

  # Expected identities of the recorded demo vectors.
  @expected %{
    "demo_ee_sha512" => %{
      canonical: "PNOEE-40404040009",
      country: "EE",
      given: "OK",
      surname: "TEST"
    },
    "demo_ee_sha256" => %{
      canonical: "PNOEE-47106280129",
      country: "EE",
      given: "ALEXANDRIA EVANGELINE ANASTASIA WILHELMINA",
      surname: "MONTGOMERY FITZGERALD VANDERBILT-HART"
    },
    "demo_lt_sha384" => %{
      canonical: "PNOLT-40404040009",
      country: "LT",
      given: "OK",
      surname: "TEST"
    },
    "demo_lv_sha512" => %{
      canonical: "PNOLV-040404-10003",
      country: "LV",
      given: "OK",
      surname: "TEST"
    }
  }

  defp base, do: Fixtures.load("demo_ee_sha512")

  @same :__same__

  defp verify(f, response \\ @same, expectation \\ @same, clock \\ @same, opts \\ []) do
    Verifier.verify(
      pick(response, f.response),
      pick(expectation, f.expectation),
      pick(clock, f.recorded_at),
      opts
    )
  end

  defp pick(@same, default), do: default
  defp pick(value, _default), do: value

  defp put_in_response(response, path, value), do: put_in(response, path, value)

  defp validity(f) do
    {:ok, der} = Base.decode64(f.response["cert"]["value"])
    {:ok, cert} = Certificate.decode(der)
    {:ok, validity} = Certificate.validity(cert)
    validity
  end

  describe "recorded demo vectors (positive)" do
    for {name, expected} <- @expected do
      test "#{name} verifies to the identity in its certificate" do
        f = Fixtures.load(unquote(name))
        expected = unquote(Macro.escape(expected))

        assert {:ok, %Identity{} = identity} = verify(f)
        assert identity.canonical == expected.canonical
        assert identity.country == expected.country
        assert identity.given_name == expected.given
        assert identity.surname == expected.surname
        assert identity.certificate_level == "QUALIFIED"
        assert identity.environment == :demo
      end
    end

    test "the Belgian recording is a valid certificate but its country is not in the default list" do
      f = Fixtures.load("demo_be_sha512")
      assert {:error, :country_not_allowed} = verify(f)

      allowed = %{f.expectation | allowed_countries: ["EE", "LV", "LT", "BE"]}
      assert {:ok, %Identity{canonical: "PNOBE-04040400287"}} = verify(f, @same, allowed)
    end

    test "all recordings are covered" do
      assert Enum.sort(Fixtures.names()) ==
               Enum.sort(Map.keys(@expected) ++ ["demo_be_sha512"])
    end

    test "the clock may be a function" do
      f = base()
      assert {:ok, _} = Verifier.verify(f.response, f.expectation, fn -> f.recorded_at end)
    end

    test "a bad clock is refused" do
      f = base()
      assert {:error, :bad_clock} = Verifier.verify(f.response, f.expectation, nil)
      assert {:error, :bad_clock} = Verifier.verify(f.response, f.expectation, 1_700_000_000)
      assert {:error, :bad_clock} = Verifier.verify(f.response, f.expectation, fn -> :now end)
    end

    test "the identity does not leak the personal code through inspect" do
      {:ok, identity} = verify(base())
      refute inspect(identity) =~ "40404040009"
    end
  end

  describe "the signed payload comes from OUR stored data" do
    test "a different rpChallenge breaks the signature" do
      f = base()
      other = %{f.expectation | rp_challenge: Base.encode64(:crypto.strong_rand_bytes(64))}
      assert {:error, :signature_invalid} = verify(f, @same, other)
    end

    test "a different interactions string breaks the signature" do
      f = base()

      other = %{
        f.expectation
        | interactions:
            Base.encode64(
              ~s([{"type":"displayTextAndPIN","displayText60":"Log in to evil.example"}])
            )
      }

      assert {:error, :signature_invalid} = verify(f, @same, other)
    end

    test "the same interactions JSON serialized differently (other bytes) breaks the signature" do
      f = base()
      {:ok, json} = Base.decode64(f.expectation.interactions)
      spaced = String.replace(json, ":", ": ")
      refute spaced == json
      other = %{f.expectation | interactions: Base.encode64(spaced)}
      assert {:error, :signature_invalid} = verify(f, @same, other)
    end

    test "a different relying party name breaks the signature, case included" do
      f = base()
      assert {:error, :signature_invalid} = verify(f, @same, %{f.expectation | rp_name: "Demo"})
      assert {:error, :signature_invalid} = verify(f, @same, %{f.expectation | rp_name: "DEMO "})
    end

    test "a brokered RP name that was not part of the session breaks the signature" do
      f = base()

      assert {:error, :signature_invalid} =
               verify(f, @same, %{f.expectation | brokered_rp_name: "Broker"})
    end

    test "a flipped signature byte breaks the signature" do
      f = base()
      {:ok, bytes} = Base.decode64(f.response["signature"]["value"])
      mid = div(byte_size(bytes), 2)
      <<head::binary-size(mid), byte, tail::binary>> = bytes
      flipped = Base.encode64(<<head::binary, Bitwise.bxor(byte, 0x01), tail::binary>>)
      response = put_in_response(f.response, ["signature", "value"], flipped)

      assert {:error, :signature_invalid} = verify(f, response)
    end

    test "a truncated or empty signature value is refused" do
      f = base()
      {:ok, bytes} = Base.decode64(f.response["signature"]["value"])
      cut = Base.encode64(binary_part(bytes, 0, byte_size(bytes) - 1))

      assert {:error, :signature_invalid} =
               verify(f, put_in_response(f.response, ["signature", "value"], cut))

      assert {:error, :malformed_response} =
               verify(f, put_in_response(f.response, ["signature", "value"], ""))

      assert {:error, :malformed_response} =
               verify(f, put_in_response(f.response, ["signature", "value"], "***"))
    end

    test "a changed serverRandom or userChallenge of the right shape breaks the signature" do
      f = base()

      for path <- [["signature", "serverRandom"], ["signature", "userChallenge"]] do
        original = get_in(f.response, path)
        <<head::binary-size(byte_size(original) - 1), last>> = original
        changed = head <> if(last == ?A, do: "B", else: "A")
        response = put_in_response(f.response, path, changed)

        assert {:error, :signature_invalid} = verify(f, response),
               "changing #{inspect(path)} did not break the signature"
      end
    end

    test "another interactionTypeUsed breaks the signature, and is not one we offered" do
      f = base()
      response = put_in_response(f.response, ["interactionTypeUsed"], "confirmationMessage")
      {:ok, der} = Base.decode64(f.response["cert"]["value"])
      {:ok, cert} = Certificate.decode(der)
      {:ok, key} = Certificate.rsa_public_key(cert)

      # the signature check alone
      assert {:error, :signature_invalid} =
               Signature.verify(response, f.expectation, "smart-id-demo", key)

      # the verifier refuses earlier: we offered displayTextAndPIN only
      assert {:error, :interaction_not_offered} = verify(f, response)
    end

    test "the hash algorithm of the signature must be the requested one, when we say which" do
      f = base()

      %{"signature" => %{"signatureAlgorithmParameters" => %{"hashAlgorithm" => used}}} =
        f.response

      other = Enum.find(["SHA-256", "SHA-384", "SHA-512"], &(&1 != used))

      assert {:ok, _} = verify(f, @same, %{f.expectation | hash_algorithm: used})
      assert {:ok, _} = verify(f, @same, %{f.expectation | hash_algorithm: nil})

      assert {:error, :hash_algorithm_mismatch} =
               verify(f, @same, %{f.expectation | hash_algorithm: other})
    end

    test "values that go into the signed payload must have the documented shape" do
      f = base()

      for {path, bad} <- [
            {["signature", "serverRandom"], "AAAA"},
            {["signature", "serverRandom"], String.duplicate("A", 600)},
            {["signature", "serverRandom"], "AAAAAAAAAAAAAAAAAAAA|AAA"},
            {["signature", "userChallenge"], "AAAA"},
            {["signature", "userChallenge"], String.duplicate("A", 40) <> "|" <> "AA"},
            {["signature", "userChallenge"], String.duplicate("A", 200)},
            {["interactionTypeUsed"], "display|TextAndPIN"},
            {["interactionTypeUsed"], ""}
          ] do
        assert {:error, :malformed_response} = verify(f, put_in_response(f.response, path, bad)),
               "#{inspect(path)} = #{inspect(bad)} was accepted"
      end
    end

    test "a certificate of another account with this account's signature breaks the signature" do
      f = base()
      other = Fixtures.load("demo_lv_sha512")
      response = put_in_response(f.response, ["cert", "value"], other.response["cert"]["value"])

      assert {:error, :signature_invalid} = verify(f, response)
    end

    test "the scheme name of the other environment breaks the signature" do
      f = base()
      {:ok, der} = Base.decode64(f.response["cert"]["value"])
      {:ok, cert} = Certificate.decode(der)
      {:ok, key} = Certificate.rsa_public_key(cert)

      assert :ok = Signature.verify(f.response, f.expectation, "smart-id-demo", key)

      assert {:error, :signature_invalid} =
               Signature.verify(f.response, f.expectation, "smart-id", key)

      assert {:error, :signature_invalid} =
               Signature.verify(f.response, f.expectation, "Smart-ID-demo", key)

      assert {:error, :signature_invalid} = Signature.verify(f.response, f.expectation, "", key)
    end

    test "a demo response checked as production fails on the chain, not by luck" do
      f = base()
      assert {:error, :untrusted_chain} = verify(f, @same, %{f.expectation | environment: :prod})
    end
  end

  describe "flow type" do
    test "a flow type that was not offered is refused" do
      f = base()

      assert {:error, :flow_type_not_offered} =
               verify(f, @same, %{f.expectation | flow_types: ["Web2App"]})

      assert {:error, :flow_type_not_offered} =
               verify(f, @same, %{f.expectation | flow_types: []})
    end

    test "a response claiming another flow than the recording is refused or fails the signature" do
      f = base()
      response = put_in_response(f.response, ["signature", "flowType"], "Web2App")
      offered = %{f.expectation | flow_types: ["QR", "Web2App"]}

      # Offered, but no callback was stored: the payload cannot be rebuilt.
      assert {:error, :callback_missing} = verify(f, response, offered)

      with_callback = %{offered | callback_url: "https://rp.example.com/cb?value=abc"}
      assert {:error, :signature_invalid} = verify(f, response, with_callback)

      # Not offered at all.
      assert {:error, :flow_type_not_offered} = verify(f, response)
    end

    test "the callback URL of the attempt is not mixed into a QR payload" do
      f = base()

      with_callback = %{
        f.expectation
        | callback_url: "https://rp.example.com/cb?value=abc",
          flow_types: ["QR", "Web2App"]
      }

      assert {:ok, _} = verify(f, @same, with_callback)
    end
  end

  describe "response shape" do
    test "state, end result and protocol" do
      f = base()

      assert {:error, :session_not_complete} =
               verify(f, put_in_response(f.response, ["state"], "RUNNING"))

      for {result, category} <- [
            {"USER_REFUSED", :user_refused},
            {"USER_REFUSED_INTERACTION", :user_refused_interaction},
            {"USER_REFUSED_CERT_CHOICE", :user_refused_cert_choice},
            {"TIMEOUT", :session_timeout},
            {"DOCUMENT_UNUSABLE", :document_unusable},
            {"ACCOUNT_UNUSABLE", :account_unusable},
            {"WRONG_VC", :wrong_vc},
            {"REQUIRED_INTERACTION_NOT_SUPPORTED_BY_APP", :required_interaction_not_supported},
            {"PROTOCOL_FAILURE", :protocol_failure},
            {"EXPECTED_LINKED_SESSION", :expected_linked_session},
            {"SERVER_ERROR", :sk_server_error},
            # not documented: one category, whatever it says
            {"NOT_MID_CLIENT", :end_result_not_ok},
            {"user_refused", :end_result_not_ok},
            {"", :end_result_not_ok},
            {nil, :end_result_not_ok},
            {%{"a" => 1}, :end_result_not_ok}
          ] do
        assert {result, {:error, category}} ==
                 {result, verify(f, put_in_response(f.response, ["result", "endResult"], result))}
      end

      assert {:error, :bad_signature_protocol} =
               verify(
                 f,
                 put_in_response(f.response, ["signatureProtocol"], "RAW_DIGEST_SIGNATURE")
               )
    end

    test "missing cert, signature or result" do
      f = base()

      for key <- [
            "cert",
            "signature",
            "result",
            "interactionTypeUsed",
            "signatureProtocol",
            "state"
          ] do
        assert {:error, :malformed_response} = verify(f, Map.delete(f.response, key))
      end

      assert {:error, :malformed_response} = verify(f, Map.put(f.response, "cert", nil))
    end

    test "garbage input never raises" do
      f = base()

      for junk <- [nil, [], "", "text", 42, %{}, %{"state" => "COMPLETE"}, [%{}], {:a, :b}] do
        assert {:error, reason} = verify(f, junk)
        assert is_atom(reason)
      end

      assert {:error, :malformed_response} = Verifier.verify(f.response, nil, f.recorded_at)
      assert {:error, :malformed_response} = Verifier.verify(f.response, %{}, f.recorded_at)
    end

    test "every field replaced by a value of the wrong type yields an error atom, never a crash" do
      f = base()
      wrong_values = [nil, 1, [], %{}, true, "x"]

      paths =
        for {k, v} <- f.response,
            path <- if(is_map(v), do: for({k2, _} <- v, do: [k, k2]), else: [[k]]),
            do: path

      deep =
        for {k, v} <- f.response["signature"], is_map(v), {k2, _} <- v, do: ["signature", k, k2]

      for path <- paths ++ deep, value <- wrong_values do
        response = put_in_response(f.response, path, value)

        result = verify(f, response)

        if path in [["deviceLinkRegistered"], ["result", "documentNumber"]] do
          # Fields the verifier does not read must not matter.
          assert {:ok, _} = result
        else
          assert match?({:error, reason} when is_atom(reason), result),
                 "path #{inspect(path)} = #{inspect(value)} gave #{inspect(result)}"
        end
      end
    end
  end

  describe "certificate level" do
    test "a response that downgrades the level is refused" do
      f = base()

      for level <- ["ADVANCED", "qualified", "", "QUALIFIED "] do
        response = put_in_response(f.response, ["cert", "certificateLevel"], level)
        assert {:error, :certificate_level_not_qualified} = verify(f, response)
      end
    end
  end

  describe "chain against OUR anchors" do
    test "the right trust set is used by default and also when passed explicitly" do
      f = base()
      {:ok, trust} = Trust.get(:demo)
      assert {:ok, _} = verify(f, @same, @same, @same, trust: trust)
    end

    test "the other issuing CA alone (2024R) does not vouch for a 2024E certificate" do
      f = base()
      {:ok, demo} = Trust.get(:demo)
      [e_issuer, r_issuer] = demo.issuers
      assert :public_key.pkix_is_issuer(f_leaf(f), e_issuer)
      refute :public_key.pkix_is_issuer(f_leaf(f), r_issuer)

      only_r = %{demo | issuers: [r_issuer]}
      assert {:error, :untrusted_chain} = verify(f, @same, @same, @same, trust: only_r)
    end

    test "the right issuer without its root is not enough" do
      f = base()
      {:ok, demo} = Trust.get(:demo)
      [_g1e, g1r] = demo.anchors

      assert {:error, :untrusted_chain} =
               verify(f, @same, @same, @same, trust: %{demo | anchors: [g1r]})

      assert {:error, :untrusted_chain} =
               verify(f, @same, @same, @same, trust: %{demo | anchors: []})

      assert {:error, :untrusted_chain} =
               verify(f, @same, @same, @same, trust: %{demo | issuers: []})
    end

    test "the production set does not vouch for a demo certificate" do
      f = base()
      {:ok, prod} = Trust.get(:prod)
      assert {:error, :untrusted_chain} = verify(f, @same, @same, @same, trust: prod)
    end

    test "an environment without a loadable trust set is an atom error, not a tuple" do
      f = base()

      assert {:error, :trust_unavailable} =
               verify(f, @same, %{f.expectation | environment: :staging})

      assert {:error, :trust_unavailable} = verify(f, @same, %{f.expectation | environment: nil})
    end

    test "a malformed trust option is refused" do
      assert {:error, :bad_trust} = verify(base(), @same, @same, @same, trust: :demo)
    end

    test "a Mobile-ID certificate (valid SK certificate, other hierarchy) is refused on the chain" do
      f = base()

      for der <- mobile_id_certs() do
        response = put_in_response(f.response, ["cert", "value"], Base.encode64(der))
        assert {:error, :untrusted_chain} = verify(f, response)
      end
    end

    test "undecodable certificates are refused" do
      f = base()

      assert {:error, :bad_certificate} =
               verify(f, put_in_response(f.response, ["cert", "value"], "%%%"))

      assert {:error, :bad_certificate} =
               verify(
                 f,
                 put_in_response(
                   f.response,
                   ["cert", "value"],
                   Base.encode64("not a certificate")
                 )
               )

      assert {:error, :bad_certificate} =
               verify(f, put_in_response(f.response, ["cert", "value"], ""))
    end
  end

  describe "validity against the injected clock" do
    test "one second after notAfter and one second before notBefore are refused" do
      f = base()
      {from, to} = validity(f)

      assert {:ok, _} = verify(f, @same, @same, from)
      assert {:ok, _} = verify(f, @same, @same, to)

      assert {:error, :certificate_expired} =
               verify(f, @same, @same, DateTime.add(to, 1, :second))

      assert {:error, :certificate_not_yet_valid} =
               verify(f, @same, @same, DateTime.add(from, -1, :second))
    end

    test "far future and far past" do
      f = base()
      # the CAs have expired by then as well
      assert {:error, :issuer_expired} = verify(f, @same, @same, ~U[2060-01-01 00:00:00Z])

      assert {:error, :certificate_not_yet_valid} =
               verify(f, @same, @same, ~U[2010-01-01 00:00:00Z])
    end

    test "the system clock does not matter: the recording keeps verifying at its own time" do
      for name <- Fixtures.names() -- ["demo_be_sha512"] do
        f = Fixtures.load(name)
        assert {:ok, _} = verify(f)
      end
    end
  end

  describe "signature parameter allowlist" do
    defp with_params(response, fun) do
      update_in(response, ["signature", "signatureAlgorithmParameters"], fun)
    end

    test "a hash outside the list is refused before any signature work" do
      f = base()

      for hash <- ["SHA-1", "MD5", "SHA3-512", "sha-512", "", nil] do
        response = with_params(f.response, &Map.put(&1, "hashAlgorithm", hash))
        assert {:error, :hash_not_allowed} = verify(f, response), "hash #{inspect(hash)}"
      end
    end

    test "a salt length different from the hash length is refused" do
      f = base()

      for salt <- [0, 20, 32, 63, 65, "64", nil, 64.0] do
        response = with_params(f.response, &Map.put(&1, "saltLength", salt))
        assert {:error, :salt_length_not_allowed} = verify(f, response), "salt #{inspect(salt)}"
      end
    end

    test "an MGF other than MGF1 with the same hash is refused" do
      f = base()

      other_hash =
        with_params(
          f.response,
          &put_in(&1, ["maskGenAlgorithm", "parameters", "hashAlgorithm"], "SHA-256")
        )

      assert {:error, :mgf_not_allowed} = verify(f, other_hash)

      other_mgf =
        with_params(f.response, &put_in(&1, ["maskGenAlgorithm", "algorithm"], "id-mgf2"))

      assert {:error, :mgf_not_allowed} = verify(f, other_mgf)

      missing = with_params(f.response, &Map.delete(&1, "maskGenAlgorithm"))
      assert {:error, :mgf_not_allowed} = verify(f, missing)
    end

    test "a trailer field other than 0xbc is refused" do
      f = base()

      for trailer <- ["0xcc", "0xBC", "188", nil] do
        response = with_params(f.response, &Map.put(&1, "trailerField", trailer))
        assert {:error, :trailer_not_allowed} = verify(f, response)
      end

      assert {:error, :trailer_not_allowed} =
               verify(f, with_params(f.response, &Map.delete(&1, "trailerField")))
    end

    test "another signature algorithm is refused" do
      f = base()

      for algorithm <- ["rsassa-pkcs1-v1_5", "ecdsa", "RSASSA-PSS", nil] do
        response = put_in_response(f.response, ["signature", "signatureAlgorithm"], algorithm)
        assert {:error, :signature_algorithm_not_allowed} = verify(f, response)
      end
    end

    test "the allowed hashes SHA-256 and SHA-384 verify when the parameters and the signature agree" do
      for name <- ["demo_ee_sha256", "demo_lt_sha384"] do
        f = Fixtures.load(name)
        assert {:ok, _} = verify(f)
      end
    end

    test "a response that would claim a lax parameter set cannot talk the verifier into it" do
      f = base()
      # The recorded signature really is SHA-512 / 64. Claiming SHA-256 / 32
      # (both individually allowed) must not verify.
      response =
        with_params(f.response, fn _ ->
          %{
            "hashAlgorithm" => "SHA-256",
            "maskGenAlgorithm" => %{
              "algorithm" => "id-mgf1",
              "parameters" => %{"hashAlgorithm" => "SHA-256"}
            },
            "saltLength" => 32,
            "trailerField" => "0xbc"
          }
        end)

      assert {:error, :signature_invalid} = verify(f, response)
    end
  end

  describe "identity and country" do
    test "a country outside the allowed list is refused" do
      f = Fixtures.load("demo_lv_sha512")

      assert {:error, :country_not_allowed} =
               verify(f, @same, %{f.expectation | allowed_countries: ["EE", "LT"]})

      assert {:error, :country_not_allowed} =
               verify(f, @same, %{f.expectation | allowed_countries: []})

      assert {:ok, _} = verify(f, @same, %{f.expectation | allowed_countries: ["LV"]})
    end

    test "country codes are compared exactly" do
      f = base()

      assert {:error, :country_not_allowed} =
               verify(f, @same, %{f.expectation | allowed_countries: ["ee"]})

      assert {:error, :country_not_allowed} =
               verify(f, @same, %{f.expectation | allowed_countries: ["EEE"]})
    end
  end

  describe "Web2App digests (documented formulas, not verified live)" do
    # From the "Callback URLs" page of the SK documentation: the example
    # sessionSecretDigest and the sessionSecret of the authCode examples.
    @doc_secret "B98ODiVCebRedSwdTk51zFSaGYyHtY1H2A0ocAi3/Ps="
    @doc_secret_digest "U4CKK13H1XFiyBofev9asqrzIrY5_Gszi_nL_zDKkBc"

    test "sessionSecretDigest matches the documented example" do
      assert :ok = Verifier.verify_session_secret_digest(@doc_secret, @doc_secret_digest)
    end

    test "sessionSecretDigest mutations" do
      assert {:error, :session_secret_digest_mismatch} =
               Verifier.verify_session_secret_digest(
                 @doc_secret,
                 "U4CKK13H1XFiyBofev9asqrzIrY5_Gszi_nL_zDKkBd"
               )

      assert {:error, :session_secret_digest_mismatch} =
               Verifier.verify_session_secret_digest(
                 Base.encode64("another secret"),
                 @doc_secret_digest
               )

      assert {:error, :session_secret_digest_mismatch} =
               Verifier.verify_session_secret_digest(@doc_secret, "")

      assert {:error, :session_secret_digest_mismatch} =
               Verifier.verify_session_secret_digest("%%%", @doc_secret_digest)

      assert {:error, :session_secret_digest_mismatch} =
               Verifier.verify_session_secret_digest(nil, @doc_secret_digest)

      # Standard Base64 instead of Base64URL, with padding: not the same string.
      assert {:error, :session_secret_digest_mismatch} =
               Verifier.verify_session_secret_digest(
                 @doc_secret,
                 Base.encode64(:crypto.hash(:sha256, Base.decode64!(@doc_secret)))
               )
    end

    test "userChallengeVerifier: Base64URL(SHA-256(verifier)) must equal the response's userChallenge" do
      verifier = "XtPfaGa8JnGtYrJjboooUf0KfY9sMEHrWFpSQrsUv9c"

      # SK's documentation gives a matching pair: this verifier is the example on
      # the callback URLs page and the userChallenge is the one in the ACSP_V2
      # example of the signature protocols page. Both pages were fetched and the
      # digest recomputed independently (sha256, then base64url without padding).
      assert :ok =
               Verifier.verify_user_challenge(
                 verifier,
                 "GnsWXXEjTCKR89fj9uo5u5ReBZ9JR7_pezLAI5jMS00"
               )
    end

    test "userChallengeVerifier mutations" do
      verifier = "XtPfaGa8JnGtYrJjboooUf0KfY9sMEHrWFpSQrsUv9c"
      challenge = "GnsWXXEjTCKR89fj9uo5u5ReBZ9JR7_pezLAI5jMS00"

      assert {:error, :user_challenge_mismatch} =
               Verifier.verify_user_challenge(verifier <> "x", challenge)

      assert {:error, :user_challenge_mismatch} =
               Verifier.verify_user_challenge(verifier, challenge <> "x")

      assert {:error, :user_challenge_mismatch} = Verifier.verify_user_challenge("", challenge)
      assert {:error, :user_challenge_mismatch} = Verifier.verify_user_challenge(nil, challenge)
      assert {:error, :user_challenge_mismatch} = Verifier.verify_user_challenge(verifier, nil)
    end
  end

  describe "the recorded response is not modified by verification" do
    test "verify/4 is pure: same input, same answer" do
      f = base()
      assert verify(f) == verify(f)
    end
  end

  defp f_leaf(f), do: Base.decode64!(f.response["cert"]["value"])

  defp mobile_id_certs do
    "../fixtures/mobile_id/demo_certs.json"
    |> Path.expand(__DIR__)
    |> File.read!()
    |> JSON.decode!()
    |> Map.fetch!("certs")
    |> Enum.map(&Base.decode64!(&1["cert"]))
  end
end
