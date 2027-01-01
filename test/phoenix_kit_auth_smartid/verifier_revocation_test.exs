defmodule PhoenixKitAuthSmartID.VerifierRevocationTest do
  # The revocation step of both verifiers: it runs after every offline check, it
  # cannot be left out by omission, and its verdict decides the identity. The
  # verifier here is the REAL one (not `OfflineVerifier`); the OCSP responder is
  # a test one (`PhoenixKitAuthSmartID.Test.OcspResponder`) behind the `:fetch` seam.
  use ExUnit.Case, async: true

  alias PhoenixKitAuthSmartID.IdentityHash
  alias PhoenixKitAuthSmartID.Test.OcspResponder
  alias PhoenixKitAuthSmartID.TestPki
  alias PhoenixKitAuthSmartID.Verifier
  alias PhoenixKitAuthSmartID.Verifier.Expectation
  alias PhoenixKitAuthSmartID.Verifier.MobileIdExpectation

  @inside ~U[2001-06-01 12:00:00Z]
  @url "http://aia.demo.sk.ee/test"
  @prod_url "http://aia.sk.ee/test"
  @key :binary.copy(<<7>>, 32)
  @down {:error, :ocsp_unreachable}

  setup_all do
    %{keys: TestPki.keys()}
  end

  # the list of the root above the issuing CA, from a stand-in for the HTTP call
  # (a name of its own for the memory, so that every test fetches it)
  defp crl(s), do: [crl_fetch: fn _url -> {:ok, s.chain.crl} end, crl_cache: make_ref()]

  defp with_crl(s, revocation) when is_list(revocation), do: revocation ++ crl(s)
  defp with_crl(_s, revocation), do: revocation

  defp responder(keys, chain, overrides \\ []) do
    OcspResponder.fetcher(
      Keyword.merge(
        [issuer: chain.intermediate, this_update: @inside, signer: {keys.intermediate, nil}],
        overrides
      )
    )
  end

  # ── Smart-ID ─────────────────────────────────────────────────────────────

  defp smart_id(keys, url \\ @url, environment \\ :demo) do
    extra = if url, do: [OcspResponder.aia_extension(url)], else: []
    chain = TestPki.chain(keys, leaf_extensions: TestPki.leaf_extensions(extra: extra))

    expectation = %Expectation{
      environment: environment,
      rp_challenge: Base.encode64(:crypto.strong_rand_bytes(64)),
      interactions: Base.encode64(~s([{"type":"displayTextAndPIN","displayText60":"Log in"}])),
      rp_name: "DEMO",
      flow_types: ["QR"],
      allowed_countries: ["EE", "LV", "LT"]
    }

    %{
      chain: chain,
      trust: TestPki.trust(chain),
      expectation: expectation,
      response:
        TestPki.response(chain.leaf, keys.leaf, expectation,
          scheme: if(environment == :prod, do: "smart-id", else: "smart-id-demo")
        )
    }
  end

  defp verify(s, revocation),
    do:
      Verifier.verify(s.response, s.expectation, @inside,
        trust: s.trust,
        revocation: with_crl(s, revocation)
      )

  describe "Smart-ID" do
    test "a good answer gives the identity, after one request about the certificate", %{
      keys: keys
    } do
      s = smart_id(keys)
      assert {:ok, identity} = verify(s, fetch: responder(keys, s.chain))
      assert identity.canonical == "PNOEE-40404040009"
      assert_received {:ocsp_asked, @url, 3}
      refute_received {:ocsp_asked, _, _}
    end

    test "a revoked certificate gives no identity", %{keys: keys} do
      s = smart_id(keys)

      assert {:error, :ocsp_revoked} =
               verify(s, fetch: responder(keys, s.chain, status: :revoked))
    end

    test "a certificate that SK says it never issued gives no identity, in every mode", %{
      keys: keys
    } do
      s = smart_id(keys)
      not_issued = responder(keys, s.chain, status: :not_issued)

      for mode <- [:enforce, :best_effort] do
        assert {:error, :ocsp_not_issued} = verify(s, mode: mode, fetch: not_issued)
      end
    end

    test "an unknown certificate gives no identity", %{keys: keys} do
      s = smart_id(keys)

      assert {:error, :ocsp_unknown} =
               verify(s, fetch: responder(keys, s.chain, status: :unknown))
    end

    test "an unreachable responder gives no identity", %{keys: keys} do
      s = smart_id(keys)
      assert {:error, :ocsp_unreachable} = verify(s, fetch: fn _, _ -> @down end)
    end

    test "with no OCSP option the check is enforced: no address, no identity", %{keys: keys} do
      s = smart_id(keys, nil)

      assert {:error, :ocsp_no_responder} =
               Verifier.verify(s.response, s.expectation, @inside,
                 trust: s.trust,
                 revocation: crl(s)
               )
    end

    test "a revocation option that is not understood is an error, not a skip", %{keys: keys} do
      s = smart_id(keys)
      assert {:error, :bad_revocation} = verify(s, :maybe)
      assert {:error, :bad_revocation} = verify(s, nil)
    end

    test "the responder is asked last: nothing is asked about a certificate that fails an earlier check",
         %{keys: keys} do
      s = smart_id(keys)
      fetch = responder(keys, s.chain)

      forged = TestPki.response(s.chain.leaf, keys.leaf, s.expectation, signed_with: "other")

      assert {:error, _} =
               Verifier.verify(forged, s.expectation, @inside,
                 trust: s.trust,
                 revocation: [fetch: fetch] ++ crl(s)
               )

      other_keys = TestPki.keys()
      other = TestPki.chain(other_keys)

      assert {:error, :untrusted_chain} =
               Verifier.verify(s.response, s.expectation, @inside,
                 trust: TestPki.trust(other),
                 revocation: [fetch: fetch] ++ crl(s)
               )

      assert {:error, :issuer_expired} =
               Verifier.verify(s.response, s.expectation, ~U[2005-01-01 00:00:00Z],
                 trust: s.trust,
                 revocation: [fetch: fetch] ++ crl(s)
               )

      refute_received {:ocsp_asked, _, _}
    end

    test "the issuer the answer is about is the one that validated the chain", %{keys: keys} do
      s = smart_id(keys)
      other = TestPki.chain(TestPki.keys()).intermediate

      assert {:error, :ocsp_cert_id_mismatch} =
               verify(s, fetch: responder(keys, s.chain, issuer: other))
    end

    test "in demo, best effort lets an unreachable responder through, and revoked still refuses",
         %{
           keys: keys
         } do
      s = smart_id(keys)

      ExUnit.CaptureLog.capture_log(fn ->
        assert {:ok, _} = verify(s, mode: :best_effort, fetch: fn _, _ -> @down end)
      end)

      assert {:error, :ocsp_revoked} =
               verify(s, mode: :best_effort, fetch: responder(keys, s.chain, status: :revoked))
    end

    test "in production no mode loosens the check", %{keys: keys} do
      s = smart_id(keys, @prod_url, :prod)

      for mode <- [:enforce, :best_effort, :off] do
        assert {:error, :ocsp_unreachable} = verify(s, mode: mode, fetch: fn _, _ -> @down end)
      end

      assert {:ok, _} = verify(s, mode: :off, fetch: responder(keys, s.chain))
    end
  end

  # ── Mobile-ID ────────────────────────────────────────────────────────────

  defp mobile_id(keys, url \\ @url, environment \\ :demo) do
    extra = if url, do: [OcspResponder.aia_extension(url)], else: []
    hash = :crypto.hash(:sha256, :crypto.strong_rand_bytes(32))

    chain =
      TestPki.chain(keys,
        leaf_key: keys.ec_leaf,
        leaf_extensions: TestPki.mid_leaf_extensions(extra: extra),
        subject: TestPki.subject(serial: "PNOEE-60001019906")
      )

    {:ok, identity_hash} = IdentityHash.compute(environment, "PNOEE-60001019906", @key)

    %{
      chain: chain,
      trust: TestPki.trust(chain),
      response: TestPki.mid_response(chain.leaf, keys.ec_leaf, hash, :sha256),
      expected: %MobileIdExpectation{
        environment: environment,
        hash: hash,
        hash_type: :sha256,
        expected_identity_hash: identity_hash,
        identity_key: @key,
        allowed_countries: ["EE", "LT"]
      }
    }
  end

  defp verify_mid(s, revocation),
    do:
      Verifier.verify_mobile_id(s.response, s.expected, @inside,
        trust: s.trust,
        revocation: with_crl(s, revocation)
      )

  describe "Mobile-ID" do
    test "a good answer gives the identity, after one request about the certificate", %{
      keys: keys
    } do
      s = mobile_id(keys)
      assert {:ok, %{method: :mobile_id}} = verify_mid(s, fetch: responder(keys, s.chain))
      assert_received {:ocsp_asked, @url, 3}
      refute_received {:ocsp_asked, _, _}
    end

    test "a revoked or unknown certificate gives no identity", %{keys: keys} do
      s = mobile_id(keys)

      assert {:error, :ocsp_revoked} =
               verify_mid(s, fetch: responder(keys, s.chain, status: :revoked))

      assert {:error, :ocsp_not_issued} =
               verify_mid(s, fetch: responder(keys, s.chain, status: :not_issued))

      assert {:error, :ocsp_unknown} =
               verify_mid(s, fetch: responder(keys, s.chain, status: :unknown))
    end

    test "an unreachable responder gives no identity", %{keys: keys} do
      s = mobile_id(keys)
      assert {:error, :ocsp_unreachable} = verify_mid(s, fetch: fn _, _ -> @down end)
    end

    test "with no OCSP option the check is enforced: no address, no identity", %{keys: keys} do
      s = mobile_id(keys, nil)

      assert {:error, :ocsp_no_responder} =
               Verifier.verify_mobile_id(s.response, s.expected, @inside,
                 trust: s.trust,
                 revocation: crl(s)
               )
    end

    test "a revocation option that is not understood is an error, not a skip", %{keys: keys} do
      s = mobile_id(keys)
      assert {:error, :bad_revocation} = verify_mid(s, :maybe)
    end

    test "the responder is asked last: nothing is asked when the identity is not the typed one",
         %{
           keys: keys
         } do
      s = mobile_id(keys)
      {:ok, other} = IdentityHash.compute(:demo, "PNOEE-60001019907", @key)
      expected = %{s.expected | expected_identity_hash: other}

      assert {:error, :identity_mismatch} =
               Verifier.verify_mobile_id(s.response, expected, @inside,
                 trust: s.trust,
                 revocation: [fetch: responder(keys, s.chain)] ++ crl(s)
               )

      refute_received {:ocsp_asked, _, _}
    end

    test "in production no mode loosens the check", %{keys: keys} do
      s = mobile_id(keys, @prod_url, :prod)

      for mode <- [:enforce, :best_effort, :off] do
        assert {:error, :ocsp_unreachable} =
                 verify_mid(s, mode: mode, fetch: fn _, _ -> @down end)
      end
    end
  end
end
