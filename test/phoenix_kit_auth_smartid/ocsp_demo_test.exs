defmodule PhoenixKitAuthSmartID.OcspDemoTest do
  # Talks to SK's public DEMO environment (its demo AIA OCSP responders) with the
  # real transport, for the certificates of SK's mock identity and of SK's test
  # numbers. Production is never contacted here: the package has no contract
  # with SK, and the production responder is covered by answers recorded once
  # (test/fixtures/ocsp). Excluded by default; run with `mix test --only demo`.
  use ExUnit.Case, async: false

  alias PhoenixKitAuthSmartID.Client.Config
  alias PhoenixKitAuthSmartID.Client.MobileId
  alias PhoenixKitAuthSmartID.DemoSession
  alias PhoenixKitAuthSmartID.IdentityHash
  alias PhoenixKitAuthSmartID.Ocsp
  alias PhoenixKitAuthSmartID.Ocsp.Transport
  alias PhoenixKitAuthSmartID.Revocation
  alias PhoenixKitAuthSmartID.Trust
  alias PhoenixKitAuthSmartID.Verifier
  alias PhoenixKitAuthSmartID.Verifier.MobileIdExpectation

  @moduletag :demo
  @moduletag timeout: 180_000

  @config %Config{
    environment: :demo,
    relying_party_uuid: "00000000-0000-0000-0000-000000000000",
    relying_party_name: "DEMO"
  }

  @key :binary.copy(<<5>>, 32)

  # the real transport, said out loud to the test that asked
  defp recording(parent) do
    fn url, request ->
      answer = Transport.fetch(url, request)
      send(parent, {:ocsp, url, answer})
      answer
    end
  end

  test "Smart-ID: SK's demo OCSP is asked about the mock identity's certificate and says good" do
    run = DemoSession.run()
    revocation = [mode: :enforce, fetch: recording(self())]

    assert {:ok, identity} =
             Verifier.verify(run.response, run.expectation, DateTime.utc_now(),
               revocation: revocation
             )

    assert identity.canonical == "PNOEE-40404040009"
    assert_received {:ocsp, "http://aia.demo.sk.ee/" <> _issuer, {:ok, answer}}
    assert is_binary(answer) and byte_size(answer) > 500
  end

  test "Smart-ID: the same for the mock identities of the other countries" do
    for doc <- ["PNOLT-40404040009-MOCK-Q", "PNOLV-040404-10003-DEMO-Q"] do
      run = DemoSession.run(doc, "SHA-384")

      assert {:ok, _} =
               Verifier.verify(run.response, run.expectation, DateTime.utc_now(),
                 revocation: [mode: :enforce, fetch: recording(self())]
               )

      assert_received {:ocsp, "http://aia.demo.sk.ee/" <> _issuer, {:ok, _answer}}
    end
  end

  defp mobile_id(phone, code) do
    hash = :crypto.strong_rand_bytes(32)

    {:ok, id} =
      MobileId.start_authentication(@config,
        phone_number: phone,
        national_identity_number: code,
        hash: hash,
        hash_type: :sha256,
        language: "ENG",
        display_text: "Log in to demo.example"
      )

    {hash, poll(id)}
  end

  defp poll(id, tries \\ 20) do
    {:ok, status} = MobileId.get_session_status(@config, id, 10_000)

    case status do
      %{state: "RUNNING"} when tries > 0 -> poll(id, tries - 1)
      status -> status
    end
  end

  test "Mobile-ID: SK's demo OCSP is asked about the certificate of each test number and says good" do
    # {phone, code, the issuing CA of the number's certificate}
    for {phone, code, ca} <- [
          {"+37200000766", "60001019906", "esteid2015"},
          {"+37200001566", "39901019992", "eidq2021e"}
        ] do
      {hash, status} = mobile_id(phone, code)
      assert status.end_result == "OK", phone
      {:ok, identity_hash} = IdentityHash.compute(:demo, "PNOEE-" <> code, @key)

      expected = %MobileIdExpectation{
        environment: :demo,
        hash: hash,
        hash_type: :sha256,
        expected_identity_hash: identity_hash,
        identity_key: @key,
        allowed_countries: ["EE"]
      }

      assert {:ok, %{method: :mobile_id}} =
               Verifier.verify_mobile_id(status.response, expected, DateTime.utc_now(),
                 revocation: [mode: :enforce, fetch: recording(self())]
               )

      expected_url = "http://aia.demo.sk.ee/" <> ca
      assert_received {:ocsp, ^expected_url, {:ok, _answer}}
    end
  end

  # SK's demo says "revoked, never issued" for a serial it does not know (production says
  # unknown), with the extension of RFC 6960 for the first of these only
  test "a serial that SK never issued gets an answer that verifies, for every issuing CA" do
    responders = %{
      "EID-Q 2024E" => "eidq2024e",
      "EID-Q 2024R" => "eidq2024r",
      "EID-Q 2021E" => "eidq2021e",
      "EID-SK 2016" => "eid2016",
      "ESTEID-SK 2015" => "esteid2015"
    }

    issuers =
      for method <- [:smart_id, :mobile_id],
          {:ok, %{issuers: issuers}} = Trust.get(:demo, method: method),
          issuer <- issuers,
          do: issuer

    assert length(issuers) == map_size(responders)

    for {name, path} <- responders do
      assert [issuer] = Enum.filter(issuers, &(subject(&1) =~ name)), name
      {:ok, %{request: request, nonce: nonce}} = Ocsp.request(issuer, 0x7E57)
      assert {:ok, answer} = Transport.fetch("http://aia.demo.sk.ee/" <> path, request)
      asked = %{issuer: issuer, serial: 0x7E57, nonce: nonce}

      assert {name, {:ok, :not_issued}} ==
               {name, Ocsp.verify_response(answer, asked, DateTime.utc_now())}
    end
  end

  # the text of the subject's names, as they stand in the certificate
  defp subject(der) do
    {:OTPCertificate, tbs, _, _} = :public_key.pkix_decode_cert(der, :otp)
    tbs |> elem(6) |> inspect(limit: :infinity)
  end

  test "the readiness probe of the demo works for both methods" do
    for method <- [:smart_id, :mobile_id] do
      assert {:ok, verdict} = Revocation.probe(:demo, method: method)
      assert verdict in [:good, :revoked, :not_issued, :unknown], "#{method}"
    end
  end
end
