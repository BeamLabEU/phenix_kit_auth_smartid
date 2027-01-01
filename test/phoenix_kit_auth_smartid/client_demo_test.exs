defmodule PhoenixKitAuthSmartID.ClientDemoTest do
  # Talks to SK's public demo environment (pinned TLS) and its mock service.
  # Excluded by default; run with `mix test --only demo`.
  use ExUnit.Case, async: false

  import ExUnit.CaptureLog

  alias PhoenixKitAuthSmartID.Client
  alias PhoenixKitAuthSmartID.Client.Pinning
  alias PhoenixKitAuthSmartID.DemoClientFlow
  alias PhoenixKitAuthSmartID.Trust
  alias PhoenixKitAuthSmartID.Verifier

  @moduletag :demo
  @moduletag timeout: 180_000

  @demo_url "https://sid.demo.sk.ee/smart-id-rp/v3"
  @demo_pin_fingerprint "5f832330caf640f3ec066531113c0c786c62c1f2ac3820499b629a1f330cf065"

  describe "the QR flow through the pinned client" do
    test "ends in an identity the verifier accepts" do
      run = DemoClientFlow.run("PNOEE-40404040009-MOCK-Q")

      assert run.mock_status == 200
      assert run.status.state == "COMPLETE"
      assert run.status.end_result == "OK"

      assert {:ok, identity} =
               Verifier.verify(run.status.response, run.expectation, DateTime.utc_now())

      assert identity.canonical == "PNOEE-40404040009"
    end

    test "works with every hash algorithm the client offers" do
      for hash <- ["SHA-256", "SHA-384", "SHA-512"] do
        run = DemoClientFlow.run("PNOEE-40404040009-MOCK-Q", hash)

        assert {:ok, %{canonical: "PNOEE-40404040009"}} =
                 Verifier.verify(run.status.response, run.expectation, DateTime.utc_now())
      end
    end

    test "an account that refuses ends with its end result, and the verifier rejects it" do
      for {doc, end_result, category} <- [
            {"PNOEE-30403039917-MOCK-Q", "USER_REFUSED", :user_refused},
            {"PNOEE-30403039928-MOCK-Q", "USER_REFUSED_INTERACTION", :user_refused_interaction},
            {"PNOEE-30403039972-MOCK-Q", "WRONG_VC", :wrong_vc}
          ] do
        run = DemoClientFlow.run(doc)

        assert run.status.state == "COMPLETE"
        assert run.status.end_result == end_result

        assert {:error, ^category} =
                 Verifier.verify(run.status.response, run.expectation, DateTime.utc_now())
      end
    end
  end

  describe "one session with a callback URL, completed either way" do
    test "a QR completion verifies: flowType QR, the callback field of the signature empty" do
      run = DemoClientFlow.run_with_callback("PNOEE-40404040009-MOCK-Q", :qr)

      assert run.mock_status == 200
      assert run.status.response["signature"]["flowType"] == "QR"

      # verified for the flow type `QR` only, as the poller does, with the callback
      # URL in the expectation: the QR signature is over an empty callback field
      assert {:ok, %{canonical: "PNOEE-40404040009"}} =
               Verifier.verify(run.status.response, run.expectation, DateTime.utc_now())
    end

    test "a Web2App completion: SK's own digests match the documented formulas, the signature covers the URL" do
      run = DemoClientFlow.run_with_callback("PNOEE-40404040009-MOCK-Q", :web2app)

      assert run.mock_status == 200
      assert run.status.response["signature"]["flowType"] == "Web2App"

      query = run.final_callback_url |> URI.parse() |> Map.fetch!(:query) |> URI.decode_query()

      assert Enum.sort(Map.keys(query)) == [
               "sessionSecretDigest",
               "userChallengeVerifier",
               "value"
             ]

      assert :ok =
               Verifier.verify_session_secret_digest(
                 run.session.session_secret,
                 query["sessionSecretDigest"]
               )

      assert :ok =
               Verifier.verify_user_challenge(
                 query["userChallengeVerifier"],
                 run.status.response["signature"]["userChallenge"]
               )

      assert {:ok, %{canonical: "PNOEE-40404040009"}} =
               Verifier.verify(run.status.response, run.expectation, DateTime.utc_now())

      # the signature covers the initialCallbackUrl that was sent, nothing else
      other = %{run.expectation | callback_url: run.initial_callback_url <> "x"}

      assert {:error, :signature_invalid} =
               Verifier.verify(run.status.response, other, DateTime.utc_now())

      # and it is not a QR completion: the flow type is checked
      qr_only = %{run.expectation | flow_types: ["QR"]}

      assert {:error, :flow_type_not_offered} =
               Verifier.verify(run.status.response, qr_only, DateTime.utc_now())
    end

    test "tampered or foreign callback parameters fail the two checks" do
      run = DemoClientFlow.run_with_callback("PNOEE-40404040009-MOCK-Q", :web2app)
      query = run.final_callback_url |> URI.parse() |> Map.fetch!(:query) |> URI.decode_query()
      challenge = run.status.response["signature"]["userChallenge"]

      assert {:error, :user_challenge_mismatch} =
               Verifier.verify_user_challenge(query["userChallengeVerifier"] <> "x", challenge)

      assert {:error, :user_challenge_mismatch} =
               Verifier.verify_user_challenge(
                 String.reverse(query["userChallengeVerifier"]),
                 challenge
               )

      assert {:error, :session_secret_digest_mismatch} =
               Verifier.verify_session_secret_digest(
                 run.session.session_secret,
                 query["sessionSecretDigest"] <> "x"
               )

      other = DemoClientFlow.run_with_callback("PNOEE-40404040009-MOCK-Q", :web2app)

      assert {:error, :session_secret_digest_mismatch} =
               Verifier.verify_session_secret_digest(
                 other.session.session_secret,
                 query["sessionSecretDigest"]
               )
    end

    test "a completed session can be read again, and by several readers at once" do
      run = DemoClientFlow.run_with_callback("PNOEE-40404040009-MOCK-Q", :web2app)
      config = DemoClientFlow.config()
      id = run.session.session_id

      reads =
        1..4
        |> Task.async_stream(fn _ -> Client.get_session_status(config, id, 1_000) end,
          timeout: 30_000
        )
        |> Enum.map(fn {:ok, {:ok, status}} -> status.response["signature"]["value"] end)

      assert reads == List.duplicate(run.status.response["signature"]["value"], 4)
    end
  end

  describe "RFC 9457 errors of the real service" do
    test "are mapped to atoms" do
      config = DemoClientFlow.config()

      assert {:error, :not_found} =
               Client.get_session_status(config, "00000000-0000-4000-8000-000000000001", 1_000)

      assert {:error, :unauthorized} =
               Client.start_anonymous_device_link_auth(
                 %{config | relying_party_name: "NOT-A-REGISTERED-NAME"},
                 display_text: "x"
               )

      assert {:error, :forbidden} =
               Client.start_anonymous_device_link_auth(
                 %{config | relying_party_uuid: "11111111-1111-4111-8111-111111111111"},
                 display_text: "x"
               )
    end
  end

  describe "TLS pinning against the real demo host" do
    test "the bundled demo pin is the certificate the host presents" do
      {:ok, [pin]} = Trust.tls_pins(:demo)
      assert Pinning.fingerprint(pin) == @demo_pin_fingerprint

      {:ok, socket} = connect(Pinning.transport_opts([pin]))
      {:ok, der} = :ssl.peercert(socket)
      :ssl.close(socket)

      assert der == pin
    end

    test "the pin of the other environment makes the connection fail, and says so" do
      config = %{DemoClientFlow.config() | environment: :prod, base_url: @demo_url}

      log =
        capture_log(fn ->
          assert {:error, :transport} =
                   Client.get_session_status(
                     config,
                     "00000000-0000-4000-8000-000000000001",
                     1_000
                   )

          assert {:error, :transport} =
                   Client.start_anonymous_device_link_auth(config, display_text: "x")
        end)

      # the chain and the host name were fine; only the pin stopped it, and the
      # log names the certificate that was presented
      assert log =~ "TLS pin mismatch"
      assert log =~ @demo_pin_fingerprint
    end

    test "the same host is accepted once its certificate is an extra pin" do
      {:ok, [demo_pin]} = Trust.tls_pins(:demo)
      pem = :public_key.pem_encode([{:Certificate, demo_pin, :not_encrypted}])

      config = %{
        DemoClientFlow.config()
        | environment: :prod,
          base_url: @demo_url,
          extra_pins: [pem]
      }

      assert {:error, :not_found} =
               Client.get_session_status(config, "00000000-0000-4000-8000-000000000001", 1_000)
    end

    test "the connection options fail at the handshake with another environment's pin" do
      {:ok, [prod_pin]} = Trust.tls_pins(:prod)

      log =
        capture_log(fn ->
          assert {:error, reason} = connect(Pinning.transport_opts([prod_pin]))
          assert match?({:tls_alert, _}, reason)
        end)

      assert log =~ "TLS pin mismatch"
    end
  end

  describe "cipher suites SK allows (negotiated through Mint, the transport of the Client)" do
    setup do
      {:ok, [pin]} = Trust.tls_pins(:demo)
      {:ok, opts: Pinning.transport_opts([pin])}
    end

    test "TLS 1.3 negotiates TLS_AES_256_GCM_SHA384", %{opts: opts} do
      info = mint_connection_info(Keyword.put(opts, :versions, [:"tlsv1.3"]))

      assert info[:protocol] == :"tlsv1.3"
      assert info[:selected_cipher_suite].cipher == :aes_256_gcm
      assert info[:selected_cipher_suite].prf == :sha384
    end

    test "TLS 1.2 negotiates ECDHE-RSA-AES256-GCM-SHA384", %{opts: opts} do
      info = mint_connection_info(Keyword.put(opts, :versions, [:"tlsv1.2"]))

      assert info[:protocol] == :"tlsv1.2"

      assert %{key_exchange: :ecdhe_rsa, cipher: :aes_256_gcm, mac: :aead, prf: :sha384} =
               info[:selected_cipher_suite]
    end
  end

  # Mint adds its own cipher list to the options it is given; going through it
  # shows what the Client's connections can actually negotiate.
  defp mint_connection_info(transport_opts) do
    {:ok, conn} =
      Mint.HTTP.connect(:https, "sid.demo.sk.ee", 443,
        protocols: [:http1],
        transport_opts: transport_opts
      )

    {:ok, info} =
      conn
      |> Mint.HTTP.get_socket()
      |> :ssl.connection_information([:protocol, :selected_cipher_suite])

    {:ok, _} = Mint.HTTP.close(conn)
    info
  end

  defp connect(transport_opts) do
    :ssl.connect(
      ~c"sid.demo.sk.ee",
      443,
      [mode: :binary, active: false, cacerts: :public_key.cacerts_get()] ++
        Keyword.delete(transport_opts, :cacerts),
      15_000
    )
  end
end
