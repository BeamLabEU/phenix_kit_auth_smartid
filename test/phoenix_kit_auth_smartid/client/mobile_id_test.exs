defmodule PhoenixKitAuthSmartID.Client.MobileIdTest do
  # Request shape, response handling, error mapping and bounds of the Mobile-ID
  # client against a local HTTPS stub (pins and CA of the stub are configured, so
  # the whole Req/Finch/Mint path runs, including the pin check).
  use ExUnit.Case, async: false

  import ExUnit.CaptureLog

  alias PhoenixKitAuthSmartID.Client.Config
  alias PhoenixKitAuthSmartID.Client.MobileId
  alias PhoenixKitAuthSmartID.Client.Pinning
  alias PhoenixKitAuthSmartID.Client.SessionStatus
  alias PhoenixKitAuthSmartID.TlsStub
  alias PhoenixKitAuthSmartID.Trust

  @rp_uuid "00000000-0000-0000-0000-000000000000"
  @phone "+37200000766"
  @code "60001019906"
  @prefix "/mid-api"
  @created ~s({"sessionID":"9f1e6d6a-0000-4000-8000-0123456789ab","somethingNew":1})

  setup_all do
    {:ok, pki: TlsStub.pki(), other: TlsStub.pki()}
  end

  defp stub(pki, responder) do
    base_url = TlsStub.start(pki, self(), responder, @prefix)

    %Config{
      environment: :demo,
      relying_party_uuid: @rp_uuid,
      relying_party_name: "DEMO",
      base_url: base_url,
      cacerts: [pki.root],
      extra_pins: [pki.leaf]
    }
  end

  defp params(overrides \\ []) do
    Keyword.merge(
      [
        phone_number: @phone,
        national_identity_number: @code,
        hash: :crypto.hash(:sha256, "x"),
        hash_type: :sha256,
        language: "ENG",
        display_text: "Log in to Shop"
      ],
      overrides
    )
  end

  defp with_flow(options) do
    previous = Application.get_env(:phoenix_kit_auth_smartid, :test_flow)
    Application.put_env(:phoenix_kit_auth_smartid, :test_flow, options)

    on_exit(fn ->
      if previous,
        do: Application.put_env(:phoenix_kit_auth_smartid, :test_flow, previous),
        else: Application.delete_env(:phoenix_kit_auth_smartid, :test_flow)
    end)
  end

  describe "start_authentication/2" do
    test "sends exactly the documented request and returns the session id", %{pki: pki} do
      config = stub(pki, fn _ -> {200, @created} end)
      hash = :crypto.strong_rand_bytes(64)

      assert {:ok, "9f1e6d6a-0000-4000-8000-0123456789ab"} =
               MobileId.start_authentication(config, params(hash: hash, hash_type: :sha512))

      assert_receive {:stub_request, request}
      assert request.method == "POST"
      assert request.target == "/mid-api/authentication"
      assert request.headers["content-type"] =~ "application/json"

      assert JSON.decode!(request.body) == %{
               "relyingPartyUUID" => @rp_uuid,
               "relyingPartyName" => "DEMO",
               "phoneNumber" => @phone,
               "nationalIdentityNumber" => @code,
               "hash" => Base.encode64(hash),
               "hashType" => "SHA512",
               "language" => "ENG",
               "displayText" => "Log in to Shop"
             }
    end

    test "every hash type is sent with its name and its size", %{pki: pki} do
      config = stub(pki, fn _ -> {200, @created} end)

      for {type, name, size} <- [
            {:sha256, "SHA256", 32},
            {:sha384, "SHA384", 48},
            {:sha512, "SHA512", 64}
          ] do
        hash = :crypto.strong_rand_bytes(size)

        assert {:ok, _} =
                 MobileId.start_authentication(config, params(hash: hash, hash_type: type))

        assert_receive {:stub_request, request}
        body = JSON.decode!(request.body)
        assert body["hashType"] == name
        assert byte_size(Base.decode64!(body["hash"])) == size
        assert MobileId.hash_type(type) == name
        assert MobileId.hash_size(type) == size
      end
    end

    test "refuses unusable params without sending anything", %{pki: pki} do
      config = stub(pki, fn _ -> {200, @created} end)

      for bad <- [
            params(phone_number: "37200000766"),
            params(phone_number: "+372 0000 766"),
            params(phone_number: nil),
            params(national_identity_number: "6000101990"),
            params(national_identity_number: "6000101990a"),
            params(hash: "short"),
            params(hash: :crypto.strong_rand_bytes(64)),
            params(hash_type: :md5),
            params(language: "FRA"),
            params(display_text: ""),
            params(display_text: String.duplicate("a", 101)),
            Keyword.delete(params(), :display_text),
            Keyword.put(params(), :extra, 1),
            :nope
          ] do
        assert {:error, :invalid_params} = MobileId.start_authentication(config, bad),
               "accepted #{inspect(bad, limit: 3)}"
      end

      refute_receive {:stub_request, _}, 100
    end

    test "a response without a usable session id is unexpected", %{pki: pki} do
      for body <- [
            ~s({}),
            ~s({"sessionID":5}),
            ~s({"sessionID":"a b"}),
            ~s({"sessionID":""}),
            ~s([])
          ] do
        config = stub(pki, fn _ -> {200, body} end)

        assert {:error, :unexpected_response} = MobileId.start_authentication(config, params())
      end
    end
  end

  describe "get_session_status/3" do
    test "asks for the session with the long-poll timeout", %{pki: pki} do
      config = stub(pki, fn _ -> {200, ~s({"state":"RUNNING"})} end)

      assert {:ok, %SessionStatus{state: "RUNNING", end_result: nil}} =
               MobileId.get_session_status(config, "abc-123", 8_000)

      assert_receive {:stub_request, request}
      assert request.method == "GET"
      assert request.target == "/mid-api/authentication/session/abc-123?timeoutMs=8000"
    end

    test "the end result is the plain string of the answer, the response is untouched", %{
      pki: pki
    } do
      body =
        ~s({"state":"COMPLETE","result":"OK","signature":{"value":"AAAA","algorithm":"SHA256WithECEncryption"},"cert":"MIIB","time":"x","traceId":"y"})

      config = stub(pki, fn _ -> {200, body} end)

      assert {:ok, %SessionStatus{state: "COMPLETE", end_result: "OK", response: response}} =
               MobileId.get_session_status(config, "abc", 1_000)

      assert response == JSON.decode!(body)

      refute inspect(%SessionStatus{state: "COMPLETE", end_result: "OK", response: response}) =~
               "MIIB"
    end

    test "every documented result is passed through", %{pki: pki} do
      for result <-
            ~w(TIMEOUT NOT_MID_CLIENT USER_CANCELLED SIGNATURE_HASH_MISMATCH PHONE_ABSENT DELIVERY_ERROR SIM_ERROR) do
        config = stub(pki, fn _ -> {200, ~s({"state":"COMPLETE","result":"#{result}"})} end)

        assert {:ok, %SessionStatus{end_result: ^result}} =
                 MobileId.get_session_status(config, "abc", 1_000)
      end
    end

    test "a result that is not a string is no end result", %{pki: pki} do
      config = stub(pki, fn _ -> {200, ~s({"state":"COMPLETE","result":{"endResult":"OK"}})} end)

      assert {:ok, %SessionStatus{end_result: nil}} =
               MobileId.get_session_status(config, "abc", 1_000)
    end

    test "rejects session ids and timeouts that are unusable, sending nothing", %{pki: pki} do
      config = stub(pki, fn _ -> {200, ~s({"state":"RUNNING"})} end)

      for {id, ms} <- [
            {"a/b", 1_000},
            {"", 1_000},
            {nil, 1_000},
            {"abc", 999},
            {"abc", 60_001},
            {"abc", "1000"}
          ] do
        assert {:error, :invalid_params} = MobileId.get_session_status(config, id, ms)
      end

      refute_receive {:stub_request, _}, 100
    end

    test "a response that is not a state object is unexpected", %{pki: pki} do
      for body <- ["[]", ~s({"nostate":1}), ~s({"state":1}), "garbage", ""] do
        config = stub(pki, fn _ -> {200, body} end)
        assert {:error, :unexpected_response} = MobileId.get_session_status(config, "abc", 1_000)
      end
    end
  end

  describe "error mapping" do
    test "maps the documented statuses to reason atoms for both calls", %{pki: pki} do
      for {status, reason} <- [
            {400, :bad_request},
            {401, :unauthorized},
            {403, :forbidden},
            {404, :not_found},
            {405, :unexpected_response},
            {500, :server_error},
            {503, :server_error}
          ] do
        config = stub(pki, fn _ -> {status, ~s({"error":"x"})} end)

        assert {:error, ^reason} = MobileId.start_authentication(config, params())
        assert {:error, ^reason} = MobileId.get_session_status(config, "abc", 1_000)
      end
    end

    test "does not retry and does not follow redirects", %{pki: pki} do
      config = stub(pki, fn _ -> {302, "", [{"location", "https://localhost:1/x"}]} end)

      assert {:error, :unexpected_response} = MobileId.start_authentication(config, params())
      assert_received {:stub_request, _}
      refute_received {:stub_request, _}
    end

    test "writes no body, no phone number and no personal code to the log", %{pki: pki} do
      config = stub(pki, fn _ -> {500, ~s({"error":"SECRET-DETAIL-1","phone":"#{@phone}"})} end)

      log =
        capture_log([level: :debug], fn ->
          assert {:error, :server_error} = MobileId.start_authentication(config, params())
          assert {:error, :server_error} = MobileId.get_session_status(config, "abc", 1_000)
        end)

      for secret <- ["SECRET-DETAIL-1", @phone, @code, @rp_uuid, "Log in to Shop"] do
        refute log =~ secret
      end
    end

    test "a refused connection is a transport error that says nothing else" do
      {:ok, probe} = :gen_tcp.listen(0, [])
      {:ok, port} = :inet.port(probe)
      :gen_tcp.close(probe)

      config = %Config{
        environment: :demo,
        relying_party_uuid: @rp_uuid,
        relying_party_name: "DEMO",
        base_url: "https://localhost:#{port}/mid-api"
      }

      log =
        capture_log([level: :debug], fn ->
          assert {:error, :transport} = MobileId.start_authentication(config, params())
          assert {:error, :transport} = MobileId.get_session_status(config, "abc", 1_000)
        end)

      for secret <- [@phone, @code, @rp_uuid], do: refute(log =~ secret)
    end
  end

  describe "bounds on one call" do
    test "a trickling server is cut at the request timeout", %{pki: pki} do
      body = ~s({"state":"RUNNING","pad":"#{String.duplicate("x", 80)}"})
      config = stub(pki, fn _ -> {200, {:trickle, body, 50}} end)

      with_flow(request_timeout: 300)

      for call <- [
            fn -> MobileId.get_session_status(config, "abc", 1_000) end,
            fn -> MobileId.start_authentication(config, params()) end
          ] do
        started = System.monotonic_time(:millisecond)
        assert {:error, :transport} = call.()
        assert System.monotonic_time(:millisecond) - started < 2_000
      end
    end

    test "a body larger than the bound is refused, however valid its JSON", %{pki: pki} do
      big = ~s({"state":"RUNNING","padding":"#{String.duplicate("x", 200_000)}"})
      config = stub(pki, fn _ -> {200, big} end)

      assert {:error, :unexpected_response} = MobileId.get_session_status(config, "abc", 1_000)
      assert {:error, :unexpected_response} = MobileId.start_authentication(config, params())
    end
  end

  describe "pins and configuration" do
    test "a server certificate that is not pinned never receives a request", %{
      pki: pki,
      other: other
    } do
      base_url = TlsStub.start(pki, self(), fn _ -> {200, @created} end, @prefix)

      config = %Config{
        environment: :demo,
        relying_party_uuid: @rp_uuid,
        relying_party_name: "DEMO",
        base_url: base_url,
        cacerts: [pki.root],
        extra_pins: [other.leaf]
      }

      log =
        capture_log(fn ->
          assert {:error, :transport} = MobileId.start_authentication(config, params())
        end)

      refute_receive {:stub_request, _}, 200
      assert log =~ "TLS pin mismatch"
    end

    test "the Mobile-ID call is pinned to the Mobile-ID pins, not to the Smart-ID ones" do
      {:ok, sid} = Trust.tls_pins(:demo)
      {:ok, mid} = Trust.tls_pins(:demo, method: :mobile_id)
      assert sid != mid
      assert {:ok, mid} == Pinning.pins(:demo, [], method: :mobile_id)
      assert {:ok, sid} == Pinning.pins(:demo, [])
    end

    test "an unusable configuration sends nothing", %{pki: pki} do
      config = stub(pki, fn _ -> {200, @created} end)

      for bad <- [
            %{config | environment: :staging, base_url: nil},
            %{config | base_url: "http://localhost:1/mid-api"},
            %{config | base_url: "https://localhost:1/mid-api?x=1"},
            %{config | base_url: "not a url"},
            %{config | extra_pins: ["garbage"]},
            %{config | extra_pins: :all},
            %{config | cacerts: :system}
          ] do
        assert {:error, :invalid_config} = MobileId.start_authentication(bad, params())
        assert {:error, :invalid_config} = MobileId.get_session_status(bad, "abc", 1_000)
      end

      refute_receive {:stub_request, _}, 100
    end
  end
end
