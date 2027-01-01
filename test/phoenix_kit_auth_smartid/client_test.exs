defmodule PhoenixKitAuthSmartID.ClientTest do
  # Request shape, response handling and error mapping, against a local HTTPS
  # stub (the pins and the CA of the stub are configured, so the whole Req/Finch/
  # Mint path runs, including the pin check).
  use ExUnit.Case, async: false

  import ExUnit.CaptureLog

  alias PhoenixKitAuthSmartID.Client
  alias PhoenixKitAuthSmartID.Client.Config
  alias PhoenixKitAuthSmartID.Client.Session
  alias PhoenixKitAuthSmartID.Client.SessionStatus
  alias PhoenixKitAuthSmartID.DeviceLink
  alias PhoenixKitAuthSmartID.DeviceLink.Params
  alias PhoenixKitAuthSmartID.TlsStub

  @rp_uuid "00000000-0000-4000-8000-000000000000"
  @session_json ~s({"sessionID":"6f3b1c1e-0000-4000-8000-0123456789ab","sessionToken":"tok-AAAA","sessionSecret":"c2VjcmV0LWJ5dGVz","deviceLinkBase":"https://sid.demo.sk.ee/device-link/","somethingNew":{"x":[1,2]}})

  setup_all do
    {:ok, pki: TlsStub.pki()}
  end

  # Starts a stub whose answers come from `responses`, a function of the request.
  defp stub(pki, responder) do
    base_url = TlsStub.start(pki, self(), responder)

    config = %Config{
      environment: :demo,
      relying_party_uuid: @rp_uuid,
      relying_party_name: "DEMO",
      base_url: base_url,
      cacerts: [pki.root],
      extra_pins: [pki.leaf]
    }

    {config, base_url}
  end

  defp json_response(status \\ 200, body), do: {status, body}

  # Test seams of the client (`PhoenixKitAuthSmartID.Overrides.flow_option/3`), for one test.
  defp with_flow(options) do
    previous = Application.get_env(:phoenix_kit_auth_smartid, :test_flow)
    Application.put_env(:phoenix_kit_auth_smartid, :test_flow, options)

    on_exit(fn ->
      if previous,
        do: Application.put_env(:phoenix_kit_auth_smartid, :test_flow, previous),
        else: Application.delete_env(:phoenix_kit_auth_smartid, :test_flow)
    end)
  end

  describe "start_anonymous_device_link_auth/2" do
    test "sends exactly the documented request", %{pki: pki} do
      {config, _} = stub(pki, fn _ -> json_response(@session_json) end)

      assert {:ok, %Session{} = session} =
               Client.start_anonymous_device_link_auth(config, display_text: "Log in to Shop")

      assert_receive {:stub_request, request}
      assert request.method == "POST"
      assert request.target == "/smart-id-rp/v3/authentication/device-link/anonymous"
      assert request.headers["content-type"] =~ "application/json"

      body = JSON.decode!(request.body)

      assert body == %{
               "relyingPartyUUID" => @rp_uuid,
               "relyingPartyName" => "DEMO",
               "certificateLevel" => "QUALIFIED",
               "signatureProtocol" => "ACSP_V2",
               "signatureProtocolParameters" => %{
                 "rpChallenge" => session.rp_challenge,
                 "signatureAlgorithm" => "rsassa-pss",
                 "signatureAlgorithmParameters" => %{"hashAlgorithm" => "SHA-512"}
               },
               "interactions" => session.interactions
             }

      assert byte_size(Base.decode64!(session.rp_challenge)) == 64

      assert Base.decode64!(session.interactions) ==
               ~s([{"type":"displayTextAndPIN","displayText60":"Log in to Shop"}])
    end

    test "returns the session values and the exact strings that were sent", %{pki: pki} do
      {config, _} = stub(pki, fn _ -> json_response(@session_json) end)
      before_call = DateTime.utc_now()

      assert {:ok, session} =
               Client.start_anonymous_device_link_auth(config,
                 display_text: "Log in",
                 hash_algorithm: "SHA-384"
               )

      assert session.session_id == "6f3b1c1e-0000-4000-8000-0123456789ab"
      assert session.session_token == "tok-AAAA"
      assert session.session_secret == "c2VjcmV0LWJ5dGVz"
      assert session.device_link_base == "https://sid.demo.sk.ee/device-link/"
      assert session.rp_name == "DEMO"
      assert session.hash_algorithm == "SHA-384"
      assert is_integer(session.created_at_ms)
      assert %DateTime{time_zone: "Etc/UTC"} = session.created_at
      assert DateTime.compare(session.created_at, before_call) in [:gt, :eq]
      assert DateTime.compare(session.created_at, DateTime.utc_now()) in [:lt, :eq]

      assert_receive {:stub_request, request}
      body = JSON.decode!(request.body)
      assert body["signatureProtocolParameters"]["rpChallenge"] == session.rp_challenge
      assert body["interactions"] == session.interactions

      assert body["signatureProtocolParameters"]["signatureAlgorithmParameters"] ==
               %{"hashAlgorithm" => "SHA-384"}
    end

    test "the result feeds DeviceLink unchanged", %{pki: pki} do
      {config, _} = stub(pki, fn _ -> json_response(@session_json) end)
      {:ok, session} = Client.start_anonymous_device_link_auth(config, display_text: "Log in")

      params = %Params{
        type: :qr,
        environment: :demo,
        device_link_base: session.device_link_base,
        session_token: session.session_token,
        session_secret: session.session_secret,
        rp_challenge: session.rp_challenge,
        rp_name: session.rp_name,
        interactions: session.interactions,
        elapsed_seconds: 0
      }

      assert {:ok, link} = DeviceLink.build(params)
      assert link =~ "sessionToken=tok-AAAA"
    end

    test "a new random challenge is used for every session", %{pki: pki} do
      {config, _} = stub(pki, fn _ -> json_response(@session_json) end)

      challenges =
        for _ <- 1..3 do
          {:ok, session} = Client.start_anonymous_device_link_auth(config, display_text: "Hi")
          session.rp_challenge
        end

      assert length(Enum.uniq(challenges)) == 3
    end

    test "encodes the display text safely", %{pki: pki} do
      {config, _} = stub(pki, fn _ -> json_response(@session_json) end)
      text = ~s(Log in "Shop" \\ õäöü | 日本)

      assert {:ok, session} =
               Client.start_anonymous_device_link_auth(config, display_text: text)

      assert [%{"type" => "displayTextAndPIN", "displayText60" => ^text}] =
               session.interactions |> Base.decode64!() |> JSON.decode!()
    end

    test "ignores unknown response fields and rejects a response without the required ones",
         %{pki: pki} do
      {config, _} =
        stub(pki, fn _ ->
          json_response(~s({"sessionID":"abc","sessionToken":"t","sessionSecret":"s"}))
        end)

      assert {:error, :unexpected_response} =
               Client.start_anonymous_device_link_auth(config, display_text: "Hi")
    end

    test "refuses a deviceLinkBase that is not a plain https URL: it is rendered as a link", %{
      pki: pki
    } do
      for bad <- [
            "javascript:alert(1)",
            "http://sid.demo.sk.ee/device-link/",
            "//sid.demo.sk.ee/device-link/",
            "https:///device-link/",
            "https://user:pw@sid.demo.sk.ee/device-link/",
            "https://sid.demo.sk.ee/device-link/?x=1",
            "https://sid.demo.sk.ee/device-link/#x",
            "https://sid.demo.sk.ee/device link/",
            "https://sid.demo.sk.ee/device|link/",
            "https://sid.demo.sk.ee/device-link/\"onclick=\"x",
            ""
          ] do
        json = String.replace(@session_json, "https://sid.demo.sk.ee/device-link/", bad)
        {config, _} = stub(pki, fn _ -> json_response(json) end)

        assert {:error, :unexpected_response} =
                 Client.start_anonymous_device_link_auth(config, display_text: "Hi"),
               "accepted #{inspect(bad)}"
      end
    end

    test "accepts the bases SK sends: with and without a trailing slash", %{pki: pki} do
      for good <- ["https://sid.demo.sk.ee/device-link/", "https://smart-id.com/device-link"] do
        json = String.replace(@session_json, "https://sid.demo.sk.ee/device-link/", good)
        {config, _} = stub(pki, fn _ -> json_response(json) end)

        assert {:ok, %{device_link_base: ^good}} =
                 Client.start_anonymous_device_link_auth(config, display_text: "Hi")
      end
    end

    test "refuses unusable params without sending anything", %{pki: pki} do
      {config, _} = stub(pki, fn _ -> json_response(@session_json) end)

      for bad <- [
            [],
            [display_text: ""],
            [display_text: String.duplicate("a", 61)],
            [display_text: 5],
            [display_text: "ok", hash_algorithm: "MD5"],
            [display_text: <<255, 254>>],
            "text",
            nil
          ] do
        assert {:error, :invalid_params} = Client.start_anonymous_device_link_auth(config, bad)
      end

      refute_receive {:stub_request, _}, 100
    end

    test "without a callback no initialCallbackUrl is sent and the session has none", %{pki: pki} do
      {config, _} = stub(pki, fn _ -> json_response(@session_json) end)

      assert {:ok, %Session{initial_callback_url: nil}} =
               Client.start_anonymous_device_link_auth(config, display_text: "Hi")

      assert_receive {:stub_request, request}
      refute Map.has_key?(JSON.decode!(request.body), "initialCallbackUrl")
    end

    test "a callback URL is sent as initialCallbackUrl and handed back exactly as sent", %{
      pki: pki
    } do
      {config, _} = stub(pki, fn _ -> json_response(@session_json) end)
      url = "https://shop.example.com/phoenix_kit/users/smart-id/callback?value=AbC-_123"

      assert {:ok, %Session{initial_callback_url: ^url} = session} =
               Client.start_anonymous_device_link_auth(config,
                 display_text: "Hi",
                 initial_callback_url: url
               )

      assert_receive {:stub_request, request}
      assert JSON.decode!(request.body)["initialCallbackUrl"] == url
      refute inspect(session) =~ "AbC-_123"
    end

    test "a callback URL that SK's pattern refuses is refused before anything is sent", %{
      pki: pki
    } do
      {config, _} = stub(pki, fn _ -> json_response(@session_json) end)

      for bad <- [
            "",
            "http://shop.example.com/cb?value=x",
            "https://shop.example.com/cb?value=x#frag",
            "https://shop.example.com/cb?value=a|b",
            "https://shop.example.com/cb?value=" <> String.duplicate("a", 1800),
            "https://",
            "shop.example.com/cb",
            5
          ] do
        assert {:error, :invalid_params} =
                 Client.start_anonymous_device_link_auth(config,
                   display_text: "Hi",
                   initial_callback_url: bad
                 ),
               "#{inspect(bad)} was not refused"
      end

      refute_receive {:stub_request, _}, 100
    end

    test "a callback URL of exactly 1800 characters is accepted", %{pki: pki} do
      {config, _} = stub(pki, fn _ -> json_response(@session_json) end)
      prefix = "https://shop.example.com/cb?value="
      url = prefix <> String.duplicate("a", 1800 - byte_size(prefix))
      assert byte_size(url) == 1800

      assert {:ok, _} =
               Client.start_anonymous_device_link_auth(config,
                 display_text: "Hi",
                 initial_callback_url: url
               )
    end

    test "accepts a display text of exactly 60 characters", %{pki: pki} do
      {config, _} = stub(pki, fn _ -> json_response(@session_json) end)
      text = String.duplicate("ö", 60)

      assert {:ok, _} = Client.start_anonymous_device_link_auth(config, %{display_text: text})
    end

    test "the 60 character limit counts UTF-16 units, not graphemes", %{pki: pki} do
      {config, _} = stub(pki, fn _ -> json_response(@session_json) end)
      emoji = "\u{1F600}"
      accent = "e\u0301"

      # 30 of them are exactly 60 units; one grapheme each for emoji, and for
      # "e" plus a combining accent (two units)
      for unit <- [emoji, accent] do
        assert {:ok, _} =
                 Client.start_anonymous_device_link_auth(config,
                   display_text: String.duplicate(unit, 30)
                 )

        assert {:error, :invalid_params} =
                 Client.start_anonymous_device_link_auth(config,
                   display_text: String.duplicate(unit, 31)
                 )
      end
    end
  end

  describe "get_session_status/3" do
    test "asks for the session with the long-poll timeout", %{pki: pki} do
      {config, _} = stub(pki, fn _ -> json_response(~s({"state":"RUNNING"})) end)

      assert {:ok, %SessionStatus{state: "RUNNING", end_result: nil}} =
               Client.get_session_status(config, "6f3b1c1e-0000-4000-8000-0123456789ab", 20_000)

      assert_receive {:stub_request, request}
      assert request.method == "GET"

      assert request.target ==
               "/smart-id-rp/v3/session/6f3b1c1e-0000-4000-8000-0123456789ab?timeoutMs=20000"
    end

    test "returns the complete response untouched and the end result", %{pki: pki} do
      body =
        ~s({"state":"COMPLETE","result":{"endResult":"OK","documentNumber":"PNOEE-1-X-Q"},"newField":[1],"cert":{"value":"AA==","certificateLevel":"QUALIFIED"}})

      {config, _} = stub(pki, fn _ -> json_response(body) end)

      assert {:ok, status} = Client.get_session_status(config, "abc", 1_000)
      assert status.state == "COMPLETE"
      assert status.end_result == "OK"
      assert status.response == JSON.decode!(body)
    end

    test "reports a refusal as its end result", %{pki: pki} do
      {config, _} =
        stub(pki, fn _ ->
          json_response(~s({"state":"COMPLETE","result":{"endResult":"USER_REFUSED"}}))
        end)

      assert {:ok, %SessionStatus{state: "COMPLETE", end_result: "USER_REFUSED"}} =
               Client.get_session_status(config, "abc", 1_000)
    end

    test "waits for a slow long-poll answer: the HTTP timeout exceeds timeoutMs", %{pki: pki} do
      # The server answers after the long-poll time (1000 ms) plus some slack.
      # A receive timeout equal to timeoutMs would cut this connection.
      {config, _} =
        stub(pki, fn _ ->
          Process.sleep(1_500)
          json_response(~s({"state":"RUNNING"}))
        end)

      assert {:ok, %SessionStatus{state: "RUNNING"}} =
               Client.get_session_status(config, "abc", 1_000)
    end

    test "rejects session ids and timeouts that are unusable, sending nothing", %{pki: pki} do
      {config, _} = stub(pki, fn _ -> json_response(~s({"state":"RUNNING"})) end)

      for id <- ["", "../admin", "a b", "a?x=1", "a/b", String.duplicate("a", 101), nil, 5] do
        assert {:error, :invalid_params} = Client.get_session_status(config, id, 1_000)
      end

      for ms <- [0, 999, 120_001, -5, "1000", nil, 1_000.0] do
        assert {:error, :invalid_params} = Client.get_session_status(config, "abc", ms)
      end

      refute_receive {:stub_request, _}, 100
    end

    test "a response that is not a state object is unexpected", %{pki: pki} do
      for body <- ["[]", ~s({"foo":1}), "not json", ~s({"state":5}), ""] do
        {config, _} = stub(pki, fn _ -> json_response(body) end)

        assert {:error, :unexpected_response} = Client.get_session_status(config, "abc", 1_000)
      end
    end
  end

  describe "error mapping" do
    @mapping [
      {400, :bad_request},
      {401, :unauthorized},
      {403, :forbidden},
      {404, :not_found},
      {480, :client_too_old},
      {580, :maintenance},
      {500, :server_error},
      {503, :server_error},
      {429, :unexpected_response},
      {302, :unexpected_response},
      {204, :unexpected_response}
    ]

    test "maps RFC 9457 error statuses to reason atoms for both calls", %{pki: pki} do
      problem =
        ~s({"type":"about:blank","title":"Bad","status":400,"detail":"SECRET-DETAIL-1","extra":"SECRET-EXTRA"})

      for {status, reason} <- @mapping do
        {config, _} = stub(pki, fn _ -> json_response(status, problem) end)

        assert {:error, ^reason} =
                 Client.start_anonymous_device_link_auth(config, display_text: "Hi")

        assert {:error, ^reason} = Client.get_session_status(config, "abc", 1_000)
      end
    end

    test "does not retry: a failing call is one request", %{pki: pki} do
      for status <- [429, 500, 502, 503, 504] do
        {config, _} = stub(pki, fn _ -> json_response(status, "{}") end)

        assert {:error, _} = Client.get_session_status(config, "abc", 1_000)
        assert_received {:stub_request, _}
        refute_received {:stub_request, _}

        assert {:error, _} = Client.start_anonymous_device_link_auth(config, display_text: "Hi")
        assert_received {:stub_request, _}
        refute_received {:stub_request, _}
      end
    end

    test "does not follow redirects", %{pki: pki} do
      {config, _} =
        stub(pki, fn
          %{target: "/elsewhere"} -> json_response(@session_json)
          _ -> {302, "", [{"location", "/elsewhere"}]}
        end)

      assert {:error, :unexpected_response} =
               Client.start_anonymous_device_link_auth(config, display_text: "Hi")

      assert_received {:stub_request, _}
      refute_received {:stub_request, _}
    end

    test "does not write response bodies, secrets or request values to the log", %{pki: pki} do
      {config, _} =
        stub(pki, fn _ ->
          json_response(500, ~s({"detail":"SECRET-DETAIL-1","sessionSecret":"X"}))
        end)

      log =
        capture_log(fn ->
          assert {:error, :server_error} =
                   Client.start_anonymous_device_link_auth(config, display_text: "Hi")

          assert {:error, :server_error} = Client.get_session_status(config, "abc", 1_000)
        end)

      refute log =~ "SECRET-DETAIL-1"
      refute log =~ @rp_uuid
      refute log =~ "sessionSecret"
    end

    test "a connection pool that cannot serve the call in time is a transport error, not a raise",
         %{pki: pki} do
      test_pid = self()

      # every request parks until released: Finch's pool (50 connections by
      # default) fills up, and one more call has to wait for a connection
      {config, _} =
        stub(pki, fn _request ->
          send(test_pid, {:parked, self()})

          receive do
            :release -> json_response(@session_json)
          after
            20_000 -> json_response(@session_json)
          end
        end)

      previous = Application.get_env(:phoenix_kit_auth_smartid, :test_flow)
      Application.put_env(:phoenix_kit_auth_smartid, :test_flow, pool_timeout: 100)

      on_exit(fn ->
        if previous,
          do: Application.put_env(:phoenix_kit_auth_smartid, :test_flow, previous),
          else: Application.delete_env(:phoenix_kit_auth_smartid, :test_flow)
      end)

      holders =
        for _ <- 1..50 do
          Task.async(fn -> Client.get_session_status(config, "abc", 1_000) end)
        end

      parked = for _ <- 1..50, do: assert_receive({:parked, pid}, 10_000) && pid

      log =
        capture_log(fn ->
          assert {:error, :transport} =
                   Client.start_anonymous_device_link_auth(config, display_text: "Hi")
        end)

      refute log =~ @rp_uuid

      Enum.each(parked, &send(&1, :release))
      Enum.each(holders, &Task.await(&1, 15_000))
    end

    test "a refused connection is a transport error that says nothing else" do
      # a port nothing listens on
      {:ok, probe} = :gen_tcp.listen(0, [])
      {:ok, port} = :inet.port(probe)
      :gen_tcp.close(probe)

      config = %Config{
        environment: :demo,
        relying_party_uuid: @rp_uuid,
        relying_party_name: "DEMO",
        base_url: "https://localhost:#{port}/v3"
      }

      log =
        capture_log(fn ->
          assert {:error, :transport} =
                   Client.start_anonymous_device_link_auth(config, display_text: "Hi")

          assert {:error, :transport} = Client.get_session_status(config, "abc", 1_000)
        end)

      refute log =~ @rp_uuid
    end
  end

  describe "bounds on one call" do
    test "the total time of a call is bounded above the long-poll window and above the socket timeout" do
      for ms <- [1_000, 30_000, 120_000] do
        %{receive: receive_ms, request: request_ms} = Client.timeouts(:poll, ms)
        assert receive_ms > ms
        assert request_ms > receive_ms
      end

      %{receive: receive_ms, request: request_ms} = Client.timeouts(:create, nil)
      assert request_ms > receive_ms
    end

    test "a server that trickles its answer is cut at the request timeout, though its socket never goes quiet",
         %{pki: pki} do
      # one byte every 50 ms for 4 s: the socket receive timeout (11 s) never
      # fires, and only the bound on the whole request can end the call
      body = ~s({"state":"RUNNING","pad":"#{String.duplicate("x", 80)}"})
      {config, _} = stub(pki, fn _ -> {200, {:trickle, body, 50}} end)

      with_flow(request_timeout: 300)

      for call <- [
            fn -> Client.get_session_status(config, "abc", 1_000) end,
            fn -> Client.start_anonymous_device_link_auth(config, display_text: "Hi") end
          ] do
        started = System.monotonic_time(:millisecond)
        assert {:error, :transport} = call.()
        assert System.monotonic_time(:millisecond) - started < 2_000
      end
    end

    test "the same trickle is read to its end without the bound", %{pki: pki} do
      body = ~s({"state":"RUNNING","pad":"#{String.duplicate("x", 20)}"})
      {config, _} = stub(pki, fn _ -> {200, {:trickle, body, 10}} end)

      assert {:ok, %SessionStatus{state: "RUNNING"}} =
               Client.get_session_status(config, "abc", 1_000)
    end

    test "a response body larger than the bound is refused, however valid its JSON", %{pki: pki} do
      big = ~s({"state":"RUNNING","padding":"#{String.duplicate("x", 200_000)}"})
      {config, _} = stub(pki, fn _ -> json_response(big) end)

      assert {:error, :unexpected_response} = Client.get_session_status(config, "abc", 1_000)

      assert {:error, :unexpected_response} =
               Client.start_anonymous_device_link_auth(config, display_text: "Hi")
    end

    test "a response body just under the bound is read in full", %{pki: pki} do
      room = Client.max_body_bytes() - byte_size(~s({"state":"RUNNING","padding":""}))
      body = ~s({"state":"RUNNING","padding":"#{String.duplicate("x", room)}"})
      assert byte_size(body) == Client.max_body_bytes()
      {config, _} = stub(pki, fn _ -> json_response(body) end)

      assert {:ok, %SessionStatus{state: "RUNNING"}} =
               Client.get_session_status(config, "abc", 1_000)
    end

    test "a refusal with an oversized body is still a refusal by its status", %{pki: pki} do
      {config, _} = stub(pki, fn _ -> json_response(403, String.duplicate("x", 200_000)) end)

      assert {:error, :forbidden} = Client.get_session_status(config, "abc", 1_000)
    end
  end

  describe "configuration" do
    test "an unusable configuration sends nothing", %{pki: pki} do
      {config, _} = stub(pki, fn _ -> json_response(@session_json) end)

      for bad <- [
            %{config | environment: :staging, base_url: nil},
            %{config | base_url: "http://localhost:1/v3"},
            %{config | base_url: "https://localhost:1/v3?x=1"},
            %{config | base_url: "not a url"},
            %{config | extra_pins: ["garbage"]},
            %{config | extra_pins: [nil]},
            %{config | extra_pins: :all},
            %{config | cacerts: :system}
          ] do
        assert {:error, :invalid_config} =
                 Client.start_anonymous_device_link_auth(bad, display_text: "Hi")

        assert {:error, :invalid_config} = Client.get_session_status(bad, "abc", 1_000)
      end

      refute_receive {:stub_request, _}, 100
    end
  end

  describe "inspect redaction" do
    test "secret-bearing structs never print their secrets", %{pki: pki} do
      {config, _} = stub(pki, fn _ -> json_response(@session_json) end)
      {:ok, session} = Client.start_anonymous_device_link_auth(config, display_text: "Hi")

      printed = inspect(session, limit: :infinity)
      refute printed =~ "c2VjcmV0LWJ5dGVz"
      refute printed =~ "tok-AAAA"
      refute printed =~ session.rp_challenge
      refute printed =~ session.session_id
      assert printed =~ "device_link_base"

      refute inspect(config, limit: :infinity) =~ @rp_uuid

      status = %SessionStatus{
        state: "COMPLETE",
        end_result: "OK",
        response: %{"result" => %{"documentNumber" => "PNOEE-40404040009-MOCK-Q"}}
      }

      printed = inspect(status, limit: :infinity)
      refute printed =~ "PNOEE-40404040009"
      assert printed =~ "COMPLETE"
    end
  end
end
