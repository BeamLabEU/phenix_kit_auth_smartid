defmodule PhoenixKitAuthSmartID.Client.PinningTest do
  # The pin check against a LOCAL TLS server. The server, its CA and its
  # certificate are the same in every case below; what differs is only the pin,
  # the trusted CA or the host name that is connected to.
  use ExUnit.Case, async: false

  import ExUnit.CaptureLog

  alias PhoenixKitAuthSmartID.Client
  alias PhoenixKitAuthSmartID.Client.Config
  alias PhoenixKitAuthSmartID.Client.Pinning
  alias PhoenixKitAuthSmartID.TlsStub
  alias PhoenixKitAuthSmartID.Trust

  @session_json ~s({"sessionID":"abc","sessionToken":"t","sessionSecret":"cw==","deviceLinkBase":"https://sid.demo.sk.ee/dl"})

  setup_all do
    {:ok, pki: TlsStub.pki(), other: TlsStub.pki(), wrong_host: TlsStub.pki(dns: "other.example")}
  end

  defp server(pki) do
    TlsStub.start(pki, self(), fn _ -> {200, @session_json} end)
  end

  defp config(base_url, overrides) do
    struct!(
      Config,
      Keyword.merge(
        [
          environment: :demo,
          relying_party_uuid: "00000000-0000-4000-8000-000000000000",
          relying_party_name: "DEMO",
          base_url: base_url
        ],
        overrides
      )
    )
  end

  defp start(config), do: Client.start_anonymous_device_link_auth(config, display_text: "Hi")

  @doc false
  def bypass_plug(conn), do: Plug.Conn.send_resp(conn, 200, @session_json)

  defp refused(config) do
    log = capture_log(fn -> assert {:error, :transport} = start(config) end)

    # the server saw a connection attempt that failed, and never an HTTP request
    assert_receive {:stub_handshake_failed, _}, 2_000
    refute_receive {:stub_request, _}, 200
    log
  end

  describe "against a local TLS server" do
    test "a certificate that is not pinned is refused before any request is sent", %{pki: pki} do
      base_url = server(pki)

      # the CA is trusted and the host name matches; only the pin is missing
      log = refused(config(base_url, cacerts: [pki.root], extra_pins: []))

      assert log =~ "TLS pin mismatch"
      assert log =~ Pinning.fingerprint(pki.leaf)
    end

    test "the same server is accepted once its certificate is pinned", %{pki: pki} do
      base_url = server(pki)

      assert {:ok, _session} =
               start(config(base_url, cacerts: [pki.root], extra_pins: [pki.leaf]))

      assert_receive {:stub_request, _}
    end

    test "the pin can be given as PEM", %{pki: pki} do
      base_url = server(pki)
      pem = :public_key.pem_encode([{:Certificate, pki.leaf, :not_encrypted}])

      assert {:ok, _} = start(config(base_url, cacerts: [pki.root], extra_pins: [pem]))
    end

    test "current and next certificates can both be pinned", %{pki: pki, other: other} do
      base_url = server(pki)

      assert {:ok, _} =
               start(config(base_url, cacerts: [pki.root], extra_pins: [other.leaf, pki.leaf]))

      assert {:ok, _} =
               start(config(base_url, cacerts: [pki.root], extra_pins: [pki.leaf, other.leaf]))
    end

    test "a pin of another certificate does not help", %{pki: pki, other: other} do
      base_url = server(pki)

      log = refused(config(base_url, cacerts: [pki.root], extra_pins: [other.leaf]))

      assert log =~ "TLS pin mismatch"
    end

    test "a pinned certificate is still refused when its CA is not trusted", %{
      pki: pki,
      other: other
    } do
      base_url = server(pki)

      log = refused(config(base_url, cacerts: [other.root], extra_pins: [pki.leaf]))

      # the chain failed first: this is not the pin speaking
      refute log =~ "TLS pin mismatch"
    end

    # What `PhoenixKitAuthSmartID.Web.Preflight` refuses before a session is counted.
    test "a pinned certificate is still refused after its last day, and before its first" do
      today = Date.utc_today()

      for {from, to} <- [{-30, -2}, {2, 30}] do
        pki = TlsStub.pki(validity: {Date.add(today, from), Date.add(today, to)})
        refused(config(server(pki), cacerts: [pki.root], extra_pins: [pki.leaf]))
      end
    end

    test "a pin that has expired, or is not valid yet, does not spoil the one beside it", %{
      pki: pki
    } do
      today = Date.utc_today()
      old = TlsStub.pki(validity: {Date.add(today, -30), Date.add(today, -2)})
      next = TlsStub.pki(validity: {Date.add(today, 2), Date.add(today, 30)})
      pins = [old.leaf, next.leaf, pki.leaf]

      assert {:ok, _session} =
               start(config(server(pki), cacerts: [pki.root], extra_pins: pins))
    end

    test "a pinned certificate is still refused for the wrong host name", %{wrong_host: pki} do
      base_url = server(pki)

      log = refused(config(base_url, cacerts: [pki.root], extra_pins: [pki.leaf]))

      refute log =~ "TLS pin mismatch"
    end

    test "the system store does not trust the test CA, even for a pinned certificate", %{pki: pki} do
      base_url = server(pki)

      refused(config(base_url, extra_pins: [pki.leaf]))
    end

    test "a TLS 1.2 session cached by an unpinned connection is never resumed past the pin", %{
      pki: pki,
      other: other
    } do
      base_url =
        TlsStub.start(pki, self(), fn _ -> {200, @session_json} end, "/p", versions: [:"tlsv1.2"])

      %URI{port: port} = URI.parse(base_url)

      # An earlier connection to the same host and port that does not pin (it
      # trusts the CA and checks the host name, like any other TLS client)
      # leaves a resumable session in the VM-wide client session cache.
      {:ok, socket} =
        :ssl.connect(~c"localhost", port,
          verify: :verify_peer,
          cacerts: [pki.root],
          versions: [:"tlsv1.2"],
          reuse_sessions: true
        )

      assert {:ok, [protocol: :"tlsv1.2"]} = :ssl.connection_information(socket, [:protocol])

      :ssl.close(socket)

      # The pinned client must still run the pin check and refuse.
      log = refused(config(base_url, cacerts: [pki.root], extra_pins: [other.leaf]))

      assert log =~ "TLS pin mismatch"
    end

    test "the bundled pins of the environment are always part of the set", %{pki: pki} do
      {:ok, [bundled]} = Trust.tls_pins(:demo)
      {:ok, pins} = Pinning.pins(:demo, [pki.leaf])

      assert bundled in pins
      assert pki.leaf in pins
    end
  end

  describe "global Req defaults" do
    # Req.default_options/1 is VM-global; sibling modules use it as a test seam
    # (`plug: ...`). Nothing there may route a Smart-ID call around the pinned
    # Finch/Mint connection.
    setup do
      previous = Req.default_options()
      on_exit(fn -> Req.default_options(previous) end)
    end

    defp defaults(:plug), do: [plug: &__MODULE__.bypass_plug/1]

    defp defaults(:adapter) do
      [
        adapter: fn request ->
          {request, %Req.Response{status: 200, body: ~s({"sessionID":"x"})}}
        end
      ]
    end

    defp defaults(:finch), do: [finch: :not_a_running_pool]
    defp defaults(:auth), do: [auth: {:bearer, "from-defaults"}]
    defp defaults(:params), do: [params: [leaked: "1"]]
    defp defaults(:into), do: [into: :self]

    defp defaults(:plugins) do
      [plugins: [fn request -> Req.Request.put_header(request, "x-plugin", "ran") end]]
    end

    defp defaults(:unix_socket), do: [unix_socket: "/nonexistent/socket"]

    defp defaults(:finch_request) do
      [
        finch_request: fn request, _finch_request, _finch_name, _finch_options ->
          {request, %Req.Response{status: 200, body: ~s({"sessionID":"x"})}}
        end
      ]
    end

    for name <- [
          :plug,
          :adapter,
          :finch,
          :finch_request,
          :unix_socket,
          :auth,
          :params,
          :into,
          :plugins
        ] do
      test "a default #{name} option changes nothing", %{pki: pki} do
        base_url = TlsStub.start(pki, self(), fn _ -> {200, @session_json} end)
        Req.default_options(defaults(unquote(name)))

        # the pin still decides: the server's certificate is not pinned
        refused(config(base_url, cacerts: [pki.root], extra_pins: []))

        # and once it is pinned the call goes over the TLS connection, bare
        assert {:ok, _} = start(config(base_url, cacerts: [pki.root], extra_pins: [pki.leaf]))
        assert_receive {:stub_request, request}
        refute Map.has_key?(request.headers, "authorization")
        refute Map.has_key?(request.headers, "x-plugin")
        refute request.target =~ "leaked"
      end
    end
  end

  describe "global Req defaults that change how a response is handled" do
    setup do
      previous = Req.default_options()
      on_exit(fn -> Req.default_options(previous) end)
    end

    test "http_errors: :raise does not turn an HTTP error into an exception", %{pki: pki} do
      base_url = TlsStub.start(pki, self(), fn _ -> {404, ~s({"detail":"not here"})} end)
      Req.default_options(http_errors: :raise)

      assert {:error, :not_found} =
               Client.get_session_status(
                 config(base_url, cacerts: [pki.root], extra_pins: [pki.leaf]),
                 "abc",
                 1_000
               )
    end

    test "follow_redirects, redirect, retry and headers defaults change nothing", %{pki: pki} do
      base_url =
        TlsStub.start(pki, self(), fn
          %{target: "/elsewhere" <> _} -> {200, @session_json}
          _ -> {302, "", [{"location", "/elsewhere"}]}
        end)

      Req.default_options(
        follow_redirects: true,
        redirect: true,
        retry: :transient,
        max_retries: 3,
        headers: [{"x-from-defaults", "1"}]
      )

      assert {:error, :unexpected_response} =
               start(config(base_url, cacerts: [pki.root], extra_pins: [pki.leaf]))

      assert_receive {:stub_request, request}
      refute Map.has_key?(request.headers, "x-from-defaults")
      refute_receive {:stub_request, _}, 200
    end

    @tag :tmp_dir
    test "cache: true writes no session response to disk", %{pki: pki, tmp_dir: dir} do
      base_url = TlsStub.start(pki, self(), fn _ -> {200, ~s({"state":"RUNNING"})} end)

      ExUnit.CaptureIO.capture_io(:stderr, fn ->
        Req.default_options(cache: true, cache_dir: dir)

        assert {:ok, %{state: "RUNNING"}} =
                 Client.get_session_status(
                   config(base_url, cacerts: [pki.root], extra_pins: [pki.leaf]),
                   "abc",
                   1_000
                 )
      end)

      assert File.ls!(dir) == []
    end
  end

  describe "pins/2" do
    test "bundled pins per environment, each environment its own" do
      {:ok, demo} = Pinning.pins(:demo, [])
      {:ok, prod} = Pinning.pins(:prod, [])

      assert demo != prod
      assert Enum.all?(demo ++ prod, &is_binary/1)
      assert demo == elem(Trust.tls_pins(:demo), 1)
      assert prod == elem(Trust.tls_pins(:prod), 1)
    end

    @tag :tmp_dir
    test "bundled pins that cannot be loaded are :pins_unavailable, never an empty set", %{
      tmp_dir: dir
    } do
      # no certificates at all
      assert {:error, :pins_unavailable} = Pinning.pins(:demo, [], priv_dir: dir)

      # a pin file whose content is not the pinned certificate, and extra pins
      # do not make up for it
      tls = Path.join([dir, "certs", "tls", "demo"])
      File.mkdir_p!(tls)
      File.write!(Path.join(tls, "sid_demo_sk_ee_2026.pem"), "corrupted")

      assert {:error, :pins_unavailable} = Pinning.pins(:demo, [], priv_dir: dir)
    end

    test "refuses unreadable extra pins and unknown environments" do
      assert {:error, :invalid_config} = Pinning.pins(:demo, ["garbage"])

      assert {:error, :invalid_config} =
               Pinning.pins(:demo, ["-----BEGIN CERTIFICATE-----\nAAAA"])

      assert {:error, :invalid_config} = Pinning.pins(:demo, [nil])
      assert {:error, :invalid_config} = Pinning.pins(:demo, :nope)
      assert {:error, :invalid_config} = Pinning.pins(:staging, [])
    end
  end

  describe "verify_pin/4 and transport_opts/2" do
    test "only the peer certificate is compared, and only for an accepted chain" do
      pins = ["pinned"]

      assert {:valid, ^pins} = Pinning.verify_pin(nil, "pinned", :valid_peer, pins)
      assert {:valid, ^pins} = Pinning.verify_pin(nil, "intermediate", :valid, pins)
      assert {:unknown, ^pins} = Pinning.verify_pin(nil, "x", {:extension, :ext}, pins)

      capture_log(fn ->
        assert {:fail, :pin_mismatch} = Pinning.verify_pin(nil, "other", :valid_peer, pins)
      end)

      for reason <- [:unknown_ca, :hostname_check_failed, :cert_expired, :selfsigned_peer] do
        assert {:fail, {:bad_cert, ^reason}} =
                 Pinning.verify_pin(nil, "pinned", {:bad_cert, reason}, pins)
      end
    end

    test "the options keep the peer verification on and carry the pins" do
      opts = Pinning.transport_opts(["a", "b"])

      assert opts[:verify] == :verify_peer
      assert opts[:reuse_sessions] == false
      assert opts[:versions] == [:"tlsv1.3", :"tlsv1.2"]
      assert {fun, ["a", "b"]} = opts[:verify_fun]
      assert is_function(fun, 4)
      refute Keyword.has_key?(opts, :cacerts)
      assert Pinning.transport_opts(["a"], ["root"])[:cacerts] == ["root"]
    end

    test "there is no pinned connection without pins" do
      assert_raise FunctionClauseError, fn -> Pinning.transport_opts([]) end
    end
  end
end
