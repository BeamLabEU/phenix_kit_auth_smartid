defmodule PhoenixKitAuthSmartID.ExtraPinsTest do
  # The pins of the site's own configuration: which are accepted, what a mistake
  # does, and that they reach the connection and the expiry list.
  use PhoenixKitAuthSmartID.DataCase

  alias PhoenixKitAuthSmartID.Client.Pinning
  alias PhoenixKitAuthSmartID.Client.Transport
  alias PhoenixKitAuthSmartID.Expiry
  alias PhoenixKitAuthSmartID.ExtraPins
  alias PhoenixKitAuthSmartID.Readiness
  alias PhoenixKitAuthSmartID.Settings

  @demo_host ~c"sid.demo.sk.ee"

  setup do
    on_exit(fn -> Application.delete_env(:phoenix_kit_auth_smartid, :extra_tls_pins) end)
  end

  # A server certificate for `host`, as SK's next one would be.
  defp certificate(host, days \\ 365) do
    today = Date.utc_today()

    %{server_config: config} =
      :public_key.pkix_test_data(%{
        server_chain: %{
          root: [key: {:namedCurve, :secp256r1}],
          intermediates: [],
          peer: [
            key: {:namedCurve, :secp256r1},
            validity: {
              today |> Date.add(-1) |> Date.to_erl(),
              today |> Date.add(days) |> Date.to_erl()
            },
            extensions: [{:Extension, {2, 5, 29, 17}, false, [dNSName: host]}]
          ]
        },
        client_chain: %{root: [], intermediates: [], peer: []}
      })

    config[:cert]
  end

  defp pem(der), do: :public_key.pem_encode([{:Certificate, der, :not_encrypted}])

  defp configure(pins), do: Application.put_env(:phoenix_kit_auth_smartid, :extra_tls_pins, pins)

  test "none configured: none" do
    assert ExtraPins.get(:demo, :smart_id) == {:ok, []}
    assert ExtraPins.get(:prod, :mobile_id) == {:ok, []}
  end

  test "a certificate for every host of a domain is good for SK's host in it, as TLS takes it" do
    wildcard = certificate(~c"*.demo.sk.ee")
    configure(smart_id: [demo: [wildcard]])
    assert ExtraPins.get(:demo, :smart_id) == {:ok, [wildcard]}

    configure(smart_id: [demo: [certificate(~c"*.sk.ee")]])
    assert ExtraPins.get(:demo, :smart_id) == {:error, :invalid_extra_pins}
  end

  test "a PEM text and a DER binary, for the method and environment they are given for only" do
    one = certificate(@demo_host)
    two = certificate(@demo_host)
    configure(smart_id: [demo: [pem(one), two]])

    assert ExtraPins.get(:demo, :smart_id) == {:ok, [one, two]}
    assert ExtraPins.get(:prod, :smart_id) == {:ok, []}
    assert ExtraPins.get(:demo, :mobile_id) == {:ok, []}
  end

  test "they are accepted beside the bundled ones, and nothing else is" do
    next = certificate(@demo_host)
    {:ok, bundled} = Pinning.pins(:demo, [])
    configure(smart_id: [demo: [pem(next)]])

    {:ok, config} = Settings.client_config(:demo)
    {:ok, options} = Transport.transport_opts(config)
    {verify, pins} = options[:verify_fun]

    assert Enum.sort(pins) == Enum.sort([next | bundled])
    assert {:valid, _} = verify.(nil, next, :valid_peer, pins)
    assert {:valid, _} = verify.(nil, hd(bundled), :valid_peer, pins)

    ExUnit.CaptureLog.capture_log(fn ->
      assert {:fail, :pin_mismatch} =
               verify.(nil, certificate(@demo_host), :valid_peer, pins)
    end)

    # the chain and the host name still decide
    assert {:fail, _} = verify.(nil, next, {:bad_cert, :hostname_check_failed}, pins)
  end

  test "a mistake is refused at once: not a certificate, another host's, a malformed list" do
    for pins <- [
          [smart_id: [demo: ["not a certificate"]]],
          [smart_id: [demo: [pem(certificate(~c"mid.sk.ee"))]]],
          [smart_id: [demo: [pem(certificate(@demo_host)), "x"]]],
          [smart_id: [demo: "a string"]],
          [smart_id: ["a pem without an environment"]],
          %{smart_id: []}
        ] do
      configure(pins)
      assert ExtraPins.get(:demo, :smart_id) == {:error, :invalid_extra_pins}, inspect(pins)
      assert Settings.client_config(:demo) == {:error, :invalid_extra_pins}
    end
  end

  test "a CA certificate is not taken for a pin: its late date would hide the real one's" do
    {:ok, %{issuers: [ca | _]}} = PhoenixKitAuthSmartID.Trust.get(:prod)
    configure(smart_id: [prod: [ca]])
    assert ExtraPins.get(:prod, :smart_id) == {:error, :invalid_extra_pins}
  end

  test "the next certificate ends the warning about the bundled one" do
    {:ok, %{tls_pins: bundled}} = PhoenixKitAuthSmartID.Trust.certificate_status(:prod)
    last = bundled |> Enum.map(& &1.not_after) |> Enum.max(DateTime)
    week_before = DateTime.add(last, -7, :day)
    pins = fn {:ok, found} -> Enum.filter(found, &(&1.kind == :tls_pin)) end

    assert [_] = pins.(Expiry.findings(:prod, :smart_id, week_before, 30))

    days = Date.diff(DateTime.to_date(last), Date.utc_today()) + 180
    next = certificate(~c"rp-api.smart-id.com", days)
    configure(smart_id: [prod: [pem(next)]])
    assert [] = pins.(Expiry.findings(:prod, :smart_id, week_before, 30))

    # and is itself the one that is watched after that
    assert [%{file: "config:" <> start}] =
             pins.(Expiry.findings(:prod, :smart_id, DateTime.add(last, 170, :day), 30))

    assert String.starts_with?(Pinning.fingerprint(next), start)
  end

  test "an unusable list fails the production checklist" do
    while_the_pins_are_valid()
    :ok = Settings.set_method_enabled(:smart_id, true)
    certificates = fn -> Enum.find(Readiness.checks(), &(&1.item == :certificates)).status end

    assert certificates.() == :ok
    configure(smart_id: [prod: ["nonsense"]])
    assert certificates.() == :failed
  end
end
