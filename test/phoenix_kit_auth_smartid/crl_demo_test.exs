defmodule PhoenixKitAuthSmartID.CrlDemoTest do
  # Talks to SK's public CRL host (c.sk.ee and www.sk.ee, free of charge) with the
  # real transport, for the DEMO issuing CAs that are bundled. The production lists
  # are covered by files recorded once (test/fixtures/crl): nothing here asks for
  # production. Excluded by default; run with `mix test --only demo`.
  use ExUnit.Case, async: false

  alias PhoenixKitAuthSmartID.Crl
  alias PhoenixKitAuthSmartID.Crl.Transport
  alias PhoenixKitAuthSmartID.Trust

  @moduletag :demo
  @moduletag timeout: 180_000

  for method <- [:smart_id, :mobile_id] do
    @method method

    test "#{method}: every bundled demo issuing CA is judged good by the list its own extension names" do
      assert {:ok, %{anchors: anchors, issuers: issuers}} = Trust.get(:demo, method: @method)
      cache = make_ref()

      for issuer <- issuers do
        assert [_ | _] = Crl.urls(:demo, issuer)

        assert :ok =
                 Crl.check_issuer(issuer, anchors,
                   environment: :demo,
                   now: DateTime.utc_now(),
                   cache: cache
                 )
      end
    end
  end

  test "a list that was fetched is kept: the second check asks nobody" do
    {:ok, %{anchors: anchors, issuers: [issuer | _]}} = Trust.get(:demo, method: :smart_id)
    test = self()
    cache = make_ref()

    fetch = fn url ->
      send(test, {:crl_asked, url})
      Transport.fetch(url)
    end

    opts = [environment: :demo, now: DateTime.utc_now(), cache: cache, fetch: fetch]
    assert :ok = Crl.check_issuer(issuer, anchors, opts)
    assert_received {:crl_asked, _}
    assert :ok = Crl.check_issuer(issuer, anchors, opts)
    refute_received {:crl_asked, _}
  end
end
