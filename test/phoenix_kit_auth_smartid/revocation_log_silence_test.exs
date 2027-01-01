defmodule PhoenixKitAuthSmartID.RevocationLogSilenceTest do
  # What the log may hold of the revocation check, at the level a host may run its Logger
  # at: DEBUG. The check handles the serial number of a person's certificate (it
  # is the person's, for as long as the certificate lives), the address it is
  # asked at and a nonce. Whether the answer is good, revoked, wrong, or never
  # comes, none of them may be in any log line, in any spelling.
  use ExUnit.Case, async: false

  import PhoenixKitAuthSmartID.DebugLog

  alias PhoenixKitAuthSmartID.Crl.Transport, as: CrlTransport
  alias PhoenixKitAuthSmartID.Ocsp
  alias PhoenixKitAuthSmartID.Ocsp.Transport
  alias PhoenixKitAuthSmartID.Revocation
  alias PhoenixKitAuthSmartID.Test.OcspResponder

  @fixtures Path.expand("../fixtures/ocsp", __DIR__)

  defp recorded do
    name = "demo_smart_id_good"
    manifest = @fixtures |> Path.join("manifest.json") |> File.read!() |> JSON.decode!()
    entry = Enum.find(manifest["cases"], &(&1["name"] == name))
    {:ok, received_at, 0} = DateTime.from_iso8601(entry["received_at"])

    %{
      leaf: File.read!(Path.join(@fixtures, name <> ".leaf.der")),
      response: File.read!(Path.join(@fixtures, name <> ".response.der")),
      issuer: issuer(),
      now: DateTime.add(received_at, 1)
    }
  end

  defp issuer do
    [__DIR__, "../../priv/certs/demo/test_eid_q_2024e.pem"]
    |> Path.join()
    |> Path.expand()
    |> File.read!()
    |> :public_key.pem_decode()
    |> hd()
    |> elem(1)
  end

  # the real list of SK's demo root above the issuing CA, as recorded
  defp crl_options(extra \\ []) do
    root =
      [__DIR__, "../../priv/certs/demo/test_root_g1e.pem"]
      |> Path.join()
      |> Path.expand()
      |> File.read!()
      |> :public_key.pem_decode()
      |> hd()
      |> elem(1)

    list = File.read!(Path.join(@fixtures, "../crl/TEST_SK_ROOT_G1_2021E.crl"))

    Keyword.merge(
      [anchors: [root], crl_fetch: fn _url -> {:ok, list} end, crl_cache: make_ref()],
      extra
    )
  end

  # what must not be in a line: the serial in every spelling, the address, the nonce
  defp secrets(leaf, nonce) do
    {:ok, serial} = Ocsp.serial(leaf)

    [
      Integer.to_string(serial),
      Integer.to_string(serial, 16),
      nonce,
      "aia.demo.sk.ee",
      "eidq2024e",
      "c.sk.ee",
      "TEST_SK_ROOT_G1_2021E"
    ]
  end

  test "an answer that is refused, an unreachable responder and a refused connection log nothing of the exchange" do
    r = recorded()
    parent = self()

    # answers with the recorded response: its nonce is not ours, so the answer is refused
    replay = fn url, request ->
      {_serial, nonce} = OcspResponder.asked(request)
      send(parent, {:asked, url, nonce})
      {:ok, r.response}
    end

    {results, log} =
      capture(fn ->
        [
          Revocation.check(
            r.leaf,
            r.issuer,
            [environment: :demo, now: r.now, fetch: replay] ++ crl_options()
          ),
          Revocation.check(
            r.leaf,
            r.issuer,
            [environment: :demo, now: r.now, fetch: fn _, _ -> {:error, :ocsp_unreachable} end] ++
              crl_options()
          ),
          Revocation.check(
            r.leaf,
            r.issuer,
            [
              environment: :demo,
              now: r.now,
              mode: :best_effort,
              fetch: fn _, _ -> {:error, :ocsp_unreachable} end
            ] ++ crl_options()
          ),
          Transport.fetch("http://127.0.0.1:1/ocsp", "request"),
          # the list of the issuing CA: unreachable (enforced, then best effort) and
          # a list that is not one
          Revocation.check(
            r.leaf,
            r.issuer,
            [environment: :demo, now: r.now, fetch: replay] ++
              crl_options(crl_fetch: fn _ -> {:error, :crl_unreachable} end)
          ),
          Revocation.check(
            r.leaf,
            r.issuer,
            [environment: :demo, now: r.now, mode: :best_effort, fetch: replay] ++
              crl_options(crl_fetch: fn _ -> {:error, :crl_unreachable} end)
          ),
          Revocation.check(
            r.leaf,
            r.issuer,
            [environment: :demo, now: r.now, fetch: replay] ++
              crl_options(crl_fetch: fn _ -> {:ok, "garbage"} end)
          ),
          CrlTransport.fetch("http://127.0.0.1:1/root.crl")
        ]
      end)

    assert results == [
             {:error, :ocsp_nonce_mismatch},
             {:error, :ocsp_unreachable},
             :ok,
             {:error, :ocsp_unreachable},
             {:error, :crl_unreachable},
             {:error, :ocsp_nonce_mismatch},
             {:error, :crl_malformed},
             {:error, :crl_unreachable}
           ]

    assert_received {:asked, "http://aia.demo.sk.ee/eidq2024e", nonce}

    # something was logged at all (the best-effort warning), so silence is not an empty capture
    assert log =~ "revocation not checked (ocsp_unreachable)"
    assert log =~ "revocation not checked (crl_unreachable)"

    for value <- secrets(r.leaf, nonce) ++ ["127.0.0.1"] do
      for form <- forms(value) do
        refute String.downcase(log) =~ String.downcase(form), "#{inspect(form)} is in the log"
      end
    end
  end
end
