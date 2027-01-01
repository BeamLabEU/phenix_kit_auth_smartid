defmodule PhoenixKitAuthSmartID.RevocationTest do
  use ExUnit.Case, async: true

  import ExUnit.CaptureLog

  alias PhoenixKitAuthSmartID.Revocation
  alias PhoenixKitAuthSmartID.Test.OcspResponder
  alias PhoenixKitAuthSmartID.TestPki

  @now ~U[2001-06-01 12:00:00Z]
  @demo_url "http://aia.demo.sk.ee/eidq2024e"
  @prod_url "http://aia.sk.ee/eidq2024e"

  setup_all do
    keys = TestPki.keys()
    %{keys: keys, responder_key: :public_key.generate_key({:rsa, 2048, 65_537})}
  end

  defp certificate(keys, extra) do
    TestPki.chain(keys, leaf_extensions: TestPki.leaf_extensions(extra: extra))
  end

  defp demo_chain(keys), do: certificate(keys, [OcspResponder.aia_extension(@demo_url)])
  defp prod_chain(keys), do: certificate(keys, [OcspResponder.aia_extension(@prod_url)])
  defp bare_chain(keys), do: certificate(keys, [])

  # the answer of a responder that is the issuing CA, with what a test changes
  defp responder(keys, chain, overrides \\ []) do
    OcspResponder.fetcher(
      Keyword.merge(
        [issuer: chain.intermediate, this_update: @now, signer: {keys.intermediate, nil}],
        overrides
      )
    )
  end

  # the issuing CA is checked against the list of the root above it, served by a
  # stand-in for the HTTP call; each test has a memory of its own
  defp crl_options(chain),
    do: [
      anchors: [chain.root],
      crl_fetch: fn _url -> {:ok, chain.crl} end,
      crl_cache: make_ref()
    ]

  defp check(chain, environment, opts) do
    Revocation.check(
      chain.leaf,
      chain.intermediate,
      Keyword.merge([environment: environment, now: @now] ++ crl_options(chain), opts)
    )
  end

  describe "enforcing" do
    test "a good answer lets the certificate through, after one request to the AIA address", %{
      keys: keys
    } do
      chain = demo_chain(keys)
      assert :ok = check(chain, :demo, fetch: responder(keys, chain))
      assert_received {:ocsp_asked, @demo_url, 3}
      refute_received {:ocsp_asked, _, _}
    end

    test "revoked refuses", %{keys: keys} do
      chain = demo_chain(keys)

      assert {:error, :ocsp_revoked} =
               check(chain, :demo, fetch: responder(keys, chain, status: :revoked))

      assert {:error, :ocsp_not_issued} =
               check(chain, :demo, fetch: responder(keys, chain, status: :not_issued))
    end

    test "unknown refuses", %{keys: keys} do
      chain = demo_chain(keys)

      assert {:error, :ocsp_unknown} =
               check(chain, :demo, fetch: responder(keys, chain, status: :unknown))
    end

    test "an answer that fails a check refuses, whatever it says about the status", %{keys: keys} do
      chain = demo_chain(keys)

      for {overrides, error} <- [
            {[signer: {keys.root, nil}], :ocsp_bad_signature},
            {[this_update: DateTime.add(@now, -3_600)], :ocsp_stale},
            {[this_update: DateTime.add(@now, 3_600)], :ocsp_not_yet_valid},
            {[nonce: <<9::128>>], :ocsp_nonce_mismatch},
            {[certificate_serial: 4], :ocsp_cert_id_mismatch},
            {[single_extensions: [{{1, 3, 6, 1, 4, 1, 99_999, 1}, true}]],
             :ocsp_critical_extension}
          ] do
        fetch = fn url, request ->
          {serial, nonce} = OcspResponder.asked(request)

          fetcher =
            responder(keys, chain, Keyword.merge([serial: serial, nonce: nonce], overrides))

          fetcher.(url, request)
        end

        assert {:error, ^error} = check(chain, :demo, fetch: fetch)
      end
    end

    test "a responder that cannot be reached refuses (fail closed)", %{keys: keys} do
      chain = demo_chain(keys)

      assert {:error, :ocsp_unreachable} =
               check(chain, :demo, fetch: fn _, _ -> {:error, :ocsp_unreachable} end)

      assert {:error, :ocsp_unreachable} = check(chain, :demo, fetch: fn _, _ -> :nonsense end)
      assert {:error, :ocsp_unreachable} = check(chain, :demo, fetch: fn _, _ -> raise "boom" end)
      assert {:error, :ocsp_unreachable} = check(chain, :demo, fetch: fn _, _ -> exit(:down) end)
    end

    test "a responder that says it cannot answer refuses", %{keys: keys} do
      chain = demo_chain(keys)

      assert {:error, :ocsp_not_successful} =
               check(chain, :demo, fetch: responder(keys, chain, response_status: :tryLater))
    end

    test "a certificate with no responder address refuses, and nothing is asked", %{keys: keys} do
      chain = bare_chain(keys)
      assert {:error, :ocsp_no_responder} = check(chain, :demo, fetch: responder(keys, chain))
      refute_received {:ocsp_asked, _, _}
    end

    test "the mode is enforce unless said otherwise", %{keys: keys} do
      chain = demo_chain(keys)

      assert {:error, :ocsp_unreachable} =
               check(chain, :demo, fetch: fn _, _ -> {:error, :ocsp_unreachable} end)
    end
  end

  describe "where the request may go" do
    test "only to an SK OCSP host of the environment, on a plain address" do
      allowed = [
        {:demo, "http://aia.demo.sk.ee/eidq2024e"},
        {:demo, "http://demo.sk.ee/ocsp"},
        {:demo, "https://aia.demo.sk.ee/eidq2024e"},
        {:prod, "http://aia.sk.ee/eidq2024e"},
        {:prod, "http://ocsp.sk.ee/"}
      ]

      refused = [
        {:prod, "http://aia.demo.sk.ee/eidq2024e"},
        {:demo, "http://aia.sk.ee/eidq2024e"},
        {:demo, "http://evil.example/ocsp"},
        {:demo, "http://aia.demo.sk.ee.evil.example/ocsp"},
        {:demo, "http://evil.example/aia.demo.sk.ee"},
        {:demo, "http://user:pass@aia.demo.sk.ee/x"},
        {:demo, "http://aia.demo.sk.ee:8080/x"},
        {:demo, "http://aia.demo.sk.ee:443/x"},
        {:demo, "https://aia.demo.sk.ee:80/x"},
        {:prod, "http://aia.sk.ee:443/x"},
        {:prod, "https://aia.sk.ee:80/x"},
        {:demo, "http://127.0.0.1/x"},
        {:demo, "ftp://aia.demo.sk.ee/x"},
        {:demo, "file:///etc/passwd"},
        {:demo, "//aia.demo.sk.ee/x"},
        {:demo, "aia.demo.sk.ee/x"},
        {:demo, "http://aia.demo.sk.ee/x#fragment"},
        {:unknown, "http://aia.demo.sk.ee/x"}
      ]

      for {environment, url} <- allowed,
          do: assert(Revocation.allowed_url?(environment, url), url)

      for {environment, url} <- refused,
          do: refute(Revocation.allowed_url?(environment, url), url)
    end

    test "an address of another environment or host in the certificate is not asked", %{
      keys: keys
    } do
      elsewhere = certificate(keys, [OcspResponder.aia_extension("http://evil.example/ocsp")])

      assert {:error, :ocsp_no_responder} =
               check(elsewhere, :demo, fetch: responder(keys, elsewhere))

      demo = demo_chain(keys)
      assert {:error, :ocsp_no_responder} = check(demo, :prod, fetch: responder(keys, demo))
      refute_received {:ocsp_asked, _, _}
    end

    test "the first allowed address is the one that is used", %{keys: keys} do
      chain =
        certificate(keys, [
          TestPki.extension(
            {1, 3, 6, 1, 5, 5, 7, 1, 1},
            false,
            [
              {:AccessDescription, {1, 3, 6, 1, 5, 5, 7, 48, 1},
               {:uniformResourceIdentifier, ~c"http://evil.example/x"}},
              {:AccessDescription, {1, 3, 6, 1, 5, 5, 7, 48, 2},
               {:uniformResourceIdentifier, ~c"http://aia.demo.sk.ee/issuer"}},
              {:AccessDescription, {1, 3, 6, 1, 5, 5, 7, 48, 1},
               {:uniformResourceIdentifier, ~c"http://aia.demo.sk.ee/second"}}
            ]
          )
        ])

      assert :ok = check(chain, :demo, fetch: responder(keys, chain))
      assert_received {:ocsp_asked, "http://aia.demo.sk.ee/second", _}
    end
  end

  describe "production" do
    test "enforces, whatever mode is asked for", %{keys: keys} do
      chain = prod_chain(keys)
      down = fn _, _ -> {:error, :ocsp_unreachable} end

      for mode <- [:enforce, :best_effort, :off] do
        assert {:error, :ocsp_unreachable} = check(chain, :prod, mode: mode, fetch: down)

        assert {:error, :ocsp_revoked} =
                 check(chain, :prod, mode: mode, fetch: responder(keys, chain, status: :revoked))

        assert {:error, :ocsp_not_issued} =
                 check(chain, :prod,
                   mode: mode,
                   fetch: responder(keys, chain, status: :not_issued)
                 )

        assert {:error, :ocsp_unknown} =
                 check(chain, :prod, mode: mode, fetch: responder(keys, chain, status: :unknown))
      end

      assert :ok = check(chain, :prod, mode: :off, fetch: responder(keys, chain))
      assert_received {:ocsp_asked, @prod_url, _}
    end
  end

  describe "demo, best effort" do
    test "lets through what the responder could not say", %{keys: keys} do
      chain = demo_chain(keys)

      capture_log(fn ->
        assert :ok =
                 check(chain, :demo,
                   mode: :best_effort,
                   fetch: fn _, _ -> {:error, :ocsp_unreachable} end
                 )

        assert :ok =
                 check(chain, :demo,
                   mode: :best_effort,
                   fetch: responder(keys, chain, status: :unknown)
                 )

        assert :ok =
                 check(chain, :demo,
                   mode: :best_effort,
                   fetch: responder(keys, chain, response_status: :tryLater)
                 )

        assert :ok =
                 check(chain, :demo, mode: :best_effort, fetch: responder(keys, bare_chain(keys)))
      end)
    end

    test "still refuses a revoked certificate and an answer that fails a check", %{keys: keys} do
      chain = demo_chain(keys)

      assert {:error, :ocsp_revoked} =
               check(chain, :demo,
                 mode: :best_effort,
                 fetch: responder(keys, chain, status: :revoked)
               )

      assert {:error, :ocsp_not_issued} =
               check(chain, :demo,
                 mode: :best_effort,
                 fetch: responder(keys, chain, status: :not_issued)
               )

      for overrides <- [
            [signer: {keys.root, nil}],
            [this_update: DateTime.add(@now, -3_600)],
            [nonce: <<9::128>>],
            [single_extensions: [{{1, 3, 6, 1, 4, 1, 99_999, 1}, true}]],
            [certificate_serial: 4]
          ] do
        fetch = fn url, request ->
          {serial, nonce} = OcspResponder.asked(request)

          fetcher =
            responder(keys, chain, Keyword.merge([serial: serial, nonce: nonce], overrides))

          fetcher.(url, request)
        end

        assert {:error, _} = check(chain, :demo, mode: :best_effort, fetch: fetch)
      end
    end

    test "says only the category in the log", %{keys: keys} do
      chain = demo_chain(keys)

      log =
        capture_log([level: :warning], fn ->
          assert :ok =
                   check(chain, :demo,
                     mode: :best_effort,
                     fetch: fn _, _ -> {:error, :ocsp_unreachable} end
                   )
        end)

      assert log =~ "revocation not checked (ocsp_unreachable)"
      refute log =~ "aia.demo.sk.ee"
      refute log =~ "eidq2024e"
    end
  end

  describe "the issuing CA" do
    # a list of the root with whatever a test changes, behind the seam, telling the test
    defp listing(keys, chain, overrides) do
      test = self()
      body = TestPki.crl(keys, Keyword.merge([revoked: []], overrides))

      fn url ->
        send(test, {:crl_asked, url})
        {:ok, body || chain.crl}
      end
    end

    test "is checked against the list of its root before the certificate is asked about",
         %{keys: keys} do
      chain = demo_chain(keys)

      assert :ok =
               check(chain, :demo,
                 fetch: responder(keys, chain),
                 crl_fetch: listing(keys, chain, this_update: ~U[2001-05-01 00:00:00Z])
               )

      assert_received {:crl_asked, "http://c.sk.ee/test_root.crl"}
      assert_received {:ocsp_asked, @demo_url, 3}
    end

    test "a revoked issuing CA refuses, and the responder is not asked about the certificate",
         %{keys: keys} do
      chain = demo_chain(keys)

      for mode <- [:enforce, :best_effort] do
        assert {:error, :crl_revoked} =
                 check(chain, :demo,
                   mode: mode,
                   fetch: responder(keys, chain),
                   crl_fetch: listing(keys, chain, revoked: [2])
                 )
      end

      assert {:error, :crl_revoked} =
               check(prod_chain(keys), :prod,
                 fetch: responder(keys, prod_chain(keys)),
                 crl_fetch: listing(keys, chain, revoked: [2])
               )

      refute_received {:ocsp_asked, _, _}
    end

    test "a list that fails a check refuses, in every mode", %{keys: keys} do
      chain = demo_chain(keys)

      for {overrides, error} <- [
            {[signer: keys.intermediate], :crl_bad_signature},
            {[next_update: ~U[2001-05-31 00:00:00Z]], :crl_stale},
            {[next_update: nil], :crl_malformed},
            {[extensions: [{{1, 2, 3, 4}, true, <<5, 0>>}]], :crl_unsupported}
          ],
          mode <- [:enforce, :best_effort] do
        assert {:error, ^error} =
                 check(chain, :demo,
                   mode: mode,
                   fetch: responder(keys, chain),
                   crl_fetch: listing(keys, chain, overrides)
                 )
      end

      refute_received {:ocsp_asked, _, _}
    end

    test "an unreachable list refuses, in production whatever the mode, and in the demo unless best effort",
         %{keys: keys} do
      down = fn _url -> {:error, :crl_unreachable} end
      demo = demo_chain(keys)
      prod = prod_chain(keys)

      assert {:error, :crl_unreachable} =
               check(demo, :demo, fetch: responder(keys, demo), crl_fetch: down)

      assert {:error, :crl_unreachable} =
               check(prod, :prod,
                 mode: :best_effort,
                 fetch: responder(keys, prod),
                 crl_fetch: down
               )

      log =
        capture_log(fn ->
          assert :ok =
                   check(demo, :demo,
                     mode: :best_effort,
                     fetch: responder(keys, demo),
                     crl_fetch: down
                   )
        end)

      assert log =~ "revocation not checked (crl_unreachable)"
      refute log =~ "c.sk.ee"
    end

    test "with the check off nobody is asked, the list included", %{keys: keys} do
      chain = demo_chain(keys)

      assert :ok =
               check(chain, :demo,
                 mode: :off,
                 fetch: responder(keys, chain, status: :revoked),
                 crl_fetch: listing(keys, chain, revoked: [2])
               )

      refute_received {:crl_asked, _}
      refute_received {:ocsp_asked, _, _}
    end

    test "without anchors there is nothing to judge a list by, and that refuses", %{keys: keys} do
      chain = demo_chain(keys)

      assert {:error, :crl_no_anchor} =
               check(chain, :demo, anchors: [], fetch: responder(keys, chain))

      refute_received {:ocsp_asked, _, _}
    end

    test "a CA that names no list refuses", %{keys: keys} do
      extensions = TestPki.ca_extensions(0)

      chain =
        TestPki.chain(keys,
          intermediate_extensions: extensions,
          leaf_extensions:
            TestPki.leaf_extensions(extra: [OcspResponder.aia_extension(@demo_url)])
        )

      assert {:error, :crl_no_distribution_point} =
               check(chain, :demo, fetch: responder(keys, chain))
    end

    test "the list's fetch is a test seam like the responder's", %{keys: keys} do
      chain = demo_chain(keys)

      assert {:error, :bad_revocation} =
               check(chain, :demo, fetch: responder(keys, chain), crl_fetch: :not_a_function)
    end
  end

  describe "demo, off" do
    test "asks nobody", %{keys: keys} do
      chain = demo_chain(keys)

      assert :ok =
               check(chain, :demo, mode: :off, fetch: responder(keys, chain, status: :revoked))

      refute_received {:ocsp_asked, _, _}
    end
  end

  describe "what is not accepted as configuration" do
    test "an unknown mode, or a fetch that is not a function", %{keys: keys} do
      chain = demo_chain(keys)

      assert {:error, :bad_revocation} =
               check(chain, :demo, mode: :sometimes, fetch: responder(keys, chain))

      assert {:error, :bad_revocation} = check(chain, :demo, fetch: :not_a_function)
    end
  end

  describe "the readiness probe" do
    test "asks the AIA address of the bundled issuing CA for a serial that SK never issued" do
      test = self()

      fetch = fn url, request ->
        {serial, _nonce} = OcspResponder.asked(request)
        send(test, {:probed, url, serial})
        {:error, :ocsp_unreachable}
      end

      for {environment, method, url} <- [
            {:demo, :smart_id, "http://aia.demo.sk.ee/eidq2024e"},
            {:demo, :mobile_id, "http://aia.demo.sk.ee/eidq2021e"},
            {:prod, :smart_id, "http://aia.sk.ee/eidq2024e"},
            {:prod, :mobile_id, "http://aia.sk.ee/eidq2021e"}
          ] do
        assert {:error, :ocsp_unreachable} =
                 Revocation.probe(environment, method: method, fetch: fetch)

        assert_received {:probed, ^url, serial}
        assert serial > Bitwise.bsl(1, 100)
      end
    end

    test "an answer that is not valid is not a pass", %{keys: keys} do
      chain = demo_chain(keys)
      # the test responder is not the bundled CA: the signer is not authorized
      assert {:error, :ocsp_bad_responder} =
               Revocation.probe(:demo, fetch: responder(keys, chain))

      assert {:error, :ocsp_malformed} =
               Revocation.probe(:demo, fetch: fn _, _ -> {:ok, "garbage"} end)
    end

    test "an unknown environment or method has no probe" do
      assert {:error, _} = Revocation.probe(:moon)
      assert {:error, _} = Revocation.probe(:demo, method: :carrier_pigeon)
    end
  end
end
