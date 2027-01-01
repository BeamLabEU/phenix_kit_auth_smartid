defmodule PhoenixKitAuthSmartID.CrlTest do
  # The revocation check of the ISSUING CA: the root's CRL, its signature, its
  # period, what it may say, the address it is fetched from and how long a
  # verified copy is kept. Synthetic lists (`TestPki.crl/2`) carry the variations;
  # SK's real lists, recorded in `test/fixtures/crl`, carry the proof that the
  # parser reads what SK publishes.
  use ExUnit.Case, async: true

  import ExUnit.CaptureLog

  alias PhoenixKitAuthSmartID.Crl
  alias PhoenixKitAuthSmartID.TestPki

  @now ~U[2001-06-01 12:00:00Z]
  @url "http://c.sk.ee/test_root.crl"
  @fixtures Path.expand("../fixtures/crl", __DIR__)
  @certs Path.expand("../../priv/certs", __DIR__)

  setup_all do
    %{keys: TestPki.keys()}
  end

  # a chain whose issuing CA names `url` as its CRL
  defp chain(keys, url \\ @url) do
    extensions =
      TestPki.ca_extensions(0) ++
        if(url, do: [TestPki.crl_distribution_point_extension(url)], else: [])

    TestPki.chain(keys, intermediate_extensions: extensions)
  end

  # the stand-in for the HTTP call: answers `body` (or the result of a function),
  # and tells the test what was asked
  defp serving(body) do
    test = self()

    fn url ->
      send(test, {:crl_asked, url})
      if is_function(body), do: body.(), else: {:ok, body}
    end
  end

  defp check(chain, opts) do
    Crl.check_issuer(
      chain.intermediate,
      Keyword.get(opts, :anchors, [chain.root]),
      Keyword.merge(
        [environment: :demo, now: @now, cache: make_ref()],
        Keyword.delete(opts, :anchors)
      )
    )
  end

  describe "an issuing CA that the list does not name" do
    test "is let through, after one request to the address in its own extension", %{keys: keys} do
      chain = chain(keys)
      assert :ok = check(chain, fetch: serving(TestPki.crl(keys, revoked: [999])))
      assert_received {:crl_asked, @url}
      refute_received {:crl_asked, _}
    end

    test "is refused when the list names its serial number", %{keys: keys} do
      chain = chain(keys)

      assert {:error, :crl_revoked} =
               check(chain, fetch: serving(TestPki.crl(keys, revoked: [999, 2])))
    end

    test "is not affected by the serial of another certificate (the end-entity one)", %{
      keys: keys
    } do
      chain = chain(keys)
      assert :ok = check(chain, fetch: serving(TestPki.crl(keys, revoked: [3])))
    end
  end

  describe "the list is judged before it is believed" do
    test "a list signed by another key is refused", %{keys: keys} do
      chain = chain(keys)
      forged = TestPki.crl(keys, signer: keys.intermediate)
      assert {:error, :crl_bad_signature} = check(chain, fetch: serving(forged))
    end

    test "a list that names another issuer is refused, even when it is signed by the root's key",
         %{keys: keys} do
      chain = chain(keys)
      other = TestPki.crl(keys, issuer: [{{2, 5, 4, 3}, "Another Root"}])
      assert {:error, :crl_bad_signature} = check(chain, fetch: serving(other))
    end

    test "a list that was altered after it was signed is refused", %{keys: keys} do
      chain = chain(keys)
      der = TestPki.crl(keys, revoked: [999])
      size = byte_size(der) - 40
      <<head::binary-size(size), byte, tail::binary>> = der
      altered = head <> <<Bitwise.bxor(byte, 1)>> <> tail
      assert {:error, reason} = check(chain, fetch: serving(altered))
      assert reason in [:crl_bad_signature, :crl_malformed]
    end

    test "an entry of an unknown shape makes the list unusable: a skipped one could be the CA" do
      entry = &{:TBSCertList_revokedCertificates_SEQOF, &1, {:utcTime, ~c"010101000000Z"}, []}

      assert Crl.serials(:asn1_NOVALUE) == {:ok, MapSet.new()}
      assert Crl.serials([entry.(2), entry.(3)]) == {:ok, MapSet.new([2, 3])}
      renamed = put_elem(entry.(2), 0, :TBSCertList_revokedCertificates)
      assert Crl.serials([entry.(3), renamed]) == {:error, :crl_malformed}
      assert Crl.serials([entry.("2")]) == {:error, :crl_malformed}
      assert Crl.serials(:something_else) == {:error, :crl_malformed}
    end

    test "bytes that are no list are refused", %{keys: keys} do
      chain = chain(keys)
      assert {:error, :crl_malformed} = check(chain, fetch: serving("not a crl"))
      assert {:error, :crl_malformed} = check(chain, fetch: serving(<<>> <> "0"))
    end

    test "a list after its nextUpdate is stale, not used", %{keys: keys} do
      chain = chain(keys)
      crl = TestPki.crl(keys, next_update: ~U[2001-05-31 00:00:00Z])
      assert {:error, :crl_stale} = check(chain, fetch: serving(crl))
    end

    test "a list from the future is refused, a few minutes of skew are allowed", %{keys: keys} do
      chain = chain(keys)

      assert {:error, :crl_not_yet_valid} =
               check(chain,
                 fetch: serving(TestPki.crl(keys, this_update: ~U[2001-06-01 13:00:00Z]))
               )

      assert :ok =
               check(chain,
                 fetch: serving(TestPki.crl(keys, this_update: ~U[2001-06-01 12:03:00Z]))
               )
    end

    test "a list with no nextUpdate has no end to its validity and is refused", %{keys: keys} do
      chain = chain(keys)

      assert {:error, :crl_malformed} =
               check(chain, fetch: serving(TestPki.crl(keys, next_update: nil)))
    end

    test "a critical extension that is not understood makes the list unusable", %{keys: keys} do
      chain = chain(keys)
      unknown = TestPki.crl(keys, extensions: [{{1, 2, 3, 4}, true, <<5, 0>>}])
      assert {:error, :crl_unsupported} = check(chain, fetch: serving(unknown))

      # the same extension, not critical, may be ignored
      ignorable = TestPki.crl(keys, extensions: [{{1, 2, 3, 4}, false, <<5, 0>>}])
      assert :ok = check(chain, fetch: serving(ignorable))
    end

    test "a delta CRL indicator is not a full list", %{keys: keys} do
      chain = chain(keys)
      delta = TestPki.crl(keys, extensions: [{{2, 5, 29, 27}, true, <<2, 1, 1>>}])
      assert {:error, :crl_unsupported} = check(chain, fetch: serving(delta))
    end

    test "an issuing distribution point that only covers part of the certificates is refused",
         %{keys: keys} do
      chain = chain(keys)

      for {user, ca, indirect} <- [{true, false, false}, {false, false, true}] do
        point =
          :public_key.der_encode(
            :IssuingDistributionPoint,
            {:IssuingDistributionPoint, :asn1_NOVALUE, user, ca, :asn1_NOVALUE, indirect, false}
          )

        crl = TestPki.crl(keys, extensions: [{{2, 5, 29, 28}, true, point}])

        assert {:error, :crl_unsupported} = check(chain, fetch: serving(crl)),
               inspect({user, indirect})
      end
    end

    test "an issuing distribution point that only names the list's own address is read",
         %{keys: keys} do
      chain = chain(keys)

      point =
        :public_key.der_encode(
          :IssuingDistributionPoint,
          {:IssuingDistributionPoint,
           {:fullName, [{:uniformResourceIdentifier, String.to_charlist(@url)}]}, false, false,
           :asn1_NOVALUE, false, false}
        )

      crl = TestPki.crl(keys, extensions: [{{2, 5, 29, 28}, true, point}], revoked: [999])
      assert :ok = check(chain, fetch: serving(crl))
    end

    test "no root among the anchors issued the CA: nothing to judge the list by", %{keys: keys} do
      chain = chain(keys)

      assert {:error, :crl_no_anchor} =
               check(chain, anchors: [], fetch: serving(TestPki.crl(keys)))

      refute_received {:crl_asked, _}
    end
  end

  describe "where the list is fetched from" do
    test "a CA with no CRL address cannot be checked", %{keys: keys} do
      chain = chain(keys, nil)

      assert {:error, :crl_no_distribution_point} =
               check(chain, fetch: serving(TestPki.crl(keys)))

      refute_received {:crl_asked, _}
    end

    test "only SK's hosts, on the default port of the scheme, are asked" do
      allowed = [
        "http://c.sk.ee/SK_ROOT_G1E.crl",
        "http://www.sk.ee/repository/crls/eeccrca.crl",
        "https://www.sk.ee/repository/crls/test_eeccrca.crl"
      ]

      refused = [
        "http://evil.example/x.crl",
        "http://c.sk.ee.evil.example/x.crl",
        "http://evil.example/c.sk.ee",
        "http://user:pass@c.sk.ee/x.crl",
        "http://c.sk.ee:8080/x.crl",
        "http://c.sk.ee:443/x.crl",
        "https://c.sk.ee:80/x.crl",
        "ftp://c.sk.ee/x.crl",
        "ldap://c.sk.ee/x",
        "file:///etc/passwd",
        "//c.sk.ee/x.crl",
        "c.sk.ee/x.crl",
        "http://c.sk.ee/x.crl#fragment",
        "http://aia.sk.ee/x.crl"
      ]

      for url <- allowed, do: assert(Crl.allowed_url?(url), url)
      for url <- refused, do: refute(Crl.allowed_url?(url), url)
    end

    test "an address of another host in the CA's extension is not asked", %{keys: keys} do
      chain = chain(keys, "http://evil.example/root.crl")

      assert {:error, :crl_no_distribution_point} =
               check(chain, fetch: serving(TestPki.crl(keys)))

      refute_received {:crl_asked, _}
    end

    test "an unreachable server, a failing function and a crash are all 'unreachable'", %{
      keys: keys
    } do
      chain = chain(keys)

      for body <- [
            fn -> {:error, :crl_unreachable} end,
            fn -> :nonsense end,
            fn -> raise "boom" end,
            fn -> exit(:down) end,
            fn -> throw(:up) end
          ] do
        assert {:error, :crl_unreachable} = check(chain, fetch: serving(body))
      end
    end
  end

  describe "a verified list is kept, not fetched for every sign-in" do
    test "a second check within a day makes no request", %{keys: keys} do
      chain = chain(keys)
      cache = make_ref()
      fetch = serving(TestPki.crl(keys))

      assert :ok = check(chain, fetch: fetch, cache: cache)
      assert_received {:crl_asked, @url}

      assert :ok = check(chain, fetch: fetch, cache: cache, now: DateTime.add(@now, 23 * 3600))
      refute_received {:crl_asked, _}

      assert :ok = check(chain, fetch: fetch, cache: cache, now: DateTime.add(@now, 25 * 3600))
      assert_received {:crl_asked, @url}
    end

    test "a copy that is held is judged again by the clock: after its nextUpdate it is not used",
         %{keys: keys} do
      chain = chain(keys)
      cache = make_ref()
      crl = TestPki.crl(keys, next_update: ~U[2001-06-01 18:00:00Z])

      assert :ok = check(chain, fetch: serving(crl), cache: cache)

      later = ~U[2001-06-01 19:00:00Z]

      assert {:error, :crl_stale} =
               check(chain,
                 fetch: serving(fn -> {:error, :crl_unreachable} end),
                 cache: cache,
                 now: later
               )
    end

    test "when the refresh fails, the copy that is still valid stands in, and nobody is asked again for ten minutes",
         %{keys: keys} do
      chain = chain(keys)
      cache = make_ref()

      assert :ok = check(chain, fetch: serving(TestPki.crl(keys)), cache: cache)
      assert_received {:crl_asked, @url}

      down = serving(fn -> {:error, :crl_unreachable} end)
      day_later = DateTime.add(@now, 25 * 3600)

      assert :ok = check(chain, fetch: down, cache: cache, now: day_later)
      assert_received {:crl_asked, @url}

      assert :ok = check(chain, fetch: down, cache: cache, now: DateTime.add(day_later, 300))
      refute_received {:crl_asked, _}

      assert :ok = check(chain, fetch: down, cache: cache, now: DateTime.add(day_later, 601))
      assert_received {:crl_asked, @url}
    end

    test "a list made before the one that is held does not replace it", %{keys: keys} do
      chain = chain(keys)
      cache = make_ref()
      day_later = DateTime.add(@now, 25 * 3600)

      newer = TestPki.crl(keys, this_update: DateTime.add(@now, -3600), revoked: [2])
      older = TestPki.crl(keys, this_update: DateTime.add(@now, -7200))

      assert {:error, :crl_revoked} = check(chain, fetch: serving(newer), cache: cache)

      log =
        capture_log(fn ->
          assert {:error, :crl_revoked} =
                   check(chain, fetch: serving(older), cache: cache, now: day_later)
        end)

      assert log =~ "crl_older"
      assert_received {:crl_asked, @url}
      assert_received {:crl_asked, @url}

      # the same list again is no step back
      assert {:error, :crl_revoked} =
               check(chain,
                 fetch: serving(newer),
                 cache: cache,
                 now: DateTime.add(day_later, 601)
               )
    end

    test "with no list to fall back on, a server that is down is asked once a minute", %{
      keys: keys
    } do
      chain = chain(keys)
      cache = make_ref()
      down = serving(fn -> {:error, :crl_unreachable} end)

      assert {:error, :crl_unreachable} = check(chain, fetch: down, cache: cache)
      assert_received {:crl_asked, @url}

      # the next sign-ins of that minute do not wait for the server again
      at = &DateTime.add(@now, &1)
      assert {:error, :crl_unreachable} = check(chain, fetch: down, cache: cache, now: at.(59))
      refute_received {:crl_asked, _}

      up = serving(TestPki.crl(keys))
      assert :ok = check(chain, fetch: up, cache: cache, now: at.(60))
      assert_received {:crl_asked, @url}
    end

    test "a refresh that brings a list naming the CA refuses it at once", %{keys: keys} do
      chain = chain(keys)
      cache = make_ref()

      assert :ok = check(chain, fetch: serving(TestPki.crl(keys)), cache: cache)

      assert {:error, :crl_revoked} =
               check(chain,
                 fetch:
                   serving(TestPki.crl(keys, revoked: [2], this_update: ~U[2001-06-02 11:00:00Z])),
                 cache: cache,
                 now: ~U[2001-06-02 12:00:00Z]
               )
    end

    test "a refresh that brings garbage keeps the old copy, which is not replaced", %{keys: keys} do
      chain = chain(keys)
      cache = make_ref()

      assert :ok = check(chain, fetch: serving(TestPki.crl(keys, revoked: [999])), cache: cache)

      assert :ok =
               check(chain,
                 fetch: serving("garbage"),
                 cache: cache,
                 now: DateTime.add(@now, 25 * 3600)
               )
    end

    test "the memory is per issuing CA certificate, not per address", %{keys: keys} do
      cache = make_ref()
      assert :ok = check(chain(keys), fetch: serving(TestPki.crl(keys)), cache: cache)
      assert_received {:crl_asked, @url}

      # the same address and name, another certificate of the CA: its own fetch
      extensions = TestPki.ca_extensions(0) ++ [TestPki.crl_distribution_point_extension(@url)]

      renewed =
        TestPki.chain(keys,
          intermediate_extensions: extensions,
          intermediate_validity: {~U[2001-01-01 00:00:01Z], ~U[2002-01-01 00:00:00Z]}
        )

      assert :ok = check(renewed, fetch: serving(TestPki.crl(keys)), cache: cache)
      assert_received {:crl_asked, @url}
    end
  end

  describe "the test seam is not a way round the real check" do
    test "a fetch that is not a function of one argument is refused", %{keys: keys} do
      chain = chain(keys)
      assert {:error, :bad_revocation} = check(chain, fetch: :nothing)
      assert {:error, :bad_revocation} = check(chain, fetch: fn _url, _more -> {:ok, ""} end)
    end
  end

  describe "SK's own lists (recorded 2026-12-20)" do
    @manifest @fixtures |> Path.join("manifest.json") |> File.read!() |> JSON.decode!()
    @received ~U[2026-12-20 15:26:00Z]

    defp pem(path) do
      [{:Certificate, der, _}] =
        [@certs, path] |> Path.join() |> File.read!() |> :public_key.pem_decode()

      der
    end

    defp recorded(file), do: @fixtures |> Path.join(file) |> File.read!()

    for entry <- @manifest["cases"] do
      @entry entry

      test "#{entry["file"]}: the list verifies against the bundled root and names none of the bundled issuing CAs" do
        entry = @entry

        assert :crypto.hash(:sha256, recorded(entry["file"])) |> Base.encode16(case: :lower) ==
                 entry["sha256"]

        assert {:ok, %{revoked: revoked, next_update: next_update}} =
                 Crl.verify(recorded(entry["file"]), pem(entry["root"]), @received)

        assert DateTime.compare(next_update, @received) == :gt

        for issuer <- entry["issuers"] do
          der = pem(issuer)
          {:ok, serial} = PhoenixKitAuthSmartID.Ocsp.serial(der)
          refute MapSet.member?(revoked, serial), issuer

          # the address the CA itself carries is the one the list was fetched from
          environment = String.to_atom(entry["environment"])
          assert entry["url"] in Crl.urls(environment, der), issuer
        end
      end

      test "#{entry["file"]}: another root does not verify it, and it is stale after its nextUpdate" do
        entry = @entry

        other =
          if entry["environment"] == "prod",
            do: "demo/test_root_g1e.pem",
            else: "prod/root_g1e.pem"

        assert {:error, :crl_bad_signature} =
                 Crl.verify(recorded(entry["file"]), pem(other), @received)

        assert {:error, :crl_stale} =
                 Crl.verify(recorded(entry["file"]), pem(entry["root"]), ~U[2028-01-01 00:00:00Z])
      end
    end

    test "the entries of a real list that has some are read" do
      # the production Mobile-ID root lists two CAs that SK retired
      der = recorded("eeccrca.crl")
      root = pem("mobile_id/prod/ee_root.pem")
      assert {:ok, %{revoked: revoked}} = Crl.verify(der, root, @received)
      assert MapSet.size(revoked) == 2
      assert MapSet.member?(revoked, 8_223_044_559_636_280_245_474_614_736_446_858_242)
    end
  end
end
