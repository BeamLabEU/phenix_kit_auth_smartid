defmodule PhoenixKitAuthSmartID.LimitsTest do
  use PhoenixKitAuthSmartID.DataCase, async: true

  alias PhoenixKitAuthSmartID.Limits

  @now ~U[2026-03-04 10:00:00.000000Z]

  describe "claim_session/3 (the signal that the cap is used up)" do
    test "only the session that uses the cap up says so, and refusals after it do not" do
      opts = [cap: 3, now: @now]

      assert {:ok, :open} = Limits.claim_session(:demo, :smart_id, opts)
      assert {:ok, :open} = Limits.claim_session(:demo, :smart_id, opts)
      assert {:ok, :cap_reached} = Limits.claim_session(:demo, :smart_id, opts)
      assert {:error, :daily_cap_reached} = Limits.claim_session(:demo, :smart_id, opts)
      assert {:error, :daily_cap_reached} = Limits.claim_session(:demo, :smart_id, opts)
    end

    test "a cap of one is used up by its only session" do
      assert {:ok, :cap_reached} = Limits.claim_session(:demo, :smart_id, cap: 1, now: @now)
    end
  end

  describe "reserve_session/3 (daily cap)" do
    test "lets exactly the cap through, then refuses" do
      for _ <- 1..3, do: assert(:ok = Limits.reserve_session(:demo, :smart_id, cap: 3, now: @now))

      assert {:error, :daily_cap_reached} =
               Limits.reserve_session(:demo, :smart_id, cap: 3, now: @now)

      assert {:error, :daily_cap_reached} =
               Limits.reserve_session(:demo, :smart_id, cap: 3, now: @now)

      assert Limits.used_today(:demo, :smart_id, @now) == 3
    end

    test "a cap of zero refuses everything and counts nothing" do
      assert {:error, :daily_cap_reached} =
               Limits.reserve_session(:demo, :smart_id, cap: 0, now: @now)

      assert Limits.used_today(:demo, :smart_id, @now) == 0
    end

    test "raising the cap lets more through; lowering it below the count refuses" do
      for _ <- 1..2, do: :ok = Limits.reserve_session(:demo, :smart_id, cap: 2, now: @now)

      assert {:error, :daily_cap_reached} =
               Limits.reserve_session(:demo, :smart_id, cap: 2, now: @now)

      assert :ok = Limits.reserve_session(:demo, :smart_id, cap: 3, now: @now)

      assert {:error, :daily_cap_reached} =
               Limits.reserve_session(:demo, :smart_id, cap: 1, now: @now)
    end

    test "a new UTC day starts from zero" do
      :ok = Limits.reserve_session(:demo, :smart_id, cap: 1, now: @now)

      assert {:error, :daily_cap_reached} =
               Limits.reserve_session(:demo, :smart_id, cap: 1, now: @now)

      next_day = DateTime.add(@now, 24 * 3600, :second)
      assert :ok = Limits.reserve_session(:demo, :smart_id, cap: 1, now: next_day)
      assert Limits.used_today(:demo, :smart_id, next_day) == 1
      assert Limits.used_today(:demo, :smart_id, @now) == 1
    end

    test "environments and methods are counted apart" do
      :ok = Limits.reserve_session(:demo, :smart_id, cap: 1, now: @now)

      assert {:error, :daily_cap_reached} =
               Limits.reserve_session(:demo, :smart_id, cap: 1, now: @now)

      assert :ok = Limits.reserve_session(:prod, :smart_id, cap: 1, now: @now)
      assert :ok = Limits.reserve_session(:demo, :mobile_id, cap: 1, now: @now)
    end

    test "the cap comes from the setting by default" do
      :ok = PhoenixKitAuthSmartID.Settings.set_daily_cap(1)
      assert :ok = Limits.reserve_session(:demo, :smart_id, now: @now)
      assert {:error, :daily_cap_reached} = Limits.reserve_session(:demo, :smart_id, now: @now)
    end

    test "the count survives the attempts that were behind it" do
      :ok = Limits.reserve_session(:demo, :smart_id, cap: 1, now: @now)

      {:ok, attempt} =
        PhoenixKitAuthSmartID.Attempts.create(session_fixture(), %{
          binding: "b-cap",
          environment: :demo
        })

      :ok = PhoenixKitAuthSmartID.Attempts.discard(attempt)

      assert {:error, :daily_cap_reached} =
               Limits.reserve_session(:demo, :smart_id, cap: 1, now: @now)
    end
  end

  describe "check_ip/2" do
    defp opts(extra \\ []) do
      Keyword.merge(
        [
          namespace: "t#{System.unique_integer([:positive])}",
          limit: 3,
          unknown_limit: 2,
          window_ms: 60_000
        ],
        extra
      )
    end

    test "a known address gets its limit, then is refused" do
      o = opts()
      for _ <- 1..3, do: assert(:ok = Limits.check_ip("203.0.113.7", o))
      assert {:error, :rate_limited} = Limits.check_ip("203.0.113.7", o)
    end

    test "a limiter that fails refuses, and the log names the kind of the failure only" do
      log =
        ExUnit.CaptureLog.capture_log(fn ->
          # a window that is no number makes the backend raise
          assert {:error, :rate_limited} =
                   Limits.check_ip("203.0.113.9", opts(window_ms: :not_a_number))
        end)

      assert log =~ "rate limiter unavailable: ArithmeticError"
      # the message of an exception may carry the bucket (the visitor's network)
      refute log =~ "bad argument"
    end

    test "addresses are counted apart" do
      o = opts()
      for _ <- 1..3, do: :ok = Limits.check_ip("203.0.113.7", o)
      assert {:error, :rate_limited} = Limits.check_ip("203.0.113.7", o)
      assert :ok = Limits.check_ip("203.0.113.8", o)
    end

    test "an IPv6 address counts by its /64" do
      o = opts()
      for n <- 1..3, do: assert(:ok = Limits.check_ip("2001:db8:1:2::#{n}", o))
      assert {:error, :rate_limited} = Limits.check_ip("2001:db8:1:2:ffff::9", o)
      assert :ok = Limits.check_ip("2001:db8:1:3::1", o)
    end

    test "an unknown address is NOT unlimited: nil, empty, \"unknown\" and garbage share one strict bucket" do
      o = opts()

      assert :ok = Limits.check_ip(nil, o)
      assert :ok = Limits.check_ip("", o)
      # the shared bucket (limit 2) is now spent, whatever form the next one takes
      assert {:error, :rate_limited} = Limits.check_ip("unknown", o)
      assert {:error, :rate_limited} = Limits.check_ip("not an address", o)
      assert {:error, :rate_limited} = Limits.check_ip("999.1.1.1", o)
      assert {:error, :rate_limited} = Limits.check_ip("203.0.113.7:8080", o)
      assert {:error, :rate_limited} = Limits.check_ip(nil, o)
    end

    test "the unknown bucket does not eat into known addresses, nor the other way round" do
      o = opts()
      for _ <- 1..2, do: :ok = Limits.check_ip(nil, o)
      assert {:error, :rate_limited} = Limits.check_ip(nil, o)
      assert :ok = Limits.check_ip("203.0.113.9", o)

      o2 = opts()
      for _ <- 1..3, do: :ok = Limits.check_ip("203.0.113.9", o2)
      assert :ok = Limits.check_ip(nil, o2)
    end

    test "the defaults are finite for both kinds" do
      # no options: the deployment values apply
      namespace = [namespace: "t#{System.unique_integer([:positive])}"]
      results = for _ <- 1..30, do: Limits.check_ip(nil, namespace)
      assert {:error, :rate_limited} in results
      assert :ok in results

      results = for _ <- 1..30, do: Limits.check_ip("198.51.100.4", namespace)
      assert {:error, :rate_limited} in results
    end
  end

  describe "check_ip_day/2" do
    test "one address cannot use up the day of the whole site, another is not affected" do
      o = opts(day_limit: 3)
      for _ <- 1..3, do: assert(:ok = Limits.check_ip_day("203.0.113.7", o))
      assert {:error, :ip_day_limit} = Limits.check_ip_day("203.0.113.7", o)
      assert :ok = Limits.check_ip_day("203.0.113.8", o)
    end

    test "it is below the daily cap by default" do
      o = opts([])
      results = for _ <- 1..60, do: Limits.check_ip_day("198.51.100.4", o)
      assert Enum.count(results, &(&1 == :ok)) == 50
      assert 50 < PhoenixKitAuthSmartID.Settings.daily_cap()
    end

    test "an unknown address is everybody's, so it is left to the cap" do
      o = opts(day_limit: 1)
      for _ <- 1..3, do: assert(:ok = Limits.check_ip_day(nil, o))
      for _ <- 1..3, do: assert(:ok = Limits.check_ip_day("not an address", o))
    end

    test "both methods charge it when a session is started" do
      for file <- ~w(flow.ex mobile_id_flow.ex) do
        assert File.read!("lib/phoenix_kit_auth_smartid/web/#{file}") =~ "Limits.check_ip_day(ip"
      end
    end
  end

  describe "check_phone/2 and check_code/2 (Mobile-ID)" do
    @phone "+37200000766"
    @code "60001019906"

    defp mobile_opts(extra \\ []) do
      Keyword.merge(
        [
          namespace: "t#{System.unique_integer([:positive])}",
          limit: 3,
          window_ms: 60_000,
          key: String.duplicate("k", 32)
        ],
        extra
      )
    end

    test "a phone number gets its limit, then is refused; another number is not affected" do
      o = mobile_opts()
      for _ <- 1..3, do: assert(:ok = Limits.check_phone(@phone, o))
      assert {:error, :phone_limit} = Limits.check_phone(@phone, o)
      assert {:error, :phone_limit} = Limits.check_phone(@phone, o)
      assert :ok = Limits.check_phone("+37200000866", o)
    end

    test "the limits of a site that sets none are the ones the operations guide names" do
      assert Limits.defaults() == [
               ip_limit: 10,
               ip_day_limit: 50,
               unknown_ip_limit: 10,
               phone_limit: 3,
               code_limit: 5,
               window_ms: 600_000
             ]

      guide = File.read!("guides/operations.md")
      [_, snippet] = Regex.run(~r/PhoenixKitAuthSmartID\.Limits,\n(.*?)```/s, guide)
      {named, _} = Code.eval_string("[" <> snippet <> "]")
      assert named == Limits.defaults()
    end

    test "with no option and no configuration these limits are the ones that count" do
      phone = "+3725#{System.unique_integer([:positive])}"

      for _ <- 1..3, do: assert(:ok = Limits.check_phone(phone))
      assert {:error, :phone_limit} = Limits.check_phone(phone)
    end

    test "a personal code gets its limit, then is refused; another code is not affected" do
      o = mobile_opts()
      for _ <- 1..3, do: assert(:ok = Limits.check_code(@code, o))
      assert {:error, :code_limit} = Limits.check_code(@code, o)
      assert :ok = Limits.check_code("60001017869", o)
    end

    test "the phone, the code and the address have buckets of their own" do
      o = mobile_opts()
      for _ <- 1..3, do: :ok = Limits.check_phone(@phone, o)
      assert {:error, :phone_limit} = Limits.check_phone(@phone, o)

      assert :ok = Limits.check_code(@code, o)

      assert :ok =
               Limits.check_ip("203.0.113.7", Keyword.take(o, [:namespace, :limit, :window_ms]))

      # the same digits as phone and as code are no shared bucket
      assert :ok = Limits.check_code("+37200000766", o)
    end

    test "the defaults are 3 per phone and 5 per code" do
      namespace = [namespace: "t#{System.unique_integer([:positive])}"]

      assert Enum.map(1..4, fn _ -> Limits.check_phone(@phone, namespace) end) ==
               [:ok, :ok, :ok, {:error, :phone_limit}]

      assert Enum.map(1..6, fn _ -> Limits.check_code(@code, namespace) end) ==
               [:ok, :ok, :ok, :ok, :ok, {:error, :code_limit}]
    end

    test "a different identity key is a different bucket (the key is part of it)" do
      o = mobile_opts()
      for _ <- 1..3, do: :ok = Limits.check_phone(@phone, o)
      assert {:error, :phone_limit} = Limits.check_phone(@phone, o)

      assert :ok = Limits.check_phone(@phone, Keyword.put(o, :key, String.duplicate("j", 32)))
    end

    test "the limiter keeps neither the phone number nor the code, only a keyed digest" do
      o = mobile_opts()
      :ok = Limits.check_phone(@phone, o)
      :ok = Limits.check_code(@code, o)

      keys =
        PhoenixKit.Users.RateLimiter.Backend
        |> :ets.tab2list()
        |> inspect(limit: :infinity)

      assert keys =~ o[:namespace]
      refute keys =~ "00000766"
      refute keys =~ @code
      refute keys =~ "37200000766"
    end

    test "a key that is missing or too short refuses instead of letting everything through" do
      for key <- [nil, "short", 5] do
        assert {:error, :phone_limit} = Limits.check_phone(@phone, mobile_opts(key: key))
        assert {:error, :code_limit} = Limits.check_code(@code, mobile_opts(key: key))
      end
    end

    test "the identity key of the settings is the default" do
      namespace = [namespace: "t#{System.unique_integer([:positive])}", limit: 1]
      assert :ok = Limits.check_phone(@phone, namespace)
      assert {:error, :phone_limit} = Limits.check_phone(@phone, namespace)
    end

    test "a limiter that fails refuses" do
      log =
        ExUnit.CaptureLog.capture_log(fn ->
          assert {:error, :phone_limit} =
                   Limits.check_phone(@phone, mobile_opts(window_ms: :not_a_number))
        end)

      assert log =~ "rate limiter unavailable: ArithmeticError"
      refute log =~ "00000766"
    end
  end
end
