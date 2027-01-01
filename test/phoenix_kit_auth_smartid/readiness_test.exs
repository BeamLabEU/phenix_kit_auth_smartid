defmodule PhoenixKitAuthSmartID.ReadinessTest do
  # The checklist for production. Production is never contacted: the OCSP probe
  # is the seam of `PhoenixKitAuthSmartID.Overrides.readiness_probe/0` (the suite's
  # default refuses), so each item is flipped on its own from an all-green start.
  use PhoenixKitAuthSmartID.DataCase, async: false

  import PhoenixKitAuthSmartID.DebugLog

  alias PhoenixKit.Settings, as: CoreSettings
  alias PhoenixKitAuthSmartID.Readiness
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Test.RefusingProbe

  @uuid "11111111-2222-4333-8444-555555555555"
  @mobile_uuid "66666666-7777-4888-8999-000000000000"

  setup :while_the_pins_are_valid

  setup do
    previous = Application.get_env(:phoenix_kit_auth_smartid, :readiness_probe)

    on_exit(fn ->
      Application.put_env(:phoenix_kit_auth_smartid, :readiness_probe, previous)
    end)

    :ok
  end

  defp probe_with(function),
    do: Application.put_env(:phoenix_kit_auth_smartid, :readiness_probe, function)

  defp all_green(methods \\ [:smart_id, :mobile_id]) do
    probe_with(fn _method -> {:ok, :unknown} end)

    for method <- methods do
      :ok = Settings.set_method_enabled(method, true)
    end

    if :smart_id in methods do
      :ok = Settings.set_prod_rp_uuid(@uuid)
      :ok = Settings.set_prod_rp_name("Shop Smart-ID")
    end

    if :mobile_id in methods do
      :ok = Settings.set_mobile_id_prod_rp_uuid(@mobile_uuid)
      :ok = Settings.set_mobile_id_prod_rp_name("Shop Mobile")
    end
  end

  defp failed(opts \\ []),
    do: [probe: true] |> Keyword.merge(opts) |> Readiness.checks() |> Readiness.failed()

  describe "from an all-green start" do
    test "nothing fails, and selection is allowed" do
      all_green()
      assert failed() == []
      assert :ok = Readiness.allow_selection()
      assert Enum.all?(Readiness.checks(probe: true), &(&1.status == :ok))
    end

    test "allow_method/1 judges one method alone, with its own probe" do
      all_green()
      assert :ok = Readiness.allow_method(:mobile_id)

      probe_with(fn
        :mobile_id -> {:error, :ocsp_unreachable}
        _ -> {:ok, :unknown}
      end)

      assert {:error, {:prod_not_ready, [{:ocsp, :mobile_id}]}} =
               Readiness.allow_method(:mobile_id)

      assert :ok = Readiness.allow_method(:smart_id)

      {:ok, _} = CoreSettings.update_setting("auth_smartid_prod_rp_uuid", "")
      PhoenixKit.Cache.clear(:settings)

      assert {:error, {:prod_not_ready, [{:rp_uuid, :smart_id}]}} =
               Readiness.allow_method(:smart_id)
    end

    test "without the probe the OCSP items are unchecked, not passed" do
      all_green()
      checks = Readiness.checks()

      assert Enum.filter(checks, &(&1.item == :ocsp)) |> Enum.map(& &1.status) == [
               :unchecked,
               :unchecked
             ]

      assert Readiness.failed(checks) == []
    end

    test "the checklist holds atoms only: nothing of a contract is in it" do
      all_green()

      for check <- Readiness.checks(probe: true) do
        assert check |> Map.values() |> Enum.all?(&is_atom/1)
      end

      refute inspect(Readiness.checks(probe: true)) =~ @uuid
      refute inspect(Readiness.checks(probe: true)) =~ "Shop"
    end
  end

  describe "the log" do
    test "at debug level holds nothing of a contract, whether the checks pass or not" do
      all_green()

      {_, log} =
        capture(fn ->
          Readiness.checks(probe: true)
          Readiness.production_usable()
          Settings.environment()
          Readiness.allow_selection()
        end)

      for secret <- [@uuid, @mobile_uuid, "Shop Smart-ID", "Shop Mobile"] do
        assert carriers(log, secret) == [], inspect(secret)
        refute in_other_lines?(log, secret), inspect(secret)
      end

      assert module_sql(log) == []
    end
  end

  describe "each item on its own" do
    test "no method switched on" do
      all_green([])
      assert {:method_switch, nil} in failed()
      assert {:error, {:prod_not_ready, failed}} = Readiness.allow_selection()
      assert {:method_switch, nil} in failed
    end

    test "the Smart-ID UUID is not stored" do
      all_green()
      {:ok, _} = CoreSettings.update_setting("auth_smartid_prod_rp_uuid", "")
      PhoenixKit.Cache.clear(:settings)
      assert failed() == [{:rp_uuid, :smart_id}]
    end

    test "a stored UUID that is plain text (not the encrypted form) does not count" do
      all_green()
      {:ok, _} = CoreSettings.update_setting("auth_smartid_prod_rp_uuid", @uuid)
      PhoenixKit.Cache.clear(:settings)
      assert failed() == [{:rp_uuid, :smart_id}]
    end

    test "the Mobile-ID UUID is not stored" do
      all_green()
      {:ok, _} = CoreSettings.update_setting("auth_smartid_mobile_id_prod_rp_uuid", "")
      PhoenixKit.Cache.clear(:settings)
      assert failed() == [{:rp_uuid, :mobile_id}]
    end

    test "the Smart-ID production name is not stored, or stored as DEMO, in any case" do
      all_green()
      {:ok, _} = CoreSettings.update_setting("auth_smartid_prod_rp_name", "")
      PhoenixKit.Cache.clear(:settings)
      assert failed() == [{:rp_name, :smart_id}]

      for demo <- ["DEMO", "demo", " Demo "] do
        {:ok, _} = CoreSettings.update_setting("auth_smartid_prod_rp_name", demo)
        PhoenixKit.Cache.clear(:settings)
        assert failed() == [{:rp_name, :smart_id}], demo
      end
    end

    test "the Mobile-ID name is not stored" do
      all_green()
      {:ok, _} = CoreSettings.update_setting("auth_smartid_mobile_id_prod_rp_name", "")
      PhoenixKit.Cache.clear(:settings)
      assert failed() == [{:rp_name, :mobile_id}]
    end

    test "the identity key is missing" do
      all_green()
      previous = Application.get_env(:phoenix_kit_auth_smartid, :identity_key)
      previous_os = System.get_env("SMART_ID_IDENTITY_KEY")
      Application.delete_env(:phoenix_kit_auth_smartid, :identity_key)
      System.delete_env("SMART_ID_IDENTITY_KEY")

      on_exit(fn ->
        Application.put_env(:phoenix_kit_auth_smartid, :identity_key, previous)
        if previous_os, do: System.put_env("SMART_ID_IDENTITY_KEY", previous_os)
      end)

      assert failed() == [{:identity_key, nil}]
    end

    test "the encryption key does not work (the stored UUIDs cannot be read either)" do
      all_green()
      previous = Application.get_env(:phoenix_kit, :integrations_encryption_key)
      Application.delete_env(:phoenix_kit, :integrations_encryption_key)
      on_exit(fn -> Application.put_env(:phoenix_kit, :integrations_encryption_key, previous) end)

      failed = failed()
      assert {:encryption_key, nil} in failed
      assert {:rp_uuid, :smart_id} in failed
      assert {:rp_uuid, :mobile_id} in failed
    end

    test "a bundled certificate set that has lapsed: all pins gone, then all anchors, then all issuers" do
      all_green([:smart_id])
      # the production Smart-ID pin ends 2027-03-21, the anchors and CAs in 2039 and 2041
      assert failed(now: ~U[2027-03-20 00:00:00Z]) == []
      assert failed(now: ~U[2027-03-22 00:00:00Z]) == [{:certificates, :smart_id}]
      assert failed(now: ~U[2040-01-01 00:00:00Z]) == [{:certificates, :smart_id}]
    end

    test "one valid certificate of each kind is enough: Mobile-ID's old CAs lapsing in 2030 do not close it" do
      all_green([:mobile_id])
      # the 2015 and 2016 CAs and the Estonian root end 2030-12-17; EID-Q 2021E and G1E do not;
      # the Mobile-ID pin ends 2027-02-06, so look at 2026-12-20 and not later
      assert failed(now: ~U[2026-12-20 00:00:00Z]) == []
      assert failed(now: ~U[2027-02-07 00:00:00Z]) == [{:certificates, :mobile_id}]
    end

    test "valid?/2: one valid certificate of each kind is enough, a kind with none valid is not" do
      now = ~U[2030-01-01 00:00:00Z]
      good = %{file: "g.pem", fingerprint: "00", not_after: ~U[2035-01-01 00:00:00Z]}
      lapsed = %{file: "l.pem", fingerprint: "00", not_after: ~U[2029-01-01 00:00:00Z]}

      assert Readiness.valid?(
               %{tls_pins: [good], anchors: [lapsed, good], issuers: [good, lapsed]},
               now
             )

      refute Readiness.valid?(%{tls_pins: [lapsed], anchors: [good], issuers: [good]}, now)
      refute Readiness.valid?(%{tls_pins: [good], anchors: [lapsed], issuers: [good]}, now)
      refute Readiness.valid?(%{tls_pins: [good], anchors: [good], issuers: [lapsed]}, now)
      refute Readiness.valid?(%{tls_pins: [good], anchors: [good], issuers: []}, now)
      # a certificate whose last second is now is not valid any more
      refute Readiness.valid?(
               %{tls_pins: [good], anchors: [good], issuers: [%{lapsed | not_after: now}]},
               now
             )
    end

    test "an unreadable bundle fails the certificates item" do
      all_green([:smart_id])
      assert failed(priv_dir: "/nonexistent") == [{:certificates, :smart_id}]
    end

    test "the OCSP probe fails for one method" do
      all_green()

      probe_with(fn method ->
        if method == :mobile_id, do: {:error, :ocsp_unreachable}, else: {:ok, :good}
      end)

      assert failed() == [{:ocsp, :mobile_id}]
    end

    test "the suite's default probe refuses, so an unstubbed test cannot reach SK" do
      all_green()

      Application.put_env(:phoenix_kit_auth_smartid, :readiness_probe, &RefusingProbe.probe/1)

      assert Enum.sort(failed()) == [{:ocsp, :mobile_id}, {:ocsp, :smart_id}]
    end
  end

  describe "only the methods that are switched on count" do
    test "a method that is off needs no contract, no pin, no probe" do
      all_green([:smart_id])

      # a clause for Smart-ID only: asking about Mobile-ID would raise
      probe_with(fn :smart_id -> {:ok, :good} end)
      assert failed() == []
      assert Readiness.checks() |> Enum.map(& &1.method) |> Enum.uniq() == [nil, :smart_id]
    end

    test "turning a method on without its contract fails exactly its contract items" do
      all_green([:smart_id])
      :ok = Settings.set_method_enabled(:mobile_id, true)
      assert Enum.sort(failed()) == [{:rp_name, :mobile_id}, {:rp_uuid, :mobile_id}]
    end
  end

  describe "the cheap part used on every read of a stored production" do
    test "follows the contracts of the switched-on methods" do
      all_green([:smart_id])
      assert Readiness.production_usable() == {:ok, true}

      :ok = Settings.set_method_enabled(:mobile_id, true)
      assert Readiness.production_usable() == {:ok, false}

      # the UUID alone is half a contract
      :ok = Settings.set_mobile_id_prod_rp_uuid(@mobile_uuid)
      assert Readiness.production_usable() == {:ok, false}
      :ok = Settings.set_mobile_id_prod_rp_name("Shop Mobile")
      assert Readiness.production_usable() == {:ok, true}
    end

    test "does not probe" do
      all_green()
      probe_with(fn _ -> flunk("probed") end)
      assert Readiness.production_usable() == {:ok, true}
    end
  end
end
