defmodule PhoenixKitAuthSmartID.SettingsTest do
  # Not async: the module switches go through core's per-node settings cache.
  use PhoenixKitAuthSmartID.DataCase, async: false

  alias PhoenixKit.Settings, as: CoreSettings
  alias PhoenixKit.Settings.Queries
  alias PhoenixKitAuthSmartID.Settings

  describe "defaults" do
    test "everything is off or demo until set" do
      refute PhoenixKitAuthSmartID.enabled?()
      refute Settings.method_enabled?(:smart_id)
      assert Settings.environment() == {:ok, :demo}
      assert Settings.allowed_hosts() == {:ok, []}
      assert Settings.allowed_countries() == ["EE", "LV", "LT"]
      assert Settings.daily_cap() == 200
      assert Settings.rp_name() == "DEMO"
      assert {:ok, "00000000-0000-4000-8000-000000000000"} = Settings.rp_uuid(:demo)
      assert {:error, :rp_uuid_missing} = Settings.rp_uuid(:prod)
    end
  end

  describe "Mobile-ID settings" do
    test "the method has a switch of its own, separate from Smart-ID's" do
      {:ok, _} = PhoenixKitAuthSmartID.enable_system()
      refute Settings.method_enabled?(:mobile_id)

      :ok = Settings.set_method_enabled(:mobile_id, true)
      assert Settings.method_enabled?(:mobile_id)
      refute Settings.method_enabled?(:smart_id)
      assert Settings.method_switch_on?(:mobile_id)
      refute Settings.method_switch_on?(:smart_id)

      :ok = Settings.set_method_enabled(:smart_id, true)
      :ok = Settings.set_method_enabled(:mobile_id, false)
      assert Settings.method_enabled?(:smart_id)
      refute Settings.method_enabled?(:mobile_id)

      assert %{module: "auth_smartid"} =
               Queries.get_setting_by_key("auth_smartid_method_mobile_id_enabled")
    end

    test "the module's own switch is the master of the Mobile-ID method too" do
      :ok = Settings.set_method_enabled(:mobile_id, true)
      refute Settings.method_enabled?(:mobile_id)
    end

    test "the demo relying party is SK's public Mobile-ID one, not Smart-ID's" do
      assert {:ok, "00000000-0000-0000-0000-000000000000"} = Settings.rp_uuid(:demo, :mobile_id)
      assert {:ok, "00000000-0000-4000-8000-000000000000"} = Settings.rp_uuid(:demo, :smart_id)
      assert {:ok, "00000000-0000-4000-8000-000000000000"} = Settings.rp_uuid(:demo)

      assert {:ok, config} = Settings.client_config(:demo, :mobile_id)
      assert config.relying_party_name == "DEMO"
      assert config.relying_party_uuid == "00000000-0000-0000-0000-000000000000"
    end

    test "the demo name does not follow the Smart-ID name setting" do
      :ok = Settings.set_rp_name("My Smart-ID Shop")
      assert {:ok, %{relying_party_name: "DEMO"}} = Settings.client_config(:demo, :mobile_id)
      assert {:ok, %{relying_party_name: "My Smart-ID Shop"}} = Settings.client_config(:demo)
    end

    test "the Smart-ID name of production is its own setting; the demo keeps using the other one" do
      assert Settings.prod_rp_name() == nil
      assert {:error, :rp_uuid_missing} = Settings.client_config(:prod, :smart_id)

      :ok = Settings.set_rp_name("Demo Shop")
      assert Settings.prod_rp_name() == nil
      assert {:ok, %{relying_party_name: "Demo Shop"}} = Settings.client_config(:demo)

      :ok = Settings.set_prod_rp_uuid("11111111-2222-4333-8444-555555555555")
      assert {:error, :rp_name_missing} = Settings.client_config(:prod, :smart_id)

      assert :ok = Settings.set_prod_rp_name("  Real Shop ")
      assert Settings.prod_rp_name() == "Real Shop"
      assert {:ok, %{relying_party_name: "Real Shop"}} = Settings.client_config(:prod, :smart_id)
      assert {:ok, %{relying_party_name: "Demo Shop"}} = Settings.client_config(:demo)

      assert {:error, :invalid_rp_name} = Settings.set_prod_rp_name("   ")
      assert Settings.prod_rp_name() == "Real Shop"
    end

    test "production needs a name and a UUID of the Mobile-ID contract, taken from nowhere else" do
      assert {:error, :rp_uuid_missing} = Settings.rp_uuid(:prod, :mobile_id)
      assert Settings.mobile_id_prod_rp_name() == nil
      refute Settings.mobile_id_prod_rp_uuid_set?()

      # the Smart-ID values do not stand in
      :ok = Settings.set_rp_name("Smart-ID Shop")
      :ok = Settings.set_prod_rp_uuid("11111111-2222-4333-8444-555555555555")
      assert {:error, :rp_uuid_missing} = Settings.rp_uuid(:prod, :mobile_id)
      assert {:error, :rp_uuid_missing} = Settings.client_config(:prod, :mobile_id)

      uuid = "99999999-8888-4777-8666-555555555555"
      assert :ok = Settings.set_mobile_id_prod_rp_uuid(uuid)
      assert Settings.mobile_id_prod_rp_uuid_set?()
      assert {:error, :rp_name_missing} = Settings.client_config(:prod, :mobile_id)

      assert :ok = Settings.set_mobile_id_prod_rp_name("  Mobile Shop ")
      assert Settings.mobile_id_prod_rp_name() == "Mobile Shop"

      assert {:ok, %{relying_party_uuid: ^uuid, relying_party_name: "Mobile Shop"} = config} =
               Settings.client_config(:prod, :mobile_id)

      # and the Smart-ID contract is untouched
      assert {:ok, "11111111-2222-4333-8444-555555555555"} = Settings.rp_uuid(:prod)
      refute inspect(config) =~ "99999999"
    end

    test "the Mobile-ID production UUID is stored encrypted, validated, and never in the Smart-ID key" do
      uuid = "99999999-8888-4777-8666-555555555555"
      assert :ok = Settings.set_mobile_id_prod_rp_uuid(uuid)

      stored = CoreSettings.get_setting("auth_smartid_mobile_id_prod_rp_uuid")
      assert String.starts_with?(stored, "enc:v1:")
      refute stored =~ "99999999"
      assert CoreSettings.get_setting("auth_smartid_prod_rp_uuid") in [nil, ""]
      assert {:ok, ^uuid} = Settings.rp_uuid(:prod, :mobile_id)

      assert {:error, :invalid_rp_uuid} = Settings.set_mobile_id_prod_rp_uuid("not-a-uuid")
      assert {:error, :invalid_rp_name} = Settings.set_mobile_id_prod_rp_name("   ")

      assert {:error, :invalid_rp_name} =
               Settings.set_mobile_id_prod_rp_name(String.duplicate("x", 101))
    end
  end

  describe "switches" do
    test "the method needs the module AND its own switch" do
      :ok = Settings.set_method_enabled(:smart_id, true)
      refute Settings.method_enabled?(:smart_id)

      {:ok, _} = PhoenixKitAuthSmartID.enable_system()
      assert PhoenixKitAuthSmartID.enabled?()
      assert Settings.method_enabled?(:smart_id)

      :ok = Settings.set_method_enabled(:smart_id, false)
      refute Settings.method_enabled?(:smart_id)

      :ok = Settings.set_method_enabled(:smart_id, true)
      {:ok, _} = PhoenixKitAuthSmartID.disable_system()
      refute Settings.method_enabled?(:smart_id)
    end

    test "registration has a switch for each method: on until it is switched off" do
      for method <- [:smart_id, :mobile_id] do
        key = "auth_smartid_method_#{method}_registration_enabled"
        :ok = Settings.set_method_enabled(method, true)
        assert Settings.registration_switch(method) == {:ok, true}
        assert Settings.registration_switch(method, :table) == {:ok, true}

        assert :ok = Settings.set_registration_enabled(method, false)
        assert Settings.registration_switch(method) == {:ok, false}
        assert Settings.registration_switch(method, :table) == {:ok, false}
        assert %{module: "auth_smartid", value: "false"} = Queries.get_setting_by_key(key)

        assert :ok = Settings.set_registration_enabled(method, true)
        assert Settings.registration_switch(method) == {:ok, true}
        # sign-in by the method is another matter
        assert Settings.method_switch_on?(method)
      end
    end

    test "that of one method is not that of the other" do
      :ok = Settings.set_method_enabled(:smart_id, true)
      :ok = Settings.set_registration_enabled(:smart_id, false)
      assert Settings.registration_switch(:smart_id) == {:ok, false}
      assert Settings.registration_switch(:mobile_id) == {:ok, true}
    end

    test "that of registration cannot be changed while sign-in is off, and is kept" do
      :ok = Settings.set_method_enabled(:smart_id, true)

      for stored <- [true, false] do
        :ok = Settings.set_registration_enabled(:smart_id, stored)
        :ok = Settings.set_method_enabled(:smart_id, false)

        for enabled <- [true, false],
            do:
              assert(
                {:error, :sign_in_off} = Settings.set_registration_enabled(:smart_id, enabled)
              )

        assert Settings.registration_switch(:smart_id, :table) == {:ok, stored}
        :ok = Settings.set_method_enabled(:smart_id, true)
        assert Settings.registration_switch(:smart_id) == {:ok, stored}
      end
    end

    test "the keys are written under the auth_smartid module" do
      :ok = Settings.set_daily_cap(5)

      assert %{module: "auth_smartid"} =
               Queries.get_setting_by_key("auth_smartid_daily_cap")
    end
  end

  describe "environment: production is selectable only when ready" do
    setup :while_the_pins_are_valid

    test "set_environment(:prod) is refused with the failed items and changes nothing" do
      assert {:error, {:prod_not_ready, failed}} = Settings.set_environment(:prod)
      assert {:method_switch, nil} in failed
      assert Settings.environment() == {:ok, :demo}
      assert CoreSettings.get_setting("auth_smartid_environment") in [nil, "", "demo"]
    end

    test "the refusal is made here, not by a caller: nothing can skip the probe" do
      previous = Application.get_env(:phoenix_kit_auth_smartid, :readiness_probe)

      on_exit(fn ->
        Application.put_env(:phoenix_kit_auth_smartid, :readiness_probe, previous)
      end)

      Application.put_env(:phoenix_kit_auth_smartid, :readiness_probe, fn _ -> {:ok, :good} end)

      :ok = Settings.set_method_enabled(:smart_id, true)
      :ok = Settings.set_prod_rp_uuid("11111111-2222-4333-8444-555555555555")
      :ok = Settings.set_prod_rp_name("Shop")
      assert :ok = Settings.set_environment(:prod)
      assert Settings.environment() == {:ok, :prod}

      Application.put_env(:phoenix_kit_auth_smartid, :readiness_probe, fn _ ->
        {:error, :ocsp_unreachable}
      end)

      assert :ok = Settings.set_environment(:demo)
      assert {:error, {:prod_not_ready, [{:ocsp, :smart_id}]}} = Settings.set_environment(:prod)
      assert Settings.environment() == {:ok, :demo}
    end

    test "a stored prod with no usable contract (written around the check) is refused on reading, not turned into demo" do
      :ok = Settings.set_method_enabled(:smart_id, true)

      {:ok, _} =
        CoreSettings.update_setting_with_module(
          "auth_smartid_environment",
          "prod",
          "auth_smartid"
        )

      assert Settings.environment() == {:error, :prod_not_available}
      assert Settings.selected_environment() == {:ok, :prod}
      refute Settings.ready?()
    end

    test "an unknown stored value is an error too, and demo can be set again" do
      {:ok, _} =
        CoreSettings.update_setting_with_module(
          "auth_smartid_environment",
          "staging",
          "auth_smartid"
        )

      assert Settings.environment() == {:error, :invalid_environment}

      assert :ok = Settings.set_environment(:demo)
      assert Settings.environment() == {:ok, :demo}
      assert {:error, :invalid_environment} = Settings.set_environment(:staging)
    end

    test "the code guard is gone: no function pretends production is a constant" do
      refute function_exported?(Settings, :prod_selectable?, 0)
    end
  end

  describe "hosts" do
    test "an empty list means every host" do
      assert Settings.host_allowed?("anything.example")
      assert Settings.host_allowed?(nil)
    end

    test "a list limits the button to those hosts, ignoring case and port" do
      assert :ok =
               Settings.set_allowed_hosts([
                 "Shop.Example.com",
                 "other.example:4000",
                 "shop.example.com"
               ])

      assert Settings.allowed_hosts() == {:ok, ["shop.example.com", "other.example"]}

      assert Settings.host_allowed?("SHOP.example.com:443")
      assert Settings.host_allowed?("other.example")
      refute Settings.host_allowed?("evil.example")
      refute Settings.host_allowed?("shop.example.com.evil.example")
      refute Settings.host_allowed?(nil)
    end

    test "a list stored by hand is normalised on reading, as the check normalises the host" do
      {:ok, _} =
        PhoenixKit.Settings.update_setting(
          "auth_smartid_allowed_hosts",
          "Shop.Example., Other.Example:4000"
        )

      assert Settings.allowed_hosts() == {:ok, ["shop.example", "other.example"]}
      assert Settings.host_allowed?("shop.example")
      assert Settings.host_allowed?("Other.Example.")
      assert Settings.trusted_host?("shop.example")
    end

    test "with an empty list a host is trusted when the site is served on it" do
      refute Settings.trusted_host?("evil.example")
      refute Settings.trusted_host?(nil)

      # no site_url set: core falls back to the endpoint it finds, else to its
      # own :host configuration (localhost); the host of a request is no source
      assert PhoenixKit.Settings.get_setting("site_url", "") == ""
      assert Settings.trusted_host?("localhost")
      # the base URL's host (the suite's site_url is set by WebCase for web tests only)
      {:ok, _} = PhoenixKit.Settings.update_setting("site_url", "https://Shop.Example:8443")
      assert Settings.trusted_host?("shop.example")
      assert Settings.trusted_host?("SHOP.example:443")
      refute Settings.trusted_host?("shop.example.evil")

      # and the host a language is served from (core's resolver)
      Application.put_env(:phoenix_kit, :canonical_host_resolver, {__MODULE__, :resolve})
      on_exit(fn -> Application.delete_env(:phoenix_kit, :canonical_host_resolver) end)
      assert Settings.trusted_host?("magasin.example")
    end

    test "with a list the list decides, not the base URL" do
      {:ok, _} = PhoenixKit.Settings.update_setting("site_url", "https://shop.example")
      :ok = Settings.set_allowed_hosts(["login.example"])
      assert Settings.trusted_host?("login.example")
      refute Settings.trusted_host?("shop.example")
    end

    test "an empty list can be saved on a fresh install and clears a stored one" do
      assert :ok = Settings.set_allowed_hosts([])
      assert Settings.allowed_hosts() == {:ok, []}

      assert :ok = Settings.set_allowed_hosts(["shop.example.com"])
      assert Settings.allowed_hosts() == {:ok, ["shop.example.com"]}

      assert :ok = Settings.set_allowed_hosts([])
      assert Settings.allowed_hosts() == {:ok, []}
      assert Settings.host_allowed?("anything.example")
    end

    test "something that is not a host name is refused" do
      assert {:error, :invalid_host} = Settings.set_allowed_hosts(["bad host"])
      assert {:error, :invalid_host} = Settings.set_allowed_hosts(["a/b"])
      assert {:error, :invalid_host} = Settings.set_allowed_hosts(["-x.example"])
    end
  end

  describe "countries and cap" do
    test "countries are upper-cased two-letter codes, never empty" do
      assert :ok = Settings.set_allowed_countries(["ee", " lv", "EE"])
      assert Settings.allowed_countries() == ["EE", "LV"]

      assert {:error, :invalid_country} = Settings.set_allowed_countries([])
      assert {:error, :invalid_country} = Settings.set_allowed_countries(["EST"])
      assert {:error, :invalid_country} = Settings.set_allowed_countries(["E1"])
      assert Settings.allowed_countries() == ["EE", "LV"]
    end

    test "the cap is a non-negative integer within bounds; garbage in the table gives the default" do
      assert :ok = Settings.set_daily_cap(0)
      assert Settings.daily_cap() == 0
      assert :ok = Settings.set_daily_cap(37)
      assert Settings.daily_cap() == 37

      assert {:error, :invalid_cap} = Settings.set_daily_cap(-1)
      assert {:error, :invalid_cap} = Settings.set_daily_cap(2_000_000)

      {:ok, _} =
        CoreSettings.update_setting_with_module("auth_smartid_daily_cap", "lots", "auth_smartid")

      assert Settings.daily_cap() == 200
    end
  end

  describe "relying party" do
    test "the name is trimmed and bounded" do
      assert :ok = Settings.set_rp_name("  My Shop ")
      assert Settings.rp_name() == "My Shop"
      assert {:error, :invalid_rp_name} = Settings.set_rp_name("   ")
      assert {:error, :invalid_rp_name} = Settings.set_rp_name(String.duplicate("x", 101))
    end

    test "the production UUID is stored encrypted and read back" do
      uuid = "11111111-2222-4333-8444-555555555555"
      assert :ok = Settings.set_prod_rp_uuid(uuid)

      stored = CoreSettings.get_setting("auth_smartid_prod_rp_uuid")
      assert String.starts_with?(stored, "enc:v1:")
      refute stored =~ "11111111"

      assert {:ok, ^uuid} = Settings.rp_uuid(:prod)
    end

    test "a malformed production UUID is refused" do
      assert {:error, :invalid_rp_uuid} = Settings.set_prod_rp_uuid("not-a-uuid")
      assert {:error, :rp_uuid_missing} = Settings.rp_uuid(:prod)
    end

    test "the client config carries the UUID but inspect does not show it" do
      uuid = "11111111-2222-4333-8444-555555555555"
      :ok = Settings.set_prod_rp_uuid(uuid)
      :ok = Settings.set_prod_rp_name("Shop")

      assert {:ok, %PhoenixKitAuthSmartID.Client.Config{relying_party_uuid: ^uuid} = config} =
               Settings.client_config(:prod)

      refute inspect(config) =~ uuid
      assert {:ok, demo} = Settings.client_config(:demo)
      assert demo.relying_party_name == "DEMO"
    end
  end

  describe "identity key" do
    setup do
      previous_app = Application.get_env(:phoenix_kit_auth_smartid, :identity_key)
      previous_os = System.get_env("SMART_ID_IDENTITY_KEY")

      on_exit(fn ->
        Application.put_env(:phoenix_kit_auth_smartid, :identity_key, previous_app)

        if previous_os,
          do: System.put_env("SMART_ID_IDENTITY_KEY", previous_os),
          else: System.delete_env("SMART_ID_IDENTITY_KEY")
      end)

      Application.delete_env(:phoenix_kit_auth_smartid, :identity_key)
      System.delete_env("SMART_ID_IDENTITY_KEY")
      :ok
    end

    test "missing is a tagged error, in every environment" do
      assert {:error, :identity_key_missing} = Settings.identity_key()
      refute Settings.ready?()
    end

    test "a key shorter than 32 bytes counts as missing" do
      Application.put_env(:phoenix_kit_auth_smartid, :identity_key, "too short")
      assert {:error, :identity_key_missing} = Settings.identity_key()
    end

    test "the key is read from the application config or from SMART_ID_IDENTITY_KEY" do
      key = String.duplicate("k", 40)

      Application.put_env(:phoenix_kit_auth_smartid, :identity_key, key)
      assert {:ok, ^key} = Settings.identity_key()
      assert Settings.ready?()

      Application.delete_env(:phoenix_kit_auth_smartid, :identity_key)
      System.put_env("SMART_ID_IDENTITY_KEY", key)
      assert {:ok, ^key} = Settings.identity_key()
    end

    test "secret_key_base is never a fallback" do
      previous = Application.get_env(:phoenix_kit, :secret_key_base)
      Application.put_env(:phoenix_kit, :secret_key_base, String.duplicate("s", 64))
      on_exit(fn -> Application.put_env(:phoenix_kit, :secret_key_base, previous) end)

      assert {:error, :identity_key_missing} = Settings.identity_key()
    end
  end

  @doc false
  def resolve(_language), do: "magasin.example"
end
