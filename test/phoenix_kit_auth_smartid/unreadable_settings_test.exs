defmodule PhoenixKitAuthSmartID.UnreadableSettingsTest do
  # One rule: a setting that cannot be read closes. "No such row" is the default, "cannot
  # be read" never is, because every default of the module is the open side: demo, every
  # host, three countries, 200 sessions a day, registration open.
  use PhoenixKitAuthSmartID.DataCase, async: false

  import ExUnit.CaptureLog
  import PhoenixKitAuthSmartID.AdminFixtures

  alias Ecto.Adapters.SQL.Sandbox
  alias PhoenixKit.Activity.Entry
  alias PhoenixKit.Notifications.Notification
  alias PhoenixKit.Settings, as: CoreSettings
  alias PhoenixKit.Settings.Setting
  alias PhoenixKit.Users.Auth
  alias PhoenixKit.Users.Auth.User
  alias PhoenixKit.Utils.Routes
  alias PhoenixKitAuthSmartID.Admin
  alias PhoenixKitAuthSmartID.Expiry
  alias PhoenixKitAuthSmartID.Limits
  alias PhoenixKitAuthSmartID.Readiness
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.SignUp
  alias PhoenixKitAuthSmartID.Test.FailingRead
  alias PhoenixKitAuthSmartID.Web.Flow
  alias PhoenixKitAuthSmartID.Web.Gate
  alias PhoenixKitAuthSmartID.Web.MobileIdFlow
  alias PhoenixKitAuthSmartID.Workers.CheckExpiry

  @rules [impersonated: false]
  @uuid "6f0c1c52-8a31-4d0b-9f0e-5d3b0a2e7c11"
  @unreadable {:error, :settings_unreadable}

  setup do
    {:ok, _} = start_supervised(PhoenixKit.ModuleRegistry)
    :ok
  end

  defp store(key, value), do: {:ok, _} = CoreSettings.update_setting(key, value)

  # {name, reader, no row, what is stored, what is read then, unreadable}
  defp readers do
    on = [{"auth_smartid_enabled", "true"}, {"auth_smartid_method_smart_id_enabled", "true"}]
    hosts = [{"auth_smartid_allowed_hosts", "shop.example"}]

    contract = [
      {"auth_smartid_prod_rp_name", "Shop"},
      {"auth_smartid_mobile_id_prod_rp_name", "Shop M"}
    ]

    [
      {"the module and the method", fn -> Settings.method_enabled?(:smart_id) end, false, on,
       true, false},
      {"the switch of the method", fn -> Settings.method_switch_on?(:smart_id) end, false, on,
       true, false},
      {"the switch of the module, tagged", fn -> Settings.switch(:module) end, {:ok, false}, on,
       {:ok, true}, @unreadable},
      {"the methods that are on", fn -> Settings.switched_on_methods() end, {:ok, []}, on,
       {:ok, [:smart_id]}, @unreadable},
      {"the switch of registration", fn -> Settings.registration_switch(:smart_id) end,
       {:ok, true}, [{"auth_smartid_method_smart_id_registration_enabled", "false"}],
       {:ok, false}, @unreadable},
      {"the switch of registration, stored",
       fn -> Settings.registration_switch(:mobile_id, :table) end, {:ok, true},
       [{"auth_smartid_method_mobile_id_registration_enabled", "false"}], {:ok, false},
       @unreadable},
      {"the environment", fn -> Settings.environment() end, {:ok, :demo},
       [{"auth_smartid_environment", "prod"}], {:ok, :prod}, @unreadable},
      {"the selected environment", fn -> Settings.selected_environment() end, {:ok, :demo},
       [{"auth_smartid_environment", "prod"}], {:ok, :prod}, @unreadable},
      {"a host that may show the button", fn -> Settings.host_allowed?("shop.example") end, true,
       hosts, true, false},
      {"a host that is not listed", fn -> Settings.host_allowed?("other.example") end, true,
       hosts, false, false},
      {"no host in the request", fn -> Settings.host_allowed?(nil) end, true, hosts, false,
       false},
      {"a host that may be named to SK", fn -> Settings.trusted_host?("shop.example") end, false,
       hosts, true, false},
      {"the site's own host", fn -> Settings.trusted_host?("www.example.com") end, true,
       [{"auth_smartid_allowed_hosts", "www.example.com"}], true, false},
      {"the countries", fn -> Settings.allowed_countries() end, ["EE", "LV", "LT"],
       [{"auth_smartid_allowed_countries", "LT"}], ["LT"], []},
      {"the daily cap", fn -> Settings.daily_cap() end, 200, [{"auth_smartid_daily_cap", "7"}], 7,
       0},
      {"the revocation check", fn -> Settings.ocsp_mode() end, :enforce,
       [{"auth_smartid_ocsp_mode", "off"}], :off, :enforce},
      {"the name in the demo", fn -> Settings.rp_name() end, "DEMO",
       [{"auth_smartid_rp_name", "Shop"}], "Shop", nil},
      {"what SK is told in the demo",
       fn ->
         with {:ok, config} <- Settings.client_config(:demo), do: config.relying_party_name
       end, "DEMO", [{"auth_smartid_rp_name", "Shop"}], "Shop", @unreadable},
      {"the production name", fn -> Settings.prod_rp_name() end, nil, contract, "Shop", nil},
      {"the production name of Mobile-ID", fn -> Settings.mobile_id_prod_rp_name() end, nil,
       contract, "Shop M", nil},
      {"the last expiry signal", fn -> Settings.expiry_last_signal() end, {:ok, nil},
       [{"auth_smartid_expiry_last_signal", "x"}], {:ok, "x"}, @unreadable},
      {"everything the settings page shows",
       fn ->
         with {:ok, values} <- Settings.overview(), do: {values.daily_cap, values.rp_name}
       end, {200, "DEMO"}, [{"auth_smartid_daily_cap", "7"}, {"auth_smartid_rp_name", "Shop"}],
       {7, "Shop"}, @unreadable}
    ]
  end

  describe "each reader" do
    setup do
      store("site_url", "https://www.example.com")
      :ok
    end

    test "no row is the default" do
      for {name, reader, default, _stored, _value, _closed} <- readers(),
          do: assert({name, reader.()} == {name, default})
    end

    test "a stored value is the value" do
      for {name, reader, _default, stored, value, _closed} <- readers() do
        for {key, value} <- stored, do: store(key, value)
        # a stored production is usable while nothing that is on lacks a contract
        if name == "the environment", do: store("auth_smartid_method_smart_id_enabled", "false")
        assert {name, reader.()} == {name, value}
        Repo.delete_all(from(s in Setting, where: like(s.key, "auth_smartid_%")))
        PhoenixKit.Cache.clear(:settings)
      end
    end

    test "with the database gone it is closed, whatever is stored, and says which one in the log" do
      for {_name, _reader, _default, stored, _value, _closed} <- readers(),
          {key, value} <- stored,
          do: store(key, value)

      readers = readers()
      PhoenixKit.Cache.clear(:settings)

      log =
        capture_log(fn ->
          # no process has a connection from here on; nothing may use the database after it
          Sandbox.mode(Repo, :manual)

          for {name, reader, _default, _stored, _value, closed} <- readers,
              do: assert({name, reader.()} == {name, closed})
        end)

      assert log =~
               "the setting auth_smartid_environment cannot be read (DBConnection.OwnershipError)"

      refute log =~ "shop.example"
    end

    test "a read that exits is no missing row" do
      store("auth_smartid_environment", "prod")
      read = &Settings.selected_environment/0

      log =
        capture_log(fn ->
          assert FailingRead.fail(1, read, :exit) == @unreadable
          assert FailingRead.fail(1, read, :raise) == @unreadable
        end)

      assert log =~ "the setting auth_smartid_environment cannot be read (exit)"
      assert log =~ "cannot be read (DBConnection.ConnectionError)"
      assert read.() == {:ok, :prod}
    end

    test "a read that is refused, not failed, is closed as well" do
      settings_unreadable(cached: false)

      for {name, reader, _default, _stored, _value, closed} <- readers(),
          do: assert({name, reader.()} == {name, closed})
    end
  end

  describe "what a sign-in asks" do
    test "the gate of every route is closed when only the hosts cannot be read" do
      {:ok, _} = PhoenixKitAuthSmartID.enable_system()
      :ok = Settings.set_method_enabled(:smart_id, true)
      assert Gate.open?("shop.example")

      # the switches are still in the cache
      settings_unreadable()
      assert Settings.method_enabled?(:smart_id)
      refute Gate.open?("shop.example")
      refute Gate.visible?(%{host: "shop.example"})
    end

    test "not even the site's own host is named to SK when the list cannot be read" do
      # core takes the address of the endpoint when it cannot read `site_url`
      site = URI.parse(Routes.base_url()).host
      assert Settings.trusted_host?(site)

      settings_unreadable()
      assert URI.parse(Routes.base_url()).host == site
      refute Settings.trusted_host?(site)
    end

    test "no session is created, and the button is off" do
      refute Flow.cap_reached?()
      refute MobileIdFlow.cap_reached?()
      settings_unreadable()

      assert {:error, :daily_cap_reached} = Limits.reserve_session(:demo, :smart_id)
      assert Limits.used_today(:demo, :smart_id) == 0
      assert Flow.cap_reached?()
      assert MobileIdFlow.cap_reached?()

      # a page that reports a failure keeps what it shows; its button refuses at the click
      for shown <- [true, false] do
        assert Flow.cap_reached?(shown) == shown
        assert MobileIdFlow.cap_reached?(shown) == shown
      end
    end

    test "an environment that is stored but unusable still refuses at the click" do
      :ok = Settings.set_method_enabled(:smart_id, true)
      store("auth_smartid_environment", "prod")
      refute Flow.cap_reached?()
      refute MobileIdFlow.cap_reached?()
    end
  end

  describe "an account for an unknown identity" do
    # The Owner exists and the environment is production: the settings decide alone.
    setup do
      owner_fixture()
      %{claim: %{local: false, setup_token: nil}}
    end

    test "no row offers it, the stored value decides", %{claim: claim} do
      assert SignUp.open?(claim, :prod, :smart_id)
      store("allow_registration", "false")
      refute SignUp.open?(claim, :prod, :smart_id)
      store("allow_registration", "true")
      assert SignUp.open?(claim, :prod, :smart_id)
    end

    test "is not decided when whether the site has an Owner cannot be read", %{claim: claim} do
      owner_fixture()
      check = fn -> SignUp.check(claim, :demo, :smart_id) end
      assert check.() == :ok

      for how <- [:raise, :exit],
          do: assert(FailingRead.lose({:one, User}, check, how) == @unreadable)
    end

    test "is offered by each method for itself, below the switch of the site", %{claim: claim} do
      offered = fn ->
        for method <- [:smart_id, :mobile_id], SignUp.open?(claim, :prod, method), do: method
      end

      assert offered.() == [:smart_id, :mobile_id]
      store("auth_smartid_method_smart_id_registration_enabled", "false")
      assert offered.() == [:mobile_id]
      store("auth_smartid_method_mobile_id_registration_enabled", "false")
      store("auth_smartid_method_smart_id_registration_enabled", "true")
      assert offered.() == [:smart_id]
      store("allow_registration", "false")
      assert offered.() == []
    end

    test "is not offered when the switch of the method cannot be read, and that is no decision",
         %{claim: claim} do
      assert SignUp.open?(claim, :prod, :smart_id)
      settings_unreadable()
      # what was read before is in the cache of the node
      assert SignUp.check(claim, :prod, :smart_id) == :ok
      assert SignUp.check(claim, :prod, :mobile_id) == @unreadable
    end

    test "is not offered when the switch cannot be read", %{claim: claim} do
      assert {:ok, _} = Settings.registration_switch(:smart_id)
      assert {:ok, _} = CoreSettings.fetch_setting_cached("enable_organization_accounts")
      assert {:ok, _} = CoreSettings.fetch_setting_cached("registration_account_type")
      settings_unreadable()
      refute SignUp.open?(claim, :prod, :smart_id)
    end

    test "is not offered when it cannot be read whether the site wants organizations only",
         %{claim: claim} do
      store("enable_organization_accounts", "true")
      store("registration_account_type", "organization")
      refute SignUp.open?(claim, :prod, :smart_id)

      PhoenixKit.Cache.clear(:settings)
      assert {:ok, _} = CoreSettings.fetch_setting_cached("allow_registration")
      assert {:ok, _} = Settings.registration_switch(:smart_id)
      settings_unreadable()
      refute SignUp.open?(claim, :prod, :smart_id)
    end

    test "is closed by the site or cannot be told, and never open, whichever read fails", %{
      claim: claim
    } do
      check = fn ->
        PhoenixKit.Cache.clear(:settings)
        SignUp.check(claim, :demo, :smart_id)
      end

      closed = {:error, :registration_closed}
      organizations = [{"enable_organization_accounts", "true"}]
      only = organizations ++ [{"registration_account_type", "organization"}]
      registration = "auth_smartid_method_smart_id_registration_enabled"

      for {stored, answer} <- [
            {[], :ok},
            {organizations, :ok},
            {only, closed},
            {[{"registration_account_type", "person"}, {registration, "true"}], :ok},
            {[{registration, "false"}], closed},
            {[{registration, "true"}, {"allow_registration", "false"}], closed}
          ] do
        for {key, value} <- stored, do: store(key, value)
        {result, keys} = FailingRead.reads(check)
        assert result == answer
        for nth <- 1..length(keys), do: assert(FailingRead.fail(nth, check) == @unreadable)
        # each is read once: there is no further read that could answer otherwise
        assert keys == Enum.uniq(keys)
      end
    end

    test "cannot be told when the Owners cannot be counted, in either environment", %{
      claim: claim
    } do
      Repo.query!("ALTER TABLE #{table("phoenix_kit_user_role_assignments")} RENAME TO away")

      log =
        capture_log(fn ->
          for environment <- [:demo, :prod] do
            assert SignUp.check(claim, environment, :smart_id) == @unreadable
            refute SignUp.open?(claim, environment, :smart_id)
          end
        end)

      assert log =~ "whether the site has an Owner cannot be read (Postgrex.Error)"
    end

    test "the account type is the one core would take, for every stored value" do
      for on <- [nil, "", "true", "false", "junk"],
          type <- [nil, "", "person", "organization", "choice", "junk"] do
        keys = ["enable_organization_accounts", "registration_account_type"]
        Repo.delete_all(from(s in Setting, where: s.key in ^keys))

        for {key, value} <- Enum.zip(keys, [on, type]), value != nil do
          Repo.insert!(%Setting{key: key, value: value})
        end

        PhoenixKit.Cache.clear(:settings)
        core = Auth.registration_account_type()
        assert {on, type, SignUp.account_type()} == {on, type, {:ok, core}}
      end
    end
  end

  describe "production" do
    test "is not usable, and may not be selected, while the switches cannot be read" do
      :ok = Settings.set_method_enabled(:mobile_id, true)
      store("auth_smartid_environment", "prod")
      assert Readiness.production_usable() == {:ok, false}
      :ok = Settings.set_method_enabled(:mobile_id, false)
      assert Readiness.production_usable() == {:ok, true}

      settings_unreadable(cached: false)
      assert Readiness.production_usable() == @unreadable
      assert Readiness.allow_selection() == @unreadable
      assert {:method_switch, nil} in Readiness.failed(Readiness.checks())
      assert Settings.set_environment(:prod) == @unreadable
    end

    test "is not called unusable when its contract could not be read" do
      :ok = Settings.set_method_enabled(:smart_id, true)
      store("auth_smartid_environment", "prod")
      assert Settings.environment() == {:error, :prod_not_available}

      :ok = Settings.set_prod_rp_name("Shop")
      :ok = Settings.set_prod_rp_uuid(@uuid)
      {result, keys} = FailingRead.reads(&Settings.environment/0)
      assert result == {:ok, :prod}
      assert "auth_smartid_prod_rp_uuid" in keys and "auth_smartid_prod_rp_name" in keys

      for nth <- 1..length(keys),
          do: assert(FailingRead.fail(nth, &Settings.environment/0) == @unreadable)
    end

    test "a contract that cannot be read is not one that is missing" do
      settings_unreadable()
      assert Settings.rp_uuid(:prod, :smart_id) == @unreadable
      assert Settings.client_config(:prod, :mobile_id) == @unreadable
    end
  end

  describe "an administrator" do
    defp stored,
      do:
        Map.new(
          Repo.all(
            from(s in Setting,
              where: like(s.key, "auth_smartid_%"),
              select: {s.key, s.value}
            )
          )
        )

    defp module_entries do
      key = PhoenixKitAuthSmartID.module_key()
      Repo.all(from(e in Entry, where: e.module == ^key, select: e.action))
    end

    # The switch of Mobile-ID is off, and cached as off: only the environment is unknown.
    defp live_contract do
      store("auth_smartid_environment", "prod")
      refute Settings.method_switch_on?(:smart_id)
      refute Settings.method_switch_on?(:mobile_id)
    end

    defp registration_keys do
      [
        smart_id: "auth_smartid_method_smart_id_registration_enabled",
        mobile_id: "auth_smartid_method_mobile_id_registration_enabled"
      ]
    end

    test "without the Owner role cannot pass by a failed read, and an Owner changes nothing either" do
      admin = admin_with_permission()
      owner = owner_fixture()
      live_contract()
      for {_method, key} <- registration_keys(), do: store(key, "false")
      before = stored()

      changes = [
        &Admin.set_prod_rp_uuid(&1, @uuid, @rules),
        &Admin.set_mobile_id_prod_rp_uuid(&1, @uuid, @rules),
        &Admin.set_prod_rp_name(&1, "New name", @rules),
        &Admin.set_mobile_id_prod_rp_name(&1, "New name", @rules),
        &Admin.set_method_enabled(&1, :smart_id, true, @rules),
        &Admin.set_method_enabled(&1, :mobile_id, true, @rules),
        &Admin.set_registration_enabled(&1, :smart_id, true, @rules),
        &Admin.set_registration_enabled(&1, :mobile_id, true, @rules)
      ]

      # production is selected: none of it is an Admin's
      for change <- changes, do: assert({:error, :not_allowed} = change.(admin.uuid))

      settings_unreadable()

      for actor <- [admin, owner],
          change <- changes,
          do: assert(change.(actor.uuid) == @unreadable)

      assert Admin.set_environment(owner.uuid, :demo, @rules) == @unreadable
      assert Admin.set_environment(owner.uuid, :prod, @rules) == @unreadable
      assert stored() == before
      assert module_entries() == []
    end

    test "without the Owner role is refused when only the read before the gate fails" do
      admin = admin_with_permission()
      live_contract()
      change = fn -> Admin.set_method_enabled(admin.uuid, :mobile_id, true, @rules) end
      {result, keys} = FailingRead.reads(change)
      assert {:error, :not_allowed} = result
      assert ["auth_smartid_environment", "auth_smartid_method_mobile_id_enabled" | _gate] = keys
      for nth <- [1, 2], do: assert(FailingRead.fail(nth, change) == @unreadable)
      for nth <- 3..length(keys)//1, do: assert({:error, _} = FailingRead.fail(nth, change))
      refute Map.has_key?(stored(), "auth_smartid_method_mobile_id_enabled")
    end

    test "does not switch registration while it cannot be read whether sign-in is on" do
      admin = admin_with_permission()
      :ok = Settings.set_method_enabled(:mobile_id, true)
      before = stored()
      sign_in = "auth_smartid_method_mobile_id_enabled"
      registration = registration_keys()[:mobile_id]

      for {enabled, decisive} <- [
            {true, ["auth_smartid_environment", registration, sign_in]},
            {false, [sign_in]}
          ] do
        # the cache is cold each time, so the reads are the same ones
        change = fn ->
          PhoenixKit.Cache.clear(:settings)
          Admin.set_registration_enabled(admin.uuid, :mobile_id, enabled, @rules)
        end

        {:ok, keys} = FailingRead.reads(change)
        Repo.delete_all(from(s in Setting, where: s.key == ^registration))

        for key <- decisive do
          nth = Enum.find_index(keys, &(&1 == key)) + 1
          assert {key, FailingRead.fail(nth, change)} == {key, @unreadable}
          assert stored() == before
        end
      end
    end

    test "the setter itself does not switch a method on without the checklist" do
      live_contract()
      settings_unreadable()
      assert Settings.set_method_enabled(:mobile_id, true) == @unreadable
      refute Map.has_key?(stored(), "auth_smartid_method_mobile_id_enabled")
    end

    test "a method can still be switched off" do
      admin = admin_with_permission()
      :ok = Settings.set_method_enabled(:smart_id, true)
      settings_unreadable()
      assert :ok = Admin.set_method_enabled(admin.uuid, :smart_id, false, @rules)
      assert %{"auth_smartid_method_smart_id_enabled" => "false"} = stored()
    end

    test "the revocation check is not changed from a mode nobody could read" do
      admin = admin_with_permission()
      assert :ok = Admin.set_ocsp_mode(admin.uuid, :off, @rules)
      # one that goes through is logged: the empty lists of this file mean something
      assert ["auth_smartid." <> _] = before = module_entries()
      settings_unreadable()
      assert Admin.set_ocsp_mode(admin.uuid, :enforce, @rules) == @unreadable
      assert %{"auth_smartid_ocsp_mode" => "off"} = stored()
      assert module_entries() == before
    end

    test "clearing the list of hosts does not say it is done" do
      :ok = Settings.set_allowed_hosts(["shop.example"])
      settings_unreadable()
      assert Settings.set_allowed_hosts([]) == @unreadable
      assert %{"auth_smartid_allowed_hosts" => "shop.example"} = stored()
    end
  end

  describe "the expiry check" do
    # the demo Smart-ID pin ends 2027-03-21
    @pin_near ~U[2027-03-01 05:17:00Z]

    defp told, do: Repo.all(from(n in Notification, select: n.uuid))

    setup do
      owner_fixture()
      {:ok, _} = PhoenixKitAuthSmartID.enable_system()
      :ok = Settings.set_method_enabled(:smart_id, true)
      # both are in the cache now, the switch that is off too
      assert Settings.method_enabled?(:smart_id)
      refute Settings.method_enabled?(:mobile_id)
      :ok
    end

    test "tells nothing while the environment cannot be read, and does while it can" do
      settings_unreadable()
      assert Expiry.check(now: @pin_near) == @unreadable
      assert told() == []

      settings_readable()
      assert {:signalled, _} = Expiry.check(now: @pin_near)
      assert [_] = told()
    end

    test "is not 'off' while the switches cannot be read" do
      settings_unreadable(cached: false)
      assert Expiry.check(now: @pin_near) == @unreadable
      assert told() == []
    end

    test "the job says so by a category and succeeds" do
      settings_unreadable(cached: false)

      log = capture_log(fn -> assert :ok = CheckExpiry.perform(%Oban.Job{}) end)

      assert log =~ "expiry check failed (settings_unreadable)"
    end
  end

  # Another node has written the row: this one still holds the copy it read before.
  describe "a switch that was changed on another node" do
    defp elsewhere(method, on?) do
      key = "auth_smartid_method_#{method}_enabled"
      assert Settings.method_switch_on?(method) == not on?

      {1, _} =
        Repo.update_all(from(s in Setting, where: s.key == ^key), set: [value: to_string(on?)])

      # the public pages keep the copy
      assert Settings.method_switch_on?(method) == not on?
    end

    setup do
      :ok = Settings.set_method_enabled(:mobile_id, true)
      store("auth_smartid_environment", "prod")
      :ok
    end

    test "a method that the Owner has switched off is not brought live by anybody else" do
      admin = admin_with_permission()
      owner = owner_fixture()
      change = &Admin.set_method_enabled(&1, :mobile_id, true, @rules)
      # it is on: nothing is brought live
      assert :ok = change.(admin.uuid)
      before = module_entries()
      elsewhere(:mobile_id, false)

      assert {:error, :not_allowed} = change.(admin.uuid)
      # and by the Owner with the checklist only
      assert {:error, {:prod_not_ready, failed}} = change.(owner.uuid)
      assert {:rp_uuid, :mobile_id} in failed
      assert {:error, {:prod_not_ready, _}} = Settings.set_method_enabled(:mobile_id, true)
      assert %{"auth_smartid_method_mobile_id_enabled" => "false"} = stored()
      assert module_entries() == before
    end

    test "registration that the Owner has switched off is not brought live by anybody else" do
      admin = admin_with_permission()
      key = registration_keys()[:mobile_id]
      change = fn -> Admin.set_registration_enabled(admin.uuid, :mobile_id, true, @rules) end
      # it is on: nothing is brought live
      assert :ok = change.()
      assert Settings.registration_switch(:mobile_id) == {:ok, true}
      Repo.update_all(from(s in Setting, where: s.key == ^key), set: [value: "false"])

      assert Settings.registration_switch(:mobile_id) == {:ok, true}
      assert {:error, :not_allowed} = change.()
      assert %{^key => "false"} = stored()
    end

    test "registration is not switched for a method whose sign-in is off there" do
      owner = owner_fixture()
      elsewhere(:mobile_id, false)

      for enabled <- [true, false] do
        assert {:error, :sign_in_off} =
                 Admin.set_registration_enabled(owner.uuid, :mobile_id, enabled, @rules)
      end

      refute Map.has_key?(stored(), registration_keys()[:mobile_id])
    end

    test "a method that was switched on there counts when production is selected here" do
      :ok = Settings.set_method_enabled(:mobile_id, false)
      elsewhere(:mobile_id, true)

      assert {:error, {:prod_not_ready, failed}} = Readiness.allow_selection()
      assert {:rp_uuid, :mobile_id} in failed
      assert Enum.any?(Readiness.checks(), &(&1.method == :mobile_id))
    end

    test "the settings page shows what is stored" do
      {:ok, _} = PhoenixKitAuthSmartID.enable_system()
      assert {:ok, true} = Settings.switch(:module)
      assert {:ok, %{module_on?: true, methods_on: [:mobile_id]}} = Settings.overview()
      for {_method, key} <- registration_keys(), do: store(key, "true")
      assert {:ok, %{registrations_on: [:smart_id, :mobile_id]}} = Settings.overview()

      elsewhere(:mobile_id, false)

      from(s in Setting, where: s.key in ^Keyword.values(registration_keys()))
      |> Repo.update_all(set: [value: "false"])

      from(s in Setting, where: s.key == "auth_smartid_enabled")
      |> Repo.update_all(set: [value: "false"])

      assert {:ok, true} = Settings.switch(:module)
      assert {:ok, %{module_on?: false, methods_on: []}} = Settings.overview()
      assert {:ok, %{registrations_on: []}} = Settings.overview()
    end
  end
end
