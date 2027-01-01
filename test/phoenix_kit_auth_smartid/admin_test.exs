defmodule PhoenixKitAuthSmartID.AdminTest do
  # Who may do what on the settings page: the one gate, the Owner-only
  # rule and its audit entry, the write-only UUID, and an administrator
  # removing someone's Smart-ID.
  use PhoenixKitAuthSmartID.DataCase, async: false

  import PhoenixKitAuthSmartID.AdminFixtures
  import Swoosh.TestAssertions

  alias PhoenixKit.Activity.Entry
  alias PhoenixKit.Admin.Events
  alias PhoenixKit.Notifications.Notification
  alias PhoenixKit.Users.ActiveRole
  alias PhoenixKit.Users.Auth
  alias PhoenixKit.Users.Permissions
  alias PhoenixKit.Users.Roles
  alias PhoenixKitAuthSmartID.Admin
  alias PhoenixKitAuthSmartID.Identities
  alias PhoenixKitAuthSmartID.Schemas.LinkedIdentity
  alias PhoenixKitAuthSmartID.Settings

  @rules [impersonated: false]

  setup do
    {:ok, _} = start_supervised(PhoenixKit.ModuleRegistry)
    :ok
  end

  defp entries(action), do: Repo.all(from(e in Entry, where: e.action == ^action))
  defp notices(user), do: Repo.all(from(n in Notification, where: n.recipient_uuid == ^user.uuid))
  defp links(user), do: Repo.all(from(l in LinkedIdentity, where: l.user_uuid == ^user.uuid))

  defp linked_user do
    user = confirmed_user_fixture()
    {:ok, _} = Identities.link(user, identity_fixture(), :demo)
    user
  end

  # a link made while the account was still an ordinary one, then promoted
  defp promoted("Owner") do
    user = linked_user()
    {:ok, _} = Roles.grant_owner(user)
    user
  end

  defp promoted(role) do
    user = linked_user()
    {:ok, _} = Roles.assign_role(user, role)
    user
  end

  describe "the permission is registered" do
    test "as the key of the settings page, and the page is tied to it" do
      assert %{key: "auth_smartid"} = PhoenixKitAuthSmartID.permission_metadata()
      assert Admin.permission() == "auth_smartid"
      assert [tab] = PhoenixKitAuthSmartID.settings_tabs()
      assert tab.permission == "auth_smartid"
      assert tab.live_view == {PhoenixKitAuthSmartID.Web.SettingsLive, :index}
      assert tab.parent == :admin_settings
    end
  end

  # Queries on the role tables that run in this process while `fun` does.
  def count_role_query(_event, _measurements, %{query: query}, %{test: test, ref: ref}) do
    if self() == test and query =~ "phoenix_kit_user_role", do: send(test, {:role_query, ref})
  end

  defp role_queries(fun) do
    ref = make_ref()
    id = {__MODULE__, ref}

    :ok =
      :telemetry.attach(
        id,
        [:phoenix_kit_auth_smartid, :test, :repo, :query],
        &__MODULE__.count_role_query/4,
        %{test: self(), ref: ref}
      )

    try do
      fun.()
    after
      :telemetry.detach(id)
    end

    drain_role_queries(ref, 0)
  end

  defp drain_role_queries(ref, count) do
    receive do
      {:role_query, ^ref} -> drain_role_queries(ref, count + 1)
    after
      0 -> count
    end
  end

  defp rename(user, email) do
    {1, _} =
      Repo.update_all(
        from(u in PhoenixKit.Users.Auth.User, where: u.uuid == ^user.uuid),
        set: [email: email]
      )

    %{user | email: email}
  end

  describe "authorize/3" do
    test "an Owner is allowed (positive control)" do
      owner = owner_fixture()
      assert {:ok, %{uuid: uuid}} = Admin.authorize(owner.uuid, :settings, @rules)
      assert uuid == owner.uuid
    end

    test "an Admin holding the permission is allowed (positive control)" do
      admin = admin_with_permission()
      assert {:ok, _} = Admin.authorize(admin.uuid, :settings, @rules)
    end

    test "a custom role that holds only auth_smartid is allowed (positive control)" do
      user = user_with_role_holding(["auth_smartid"])
      assert {:ok, _} = Admin.authorize(user.uuid, :settings, @rules)
    end

    test "an Admin whose role does not hold the permission is refused" do
      admin = admin_without_permission()
      assert {:error, :not_allowed} = Admin.authorize(admin.uuid, :settings, @rules)
    end

    test "a role that holds another permission is refused" do
      user = user_with_role_holding(["users"])
      assert {:error, :not_allowed} = Admin.authorize(user.uuid, :settings, @rules)
    end

    test "an ordinary user, an unknown uuid and nil are refused" do
      user = user_fixture()
      assert {:error, :not_allowed} = Admin.authorize(user.uuid, :settings, @rules)
      assert {:error, :not_allowed} = Admin.authorize(Ecto.UUID.generate(), :settings, @rules)
      assert {:error, :not_allowed} = Admin.authorize(nil, :settings, @rules)
    end

    test "the permission is judged now: taking it away ends the actions of an open page" do
      admin = admin_with_permission()
      assert {:ok, _} = Admin.authorize(admin.uuid, :settings, @rules)

      role = Roles.get_role_by_name("Admin")
      :ok = Permissions.revoke_permission(role.uuid, "auth_smartid")

      assert {:error, :not_allowed} = Admin.authorize(admin.uuid, :settings, @rules)
    end

    test "a deactivated account is refused even with the permission" do
      owner = owner_fixture()

      Repo.update_all(from(u in PhoenixKit.Users.Auth.User, where: u.uuid == ^owner.uuid),
        set: [is_active: false]
      )

      assert {:error, :not_allowed} = Admin.authorize(owner.uuid, :settings, @rules)
    end

    test "a borrowed session is refused, and so is a caller that does not say it is not borrowed" do
      owner = owner_fixture()
      assert {:error, :impersonated} = Admin.authorize(owner.uuid, :settings, impersonated: true)
      assert {:error, :impersonated} = Admin.authorize(owner.uuid, :settings, [])
      assert {:error, :impersonated} = Admin.authorize(owner.uuid, :settings, impersonated: nil)
    end
  end

  describe "authorize/3 for a session that acts as one of several roles" do
    # With the role switcher on, a session acts as ONE of the switchable roles
    # the account holds, and that rides on the session token. An account read by
    # its uuid acts as its default role (the first one), so the gate must read
    # the actor through the session to judge what the page was opened with.
    setup do
      {:ok, _} = PhoenixKit.Settings.update_setting("role_switcher_enabled", "true")
      :ok
    end

    defp acting_as(user, role_name) do
      token = Auth.generate_user_session_token(user)
      role = Roles.get_role_by_name(role_name)
      assert {:ok, _} = ActiveRole.switch(Auth.get_user_by_session_token(token), token, role.uuid)
      token
    end

    defp seller do
      name = "Seller #{System.unique_integer([:positive])}"
      {:ok, _} = Roles.create_role(%{name: name})
      name
    end

    test "an Admin acting as a role without the permission is refused, though the Admin role holds it" do
      admin = admin_with_permission()
      seller = seller()
      {:ok, _} = Roles.assign_role(admin, seller)
      token = acting_as(admin, seller)

      # the account itself (the default role, Admin) holds the permission
      assert {:ok, _} = Admin.authorize(admin.uuid, :settings, @rules)

      assert {:error, :not_allowed} =
               Admin.authorize(admin.uuid, :settings, @rules ++ [session_token: token])
    end

    test "an Owner acting as another role may not make an Owner-only change" do
      owner = owner_fixture()
      seller = seller()
      {:ok, role} = Roles.create_role(%{name: seller <> " x"})
      :ok = Permissions.set_permissions(role.uuid, ["auth_smartid"])
      {:ok, _} = Roles.assign_role(owner, role.name)
      token = acting_as(owner, role.name)

      assert {:ok, _} = Admin.authorize(owner.uuid, :environment, @rules)

      assert {:error, :not_allowed} =
               Admin.authorize(owner.uuid, :environment, @rules ++ [session_token: token])

      # the same session still may do what its acting role holds
      assert {:ok, _} = Admin.authorize(owner.uuid, :settings, @rules ++ [session_token: token])
    end

    test "an account that acts as the role that holds the permission is allowed (positive control)" do
      admin = admin_with_permission()
      seller = seller()
      {:ok, _} = Roles.assign_role(admin, seller)
      token = acting_as(admin, "Admin")

      assert {:ok, _} =
               Admin.authorize(admin.uuid, :settings, @rules ++ [session_token: token])
    end

    test "a token that is gone, that is another account's, or missing refuses" do
      admin = admin_with_permission()
      other = admin_with_permission()
      token = Auth.generate_user_session_token(admin)

      assert {:ok, _} = Admin.authorize(admin.uuid, :settings, @rules ++ [session_token: token])

      assert {:error, :not_allowed} =
               Admin.authorize(other.uuid, :settings, @rules ++ [session_token: token])

      Auth.delete_user_session_token(token)

      assert {:error, :not_allowed} =
               Admin.authorize(admin.uuid, :settings, @rules ++ [session_token: token])

      assert {:error, :not_allowed} =
               Admin.authorize(admin.uuid, :settings, @rules ++ [session_token: nil])
    end
  end

  describe "settings changes" do
    test "without permission nothing is written, and with it the history names the actor" do
      refused = admin_without_permission()
      :ok = Settings.set_method_enabled(:smart_id, true)
      assert {:error, :not_allowed} = Admin.set_method_enabled(refused.uuid, false, @rules)
      assert Settings.method_switch_on?(:smart_id)

      before = Settings.daily_cap()

      assert {:error, :not_allowed} =
               Admin.save_settings(
                 refused.uuid,
                 %{"hosts" => "", "countries" => "EE", "daily_cap" => "7", "rp_name" => "X"},
                 @rules
               )

      assert Settings.daily_cap() == before
    end

    test "save_settings stores the lists, the cap and the name, and records the actor" do
      admin = admin_with_permission()

      assert :ok =
               Admin.save_settings(
                 admin.uuid,
                 %{
                   "hosts" => "Shop.Example.org, other.example",
                   "countries" => "ee, lv",
                   "daily_cap" => "123",
                   "rp_name" => " My Shop "
                 },
                 @rules
               )

      assert Settings.allowed_hosts() == {:ok, ["shop.example.org", "other.example"]}
      assert Settings.allowed_countries() == ["EE", "LV"]
      assert Settings.daily_cap() == 123
      assert Settings.rp_name() == "My Shop"

      changed =
        Repo.all(
          from(e in Entry,
            where: e.action == "setting.changed" and e.actor_uuid == ^admin.uuid
          )
        )

      assert length(changed) >= 4
    end

    test "an invalid field names itself and nothing at all is written" do
      admin = admin_with_permission()
      cap = Settings.daily_cap()
      countries = Settings.allowed_countries()

      assert {:error, errors} =
               Admin.save_settings(
                 admin.uuid,
                 %{
                   "hosts" => "bad host!",
                   "countries" => "EE",
                   "daily_cap" => "many",
                   "rp_name" => ""
                 },
                 @rules
               )

      assert errors == %{hosts: :invalid_host, daily_cap: :invalid_cap, rp_name: :invalid_rp_name}
      assert Settings.daily_cap() == cap
      assert Settings.allowed_countries() == countries
      assert Settings.allowed_hosts() == {:ok, []}
    end

    test "the module and the method switches work for a permitted actor and are refused from a borrowed session" do
      admin = admin_with_permission()
      :ok = Settings.set_method_enabled(:smart_id, true)
      assert :ok = Admin.set_method_enabled(admin.uuid, false, @rules)
      refute Settings.method_switch_on?(:smart_id)
      assert :ok = Admin.set_method_enabled(admin.uuid, true, @rules)
      assert Settings.method_switch_on?(:smart_id)

      assert {:error, :impersonated} =
               Admin.set_method_enabled(admin.uuid, false, impersonated: true)

      assert Settings.method_switch_on?(:smart_id)

      assert :ok = Admin.set_module_enabled(admin.uuid, true, @rules)
      assert PhoenixKitAuthSmartID.enabled?()
      assert :ok = Admin.set_module_enabled(admin.uuid, false, @rules)
      refute PhoenixKitAuthSmartID.enabled?()
    end

    test "registration is switched by whoever holds the permission, under their name" do
      admin = admin_with_permission()
      :ok = Settings.set_method_enabled(:mobile_id, true)

      for enabled <- [false, true] do
        assert :ok = Admin.set_registration_enabled(admin.uuid, :mobile_id, enabled, @rules)
        assert Settings.registration_switch(:mobile_id) == {:ok, enabled}
      end

      changes =
        for %{actor_uuid: actor, metadata: %{"key" => key}} <- entries("setting.changed"),
            key == "auth_smartid_method_mobile_id_registration_enabled",
            do: actor

      assert changes == [admin.uuid, admin.uuid]
      # nothing went live: the demo is selected
      assert entries("auth_smartid.registration_enabled_in_production") == []

      assert {:error, :impersonated} =
               Admin.set_registration_enabled(admin.uuid, :mobile_id, false, impersonated: true)

      for other <- [admin_without_permission(), confirmed_user_fixture()] do
        assert {:error, :not_allowed} =
                 Admin.set_registration_enabled(other.uuid, :mobile_id, false, @rules)
      end

      assert Settings.registration_switch(:mobile_id) == {:ok, true}
    end

    test "registration is not switched while sign-in by the method is off" do
      admin = admin_with_permission()

      for enabled <- [true, false] do
        assert {:error, :sign_in_off} =
                 Admin.set_registration_enabled(admin.uuid, :mobile_id, enabled, @rules)
      end

      assert Settings.registration_switch(:mobile_id, :table) == {:ok, true}
    end

    test "the master switch tells the open admin pages, as core's modules page does" do
      admin = admin_with_permission()
      :ok = Events.subscribe_to_modules()

      assert :ok = Admin.set_module_enabled(admin.uuid, true, @rules)
      assert_receive {:module_enabled, "auth_smartid"}
      assert :ok = Admin.set_module_enabled(admin.uuid, false, @rules)
      assert_receive {:module_disabled, "auth_smartid"}

      # a refused call tells nobody
      assert {:error, :impersonated} = Admin.set_module_enabled(admin.uuid, true, [])
      refute_receive {:module_enabled, _}, 50
    end
  end

  describe "the production relying party UUID" do
    @uuid "6f0c1c52-8a31-4d0b-9f0e-5d3b0a2e7c11"

    test "is stored, reported only as set, and never appears in the activity log" do
      admin = admin_with_permission()
      refute Settings.prod_rp_uuid_set?()

      assert :ok = Admin.set_prod_rp_uuid(admin.uuid, @uuid, @rules)

      assert Settings.prod_rp_uuid_set?()
      assert [entry] = entries("auth_smartid.rp_uuid_changed")
      assert entry.actor_uuid == admin.uuid
      refute inspect(entry) =~ @uuid

      everything = Repo.all(from(e in Entry, select: e.metadata)) |> inspect()
      refute everything =~ @uuid
    end

    test "a value that is not a UUID is refused and the stored one is kept" do
      admin = admin_with_permission()
      :ok = Admin.set_prod_rp_uuid(admin.uuid, @uuid, @rules)

      assert {:error, :invalid_rp_uuid} = Admin.set_prod_rp_uuid(admin.uuid, "nonsense", @rules)
      assert Settings.prod_rp_uuid_set?()
      assert entries("auth_smartid.rp_uuid_changed") |> length() == 1
    end

    test "is refused without the permission" do
      refused = admin_without_permission()
      assert {:error, :not_allowed} = Admin.set_prod_rp_uuid(refused.uuid, @uuid, @rules)
      refute Settings.prod_rp_uuid_set?()
    end
  end

  describe "Mobile-ID: its switch and its own production contract" do
    @mid_uuid "7a1d2e63-9b42-4e1c-8a1f-6e4c1b3d8f22"

    test "the switch is the method's own, needs the permission and records the actor" do
      admin = admin_with_permission()
      :ok = Settings.set_method_enabled(:smart_id, true)

      assert :ok = Admin.set_method_enabled(admin.uuid, :mobile_id, true, @rules)
      assert Settings.method_switch_on?(:mobile_id)
      assert Settings.method_switch_on?(:smart_id)

      assert :ok = Admin.set_method_enabled(admin.uuid, :mobile_id, false, @rules)
      refute Settings.method_switch_on?(:mobile_id)
      assert Settings.method_switch_on?(:smart_id)

      assert Repo.exists?(
               from(e in Entry,
                 where: e.action == "setting.changed" and e.actor_uuid == ^admin.uuid
               )
             )

      # the permission is taken from the role: the same call is refused
      refused = admin_without_permission()

      assert {:error, :not_allowed} =
               Admin.set_method_enabled(refused.uuid, :mobile_id, true, @rules)

      refute Settings.method_switch_on?(:mobile_id)
    end

    test "a borrowed session cannot switch it" do
      admin = admin_with_permission()

      assert {:error, :impersonated} =
               Admin.set_method_enabled(admin.uuid, :mobile_id, true, impersonated: true)

      refute Settings.method_switch_on?(:mobile_id)
    end

    test "the production UUID is its own: stored encrypted, never in the log, Smart-ID's untouched" do
      admin = admin_with_permission()
      refute Settings.mobile_id_prod_rp_uuid_set?()

      assert :ok = Admin.set_mobile_id_prod_rp_uuid(admin.uuid, @mid_uuid, @rules)

      assert Settings.mobile_id_prod_rp_uuid_set?()
      refute Settings.prod_rp_uuid_set?()
      assert {:ok, @mid_uuid} = Settings.rp_uuid(:prod, :mobile_id)
      assert [entry] = entries("auth_smartid.mobile_id_rp_uuid_changed")
      assert entry.actor_uuid == admin.uuid

      everything = Repo.all(from(e in Entry, select: e.metadata)) |> inspect()
      refute everything =~ @mid_uuid
    end

    test "a value that is not a UUID is refused, and so is a user without the permission" do
      admin = admin_with_permission()

      assert {:error, :invalid_rp_uuid} =
               Admin.set_mobile_id_prod_rp_uuid(admin.uuid, "nonsense", @rules)

      refused = admin_without_permission()

      assert {:error, :not_allowed} =
               Admin.set_mobile_id_prod_rp_uuid(refused.uuid, @mid_uuid, @rules)

      refute Settings.mobile_id_prod_rp_uuid_set?()
    end

    test "the production name is its own and Smart-ID's name is untouched" do
      admin = admin_with_permission()
      before = Settings.rp_name()

      assert :ok = Admin.set_mobile_id_prod_rp_name(admin.uuid, " Shop Mobile ", @rules)
      assert Settings.mobile_id_prod_rp_name() == "Shop Mobile"
      assert Settings.rp_name() == before

      assert {:error, :invalid_rp_name} =
               Admin.set_mobile_id_prod_rp_name(admin.uuid, "  ", @rules)

      refused = admin_without_permission()
      assert {:error, :not_allowed} = Admin.set_mobile_id_prod_rp_name(refused.uuid, "X", @rules)
      assert Settings.mobile_id_prod_rp_name() == "Shop Mobile"
    end

    test "the Smart-ID production name is its own, the demo name and Mobile-ID's are untouched" do
      admin = admin_with_permission()
      demo_name = Settings.rp_name()

      assert :ok = Admin.set_prod_rp_name(admin.uuid, " Shop Smart ", @rules)
      assert Settings.prod_rp_name() == "Shop Smart"
      assert Settings.rp_name() == demo_name
      assert Settings.mobile_id_prod_rp_name() == nil

      assert {:error, :invalid_rp_name} = Admin.set_prod_rp_name(admin.uuid, "  ", @rules)

      assert {:error, :impersonated} = Admin.set_prod_rp_name(admin.uuid, "X", impersonated: true)

      refused = admin_without_permission()
      assert {:error, :not_allowed} = Admin.set_prod_rp_name(refused.uuid, "X", @rules)
      assert Settings.prod_rp_name() == "Shop Smart"
    end

    test "an administrator's removal of a link made by Mobile-ID tells the person in Mobile-ID's words" do
      admin = admin_with_permission()
      target = confirmed_user_fixture()

      {:ok, link} =
        Identities.link(
          target,
          identity_fixture(method: :mobile_id, certificate_level: "MOBILE_ID"),
          :demo
        )

      assert :ok = Admin.unlink(admin.uuid, target.uuid, link.uuid, @rules)

      assert Enum.any?(
               notices(target),
               &(&1.metadata["notification_text"] =~ "removed Mobile-ID")
             )

      assert [entry] = entries("auth_smartid.unlinked_by_admin")
      assert entry.metadata["method"] == "mobile_id"
    end
  end

  describe "the environment is for the Owner" do
    test "the Owner-only changes are in one list" do
      assert Admin.owner_only() == [:environment, :live_contract]
    end

    test "an Admin who holds the permission may not change the environment" do
      admin = admin_with_permission()
      assert {:error, :not_allowed} = Admin.authorize(admin.uuid, :environment, @rules)
      assert {:error, :not_allowed} = Admin.set_environment(admin.uuid, :demo, @rules)
      assert entries("auth_smartid.environment_changed") == []
    end

    test "a custom role that holds the permission may not either" do
      user = user_with_role_holding(["auth_smartid"])
      assert {:error, :not_allowed} = Admin.authorize(user.uuid, :environment, @rules)
    end

    test "in production the contracts are the Owner's too: every sign-in runs on them" do
      admin = admin_with_permission()
      owner = owner_fixture()
      other = "11111111-2222-4333-8444-555555555555"

      setters = [
        {&Admin.set_prod_rp_uuid/3, other},
        {&Admin.set_mobile_id_prod_rp_uuid/3, other},
        {&Admin.set_prod_rp_name/3, "New name"},
        {&Admin.set_mobile_id_prod_rp_name/3, "New name"}
      ]

      # in the demo the permission is enough: nothing runs on them yet
      for {set, value} <- setters, do: assert(:ok = set.(admin.uuid, value, @rules))

      {:ok, _} = PhoenixKit.Settings.update_setting("auth_smartid_environment", "prod")

      for {set, value} <- setters do
        assert {:error, :not_allowed} = set.(admin.uuid, value, @rules)
        assert :ok = set.(owner.uuid, value, @rules)
      end
    end

    test "a change of a contract's name is in the activity log" do
      admin = admin_with_permission()
      assert :ok = Admin.set_prod_rp_name(admin.uuid, "Shop", @rules)
      assert :ok = Admin.set_mobile_id_prod_rp_name(admin.uuid, "Shop", @rules)

      assert [%{actor_uuid: actor}] = entries("auth_smartid.rp_name_changed")
      assert actor == admin.uuid
      assert [_] = entries("auth_smartid.mobile_id_rp_name_changed")
    end

    test "the Owner passes the gate" do
      owner = owner_fixture()
      assert {:ok, _} = Admin.authorize(owner.uuid, :environment, @rules)
    end

    test "a borrowed session of an Owner may not" do
      owner = owner_fixture()

      assert {:error, :impersonated} =
               Admin.set_environment(owner.uuid, :demo, impersonated: true)
    end

    test "production is refused for the Owner while the checklist fails, with the failed items, and nothing is written" do
      owner = owner_fixture()

      assert {:error, {:prod_not_ready, failed}} =
               Admin.set_environment(owner.uuid, :prod, @rules)

      assert {:method_switch, nil} in failed
      assert {:ok, :demo} = Settings.environment()
      assert entries("auth_smartid.environment_changed") == []
    end

    test "a change that does change the environment is written to the activity log" do
      owner = owner_fixture()
      # the one thing that can differ today is an unset value against "demo"
      Settings.set_environment(:demo)

      # a stored production that is not usable (no method has a contract)
      :ok = Settings.set_method_enabled(:smart_id, true)
      {:ok, _} = PhoenixKit.Settings.update_setting("auth_smartid_environment", "prod")
      assert {:error, :prod_not_available} = Settings.environment()

      assert :ok = Admin.set_environment(owner.uuid, :demo, @rules)

      assert [entry] = entries("auth_smartid.environment_changed")
      assert entry.actor_uuid == owner.uuid
      assert entry.metadata["to"] == "demo"
    end
  end

  describe "set_ocsp_mode/3" do
    test "an Admin who holds the permission sets it, the change is audited with both values" do
      admin = admin_with_permission()
      assert Settings.ocsp_mode() == :enforce

      assert :ok = Admin.set_ocsp_mode(admin.uuid, :off, @rules)
      assert Settings.ocsp_mode() == :off

      assert [entry] = entries("auth_smartid.ocsp_mode_changed")
      assert entry.actor_uuid == admin.uuid
      assert entry.metadata == %{"from" => "enforce", "to" => "off"}

      # the same value again changes nothing and says nothing
      assert :ok = Admin.set_ocsp_mode(admin.uuid, :off, @rules)
      assert [_] = entries("auth_smartid.ocsp_mode_changed")
    end

    test "is for the demo: in production nothing is stored" do
      admin = admin_with_permission()
      {:ok, _} = PhoenixKit.Settings.update_setting("auth_smartid_environment", "prod")

      assert {:error, :demo_only} = Admin.set_ocsp_mode(admin.uuid, :off, @rules)
      assert Settings.ocsp_mode() == :enforce
      assert entries("auth_smartid.ocsp_mode_changed") == []
    end

    test "refuses what is not a mode, and who may not" do
      admin = admin_with_permission()
      assert {:error, :invalid_mode} = Admin.set_ocsp_mode(admin.uuid, :sometimes, @rules)
      assert {:error, :invalid_mode} = Admin.set_ocsp_mode(admin.uuid, "off", @rules)

      assert {:error, :impersonated} = Admin.set_ocsp_mode(admin.uuid, :off, impersonated: true)

      # (taking the permission from the Admin role takes it from `admin` too)
      nobody = admin_without_permission()
      assert {:error, :not_allowed} = Admin.set_ocsp_mode(nobody.uuid, :off, @rules)
      assert Settings.ocsp_mode() == :enforce
      assert entries("auth_smartid.ocsp_mode_changed") == []
    end
  end

  describe "production" do
    @uuid "11111111-2222-4333-8444-555555555555"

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

    defp prod_ready do
      probe_with(fn _method -> {:ok, :unknown} end)
      :ok = Settings.set_method_enabled(:smart_id, true)
      :ok = Settings.set_prod_rp_uuid(@uuid)
      :ok = Settings.set_prod_rp_name("Shop Smart-ID")
    end

    test "the Owner selects it when the checklist passes, and it is written to the activity log" do
      owner = owner_fixture()
      prod_ready()

      assert :ok = Admin.set_environment(owner.uuid, :prod, @rules)
      assert {:ok, :prod} = Settings.environment()

      assert [entry] = entries("auth_smartid.environment_changed")
      assert entry.actor_uuid == owner.uuid
      assert entry.metadata == %{"from" => "demo", "to" => "prod"}
      refute inspect(entry.metadata) =~ @uuid
    end

    test "an Admin with the permission and no Owner role is refused even when everything is ready" do
      admin = admin_with_permission()
      prod_ready()

      assert {:error, :not_allowed} = Admin.set_environment(admin.uuid, :prod, @rules)
      assert {:ok, :demo} = Settings.environment()
      assert entries("auth_smartid.environment_changed") == []
    end

    test "a borrowed session of the Owner is refused even when everything is ready" do
      owner = owner_fixture()
      prod_ready()

      assert {:error, :impersonated} =
               Admin.set_environment(owner.uuid, :prod, impersonated: true)

      assert {:ok, :demo} = Settings.environment()
    end

    test "the decision is made inside the call: a probe that fails refuses, whatever was shown before" do
      owner = owner_fixture()
      prod_ready()
      probe_with(fn _method -> {:error, :ocsp_unreachable} end)

      assert {:error, {:prod_not_ready, [{:ocsp, :smart_id}]}} =
               Admin.set_environment(owner.uuid, :prod, @rules)

      assert {:ok, :demo} = Settings.environment()
      assert entries("auth_smartid.environment_changed") == []
    end

    test "identities linked in demo keep production from being selected, ready or not" do
      owner = owner_fixture()
      _ = linked_user()
      prod_ready()

      assert {:error, :links_in_other_environment} =
               Admin.set_environment(owner.uuid, :prod, @rules)

      assert {:ok, :demo} = Settings.environment()
    end

    test "going back to demo is never blocked by readiness, and the probe is not even asked" do
      owner = owner_fixture()
      prod_ready()
      assert :ok = Admin.set_environment(owner.uuid, :prod, @rules)

      # everything that made it ready is gone, and SK cannot be reached
      probe_with(fn _method -> raise "the probe must not be asked on the way back" end)
      :ok = Settings.set_method_enabled(:smart_id, false)
      {:ok, _} = PhoenixKit.Settings.update_setting("auth_smartid_prod_rp_name", "DEMO")
      PhoenixKit.Cache.clear(:settings)

      assert :ok = Admin.set_environment(owner.uuid, :demo, @rules)
      assert {:ok, :demo} = Settings.environment()

      assert [_, entry] =
               entries("auth_smartid.environment_changed") |> Enum.sort_by(& &1.inserted_at)

      assert entry.metadata == %{"from" => "prod", "to" => "demo"}
    end

    test "the audit entry of leaving an unusable production still says prod, not an error word" do
      owner = owner_fixture()
      prod_ready()
      assert :ok = Admin.set_environment(owner.uuid, :prod, @rules)
      {:ok, _} = PhoenixKit.Settings.update_setting("auth_smartid_prod_rp_name", "DEMO")
      PhoenixKit.Cache.clear(:settings)
      assert {:error, :prod_not_available} = Settings.environment()

      assert :ok = Admin.set_environment(owner.uuid, :demo, @rules)

      assert [_, entry] =
               entries("auth_smartid.environment_changed") |> Enum.sort_by(& &1.inserted_at)

      assert entry.metadata["from"] == "prod"
    end

    test "a selected production whose contract stops being usable fails closed, not into demo" do
      owner = owner_fixture()
      prod_ready()
      assert :ok = Admin.set_environment(owner.uuid, :prod, @rules)

      {:ok, _} = PhoenixKit.Settings.update_setting("auth_smartid_prod_rp_uuid", "")
      PhoenixKit.Cache.clear(:settings)

      assert {:error, :prod_not_available} = Settings.environment()
      refute Settings.ready?()
    end

    test "while production is selected, switching a method ON is the Owner's, with the contract, and can be switched off by anyone with the permission" do
      owner = owner_fixture()
      admin = admin_with_permission()
      prod_ready()
      assert :ok = Admin.set_environment(owner.uuid, :prod, @rules)

      # an Admin with the permission may not, whatever is ready
      :ok = Settings.set_mobile_id_prod_rp_uuid("66666666-7777-4888-8999-000000000000")
      :ok = Settings.set_mobile_id_prod_rp_name("Shop Mobile")

      assert {:error, :not_allowed} =
               Admin.set_method_enabled(admin.uuid, :mobile_id, true, @rules)

      refute Settings.method_switch_on?(:mobile_id)

      # not in a borrowed session of the Owner either
      assert {:error, :impersonated} =
               Admin.set_method_enabled(owner.uuid, :mobile_id, true, impersonated: true)

      refute Settings.method_switch_on?(:mobile_id)

      assert :ok = Admin.set_method_enabled(owner.uuid, :mobile_id, true, @rules)
      assert Settings.method_switch_on?(:mobile_id)
      assert :ok = Admin.set_method_enabled(admin.uuid, :mobile_id, false, @rules)
      refute Settings.method_switch_on?(:mobile_id)
      assert {:ok, :prod} = Settings.environment()
    end

    test "while production is selected, switching registration ON is the Owner's and is audited, and off anybody's with the permission" do
      owner = owner_fixture()
      admin = admin_with_permission()
      prod_ready()
      assert :ok = Admin.set_environment(owner.uuid, :prod, @rules)
      probe_with(fn _method -> raise "registration has no contract of its own to ask about" end)
      set = &Admin.set_registration_enabled(&1.uuid, :smart_id, &2, @rules)
      live = fn -> entries("auth_smartid.registration_enabled_in_production") end

      # it is on already: nothing goes live
      assert :ok = set.(admin, true)
      assert :ok = set.(admin, false)
      assert live.() == []

      assert {:error, :not_allowed} = set.(admin, true)

      assert {:error, :impersonated} =
               Admin.set_registration_enabled(owner.uuid, :smart_id, true, impersonated: true)

      assert Settings.registration_switch(:smart_id) == {:ok, false}
      assert live.() == []

      assert :ok = set.(owner, true)
      assert Settings.registration_switch(:smart_id) == {:ok, true}
      assert [entry] = live.()
      assert entry.actor_uuid == owner.uuid
      assert entry.metadata == %{"method" => "smart_id"}
      assert :ok = set.(owner, true)
      assert [_one] = live.()

      # and not even the Owner's while sign-in is off
      :ok = Settings.set_registration_enabled(:smart_id, false)
      assert :ok = Admin.set_method_enabled(owner.uuid, :smart_id, false, @rules)
      assert {:error, :sign_in_off} = set.(owner, true)
      assert [_one] = live.()
    end

    test "while production is selected, the Owner cannot switch a method on without its contract" do
      owner = owner_fixture()
      prod_ready()
      assert :ok = Admin.set_environment(owner.uuid, :prod, @rules)

      assert {:error, {:prod_not_ready, failed}} =
               Admin.set_method_enabled(owner.uuid, :mobile_id, true, @rules)

      assert Enum.sort(failed) == [{:rp_name, :mobile_id}, {:rp_uuid, :mobile_id}]
      refute Settings.method_switch_on?(:mobile_id)
      assert {:ok, :prod} = Settings.environment()
      assert entries("auth_smartid.method_enabled_in_production") == []
    end

    test "switching a method on in production asks that method's responder, decides inside the call, and is audited" do
      owner = owner_fixture()
      prod_ready()
      assert :ok = Admin.set_environment(owner.uuid, :prod, @rules)
      :ok = Settings.set_mobile_id_prod_rp_uuid("66666666-7777-4888-8999-000000000000")
      :ok = Settings.set_mobile_id_prod_rp_name("Shop Mobile")

      test = self()

      probe_with(fn method ->
        send(test, {:probed, method})
        {:error, :ocsp_unreachable}
      end)

      assert {:error, {:prod_not_ready, [{:ocsp, :mobile_id}]}} =
               Admin.set_method_enabled(owner.uuid, :mobile_id, true, @rules)

      assert_received {:probed, :mobile_id}
      refute_received {:probed, :smart_id}
      refute Settings.method_switch_on?(:mobile_id)
      assert entries("auth_smartid.method_enabled_in_production") == []

      probe_with(fn method ->
        send(test, {:probed, method})
        {:ok, :unknown}
      end)

      assert :ok = Admin.set_method_enabled(owner.uuid, :mobile_id, true, @rules)
      assert_received {:probed, :mobile_id}
      assert Settings.method_switch_on?(:mobile_id)

      assert [entry] = entries("auth_smartid.method_enabled_in_production")
      assert entry.actor_uuid == owner.uuid
      assert entry.metadata == %{"method" => "mobile_id"}
    end

    test "in production, a method that is already on is not asked again, and switching off asks nobody" do
      owner = owner_fixture()
      prod_ready()
      assert :ok = Admin.set_environment(owner.uuid, :prod, @rules)
      probe_with(fn _method -> raise "the probe must not be asked to switch off" end)

      assert :ok = Admin.set_method_enabled(owner.uuid, :smart_id, true, @rules)
      assert :ok = Admin.set_method_enabled(owner.uuid, :smart_id, false, @rules)
      refute Settings.method_switch_on?(:smart_id)
      assert entries("auth_smartid.method_enabled_in_production") == []
    end

    test "the readiness check sends a request to SK, so it is the Owner's: nobody else makes the probe run" do
      owner = owner_fixture()
      admin = admin_with_permission()
      custom = user_with_role_holding(["auth_smartid"])
      prod_ready()
      test = self()

      probe_with(fn method ->
        send(test, {:probed, method})
        {:ok, :unknown}
      end)

      assert {:error, :not_allowed} = Admin.check_readiness(admin.uuid, @rules)
      assert {:error, :not_allowed} = Admin.check_readiness(custom.uuid, @rules)
      assert {:error, :impersonated} = Admin.check_readiness(owner.uuid, impersonated: true)
      assert {:error, :not_allowed} = Admin.check_readiness(Ecto.UUID.generate(), @rules)
      refute_received {:probed, _}

      assert {:ok, checks} = Admin.check_readiness(owner.uuid, @rules)
      assert_received {:probed, :smart_id}
      assert %{status: :ok} = Enum.find(checks, &(&1.item == :ocsp and &1.method == :smart_id))
    end

    test "in demo, switching a method on needs no contract" do
      admin = admin_with_permission()
      assert :ok = Admin.set_method_enabled(admin.uuid, :mobile_id, true, @rules)
    end
  end

  describe "the environment cannot change while links of the other one exist" do
    test "a link of the other environment keeps the environment from changing, an Owner or not" do
      owner = owner_fixture()
      user = confirmed_user_fixture()
      {:ok, _} = Identities.link(user, identity_fixture(environment: :prod), :prod)
      {:ok, _} = PhoenixKit.Settings.update_setting("auth_smartid_environment", "prod")

      assert {:error, :links_in_other_environment} =
               Admin.set_environment(owner.uuid, :demo, @rules)

      assert entries("auth_smartid.environment_changed") == []
      assert PhoenixKit.Settings.get_setting("auth_smartid_environment") == "prod"
    end

    test "links of the environment it changes to do not" do
      owner = owner_fixture()
      _ = linked_user()
      {:ok, _} = PhoenixKit.Settings.update_setting("auth_smartid_environment", "prod")

      assert :ok = Admin.set_environment(owner.uuid, :demo, @rules)
      assert [_] = entries("auth_smartid.environment_changed")
    end
  end

  describe "search_users/3" do
    test "finds accounts that have a link by part of the e-mail, and no one else" do
      admin = admin_with_permission()
      with_link = linked_user()
      _without = confirmed_user_fixture()

      [_, domain] = String.split(with_link.email, "@")
      local = hd(String.split(with_link.email, "@"))

      assert {:ok, [found]} = Admin.search_users(admin.uuid, local, @rules)
      assert found.user.uuid == with_link.uuid
      assert [%{country: "EE"}] = found.links
      assert domain == "example.com"
    end

    test "treats % and _ literally and refuses short queries" do
      admin = admin_with_permission()
      _ = linked_user()

      assert {:ok, []} = Admin.search_users(admin.uuid, "%%%", @rules)
      assert {:ok, []} = Admin.search_users(admin.uuid, "___", @rules)
      assert {:error, :query_too_short} = Admin.search_users(admin.uuid, "ab", @rules)
    end

    test "is refused without the permission" do
      refused = admin_without_permission()
      _ = linked_user()
      assert {:error, :not_allowed} = Admin.search_users(refused.uuid, "smart-id", @rules)
    end

    test "does not list an Owner or an Admin to an Admin: not even by their exact address" do
      admin = admin_with_permission()
      owner = promoted("Owner")
      other_admin = promoted("Admin")
      ordinary = linked_user()

      assert {:ok, []} = Admin.search_users(admin.uuid, owner.email, @rules)
      assert {:ok, []} = Admin.search_users(admin.uuid, other_admin.email, @rules)

      # a query that matches all three lists only the one the actor may act on
      assert {:ok, [found]} = Admin.search_users(admin.uuid, "@example.com", @rules)
      assert found.user.uuid == ordinary.uuid
      refute Map.has_key?(found, :can_remove?)
    end

    test "lists an Owner and an Admin to an Owner" do
      owner = owner_fixture()
      other_owner = promoted("Owner")
      other_admin = promoted("Admin")

      assert {:ok, found} = Admin.search_users(owner.uuid, "@example.com", @rules)

      assert found |> Enum.map(& &1.user.uuid) |> Enum.sort() ==
               Enum.sort([other_owner.uuid, other_admin.uuid])
    end

    test "an actor sees its own account, whatever its role" do
      owner = promoted("Owner")

      assert {:ok, [found]} = Admin.search_users(owner.uuid, owner.email, @rules)
      assert found.user.uuid == owner.uuid
    end

    test "the limit counts the accounts the actor may see, not those it may not" do
      admin = admin_with_permission()

      # twelve Owners that sort before the one ordinary account, which a limit
      # applied before the rule would push out of the results
      tag = "limit#{System.unique_integer([:positive])}"
      for n <- 1..12, do: rename(promoted("Owner"), "a#{n}-#{tag}@example.com")
      ordinary = rename(linked_user(), "z-#{tag}@example.com")

      assert {:ok, [found]} = Admin.search_users(admin.uuid, tag, @rules)
      assert found.user.uuid == ordinary.uuid
    end

    test "reads past the accounts it may not see, a chunk at a time, up to the limit" do
      admin = admin_with_permission()

      # more hidden accounts than one chunk holds, all sorting before the one
      # the actor may see
      tag = "chunks#{System.unique_integer([:positive])}"

      for n <- 1..52,
          do:
            rename(promoted("Owner"), "a#{String.pad_leading("#{n}", 3, "0")}-#{tag}@example.com")

      ordinary = rename(linked_user(), "z-#{tag}@example.com")

      assert {:ok, [found]} = Admin.search_users(admin.uuid, tag, @rules)
      assert found.user.uuid == ordinary.uuid
    end

    test "asks core about the roles of the actor once, not once per account it looks at" do
      admin = admin_with_permission()
      tag = "roles#{System.unique_integer([:positive])}"

      for n <- 1..2, do: rename(linked_user(), "a#{n}-#{tag}@example.com")

      few =
        role_queries(fn -> assert {:ok, [_, _]} = Admin.search_users(admin.uuid, tag, @rules) end)

      for n <- 3..9, do: rename(linked_user(), "a#{n}-#{tag}@example.com")

      many =
        role_queries(fn ->
          assert {:ok, [_ | _]} = Admin.search_users(admin.uuid, tag, @rules)
        end)

      assert few > 0
      assert many == few
    end

    test "a custom role that holds only auth_smartid sees only its own account, never Owners, Admins or ordinary accounts" do
      actor = user_with_role_holding(["auth_smartid"])
      ordinary = linked_user()
      owner = promoted("Owner")
      admin = promoted("Admin")
      # a role that reaches the admin area cannot link in demo: link in production
      {:ok, _} = Identities.link(actor, identity_fixture(environment: :prod), :prod)

      for target <- [ordinary, owner, admin] do
        assert {:ok, []} = Admin.search_users(actor.uuid, target.email, @rules)
      end

      assert {:ok, [found]} = Admin.search_users(actor.uuid, actor.email, @rules)
      assert found.user.uuid == actor.uuid
    end
  end

  describe "unlink/4" do
    test "removes the link, writes one entry of the actor, and tells the person once" do
      admin = admin_with_permission()
      user = linked_user()
      [link] = links(user)

      assert :ok = Admin.unlink(admin.uuid, user.uuid, link.uuid, @rules)

      assert links(user) == []
      assert [entry] = entries("auth_smartid.unlinked_by_admin")
      assert entry.actor_uuid == admin.uuid
      assert entry.resource_uuid == user.uuid

      # exactly one notice, in words that say an administrator did it
      assert [notice] = notices(user)
      assert notice.metadata["notification_text"] =~ "administrator"
      mails_sent()
      assert_email_sent(fn email -> email.subject =~ "administrator" end)
      refute_email_sent()
    end

    test "a custom role that holds only auth_smartid may not remove: core's rank rule is for Owner and Admin" do
      actor = user_with_role_holding(["auth_smartid"])
      user = linked_user()
      [link] = links(user)

      assert {:ok, []} = Admin.search_users(actor.uuid, user.email, @rules)
      assert {:error, :not_allowed} = Admin.unlink(actor.uuid, user.uuid, link.uuid, @rules)
      assert length(links(user)) == 1
    end

    test "a permitted Admin may remove the link of an ordinary account, not of an Admin or an Owner" do
      admin = admin_with_permission()

      other_admin = promoted("Admin")
      [admin_link] = links(other_admin)

      assert {:error, :not_allowed} =
               Admin.unlink(admin.uuid, other_admin.uuid, admin_link.uuid, @rules)

      owner = promoted("Owner")
      [owner_link] = links(owner)

      assert {:error, :not_allowed} =
               Admin.unlink(admin.uuid, owner.uuid, owner_link.uuid, @rules)

      assert length(links(other_admin)) == 1
      assert length(links(owner)) == 1
      assert entries("auth_smartid.unlinked_by_admin") == []
      assert notices(owner) == []
    end

    test "an Owner may remove the link of an Admin" do
      owner = owner_fixture()
      target = promoted("Admin")
      [link] = links(target)

      assert :ok = Admin.unlink(owner.uuid, target.uuid, link.uuid, @rules)
      assert links(target) == []
    end

    test "without the permission nothing is removed" do
      refused = admin_without_permission()
      user = linked_user()
      [link] = links(user)

      assert {:error, :not_allowed} = Admin.unlink(refused.uuid, user.uuid, link.uuid, @rules)
      assert length(links(user)) == 1
      assert notices(user) == []
    end

    test "a borrowed session removes nothing" do
      admin = admin_with_permission()
      user = linked_user()
      [link] = links(user)

      assert {:error, :impersonated} =
               Admin.unlink(admin.uuid, user.uuid, link.uuid, impersonated: true)

      assert length(links(user)) == 1
    end

    test "a link of another account is not removed through this one" do
      admin = admin_with_permission()
      user = linked_user()
      other = linked_user()
      [other_link] = links(other)

      assert {:error, :not_found} = Admin.unlink(admin.uuid, user.uuid, other_link.uuid, @rules)
      assert length(links(other)) == 1
    end

    test "an unknown account or link is not found" do
      admin = admin_with_permission()
      user = linked_user()

      assert {:error, :not_found} =
               Admin.unlink(admin.uuid, Ecto.UUID.generate(), Ecto.UUID.generate(), @rules)

      assert {:error, :not_found} =
               Admin.unlink(admin.uuid, user.uuid, Ecto.UUID.generate(), @rules)
    end

    test "an administrator removing their own link goes the ordinary way" do
      _ = admin_with_permission()
      admin = promoted("Admin")
      [link] = links(admin)

      assert :ok = Admin.unlink(admin.uuid, admin.uuid, link.uuid, @rules)
      assert links(admin) == []
      assert entries("auth_smartid.unlinked_by_admin") == []
      assert [_] = entries("auth_smartid.unlinked")
    end
  end
end
