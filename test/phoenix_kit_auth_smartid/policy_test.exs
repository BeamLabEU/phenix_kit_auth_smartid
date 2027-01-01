defmodule PhoenixKitAuthSmartID.PolicyTest do
  use PhoenixKitAuthSmartID.DataCase, async: true

  alias PhoenixKit.Users.Auth.User
  alias PhoenixKit.Users.Permissions
  alias PhoenixKit.Users.Roles
  alias PhoenixKitAuthSmartID.Policy

  describe "privileged_roles?/1 (pure)" do
    test "Owner and Admin are privileged, anything else is not" do
      assert Policy.privileged_roles?(["Owner"])
      assert Policy.privileged_roles?(["Admin"])
      assert Policy.privileged_roles?(["User", "Admin"])
      assert Policy.privileged_roles?(["Owner", "Admin", "User"])

      refute Policy.privileged_roles?([])
      refute Policy.privileged_roles?(["User"])
      refute Policy.privileged_roles?(["Buyer", "Seller"])
      refute Policy.privileged_roles?(["admin", "owner"])
    end
  end

  describe "check/2" do
    test "demo: an owner may neither link nor sign in" do
      assert {:error, :privileged_in_demo} = Policy.check(owner_fixture(), :demo)
    end

    test "demo: an admin may neither link nor sign in" do
      assert {:error, :privileged_in_demo} = Policy.check(admin_fixture(), :demo)
    end

    test "demo: a plain user may" do
      assert :ok = Policy.check(user_fixture(), :demo)
    end

    test "the HELD roles decide, so a user holding Owner and another role is still blocked" do
      user = admin_fixture()
      {:ok, _} = Roles.grant_owner(user)
      assert {:error, :privileged_in_demo} = Policy.check(user, :demo)
    end

    test "demo: a custom role that holds an admin-area permission is privileged too" do
      {:ok, role} = Roles.create_role(%{name: "DemoManager"})
      {:ok, _} = Permissions.grant_permission(role.uuid, "users")

      manager = user_fixture()
      {:ok, _} = Roles.assign_role(manager, "DemoManager")

      assert {:error, :privileged_in_demo} = Policy.check(manager, :demo)
      assert Policy.privileged?(manager)
      assert :ok = Policy.check(manager, :prod)
    end

    test "demo: a custom role without any permission is not privileged" do
      {:ok, _role} = Roles.create_role(%{name: "DemoBuyer"})
      buyer = user_fixture()
      {:ok, _} = Roles.assign_role(buyer, "DemoBuyer")

      assert :ok = Policy.check(buyer, :demo)
    end

    test "demo: nobody, or a user whose roles cannot be read, is refused (fails closed)" do
      assert {:error, :privileged_in_demo} = Policy.check(nil, :demo)
      assert {:error, :privileged_in_demo} = Policy.check(%User{uuid: "not-a-uuid"}, :demo)
    end

    test "prod: the demo rule does not apply" do
      assert :ok = Policy.check(owner_fixture(), :prod)
      assert :ok = Policy.check(user_fixture(), :prod)
    end
  end

  describe "privileged?/1" do
    test "reads the roles from the database" do
      user = user_fixture()
      refute Policy.privileged?(user)

      {:ok, _} = Roles.assign_role(user, "Admin")
      assert Policy.privileged?(user)

      {:ok, _} = Roles.remove_role(user, "Admin")
      refute Policy.privileged?(user)
    end
  end
end
