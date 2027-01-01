defmodule PhoenixKitAuthSmartID.AdminFixtures do
  @moduledoc """
  Accounts for the tests of the administrator's side: who holds the `auth_smartid`
  permission, through which role.
  """

  alias PhoenixKit.Users.Auth
  alias PhoenixKit.Users.Permissions
  alias PhoenixKit.Users.Roles
  alias PhoenixKitAuthSmartID.DataCase

  @doc "An Admin holding the `auth_smartid` permission (granted on the Admin role)."
  def admin_with_permission do
    grant("Admin")
    confirmed(DataCase.admin_fixture())
  end

  @doc "An Admin on a database where the permission was taken from the role."
  def admin_without_permission do
    revoke("Admin")
    confirmed(DataCase.admin_fixture())
  end

  @doc "A user whose only role is a custom one that holds exactly `keys`."
  def user_with_role_holding(keys) do
    name = "Role #{System.unique_integer([:positive])}"
    {:ok, role} = Roles.create_role(%{name: name})
    :ok = Permissions.set_permissions(role.uuid, keys)
    user = DataCase.user_fixture()
    {:ok, _} = Roles.assign_role(user, name)
    confirmed(user)
  end

  @doc "The account with its e-mail address confirmed (the admin pages need it)."
  def confirmed(user) do
    {:ok, user} = Auth.admin_confirm_user(user)
    user
  end

  defp grant(role_name) do
    role = Roles.get_role_by_name(role_name)
    _ = Permissions.grant_permission(role.uuid, "auth_smartid")
    :ok
  end

  defp revoke(role_name) do
    role = Roles.get_role_by_name(role_name)
    _ = Permissions.revoke_permission(role.uuid, "auth_smartid")
    :ok
  end
end
