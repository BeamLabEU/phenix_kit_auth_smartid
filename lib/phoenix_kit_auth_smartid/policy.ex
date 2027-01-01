defmodule PhoenixKitAuthSmartID.Policy do
  @moduledoc """
  Who may link a Smart-ID identity and sign in with one.

  Demo identities are public test data: SK's simulator completes a session for
  any test account without a phone. In the demo environment an account with
  access to the admin area must therefore be neither linked nor signed in, or
  anyone with the public test data could walk into it. That is an account that
  holds the Owner or the Admin role, or any role that carries a permission
  (`PhoenixKit.Users.Auth.Scope.can_access_admin_area?/1`): a custom "Manager"
  with the users or settings permission is as good a prize as an Admin. In the production
  environment this rule does not apply.

  `privileged_roles?/1` is the pure part. `check/2` reads the roles the user
  HOLDS (`PhoenixKit.Users.Roles.get_user_roles/1`) and a scope built WITHOUT the
  active-role narrowing: a session scope is narrowed by the active-role
  switcher, so an Owner acting as another role would pass. A role lookup that
  fails, or a user that cannot be identified, counts as privileged: the check
  fails closed.
  """

  alias PhoenixKit.Users.Auth.Scope
  alias PhoenixKit.Users.Auth.User
  alias PhoenixKit.Users.Role
  alias PhoenixKit.Users.Roles

  @type environment :: :demo | :prod

  @doc "Whether this list of held role names contains Owner or Admin."
  @spec privileged_roles?([String.t()]) :: boolean()
  def privileged_roles?(role_names) when is_list(role_names) do
    system = Role.system_roles()
    Enum.any?(role_names, &(&1 in [system.owner, system.admin]))
  end

  @doc """
  `:ok`, or `{:error, :privileged_in_demo}` when `environment` is `:demo` and
  the user is privileged (or their roles cannot be read).
  """
  @spec check(User.t() | nil, environment()) :: :ok | {:error, :privileged_in_demo}
  def check(user, :demo) do
    if privileged?(user), do: {:error, :privileged_in_demo}, else: :ok
  end

  def check(_user, :prod), do: :ok

  @doc "Whether the user holds the Owner or Admin role or can reach the admin area. Fails closed."
  @spec privileged?(User.t() | nil) :: boolean()
  def privileged?(%User{} = user) do
    user |> Roles.get_user_roles() |> privileged_roles?() or admin_area?(user)
  rescue
    _ -> true
  catch
    :exit, _ -> true
  end

  def privileged?(_other), do: true

  defp admin_area?(user),
    do: user |> Scope.for_user(narrow: false) |> Scope.can_access_admin_area?()
end
