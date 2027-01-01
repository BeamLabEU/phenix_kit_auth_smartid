defmodule PhoenixKitAuthSmartID.Admin do
  @moduledoc """
  What an administrator may do to the module, apart from
  how the page shows it (`PhoenixKitAuthSmartID.Web.SettingsLive`): every rule of
  who may act is here, once, and every function re-reads the actor from the
  database, so a page that was opened with a permission that was taken away
  since cannot still act with it.

  ## Who may act

  `authorize/3` is the one gate. The actor must

    * be an account that may sign in (not deactivated, not a service account);
    * hold the `auth_smartid` permission (`permission/0`), judged on a scope built
      NOW from the database (through the caller's session when it gives its
      token, so as the role the session acts as), not the one the page was
      opened with;
    * not be in a borrowed session: the caller says so with
      `impersonated: false`, which it computes from the session
      (`PhoenixKitWeb.Users.MultiSession.impersonated?/1`); anything else
      refuses, as for adding a passkey;
    * for a change in `owner_only/0`, hold the Owner role as well.

  ## Owner only

  Changing the environment is for the Owner, and is written to the activity log. So is
  switching a method ON while production is selected (the entry
  `auth_smartid.method_enabled_in_production`): it brings a contract live, so it takes the
  Owner's gate, and the method's own readiness (contract, certificates, one OCSP
  probe) is decided again inside `Settings.set_method_enabled/3`. Letting a method make
  accounts takes the same gate (`auth_smartid.registration_enabled_in_production`), and no
  checklist: sign-in by the method is on then, with its contract. The names and UUIDs of
  the production contracts can be stored with the `auth_smartid` permission while the demo
  is selected, when nothing runs on them; while production is selected they are what
  every sign-in uses, and changing them is the Owner's (`:live_contract`). `owner_only/0`
  is the list; nothing else decides it. What exists today:

    * the environment: `set_environment/3`. Production is selectable once
      `PhoenixKitAuthSmartID.Readiness` allows it (the checklist on the settings
      page; the decision is made again inside the call, with one OCSP request
      to SK's production responder per switched-on method), and only the Owner
      may switch to it. Going back to demo is never blocked by readiness (the
      rule about identities linked in the other environment still
      is: a demo identity must not be left behind as an unrecognised one, and a
      production identity must not meet the demo trust set). Each change is
      written to the activity log with the old and the new environment.

  There is no setting for TLS pins: a pin is a trust decision of whoever deploys the
  site, and is made in its configuration (`PhoenixKitAuthSmartID.ExtraPins`).

  ## Settings changes

  Every setter gets `actor_uuid:` and `source: "settings"`, so core's settings
  history records who changed what and when. Secrets are the exception: the
  production relying party UUID is stored encrypted and its history entry holds
  the ciphertext; the value is never shown and never written anywhere else, and
  `set_prod_rp_uuid/3` adds an entry of its own that names no value.

  ## Linked identities

  `search_users/3` finds accounts by (part of) their e-mail address, only among
  accounts that have a linked identity, and `unlink/4` removes one as the
  administrator. Both follow the rule core uses for an administrator who ends or
  deletes something of another account's
  (`PhoenixKit.Users.Sessions.can_revoke_sessions_of?/2`, the one of passkeys):
  an Admin may act on ordinary accounts, an Owner on any, an account on itself,
  and a holder of the permission alone (a custom role) on no one else's. The rule
  reads the roles an account HOLDS, not the role a session acts as (core's role
  switcher), as core's own uses of it do: an Owner acting as a lesser role is
  still an Owner here. Viewing is as restricted as removal: an account the actor
  may not act on is not in the results at all (no row, no count, nothing in the
  answer that says it exists; the TIME a search takes does follow the number of
  accounts that match, hidden ones included, because each is read and judged).
  The removal is an activity entry, and the person is told by a notice on the site and an
  e-mail, each where the site and the account allow it
  (`PhoenixKitAuthSmartID.LinkNotices.unlinked_by_admin/3`). Removing one's OWN link
  here is the ordinary removal (and says so).

  `unlink/4` called with an account's uuid tells a missing account
  (`:not_found`) from one the actor may not act on (`:not_allowed`); the page
  only offers accounts the search listed, and a uuid that was not shown is not
  discoverable, so this is no way to find out who exists.
  """

  import Ecto.Query

  alias PhoenixKit.Activity
  alias PhoenixKit.Admin.Events
  alias PhoenixKit.Users.Auth
  alias PhoenixKit.Users.Auth.Scope
  alias PhoenixKit.Users.Auth.User
  alias PhoenixKit.Users.Sessions
  alias PhoenixKitAuthSmartID.Identities
  alias PhoenixKitAuthSmartID.LinkNotices
  alias PhoenixKitAuthSmartID.Readiness
  alias PhoenixKitAuthSmartID.Schemas.LinkedIdentity
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Store

  @permission "auth_smartid"
  @module_key "auth_smartid"
  @owner_only [:environment, :live_contract]
  @search_min 3
  @search_limit 10
  @search_chunk 50

  @type change :: :settings | :unlink | :environment | :live_contract
  @type refusal :: :not_allowed | :impersonated

  @type found :: %{
          user: %{uuid: String.t(), email: String.t()},
          links: [PhoenixKitAuthSmartID.Links.shown()]
        }

  @doc "The permission key of the settings page (`c:PhoenixKit.Module.permission_metadata/0`)."
  @spec permission() :: String.t()
  def permission, do: @permission

  @doc "The changes only an Owner may make."
  @spec owner_only() :: [change()]
  def owner_only, do: @owner_only

  @doc """
  The one gate: `{:ok, actor}` (the account, read now) when `actor_uuid` may make
  `change`, `{:error, :not_allowed}` or `{:error, :impersonated}` otherwise.
  `opts`: `:impersonated`, which must be the literal `false`, and
  `:session_token`, the raw token of the session the call comes from: the actor
  is then read through that session, so the scope is the one of the role the
  session acts as (a page always passes it).
  """
  @spec authorize(term(), change(), keyword()) :: {:ok, User.t()} | {:error, refusal()}
  def authorize(actor_uuid, change, opts) when is_binary(actor_uuid) and is_list(opts) do
    with %User{} = actor <- read_actor(actor_uuid, opts) || {:error, :not_allowed},
         true <- Auth.may_sign_in?(actor) || {:error, :not_allowed},
         scope = Scope.for_user(actor),
         true <- Scope.has_module_access?(scope, @permission) || {:error, :not_allowed},
         true <- (not owner_only?(change) or Scope.owner?(scope)) || {:error, :not_allowed},
         :ok <- not_borrowed(Keyword.get(opts, :impersonated, true)) do
      {:ok, actor}
    end
  end

  def authorize(_actor_uuid, _change, _opts), do: {:error, :not_allowed}

  # With `:session_token` the actor is read THROUGH the session, as core does
  # for every page: the role a session acts as rides on the token, and an
  # account read by its uuid acts as its default role, so the scope built here
  # could disagree with the one core opened the page with (an Owner acting as a
  # lesser role would pass the Owner check). A token that is gone, or that is
  # another account's, reads nobody. A caller with no session (a task, a test)
  # leaves the key out and gets the account by its uuid; one that has the key
  # but no token is refused.
  defp read_actor(actor_uuid, opts) do
    case Keyword.fetch(opts, :session_token) do
      :error ->
        Auth.get_user(actor_uuid)

      {:ok, token} when is_binary(token) ->
        case Auth.get_user_by_session_token(token) do
          %User{uuid: ^actor_uuid} = actor -> actor
          _gone_or_another -> nil
        end

      {:ok, _no_token} ->
        nil
    end
  end

  defp owner_only?(change), do: change in @owner_only

  # Storing a contract prepares production; changing the one that runs is another matter.
  # Which of the two it is, is not guessed: an environment that cannot be read refuses.
  defp contract_change do
    case Settings.selected_environment() do
      {:ok, :prod} -> {:ok, :live_contract}
      {:ok, :demo} -> {:ok, :settings}
      {:error, :settings_unreadable} = unreadable -> unreadable
    end
  end

  defp not_borrowed(false), do: :ok
  defp not_borrowed(_impersonated), do: {:error, :impersonated}

  # ── switches ─────────────────────────────────────────────────────────────

  @doc "Switches the module as a whole."
  @spec set_module_enabled(String.t(), boolean(), keyword()) :: :ok | {:error, term()}
  def set_module_enabled(actor_uuid, enabled, opts) when is_boolean(enabled) do
    with {:ok, actor} <- authorize(actor_uuid, :settings, opts),
         :ok <- Settings.set_module_enabled(enabled, history(actor)) do
      announce_module(enabled)
    end
  end

  # What core's modules page tells the open admin pages when it switches a
  # module, so the pages already open hear of this switch too.
  defp announce_module(true), do: Events.broadcast_module_enabled(@module_key)
  defp announce_module(false), do: Events.broadcast_module_disabled(@module_key)

  @doc "Switches the Smart-ID method."
  @spec set_method_enabled(String.t(), boolean(), keyword()) :: :ok | {:error, term()}
  def set_method_enabled(actor_uuid, enabled, opts) when is_boolean(enabled),
    do: set_method_enabled(actor_uuid, :smart_id, enabled, opts)

  @doc "Switches a method (`:smart_id` or `:mobile_id`)."
  @spec set_method_enabled(String.t(), :smart_id | :mobile_id, boolean(), keyword()) ::
          :ok | {:error, term()}
  def set_method_enabled(actor_uuid, method, enabled, opts)
      when method in [:smart_id, :mobile_id] and is_boolean(enabled) do
    with {:ok, live?} <- bringing_live(method, enabled),
         {:ok, actor} <- authorize(actor_uuid, method_change(live?), opts),
         :ok <- Settings.set_method_enabled(method, enabled, history(actor)) do
      if live?,
        do:
          audit(actor, "auth_smartid.method_enabled_in_production", %{
            "method" => to_string(method)
          }),
        else: :ok
    end
  end

  defp bringing_live(method, true), do: Settings.brings_live(method)
  defp bringing_live(_method, false), do: {:ok, false}

  # While production is selected, bringing a method live is a change of what
  # runs in production, with a contract that costs money (Mobile-ID): the
  # Owner's, like the environment itself. The readiness of the method is decided
  # by `Settings.set_method_enabled/3`. (The environment and the method's switch are read
  # from the table, once before the gate and once inside it; an Owner who selects production
  # or switches the method off in between is the only way one call could be judged by the
  # weaker gate, and the readiness is asked even then.)
  # Registration has no readiness behind it. With two administrators at once, an Owner's OFF
  # that lands between the read and the write of an ON sent from a stale page is overwritten,
  # and that ON has no audit entry of its own. The window is milliseconds.
  defp method_change(true), do: :environment
  defp method_change(false), do: :settings

  @doc """
  Switches registration by a method: whether a first sign-in by it may make an account.
  `{:error, :sign_in_off}` while sign-in by it is off
  (`PhoenixKitAuthSmartID.Settings.set_registration_enabled/3`). ON is the Owner's while
  production is selected, as the method itself is.
  """
  @spec set_registration_enabled(String.t(), :smart_id | :mobile_id, boolean(), keyword()) ::
          :ok | {:error, refusal() | :sign_in_off | :settings_unreadable | term()}
  def set_registration_enabled(actor_uuid, method, enabled, opts)
      when method in [:smart_id, :mobile_id] and is_boolean(enabled) do
    with {:ok, live?} <- bringing_registration_live(method, enabled),
         {:ok, actor} <- authorize(actor_uuid, method_change(live?), opts),
         :ok <- Settings.set_registration_enabled(method, enabled, history(actor)) do
      if live?,
        do:
          audit(actor, "auth_smartid.registration_enabled_in_production", %{
            "method" => to_string(method)
          }),
        else: :ok
    end
  end

  defp bringing_registration_live(method, true), do: Settings.brings_registration_live(method)
  defp bringing_registration_live(_method, false), do: {:ok, false}

  # ── the form ─────────────────────────────────────────────────────────────

  @doc """
  Saves the settings form: `"hosts"`, `"countries"` (lists separated by commas,
  spaces or new lines), `"daily_cap"` and `"rp_name"`. Everything is checked
  first and nothing is written unless all of it is valid:
  `{:error, %{field => reason}}` names each field that is not.
  """
  @spec save_settings(String.t(), map(), keyword()) ::
          :ok | {:error, :not_allowed | :impersonated | :not_saved | %{atom() => atom()}}
  def save_settings(actor_uuid, params, opts) when is_map(params) do
    with {:ok, actor} <- authorize(actor_uuid, :settings, opts),
         {:ok, values} <- validate_form(params) do
      write_form(values, history(actor))
    end
  end

  defp validate_form(params) do
    checked = [
      hosts: Settings.validate_allowed_hosts(words(params["hosts"])),
      countries: Settings.validate_allowed_countries(words(params["countries"])),
      daily_cap: cap(params["daily_cap"]),
      rp_name: Settings.validate_rp_name(params["rp_name"])
    ]

    case for({field, {:error, reason}} <- checked, into: %{}, do: {field, reason}) do
      errors when map_size(errors) == 0 ->
        {:ok, Map.new(checked, fn {field, {:ok, value}} -> {field, value} end)}

      errors ->
        {:error, errors}
    end
  end

  defp write_form(values, opts) do
    results = [
      Settings.set_allowed_hosts(values.hosts, opts),
      Settings.set_allowed_countries(values.countries, opts),
      Settings.set_daily_cap(values.daily_cap, opts),
      Settings.set_rp_name(values.rp_name, opts)
    ]

    if Enum.all?(results, &(&1 == :ok)), do: :ok, else: {:error, :not_saved}
  end

  defp words(value) when is_binary(value), do: String.split(value, [",", "\n", " "], trim: true)
  defp words(_value), do: []

  defp cap(value) when is_binary(value) do
    case Integer.parse(String.trim(value)) do
      {cap, ""} -> Settings.validate_daily_cap(cap)
      _ -> {:error, :invalid_cap}
    end
  end

  defp cap(_value), do: {:error, :invalid_cap}

  # ── revocation checking in the demo ──────────────────────────────────────

  @doc """
  How the DEMO environment treats the OCSP check (`PhoenixKitAuthSmartID.Revocation`
  has the modes): `:enforce`, `:best_effort` or `:off`. Production enforces
  whatever is chosen here, so while production is selected nothing is chosen
  (`{:error, :demo_only}`). The reason it exists: SK's demo OCSP answers `revoked`
  for a certificate of a real demo app account that was never uploaded to
  <https://demo.sk.ee/upload_cert/>, and only `:off` lets such an account through.
  """
  @spec set_ocsp_mode(String.t(), PhoenixKitAuthSmartID.Revocation.mode(), keyword()) ::
          :ok
          | {:error,
             :not_allowed
             | :impersonated
             | :invalid_mode
             | :demo_only
             | :settings_unreadable
             | term()}
  def set_ocsp_mode(actor_uuid, mode, opts) do
    with {:ok, actor} <- authorize(actor_uuid, :settings, opts),
         {:ok, mode} <- ocsp_mode(mode),
         :ok <- demo_selected(),
         {:ok, from} <- Settings.fetch_ocsp_mode(),
         :ok <- Settings.set_ocsp_mode(mode, history(actor)) do
      if from == mode,
        do: :ok,
        else:
          audit(actor, "auth_smartid.ocsp_mode_changed", %{
            "from" => Atom.to_string(from),
            "to" => Atom.to_string(mode)
          })
    end
  end

  # A choice made in production would take effect later, in the demo, unseen.
  defp demo_selected do
    case Settings.selected_environment() do
      {:ok, :demo} -> :ok
      {:ok, :prod} -> {:error, :demo_only}
      {:error, :settings_unreadable} = unreadable -> unreadable
    end
  end

  defp ocsp_mode(mode) when mode in [:enforce, :best_effort, :off], do: {:ok, mode}
  defp ocsp_mode(_mode), do: {:error, :invalid_mode}

  # ── the contract ─────────────────────────────────────────────────────────

  @doc """
  Stores the production relying party UUID (encrypted, see
  `PhoenixKitAuthSmartID.Settings.set_prod_rp_uuid/2`). The value never comes back
  out of here; the entry in the activity log names none.
  """
  @spec set_prod_rp_uuid(String.t(), String.t(), keyword()) ::
          :ok | {:error, :not_allowed | :impersonated | :invalid_rp_uuid | term()}
  def set_prod_rp_uuid(actor_uuid, uuid, opts) when is_binary(uuid) do
    with {:ok, change} <- contract_change(),
         {:ok, actor} <- authorize(actor_uuid, change, opts),
         :ok <- Settings.set_prod_rp_uuid(uuid, history(actor)) do
      audit(actor, "auth_smartid.rp_uuid_changed", %{"environment" => "prod"})
    end
  end

  @doc """
  Stores the production relying party UUID of the Mobile-ID contract (its own
  one, apart from Smart-ID's): encrypted, never shown again, and the activity
  entry names no value. Production needs it (`PhoenixKitAuthSmartID.Readiness`).
  """
  @spec set_mobile_id_prod_rp_uuid(String.t(), String.t(), keyword()) ::
          :ok | {:error, :not_allowed | :impersonated | :invalid_rp_uuid | term()}
  def set_mobile_id_prod_rp_uuid(actor_uuid, uuid, opts) when is_binary(uuid) do
    with {:ok, change} <- contract_change(),
         {:ok, actor} <- authorize(actor_uuid, change, opts),
         :ok <- Settings.set_mobile_id_prod_rp_uuid(uuid, history(actor)) do
      audit(actor, "auth_smartid.mobile_id_rp_uuid_changed", %{"environment" => "prod"})
    end
  end

  @doc """
  Stores the production relying party NAME of the Smart-ID contract (the demo has
  its own, `save_settings/3`'s `"rp_name"`).
  """
  @spec set_prod_rp_name(String.t(), String.t(), keyword()) ::
          :ok | {:error, :not_allowed | :impersonated | :invalid_rp_name | term()}
  def set_prod_rp_name(actor_uuid, name, opts) when is_binary(name) do
    with {:ok, change} <- contract_change(),
         {:ok, actor} <- authorize(actor_uuid, change, opts),
         :ok <- Settings.set_prod_rp_name(name, history(actor)) do
      audit(actor, "auth_smartid.rp_name_changed", %{"environment" => "prod"})
    end
  end

  @doc "Stores the production relying party NAME of the Mobile-ID contract."
  @spec set_mobile_id_prod_rp_name(String.t(), String.t(), keyword()) ::
          :ok | {:error, :not_allowed | :impersonated | :invalid_rp_name | term()}
  def set_mobile_id_prod_rp_name(actor_uuid, name, opts) when is_binary(name) do
    with {:ok, change} <- contract_change(),
         {:ok, actor} <- authorize(actor_uuid, change, opts),
         :ok <- Settings.set_mobile_id_prod_rp_name(name, history(actor)) do
      audit(actor, "auth_smartid.mobile_id_rp_name_changed", %{"environment" => "prod"})
    end
  end

  @doc """
  Selects the environment. Owner only (`owner_only/0`), written to the activity
  log with the old and the new one. Refused with `:links_in_other_environment`
  while identities linked in the other environment exist, and `:prod`
  is refused with `{:prod_not_ready, [{item, method}]}` unless the readiness
  checklist passes (`PhoenixKitAuthSmartID.Readiness`, decided here again whatever
  a page showed). Going back to demo needs no readiness. Refused with
  `:settings_unreadable` while the present one cannot be read.
  """
  @spec set_environment(String.t(), Settings.environment(), keyword()) ::
          :ok
          | {:error,
             :not_allowed
             | :impersonated
             | :links_in_other_environment
             | :settings_unreadable
             | {:prod_not_ready,
                [{PhoenixKitAuthSmartID.Readiness.item(), Settings.method() | nil}]}
             | term()}
  def set_environment(actor_uuid, environment, opts) do
    with {:ok, actor} <- authorize(actor_uuid, :environment, opts) do
      change_environment(actor, environment)
    end
  end

  @doc """
  The production readiness checklist WITH the OCSP probe (one request to SK's
  production responder for each switched-on method), for the Owner's "check"
  button. Display only: `set_environment/3` decides again.
  """
  @spec check_readiness(String.t(), keyword()) ::
          {:ok, [Readiness.check()]} | {:error, :not_allowed | :impersonated}
  def check_readiness(actor_uuid, opts) do
    with {:ok, _actor} <- authorize(actor_uuid, :environment, opts),
         do: {:ok, Readiness.checks(probe: true)}
  end

  # `from` is what is stored, not what `Settings.environment/0` answers: an unusable
  # production is still the production that was selected.
  defp change_environment(actor, environment) do
    with {:ok, from} <- Settings.selected_environment(),
         :ok <- no_links_of_another(environment),
         :ok <- Settings.set_environment(environment, history(actor)) do
      if from == environment,
        do: :ok,
        else:
          audit(actor, "auth_smartid.environment_changed", %{
            "from" => Atom.to_string(from),
            "to" => Atom.to_string(environment)
          })
    end
  end

  # The environment cannot change while identities linked in the other
  # one exist: they would stop being recognised (and a demo identity must never
  # open a production account).
  defp no_links_of_another(environment) when environment in [:demo, :prod] do
    if Store.exists?(from(l in LinkedIdentity, where: l.environment != ^environment)),
      do: {:error, :links_in_other_environment},
      else: :ok
  end

  defp no_links_of_another(_environment), do: :ok

  # ── linked identities ────────────────────────────────────────────────────

  @doc """
  Accounts whose e-mail address contains `query` (at least #{@search_min}
  characters; at most #{@search_limit} are returned) and that have a linked
  identity, with those identities, among those the actor may act on (the rule of
  `unlink/4`); the others are not listed.
  """
  @spec search_users(String.t(), String.t(), keyword()) ::
          {:ok, [found()]} | {:error, refusal() | :query_too_short}
  def search_users(actor_uuid, query, opts) when is_binary(query) do
    with {:ok, actor} <- authorize(actor_uuid, :settings, opts),
         {:ok, pattern} <- pattern(query) do
      # core's rank rule reads the roles of a preloaded account instead of
      # asking the database, so the actor's are loaded once for every candidate
      actor = Store.preload(actor, :roles)

      users =
        pattern
        |> matches()
        |> Stream.filter(&Sessions.can_revoke_sessions_of?(&1, actor))
        |> Enum.take(@search_limit)

      {:ok, Enum.map(users, &found/1)}
    end
  end

  # Every match in turn, read a chunk at a time: the rule that hides accounts
  # is applied to the stream, so the limit counts what the actor may see.
  defp matches(pattern) do
    0
    |> Stream.iterate(&(&1 + @search_chunk))
    |> Stream.map(&match_chunk(pattern, &1))
    |> Stream.take_while(&(&1 != []))
    |> Stream.flat_map(& &1)
  end

  defp match_chunk(pattern, offset) do
    Store.all(
      from(u in User,
        where:
          ilike(u.email, ^pattern) and
            u.uuid in subquery(from(l in LinkedIdentity, select: l.user_uuid)),
        order_by: [asc: u.email, asc: u.uuid],
        limit: @search_chunk,
        offset: ^offset,
        preload: :roles
      )
    )
  end

  defp pattern(query) do
    query = String.trim(query)

    if String.length(query) >= @search_min,
      do: {:ok, "%" <> String.replace(query, ~r/[\\%_]/, "\\\\\\0") <> "%"},
      else: {:error, :query_too_short}
  end

  defp found(user) do
    %{
      user: %{uuid: user.uuid, email: user.email},
      links: user |> Identities.list_for_user() |> Enum.map(&PhoenixKitAuthSmartID.Links.shown/1)
    }
  end

  @doc """
  Removes the link `link_uuid` of the account `target_uuid` as the administrator.
  Besides the gate (`authorize/3`) the actor must be one who may end the sessions
  of the target (`PhoenixKit.Users.Sessions.can_revoke_sessions_of?/2`), judged
  on both accounts read now.
  """
  @spec unlink(String.t(), String.t(), String.t(), keyword()) ::
          :ok | {:error, refusal() | :not_found}
  def unlink(actor_uuid, target_uuid, link_uuid, opts) when is_binary(target_uuid) do
    with {:ok, actor} <- authorize(actor_uuid, :unlink, opts),
         %User{} = target <- find_user(target_uuid) || {:error, :not_found},
         true <- Sessions.can_revoke_sessions_of?(target, actor) || {:error, :not_allowed},
         %LinkedIdentity{} = link <- find_link(target, link_uuid) || {:error, :not_found},
         :ok <- Identities.unlink(target, link.uuid) do
      told(target, link, actor)
      :ok
    end
  end

  defp told(%User{uuid: uuid} = target, link, %User{uuid: uuid}),
    do: LinkNotices.unlinked(target, link.environment, link.method)

  defp told(target, link, actor),
    do: LinkNotices.unlinked_by_admin(target, link.environment, actor, link.method)

  defp find_user(uuid), do: Auth.get_user(uuid)

  defp find_link(target, link_uuid),
    do: target |> Identities.list_for_user() |> Enum.find(&(&1.uuid == link_uuid))

  # ── internals ────────────────────────────────────────────────────────────

  defp history(%User{uuid: uuid}), do: [actor_uuid: uuid, source: "settings"]

  defp audit(actor, action, metadata) do
    Activity.log("auth_smartid", action,
      mode: "manual",
      actor_uuid: actor.uuid,
      resource_type: "module",
      metadata: metadata
    )

    :ok
  end
end
