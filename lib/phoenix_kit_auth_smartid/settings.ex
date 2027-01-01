defmodule PhoenixKitAuthSmartID.Settings do
  @moduledoc """
  The module's settings kept through
  `PhoenixKit.Settings` under keys of the `auth_smartid` module. The admin page
  (`PhoenixKitAuthSmartID.Web.SettingsLive`, through `PhoenixKitAuthSmartID.Admin`)
  and the web part use these accessors. Every setter takes the `:actor_uuid`
  and `:source` options of core's settings history, which records who changed
  what.

  | key | meaning | default |
  |---|---|---|
  | `auth_smartid_enabled` | the module as a whole (`PhoenixKitAuthSmartID.enabled?/0`) | off |
  | `auth_smartid_method_smart_id_enabled` | the Smart-ID method | off |
  | `auth_smartid_method_mobile_id_enabled` | the Mobile-ID method | off |
  | `auth_smartid_method_smart_id_registration_enabled` | whether a first sign-in with Smart-ID may make an account (`registration_switch/2`) | on |
  | `auth_smartid_method_mobile_id_registration_enabled` | the same for Mobile-ID | on |
  | `auth_smartid_environment` | `demo` or `prod` | `demo` |
  | `auth_smartid_allowed_hosts` | hosts that show the button; empty means all (but see `trusted_host?/1`) | empty |
  | `auth_smartid_allowed_countries` | certificate countries | `EE, LV, LT` |
  | `auth_smartid_daily_cap` | most SK sessions created per UTC day | 200 |
  | `auth_smartid_rp_name` | `relyingPartyName` the DEMO environment sends | `DEMO` |
  | `auth_smartid_prod_rp_name` | production `relyingPartyName` of the Smart-ID contract (its own setting, so that preparing production does not change what the demo sends) | none |
  | `auth_smartid_prod_rp_uuid` | production `relyingPartyUUID`, stored ENCRYPTED | none |
  | `auth_smartid_mobile_id_prod_rp_name` | production `relyingPartyName` of the Mobile-ID contract | none |
  | `auth_smartid_mobile_id_prod_rp_uuid` | production `relyingPartyUUID` of the Mobile-ID contract, stored ENCRYPTED | none |
  | `auth_smartid_expiry_warning_days` | days before a bundled certificate expires that the Owner is told (`expiry_warning_days/0`) | 30 |
  | `auth_smartid_expiry_last_signal` | what the expiry signal last told, and when (internal, `PhoenixKitAuthSmartID.Expiry`) | none |
  | `auth_smartid_ocsp_mode` | revocation checking in the demo: `enforce`, `best_effort` or `off` (production always enforces, see `ocsp_mode/0`) | `enforce` |

  Mobile-ID is a separate SK product with a contract of its own: its relying
  party name and UUID are separate from Smart-ID's and are never taken from
  them. In the demo environment they are SK's public ones (`DEMO` and the all
  zero UUID), fixed in the code.

  ## The production environment

  `set_environment(:prod)` is allowed only when `PhoenixKitAuthSmartID.Readiness`
  says so (the checklist: contracts stored, keys working, bundled certificates
  valid, SK's production OCSP responder reachable, a method switched on) and
  answers `{:error, {:prod_not_ready, failed}}` otherwise. Who may ask (the
  Owner) and the audit entry are `PhoenixKitAuthSmartID.Admin`'s. Going back to
  demo is never blocked by readiness.

  A stored `prod` is checked again whenever it is read: `environment/0` answers
  `{:error, :prod_not_available}` (and the module is not `ready?/0`) while a
  switched-on method has no usable production UUID and name, and
  nothing falls back to demo silently.

  ## A setting that cannot be read closes

  Every default above is the open side (demo, every host, 200 sessions a day), so "there is
  no such row" and "the row cannot be read" are never the same answer here: the first is
  the default, the second is closed. A switch is off, the environment is
  `{:error, :settings_unreadable}`, no host may show the button or be named to SK, no
  country is accepted, the daily cap is 0 and revocation is enforced. Whoever acts on "off"
  or on "demo", where that is the weaker side, asks a function that tells the two apart:
  `switch/2`, `registration_switch/2`, `switched_on_methods/1`, `selected_environment/0`,
  `fetch_ocsp_mode/0`, `overview/0`. Core's own readers answer the default for both, so
  nothing here uses them.

  The public pages read the switches through core's cache of the node, and everything else
  from the table each time: with a cache another node would keep the demo, or a host that
  was removed, for some minutes (`guides/operations.md`). For what an administrator decides,
  and for what the settings page shows as stored, the switches are read from the table too.
  `environment/0` is what runs on this node, so it goes by the node's copy everywhere.

  ## Secrets

    * The identity HMAC key comes from the environment
      (`SMART_ID_IDENTITY_KEY`, or `config :phoenix_kit_auth_smartid, identity_key:`
      in `runtime.exs`), never from `secret_key_base` and never from a built-in
      value. It is required in every environment, the demo included; see
      `identity_key/0`.
    * The production RP UUID is encrypted with
      `PhoenixKit.Integrations.Encryption` before it is stored, and it is
      refused when no working key exists (`encrypt_value/1` would otherwise
      write plain text). The demo UUID is public. `client_config/1` hands the
      UUID over inside a `PhoenixKitAuthSmartID.Client.Config`, which does not show
      it in `inspect/1`.
  """

  import Ecto.Query, only: [from: 2]

  require Logger

  alias PhoenixKit.Handoff
  alias PhoenixKit.Integrations.Encryption
  alias PhoenixKit.Settings, as: CoreSettings
  alias PhoenixKit.Settings.Setting
  alias PhoenixKit.Utils.Routes
  alias PhoenixKitAuthSmartID.Client.Config
  alias PhoenixKitAuthSmartID.EncryptedString
  alias PhoenixKitAuthSmartID.ExtraPins
  alias PhoenixKitAuthSmartID.Readiness
  alias PhoenixKitAuthSmartID.Store

  @module_key "auth_smartid"
  @enabled_key "auth_smartid_enabled"
  @method_keys %{
    smart_id: "auth_smartid_method_smart_id_enabled",
    mobile_id: "auth_smartid_method_mobile_id_enabled"
  }
  @registration_keys %{
    smart_id: "auth_smartid_method_smart_id_registration_enabled",
    mobile_id: "auth_smartid_method_mobile_id_registration_enabled"
  }
  @environment_key "auth_smartid_environment"
  @hosts_key "auth_smartid_allowed_hosts"
  @countries_key "auth_smartid_allowed_countries"
  @cap_key "auth_smartid_daily_cap"
  @rp_name_key "auth_smartid_rp_name"
  @prod_rp_name_key "auth_smartid_prod_rp_name"
  @prod_uuid_key "auth_smartid_prod_rp_uuid"
  @mobile_id_prod_rp_name_key "auth_smartid_mobile_id_prod_rp_name"
  @mobile_id_prod_uuid_key "auth_smartid_mobile_id_prod_rp_uuid"
  @ocsp_mode_key "auth_smartid_ocsp_mode"
  @expiry_days_key "auth_smartid_expiry_warning_days"
  @expiry_signal_key "auth_smartid_expiry_last_signal"

  @default_countries ["EE", "LV", "LT"]
  @default_cap 200
  @default_expiry_days 30
  @max_expiry_days 365
  @max_cap 1_000_000
  # SK publishes this relying party for its demo environment (RP API v3).
  @demo_rp_uuid "00000000-0000-4000-8000-000000000000"
  @default_rp_name "DEMO"
  # SK publishes this relying party for its Mobile-ID demo environment.
  @mobile_id_demo_rp_uuid "00000000-0000-0000-0000-000000000000"
  @mobile_id_demo_rp_name "DEMO"
  @identity_key_env "SMART_ID_IDENTITY_KEY"
  @min_identity_key_bytes 32

  @type environment :: :demo | :prod
  @type method :: :smart_id | :mobile_id
  @type unreadable :: {:error, :settings_unreadable}

  @unreadable {:error, :settings_unreadable}

  @doc "Default countries of a certificate."
  @spec default_countries() :: [String.t()]
  def default_countries, do: @default_countries

  # ── switches ─────────────────────────────────────────────────────────────

  @doc """
  Switches the module as a whole on or off (the same setting as
  `c:PhoenixKit.Module.enable_system/0`, with the `:actor_uuid` and `:source`
  options of core's settings history).
  """
  @spec set_module_enabled(boolean(), keyword()) :: :ok | {:error, term()}
  def set_module_enabled(enabled, opts \\ []) when is_boolean(enabled),
    do: put(@enabled_key, to_string(enabled), opts)

  @doc """
  The switch of the module or the method's own one, as `{:ok, on?}`, or
  `{:error, :settings_unreadable}`: for whoever does more when it is off than keep closed.
  `from` is `:cache`, the copy of this node, which can be some minutes behind a change made
  on another one, or `:table`, for a decision of an administrator.
  """
  @spec switch(:module | method(), :cache | :table) :: {:ok, boolean()} | unreadable()
  def switch(which, from \\ :cache)
  def switch(:module, from), do: fetch_switch(@enabled_key, from, false)

  def switch(method, from) when is_map_key(@method_keys, method),
    do: fetch_switch(Map.fetch!(@method_keys, method), from, false)

  @doc """
  Whether a first sign-in by `method` may make an account, as `switch/2` answers: the
  method's second switch, which is on until it is switched off. It counts only while the
  method itself is on, and after PhoenixKit's own `allow_registration`
  (`PhoenixKitAuthSmartID.SignUp.check/3`).
  """
  @spec registration_switch(method(), :cache | :table) :: {:ok, boolean()} | unreadable()
  def registration_switch(method, from \\ :cache) when is_map_key(@registration_keys, method),
    do: fetch_switch(Map.fetch!(@registration_keys, method), from, true)

  @doc """
  The methods whose own switch is on, or an error when one of the switches cannot be read.
  `from` as for `switch/2`.
  """
  @spec switched_on_methods(:cache | :table) :: {:ok, [method()]} | unreadable()
  def switched_on_methods(from \\ :cache) do
    with {:ok, smart_id} <- switch(:smart_id, from),
         {:ok, mobile_id} <- switch(:mobile_id, from) do
      {:ok, for({method, true} <- [smart_id: smart_id, mobile_id: mobile_id], do: method)}
    end
  end

  @doc "Whether the module and the method are both switched on."
  @spec method_enabled?(method()) :: boolean()
  def method_enabled?(method) when is_map_key(@method_keys, method),
    do: PhoenixKitAuthSmartID.enabled?() and method_switch_on?(method)

  @doc """
  The method's own switch, whatever the module's (`method_enabled?/1` asks both). One that
  cannot be read is off (`switch/2` tells it).
  """
  @spec method_switch_on?(method()) :: boolean()
  def method_switch_on?(method) when is_map_key(@method_keys, method),
    do: switch(method) == {:ok, true}

  @doc """
  Switches a method on or off. Switching a method ON while production is
  selected is decided here, as `set_environment(:prod)` is, so no caller can skip
  it: `PhoenixKitAuthSmartID.Readiness.allow_method/1` (the method's contract, its
  certificates and one request to SK's production OCSP responder) must pass, else
  `{:error, {:prod_not_ready, failed}}`. A method that is already on is not
  asked again, and switching off is never refused. `{:error, :settings_unreadable}` when
  it cannot be read whether production is selected.
  """
  @spec set_method_enabled(method(), boolean(), keyword()) ::
          :ok | {:error, {:prod_not_ready, [{Readiness.item(), method() | nil}]} | term()}
  def set_method_enabled(method, enabled, opts \\ [])
      when is_map_key(@method_keys, method) and is_boolean(enabled) do
    with :ok <- allow_switch(method, enabled) do
      put(Map.fetch!(@method_keys, method), to_string(enabled), opts)
    end
  end

  defp allow_switch(method, true) do
    case brings_live(method) do
      {:ok, true} -> Readiness.allow_method(method)
      {:ok, false} -> :ok
      {:error, :settings_unreadable} = unreadable -> unreadable
    end
  end

  defp allow_switch(_method, false), do: :ok

  @doc """
  Whether switching `method` on now would start it in production: production is selected and
  the method is off. Both from the table: by the copy of this node a method that the Owner
  has just switched off on another one would still be on, and nobody would be asked.
  """
  @spec brings_live(method()) :: {:ok, boolean()} | unreadable()
  def brings_live(method) when is_map_key(@method_keys, method) do
    with {:ok, environment} <- selected_environment(),
         {:ok, on?} <- switch(method, :table),
         do: {:ok, environment == :prod and not on?}
  end

  @doc """
  Switches registration by a method on or off. `{:error, :sign_in_off}` while sign-in by the
  method is off, in both directions: the switch has no effect then, and what is stored is
  what the site goes back to when sign-in is switched on again. Read from the table, like
  everything an administrator decides by.
  """
  @spec set_registration_enabled(method(), boolean(), keyword()) ::
          :ok | {:error, :sign_in_off | :settings_unreadable | term()}
  def set_registration_enabled(method, enabled, opts \\ [])
      when is_map_key(@registration_keys, method) and is_boolean(enabled) do
    case switch(method, :table) do
      {:ok, true} -> put(Map.fetch!(@registration_keys, method), to_string(enabled), opts)
      {:ok, false} -> {:error, :sign_in_off}
      {:error, :settings_unreadable} = unreadable -> unreadable
    end
  end

  @doc "`brings_live/1` for the switch of registration."
  @spec brings_registration_live(method()) :: {:ok, boolean()} | unreadable()
  def brings_registration_live(method) when is_map_key(@registration_keys, method) do
    with {:ok, environment} <- selected_environment(),
         {:ok, on?} <- registration_switch(method, :table),
         do: {:ok, environment == :prod and not on?}
  end

  # ── environment ──────────────────────────────────────────────────────────

  @doc """
  The environment the module runs in. `{:error, :prod_not_available}` for a
  stored `prod` while a switched-on method has no usable production contract
  (`PhoenixKitAuthSmartID.Readiness.production_usable/0`),
  `{:error, :invalid_environment}` for any other unknown value,
  `{:error, :settings_unreadable}` when it, or such a contract, cannot be read; no value
  stored means demo.
  """
  @spec environment() ::
          {:ok, environment()}
          | {:error, :prod_not_available | :invalid_environment | :settings_unreadable}
  def environment do
    case fetch(@environment_key) do
      {:ok, value} when value in [nil, "", "demo"] ->
        {:ok, :demo}

      {:ok, "prod"} ->
        production_environment(Readiness.production_usable())

      {:ok, _unknown} ->
        {:error, :invalid_environment}

      {:error, :settings_unreadable} = unreadable ->
        unreadable
    end
  end

  defp production_environment({:ok, true}), do: {:ok, :prod}
  defp production_environment({:ok, false}), do: {:error, :prod_not_available}
  defp production_environment({:error, :settings_unreadable} = unreadable), do: unreadable

  @doc """
  The environment as it is stored, whether or not it may be used (that is
  `environment/0`'s answer): `{:ok, :prod}` only for a stored `prod`, else `{:ok, :demo}`.
  For what has to look at the selection itself, the expiry signal and the administrator's
  changes. An error is neither of the two: a caller that treats production more strictly
  must refuse on it.
  """
  @spec selected_environment() :: {:ok, environment()} | unreadable()
  def selected_environment do
    with {:ok, value} <- fetch(@environment_key),
         do: {:ok, if(value == "prod", do: :prod, else: :demo)}
  end

  @doc """
  Selects the environment. `:prod` runs `PhoenixKitAuthSmartID.Readiness.allow_selection/0`
  here, so no caller can skip it, and it makes one request to SK's production
  OCSP responder for each method that is switched on. Demo is always allowed.
  """
  @spec set_environment(environment(), keyword()) ::
          :ok
          | {:error, {:prod_not_ready, [{Readiness.item(), method() | nil}]}}
          | {:error, :invalid_environment | :settings_unreadable | term()}
  def set_environment(environment, opts \\ [])

  def set_environment(:demo, opts), do: put(@environment_key, "demo", opts)

  def set_environment(:prod, opts) do
    with :ok <- Readiness.allow_selection(), do: put(@environment_key, "prod", opts)
  end

  def set_environment(_other, _opts), do: {:error, :invalid_environment}

  # ── revocation checking ──────────────────────────────────────────────────

  @doc """
  How revocation of a certificate is checked in the DEMO environment
  (`PhoenixKitAuthSmartID.Revocation` has the modes): `:enforce` (the default, and
  what anything unreadable means), `:best_effort` or `:off`. Production enforces
  whatever this says: `PhoenixKitAuthSmartID.Revocation.check/3` forces it, so no
  value of this setting can loosen production.
  """
  @spec ocsp_mode() :: PhoenixKitAuthSmartID.Revocation.mode()
  def ocsp_mode, do: or_closed(fetch_ocsp_mode(), :enforce)

  @doc "`ocsp_mode/0` as `{:ok, mode}`, or `{:error, :settings_unreadable}`."
  @spec fetch_ocsp_mode() :: {:ok, PhoenixKitAuthSmartID.Revocation.mode()} | unreadable()
  def fetch_ocsp_mode do
    with {:ok, value} <- fetch(@ocsp_mode_key) do
      case value do
        "best_effort" -> {:ok, :best_effort}
        "off" -> {:ok, :off}
        _ -> {:ok, :enforce}
      end
    end
  end

  @spec set_ocsp_mode(PhoenixKitAuthSmartID.Revocation.mode(), keyword()) ::
          :ok | {:error, term()}
  def set_ocsp_mode(mode, opts \\ [])
      when mode in [:enforce, :best_effort, :off],
      do: put(@ocsp_mode_key, Atom.to_string(mode), opts)

  # ── expiry of the bundled certificates ───────────────────────────────────

  @doc """
  Days before a bundled certificate expires that the Owner is told. Nothing is open or
  closed by it, so one that cannot be read is the default here; the daily check does
  nothing then (`fetch_expiry_warning_days/0`).
  """
  @spec expiry_warning_days() :: pos_integer()
  def expiry_warning_days, do: or_closed(fetch_expiry_warning_days(), @default_expiry_days)

  @doc false
  @spec fetch_expiry_warning_days() :: {:ok, pos_integer()} | unreadable()
  def fetch_expiry_warning_days do
    with {:ok, value} <- fetch(@expiry_days_key) do
      case Integer.parse(value || "") do
        {days, ""} when days in 1..@max_expiry_days -> {:ok, days}
        _ -> {:ok, @default_expiry_days}
      end
    end
  end

  @doc "`{:ok, days}` when `days` is a number of days `set_expiry_warning_days/2` accepts."
  @spec validate_expiry_warning_days(term()) :: {:ok, pos_integer()} | {:error, :invalid_days}
  def validate_expiry_warning_days(days) when is_integer(days) and days in 1..@max_expiry_days,
    do: {:ok, days}

  def validate_expiry_warning_days(_days), do: {:error, :invalid_days}

  @spec set_expiry_warning_days(integer(), keyword()) :: :ok | {:error, :invalid_days | term()}
  def set_expiry_warning_days(days, opts \\ []) when is_integer(days) do
    with {:ok, days} <- validate_expiry_warning_days(days),
         do: put(@expiry_days_key, Integer.to_string(days), opts)
  end

  @doc false
  @spec expiry_last_signal() :: {:ok, String.t() | nil} | unreadable()
  def expiry_last_signal, do: fetch_text(@expiry_signal_key)

  @doc false
  @spec put_expiry_last_signal(String.t()) :: :ok | {:error, term()}
  def put_expiry_last_signal(value) when is_binary(value),
    do: put(@expiry_signal_key, value, source: "system")

  # ── hosts and countries ──────────────────────────────────────────────────

  @doc """
  Hosts that show the button, normalised (lower case, no port, no trailing
  dot), however the setting was stored. `{:ok, []}` means every host, so a list that
  cannot be read is an error and never an empty one.
  """
  @spec allowed_hosts() :: {:ok, [String.t()]} | unreadable()
  def allowed_hosts do
    with {:ok, value} <- fetch(@hosts_key), do: {:ok, split_list(value, &normalize_host/1)}
  end

  @doc """
  Whether the button may be shown on `host` (port ignored, case ignored). On none while
  the list cannot be read.
  """
  @spec host_allowed?(String.t() | nil) :: boolean()
  def host_allowed?(host), do: host_allowed(host) == {:ok, true}

  @doc """
  `host_allowed?/1` as `{:ok, allowed?}`, or `{:error, :settings_unreadable}`. `hosts` is the
  answer of `allowed_hosts/0`, for whoever asks about several hosts.
  """
  @spec host_allowed(String.t() | nil, {:ok, [String.t()]} | unreadable()) ::
          {:ok, boolean()} | unreadable()
  def host_allowed(host, hosts \\ allowed_hosts()) do
    with {:ok, hosts} <- hosts,
         do: {:ok, hosts == [] or (is_binary(host) and normalize_host(host) in hosts)}
  end

  @doc """
  Whether `host` may be NAMED in the text the Smart-ID app shows (that
  text is the only defence against a QR relayed in real time).

  The host of a request is not evidence: a connected page takes it from the URL
  the browser sent, and any script can send another one. So this is stricter
  than `host_allowed?/1`. With a list of allowed hosts, the host must be in it
  (the owner named it). With an empty list, `host_allowed?/1` lets every host
  show the button, but only a host the site is itself served on counts here:
  the host of the site URL (`PhoenixKit.Utils.Routes.base_url/0`) and the
  canonical host of every enabled language (`PhoenixKit.Handoff.allowed_hosts/0`).
  A site on several domains with no such resolver lists them in
  `auth_smartid_allowed_hosts`. While the list cannot be read no host counts.
  """
  @spec trusted_host?(String.t() | nil) :: boolean()
  def trusted_host?(host), do: trusted_host(host) == {:ok, true}

  @doc """
  `trusted_host?/1` as `{:ok, trusted?}`, or `{:error, :settings_unreadable}`. `trusted` is
  the answer of `trusted_hosts/1`, for whoever asks about several hosts.
  """
  @spec trusted_host(String.t() | nil, {:ok, [String.t()]} | unreadable()) ::
          {:ok, boolean()} | unreadable()
  def trusted_host(host, trusted \\ trusted_hosts()) do
    with {:ok, hosts} <- trusted,
         do: {:ok, is_binary(host) and normalize_host(host) in hosts}
  end

  @doc "The hosts `trusted_host?/1` accepts, by the list of `allowed_hosts/0`."
  @spec trusted_hosts({:ok, [String.t()]} | unreadable()) :: {:ok, [String.t()]} | unreadable()
  def trusted_hosts(allowed \\ allowed_hosts()) do
    with {:ok, []} <- allowed, do: {:ok, site_hosts()}
  end

  @doc """
  The hosts the site is itself served on, normalised: that of the site URL first, then the
  canonical hosts of the enabled languages (`trusted_host?/1`).
  """
  @spec site_hosts() :: [String.t()]
  def site_hosts do
    base = Routes.base_url() |> URI.parse() |> Map.get(:host)

    [base | Handoff.allowed_hosts()]
    |> Enum.filter(&is_binary/1)
    |> Enum.map(&normalize_host/1)
    |> Enum.uniq()
  rescue
    _ -> []
  catch
    :exit, _ -> []
  end

  @doc "The hosts as `set_allowed_hosts/2` would store them, or `{:error, :invalid_host}`."
  @spec validate_allowed_hosts([String.t()]) :: {:ok, [String.t()]} | {:error, :invalid_host}
  def validate_allowed_hosts(hosts) when is_list(hosts) do
    normalized = hosts |> Enum.map(&normalize_host/1) |> Enum.uniq()

    if Enum.all?(normalized, &valid_host?/1), do: {:ok, normalized}, else: {:error, :invalid_host}
  end

  @spec set_allowed_hosts([String.t()], keyword()) :: :ok | {:error, :invalid_host | term()}
  def set_allowed_hosts(hosts, opts \\ []) when is_list(hosts) do
    with {:ok, normalized} <- validate_allowed_hosts(hosts) do
      put(@hosts_key, Enum.join(normalized, ","), opts)
    end
  end

  @doc """
  Countries whose certificates are accepted (upper-case ISO codes). None, `[]`, while the
  list cannot be read.
  """
  @spec allowed_countries() :: [String.t()]
  def allowed_countries, do: or_closed(fetch_countries(), [])

  @doc "`allowed_countries/0` as `{:ok, countries}`, or `{:error, :settings_unreadable}`."
  @spec fetch_countries() :: {:ok, [String.t()]} | unreadable()
  def fetch_countries do
    with {:ok, value} <- fetch(@countries_key) do
      case split_list(value, &String.upcase/1) do
        [] -> {:ok, @default_countries}
        countries -> {:ok, countries}
      end
    end
  end

  @doc "The countries as `set_allowed_countries/2` would store them, or `{:error, :invalid_country}`."
  @spec validate_allowed_countries([String.t()]) ::
          {:ok, [String.t()]} | {:error, :invalid_country}
  def validate_allowed_countries(countries) when is_list(countries) do
    normalized = countries |> Enum.map(&String.upcase(String.trim(to_string(&1)))) |> Enum.uniq()

    if normalized != [] and Enum.all?(normalized, &String.match?(&1, ~r/\A[A-Z]{2}\z/)),
      do: {:ok, normalized},
      else: {:error, :invalid_country}
  end

  @spec set_allowed_countries([String.t()], keyword()) ::
          :ok | {:error, :invalid_country | term()}
  def set_allowed_countries(countries, opts \\ []) when is_list(countries) do
    with {:ok, normalized} <- validate_allowed_countries(countries) do
      put(@countries_key, Enum.join(normalized, ","), opts)
    end
  end

  # ── daily cap ────────────────────────────────────────────────────────────

  @doc """
  Most SK sessions the module creates per UTC day, per environment and method:
  one value, counted separately for Smart-ID and for Mobile-ID (each may create
  that many). 0, so that no session is created, while it cannot be read.
  """
  @spec daily_cap() :: non_neg_integer()
  def daily_cap, do: or_closed(fetch_daily_cap(), 0)

  @doc "`daily_cap/0` as `{:ok, cap}`, or `{:error, :settings_unreadable}`."
  @spec fetch_daily_cap() :: {:ok, non_neg_integer()} | unreadable()
  def fetch_daily_cap do
    with {:ok, value} <- fetch(@cap_key) do
      case Integer.parse(value || "") do
        {cap, ""} when cap >= 0 -> {:ok, cap}
        _ -> {:ok, @default_cap}
      end
    end
  end

  @doc "`{:ok, cap}` when `cap` is a cap `set_daily_cap/2` accepts."
  @spec validate_daily_cap(term()) :: {:ok, non_neg_integer()} | {:error, :invalid_cap}
  def validate_daily_cap(cap) when is_integer(cap) and cap in 0..@max_cap, do: {:ok, cap}
  def validate_daily_cap(_cap), do: {:error, :invalid_cap}

  @spec set_daily_cap(integer(), keyword()) :: :ok | {:error, :invalid_cap | term()}
  def set_daily_cap(cap, opts \\ []) when is_integer(cap) do
    with {:ok, cap} <- validate_daily_cap(cap), do: put(@cap_key, Integer.to_string(cap), opts)
  end

  # ── relying party ────────────────────────────────────────────────────────

  @doc """
  The `relyingPartyName` the DEMO environment sends to Smart-ID. Production has
  its own (`prod_rp_name/0`). `nil` while it cannot be read.
  """
  @spec rp_name() :: String.t() | nil
  def rp_name, do: or_closed(fetch_rp_name(), nil)

  defp fetch_rp_name do
    with {:ok, name} <- fetch_text(@rp_name_key), do: {:ok, name || @default_rp_name}
  end

  @doc "`{:ok, name}` (trimmed) when `set_rp_name/2` accepts `name`."
  @spec validate_rp_name(term()) :: {:ok, String.t()} | {:error, :invalid_rp_name}
  def validate_rp_name(name) when is_binary(name) do
    name = String.trim(name)

    if name != "" and String.length(name) <= 100,
      do: {:ok, name},
      else: {:error, :invalid_rp_name}
  end

  def validate_rp_name(_name), do: {:error, :invalid_rp_name}

  @spec set_rp_name(String.t(), keyword()) :: :ok | {:error, :invalid_rp_name | term()}
  def set_rp_name(name, opts \\ []) when is_binary(name) do
    with {:ok, name} <- validate_rp_name(name), do: put(@rp_name_key, name, opts)
  end

  @doc """
  The production `relyingPartyName` of the Smart-ID contract, or `nil` when none
  is set or it cannot be read. A setting of its own, apart from the demo's `rp_name/0`.
  """
  @spec prod_rp_name() :: String.t() | nil
  def prod_rp_name, do: or_closed(fetch_text(@prod_rp_name_key), nil)

  @spec set_prod_rp_name(String.t(), keyword()) :: :ok | {:error, :invalid_rp_name | term()}
  def set_prod_rp_name(name, opts \\ []) when is_binary(name) do
    with {:ok, name} <- validate_rp_name(name), do: put(@prod_rp_name_key, name, opts)
  end

  @doc """
  Stores the production `relyingPartyUUID`, encrypted. Refused unless a working
  encryption key exists (`PhoenixKitAuthSmartID.EncryptedString.key_ready?/0`).
  """
  @spec set_prod_rp_uuid(String.t(), keyword()) ::
          :ok | {:error, :encryption_unavailable | :invalid_rp_uuid | term()}
  def set_prod_rp_uuid(uuid, opts \\ []) when is_binary(uuid),
    do: put_encrypted_uuid(@prod_uuid_key, uuid, opts)

  @doc "Like `set_prod_rp_uuid/2`, for the contract of Mobile-ID."
  @spec set_mobile_id_prod_rp_uuid(String.t(), keyword()) ::
          :ok | {:error, :encryption_unavailable | :invalid_rp_uuid | term()}
  def set_mobile_id_prod_rp_uuid(uuid, opts \\ []) when is_binary(uuid),
    do: put_encrypted_uuid(@mobile_id_prod_uuid_key, uuid, opts)

  defp put_encrypted_uuid(key, uuid, opts) do
    cond do
      not String.match?(
        uuid,
        ~r/\A[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\z/
      ) ->
        {:error, :invalid_rp_uuid}

      not EncryptedString.key_ready?() ->
        {:error, :encryption_unavailable}

      true ->
        ciphertext = Encryption.encrypt_value(uuid)

        if Encryption.encrypted?(ciphertext) do
          put(key, ciphertext, opts)
        else
          {:error, :encryption_unavailable}
        end
    end
  end

  @doc """
  Whether a production `relyingPartyUUID` is stored. It only looks at the row,
  never decrypts it: for the admin page, which shows "set" or "not set" and
  never the value. `false` while it cannot be read (`overview/0` tells it).
  """
  @spec prod_rp_uuid_set?() :: boolean()
  def prod_rp_uuid_set?, do: or_closed(fetch_set(@prod_uuid_key), false)

  @doc "Like `prod_rp_uuid_set?/0`, for the contract of Mobile-ID."
  @spec mobile_id_prod_rp_uuid_set?() :: boolean()
  def mobile_id_prod_rp_uuid_set?, do: or_closed(fetch_set(@mobile_id_prod_uuid_key), false)

  defp fetch_set(key) do
    with {:ok, value} <- fetch_text(key), do: {:ok, value != nil}
  end

  @doc """
  The `relyingPartyUUID` of `environment` for `method`, or an error when none is
  usable.
  """
  @spec rp_uuid(environment(), method()) ::
          {:ok, String.t()}
          | {:error, :rp_uuid_missing | :encryption_unavailable | :settings_unreadable}
  def rp_uuid(environment, method \\ :smart_id)

  def rp_uuid(:demo, :smart_id), do: {:ok, @demo_rp_uuid}
  def rp_uuid(:demo, :mobile_id), do: {:ok, @mobile_id_demo_rp_uuid}
  def rp_uuid(:prod, :smart_id), do: stored_rp_uuid(@prod_uuid_key)
  def rp_uuid(:prod, :mobile_id), do: stored_rp_uuid(@mobile_id_prod_uuid_key)

  defp stored_rp_uuid(key) do
    case fetch_text(key) do
      {:ok, nil} ->
        {:error, :rp_uuid_missing}

      {:ok, stored} ->
        with true <- Encryption.encrypted?(stored),
             {:ok, uuid} when is_binary(uuid) <- Encryption.decrypt_value(stored) do
          {:ok, uuid}
        else
          _ -> {:error, :encryption_unavailable}
        end

      {:error, :settings_unreadable} = unreadable ->
        unreadable
    end
  end

  @doc """
  The production `relyingPartyName` of the Mobile-ID contract (a name of its
  own, not Smart-ID's), or `nil` when none is set or it cannot be read.
  """
  @spec mobile_id_prod_rp_name() :: String.t() | nil
  def mobile_id_prod_rp_name, do: or_closed(fetch_text(@mobile_id_prod_rp_name_key), nil)

  @spec set_mobile_id_prod_rp_name(String.t(), keyword()) ::
          :ok | {:error, :invalid_rp_name | term()}
  def set_mobile_id_prod_rp_name(name, opts \\ []) when is_binary(name) do
    with {:ok, name} <- validate_rp_name(name), do: put(@mobile_id_prod_rp_name_key, name, opts)
  end

  @doc """
  The `PhoenixKitAuthSmartID.Client.Config` of `environment` for `method`, which
  keeps the UUID out of `inspect/1`. Production needs the method's own name and
  UUID (`{:error, :rp_name_missing}` / `{:error, :rp_uuid_missing}`).
  """
  @spec client_config(environment(), method()) ::
          {:ok, Config.t()}
          | {:error,
             :rp_uuid_missing | :rp_name_missing | :encryption_unavailable | :settings_unreadable}
  def client_config(environment, method \\ :smart_id)
      when environment in [:demo, :prod] and method in [:smart_id, :mobile_id] do
    with {:ok, uuid} <- rp_uuid(environment, method),
         {:ok, name} <- relying_party_name(environment, method),
         {:ok, extra_pins} <- ExtraPins.get(environment, method) do
      {:ok,
       %Config{
         environment: environment,
         relying_party_uuid: uuid,
         relying_party_name: name,
         extra_pins: extra_pins
       }}
    end
  end

  defp relying_party_name(:demo, :smart_id), do: fetch_rp_name()
  defp relying_party_name(:demo, :mobile_id), do: {:ok, @mobile_id_demo_rp_name}
  defp relying_party_name(:prod, :smart_id), do: contract_name(@prod_rp_name_key)
  defp relying_party_name(:prod, :mobile_id), do: contract_name(@mobile_id_prod_rp_name_key)

  defp contract_name(key) do
    with {:ok, nil} <- fetch_text(key), do: {:error, :rp_name_missing}
  end

  @doc "The production name of `method` (`nil`: none is set), or that it cannot be read."
  @spec fetch_prod_rp_name(method()) :: {:ok, String.t() | nil} | unreadable()
  def fetch_prod_rp_name(:smart_id), do: fetch_text(@prod_rp_name_key)
  def fetch_prod_rp_name(:mobile_id), do: fetch_text(@mobile_id_prod_rp_name_key)

  # ── all of it, for the settings page ─────────────────────────────────────

  @type overview :: %{
          module_on?: boolean(),
          methods_on: [method()],
          registrations_on: [method()],
          environment: environment(),
          ocsp_mode: PhoenixKitAuthSmartID.Revocation.mode(),
          hosts: [String.t()],
          countries: [String.t()],
          daily_cap: non_neg_integer(),
          rp_name: String.t(),
          rp_uuid_set?: boolean(),
          prod_rp_name: String.t() | nil,
          mobile_id_rp_uuid_set?: boolean(),
          mobile_id_rp_name: String.t() | nil,
          expiry_days: pos_integer()
        }

  @doc """
  What is stored, with the defaults of what is not, for the settings page. All of it or
  `{:error, :settings_unreadable}`: a page that showed the closed value of one setting
  among the others would offer to save it.
  """
  @spec overview() :: {:ok, overview()} | unreadable()
  def overview do
    reads = [
      module_on?: fn -> switch(:module, :table) end,
      methods_on: fn -> switched_on_methods(:table) end,
      registrations_on: &registrations_on/0,
      environment: &selected_environment/0,
      ocsp_mode: &fetch_ocsp_mode/0,
      hosts: &allowed_hosts/0,
      countries: &fetch_countries/0,
      daily_cap: &fetch_daily_cap/0,
      rp_name: &fetch_rp_name/0,
      rp_uuid_set?: fn -> fetch_set(@prod_uuid_key) end,
      prod_rp_name: fn -> fetch_text(@prod_rp_name_key) end,
      mobile_id_rp_uuid_set?: fn -> fetch_set(@mobile_id_prod_uuid_key) end,
      mobile_id_rp_name: fn -> fetch_text(@mobile_id_prod_rp_name_key) end,
      expiry_days: &fetch_expiry_warning_days/0
    ]

    Enum.reduce_while(reads, {:ok, %{}}, fn {name, read}, {:ok, values} ->
      case read.() do
        {:ok, value} -> {:cont, {:ok, Map.put(values, name, value)}}
        {:error, :settings_unreadable} = unreadable -> {:halt, unreadable}
      end
    end)
  end

  # The stored switches, whether or not the methods are on.
  defp registrations_on do
    with {:ok, smart_id} <- registration_switch(:smart_id, :table),
         {:ok, mobile_id} <- registration_switch(:mobile_id, :table) do
      {:ok, for({method, true} <- [smart_id: smart_id, mobile_id: mobile_id], do: method)}
    end
  end

  # ── identity hash key ────────────────────────────────────────────────────

  @doc """
  The HMAC key of `PhoenixKitAuthSmartID.IdentityHash`.

  Read from `config :phoenix_kit_auth_smartid, identity_key: ...` (put there from
  `runtime.exs`) or, failing that, from the `SMART_ID_IDENTITY_KEY` environment
  variable, and it must be at least #{@min_identity_key_bytes} bytes. There is
  no fallback to `secret_key_base` and no built-in value: without a key the
  module cannot hash an identity, so it cannot link or sign anyone in.

  The key is required in the demo environment too: one rule for every environment
  is simpler to reason about.
  """
  @spec identity_key() :: {:ok, binary()} | {:error, :identity_key_missing}
  def identity_key do
    key =
      Application.get_env(:phoenix_kit_auth_smartid, :identity_key) ||
        System.get_env(@identity_key_env)

    if is_binary(key) and byte_size(key) >= @min_identity_key_bytes do
      {:ok, key}
    else
      log_identity_key_missing_once()
      {:error, :identity_key_missing}
    end
  end

  @doc """
  Whether the module can run in the selected environment right now: the
  environment is selectable and the identity key is there. The switches are
  separate (`method_enabled?/1`).
  """
  @spec ready?() :: boolean()
  def ready? do
    match?({:ok, _}, environment()) and match?({:ok, _}, identity_key())
  end

  # ── internals ────────────────────────────────────────────────────────────

  # `{:ok, nil}` is a row that is not there. Core's `get_setting/1` answers `nil` for a
  # failed read as well, hence a read of the module's own. `update_mode` is core's
  # "do not ask the database now", which its cached reader reports as an error too.
  defp fetch(key) do
    if Application.get_env(:phoenix_kit, :update_mode, false),
      do: unreadable(key, "update mode"),
      else: {:ok, Store.one(from(s in Setting, where: s.key == ^key, select: s.value))}
  rescue
    error -> unreadable(key, kind_of(error))
  catch
    :exit, _reason -> unreadable(key, "exit")
  end

  # A stored text, with an empty one the same as none.
  defp fetch_text(key) do
    with {:ok, ""} <- fetch(key), do: {:ok, nil}
  end

  # Anything but a stored "true" or "false" is the default, as for `get_boolean_setting/2`.
  defp fetch_switch(key, from, default) do
    read = if from == :table, do: fetch(key), else: fetch_cached(key)
    with {:ok, value} <- read, do: {:ok, value == "true" or (default and value != "false")}
  end

  @doc false
  # Through core's cache, a setting of core's too (`PhoenixKitAuthSmartID.SignUp`).
  @spec fetch_cached(String.t()) :: {:ok, String.t() | nil} | unreadable()
  def fetch_cached(key) do
    with :error <- CoreSettings.fetch_setting_cached(key), do: unreadable(key, "cached read")
  end

  defp unreadable(key, kind), do: not_read("the setting #{key}", kind)

  @doc false
  # The one log line of a failed read. The kind only: the message of an error may hold the
  # statement and its values.
  @spec not_read(String.t(), String.t()) :: unreadable()
  def not_read(what, kind) do
    Logger.warning("PhoenixKitAuthSmartID: #{what} cannot be read (#{kind})")
    @unreadable
  end

  defp kind_of(%module{}), do: inspect(module)

  defp or_closed({:ok, value}, _closed), do: value
  defp or_closed({:error, :settings_unreadable}, closed), do: closed

  # Core refuses to INSERT an empty value, so clearing a list that was never
  # stored (an empty host list on a fresh install) writes nothing: the reader
  # already answers "empty".
  defp put(key, "", opts) when is_binary(key) do
    case fetch_text(key) do
      {:ok, nil} -> :ok
      {:ok, _stored} -> put_value(key, "", opts)
      {:error, :settings_unreadable} = unreadable -> unreadable
    end
  end

  defp put(key, value, opts), do: put_value(key, value, opts)

  defp put_value(key, value, opts) do
    case CoreSettings.update_setting_with_module(key, value, @module_key, opts) do
      {:ok, _setting} -> :ok
      {:error, reason} -> {:error, reason}
    end
  end

  defp split_list(raw, mapper) do
    (raw || "")
    |> String.split([",", "\n", " "], trim: true)
    |> Enum.map(&mapper.(String.trim(&1)))
    |> Enum.reject(&(&1 == ""))
    |> Enum.uniq()
  end

  @doc "A host as compared everywhere: trimmed, lower case, without a port or a trailing dot."
  @spec normalize_host(String.t()) :: String.t()
  def normalize_host(host) do
    host
    |> to_string()
    |> String.trim()
    |> String.downcase()
    |> String.replace(~r/:\d+\z/, "")
    |> String.trim_trailing(".")
  end

  defp valid_host?(host), do: String.match?(host, ~r/\A[a-z0-9]([a-z0-9.-]*[a-z0-9])?\z/)

  defp log_identity_key_missing_once do
    unless :persistent_term.get({__MODULE__, :identity_key_logged}, false) do
      :persistent_term.put({__MODULE__, :identity_key_logged}, true)

      Logger.error(
        "PhoenixKitAuthSmartID: no identity key. Set #{@identity_key_env} (at least " <>
          "#{@min_identity_key_bytes} random bytes) or config :phoenix_kit_auth_smartid, identity_key:. " <>
          "Smart-ID sign-in cannot link or recognise anyone without it."
      )
    end

    :ok
  end
end
