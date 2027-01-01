defmodule PhoenixKitAuthSmartID.Limits do
  @moduledoc """
  What stops the creation of paid SK sessions from running away.

  ## Daily cap

  `reserve_session/3` counts a session BEFORE it is created at SK, in
  `phoenix_kit_auth_smartid_counters`: one row per UTC day, environment and method,
  raised by one atomic upsert whose `WHERE count < cap` refuses the increment
  once the cap is reached. Attempt rows are deleted, so they could not give the
  count; this row is the durable one. A reserved session that SK then fails to
  create stays counted: the cap errs on the side of fewer sessions.

  ## When the cap signals

  One rule: the session whose claim makes today's count EQUAL the cap in force
  at that moment is told `{:ok, :cap_reached}` (`claim_session/3`), and only
  that one; there is no row of its own to deduplicate on. Hence:

    * raising the cap after it was reached signals again when the new cap is
      reached, as it is a new limit being used up;
    * lowering the cap to or below today's count signals nobody: no later claim
      can make the count equal the cap again today, the claims are only refused.
      Whoever lowered the cap did it knowingly, and the button is off as for any
      cap that is reached;
    * a cap of 0 refuses everything and signals nothing.

  (`PhoenixKitAuthSmartID.Signals` words the notice in the site's language.)

  ## Per-address limit

  `check_ip/2` charges the address of the visitor. It is built on
  `PhoenixKit.Users.RateLimiter.Backend` (the Hammer backend core runs for all
  its limits) with this module's own keys. Core's `RateLimiter` was not reused
  as it is, for two reasons: its checks are fixed named buckets with fixed
  limits, none of them ours, and the ones for pre-login flows (passkey,
  handoff) let an unknown address through unlimited, which must not happen
  where every request can cost money. An address core cannot name (`nil`, `""`,
  `"unknown"`, anything that is not an IP address) is charged to ONE shared
  strict bucket instead. A known address counts by its network
  (`PhoenixKit.Utils.IpAddress.network/1`: an IPv6 address by its /64).

  Buckets live in this node's memory, like core's.

  ## Per-phone and per-code limits (Mobile-ID)

  A Mobile-ID start names a phone number and a personal code of someone else
  just as easily as the person's own, and every start sends a message to that
  phone and costs a session. `check_phone/2` and `check_code/2` charge them,
  each against a bucket of its own (3 and 5 per window by default, `:phone_limit`
  and `:code_limit` in the config). The bucket key is an HMAC of the value with
  the identity key and a label (`PhoenixKitAuthSmartID.Settings.identity_key/0`),
  never the value: the limiter keeps its keys in memory, and a number or a code
  must not be readable there. A missing identity key refuses. Their refusals are
  categories of their own (`:phone_limit`, `:code_limit`): the log tells them from the
  limit of an address, and the page must not tell them from an answer of SK
  (`PhoenixKitAuthSmartID.Web.Reason`).

  Options of `check_ip/2` (for tests; the defaults are the deployment values,
  and `config :phoenix_kit_auth_smartid, PhoenixKitAuthSmartID.Limits` may set
  `:ip_limit`, `:ip_day_limit`, `:unknown_ip_limit` and `:window_ms` too):

    * `:limit`, `:unknown_limit`, `:window_ms`
    * `:namespace` - prefix of the bucket keys
  """

  import Ecto.Query

  require Logger

  alias PhoenixKit.Users.RateLimiter.Backend
  alias PhoenixKit.Utils.IpAddress
  alias PhoenixKitAuthSmartID.Schemas.Counter
  alias PhoenixKitAuthSmartID.Store

  @default_ip_limit 10
  @default_unknown_limit 10
  @default_phone_limit 3
  @default_code_limit 5
  @default_window_ms 600_000
  @default_ip_day_limit 50
  @day_ms 86_400_000
  @unknown "unknown"

  @doc false
  # The limits of a site that sets none, by their key in the configuration.
  @spec defaults() :: keyword(pos_integer())
  def defaults do
    [
      ip_limit: @default_ip_limit,
      ip_day_limit: @default_ip_day_limit,
      unknown_ip_limit: @default_unknown_limit,
      phone_limit: @default_phone_limit,
      code_limit: @default_code_limit,
      window_ms: @default_window_ms
    ]
  end

  @doc """
  Counts one session against today's cap. `:ok`, or `{:error,
  :daily_cap_reached}` (also when the cap is 0).

  `opts`: `:cap` (default `PhoenixKitAuthSmartID.Settings.daily_cap/0`), `:now`.
  """
  @spec reserve_session(:demo | :prod, :smart_id | :mobile_id, keyword()) ::
          :ok | {:error, :daily_cap_reached}
  def reserve_session(environment, method, opts \\ []) do
    case claim_session(environment, method, opts) do
      {:ok, _state} -> :ok
      {:error, _reason} = refused -> refused
    end
  end

  @doc """
  `reserve_session/3` that also says whether this was the session that used the
  cap up: `{:ok, :cap_reached}` for it, `{:ok, :open}` for every earlier one.
  The counter's atomic upsert hands out each count once, so exactly one claim
  of a day (per environment and method) is told `:cap_reached`: that is the
  moment to signal the owner, once, with no row of its own to deduplicate on.
  """
  @spec claim_session(:demo | :prod, :smart_id | :mobile_id, keyword()) ::
          {:ok, :open | :cap_reached} | {:error, :daily_cap_reached}
  def claim_session(environment, method, opts \\ [])
      when environment in [:demo, :prod] and method in [:smart_id, :mobile_id] do
    cap = Keyword.get_lazy(opts, :cap, &PhoenixKitAuthSmartID.Settings.daily_cap/0)
    now = Keyword.get(opts, :now) || DateTime.utc_now()

    if cap > 0, do: upsert(environment, method, cap, now), else: {:error, :daily_cap_reached}
  end

  @doc "Sessions counted for today (UTC) in this environment and method."
  @spec used_today(:demo | :prod, :smart_id | :mobile_id, DateTime.t()) :: non_neg_integer()
  def used_today(environment, method, now \\ DateTime.utc_now()) do
    day = DateTime.to_date(now)

    Store.one(
      from(c in Counter,
        where: c.day == ^day and c.environment == ^environment and c.method == ^method,
        select: c.count
      )
    ) || 0
  end

  @doc """
  Whether another session may be created today, by the rule of `claim_session/3` and
  without counting one: `:open`, `:used_up`, or `:zero` for a cap that lets nobody in.
  """
  @spec cap_state(:demo | :prod, :smart_id | :mobile_id) ::
          {:ok, :open | :used_up | :zero} | {:error, :settings_unreadable}
  def cap_state(environment, method) do
    with {:ok, cap} <- PhoenixKitAuthSmartID.Settings.fetch_daily_cap() do
      cond do
        cap == 0 -> {:ok, :zero}
        used_today(environment, method) >= cap -> {:ok, :used_up}
        true -> {:ok, :open}
      end
    end
  end

  @doc """
  Charges one session creation to an address. `:ok`, or `{:error,
  :rate_limited}`. An address that is not a valid IP lands in the one shared
  strict bucket. A rate limiter that cannot answer refuses.
  """
  @spec check_ip(String.t() | nil, keyword()) :: :ok | {:error, :rate_limited}
  def check_ip(ip, opts \\ []) do
    config = Application.get_env(:phoenix_kit_auth_smartid, __MODULE__, [])
    window = option(opts, config, :window_ms, :window_ms, @default_window_ms)
    namespace = Keyword.get(opts, :namespace, "smart_id")

    {key, limit} =
      case bucket(ip) do
        :unknown ->
          {"#{namespace}:ip:#{@unknown}",
           option(opts, config, :unknown_limit, :unknown_ip_limit, @default_unknown_limit)}

        {:network, network} ->
          {"#{namespace}:ip:#{network}",
           option(opts, config, :limit, :ip_limit, @default_ip_limit)}
      end

    hit(key, window, limit)
  end

  @doc """
  Charges one session to an address for the day, so that one visitor cannot use up the
  daily cap of the whole site: `:ok` or `{:error, :ip_day_limit}` (a category of its own,
  so that the log of a site that takes its proxy for every visitor says what happened).
  The day is the cap's own (UTC). An unknown address is not counted: that bucket is everybody's, and the cap is
  its limit. Options: `:day_limit` (`:ip_day_limit` in the config, 50 by default),
  `:namespace`.
  """
  @spec check_ip_day(String.t() | nil, keyword()) :: :ok | {:error, :ip_day_limit}
  def check_ip_day(ip, opts \\ []) do
    config = Application.get_env(:phoenix_kit_auth_smartid, __MODULE__, [])
    limit = option(opts, config, :day_limit, :ip_day_limit, @default_ip_day_limit)

    case bucket(ip) do
      :unknown ->
        :ok

      {:network, network} ->
        with {:error, :rate_limited} <-
               hit("#{opts[:namespace] || "smart_id"}:ip_day:#{network}", @day_ms, limit),
             do: {:error, :ip_day_limit}
    end
  end

  @doc """
  Charges one Mobile-ID start to a phone number (the normalised `+372...` form).
  `:ok` or `{:error, :phone_limit}`. Options: `:limit`, `:window_ms`,
  `:namespace` (default `"mobile_id"`), `:key` (the HMAC key; default the
  identity key).
  """
  @spec check_phone(String.t(), keyword()) :: :ok | {:error, :phone_limit}
  def check_phone(phone, opts \\ []) when is_binary(phone),
    do: check_subject(:phone, phone, :phone_limit, @default_phone_limit, opts)

  @doc "Like `check_phone/2`, for the personal code: `:ok` or `{:error, :code_limit}`."
  @spec check_code(String.t(), keyword()) :: :ok | {:error, :code_limit}
  def check_code(code, opts \\ []) when is_binary(code),
    do: check_subject(:code, code, :code_limit, @default_code_limit, opts)

  # The key of the limit is the category of its refusal.
  defp check_subject(kind, value, config_key, default_limit, opts) do
    config = Application.get_env(:phoenix_kit_auth_smartid, __MODULE__, [])
    window = option(opts, config, :window_ms, :window_ms, @default_window_ms)
    limit = option(opts, config, :limit, config_key, default_limit)
    namespace = Keyword.get(opts, :namespace, "mobile_id")

    with {:ok, digest} <- subject_key(kind, value, opts),
         :ok <- hit("#{namespace}:#{kind}:#{digest}", window, limit) do
      :ok
    else
      _refused -> {:error, config_key}
    end
  end

  defp subject_key(kind, value, opts) do
    key =
      Keyword.get_lazy(opts, :key, fn ->
        case PhoenixKitAuthSmartID.Settings.identity_key() do
          {:ok, key} -> key
          {:error, _} -> nil
        end
      end)

    if is_binary(key) and byte_size(key) >= 32 do
      mac = :crypto.mac(:hmac, :sha256, key, "mobile_id|limit|#{kind}|#{value}")
      {:ok, Base.encode16(mac, case: :lower)}
    else
      :error
    end
  end

  defp hit(key, window, limit) do
    case Backend.hit(key, window, limit) do
      {:allow, _count} -> :ok
      {:deny, _retry_after_ms} -> {:error, :rate_limited}
    end
  rescue
    error ->
      %kind{} = error
      Logger.error("PhoenixKitAuthSmartID.Limits: rate limiter unavailable: #{inspect(kind)}")
      {:error, :rate_limited}
  catch
    :exit, _ ->
      Logger.error("PhoenixKitAuthSmartID.Limits: rate limiter unavailable (exit)")
      {:error, :rate_limited}
  end

  # ── internals ────────────────────────────────────────────────────────────

  defp upsert(environment, method, cap, now) do
    day = DateTime.to_date(now)
    stamp = DateTime.from_unix!(DateTime.to_unix(now, :microsecond), :microsecond)

    on_conflict =
      from(c in Counter,
        where: c.count < ^cap,
        update: [inc: [count: 1], set: [updated_at: ^stamp]]
      )

    row = %{
      day: day,
      environment: environment,
      method: method,
      count: 1,
      inserted_at: stamp,
      updated_at: stamp
    }

    {_n, rows} =
      Store.insert_all(Counter, [row],
        on_conflict: on_conflict,
        conflict_target: [:day, :environment, :method],
        returning: [:count]
      )

    case rows do
      [] -> {:error, :daily_cap_reached}
      [%{count: ^cap}] -> {:ok, :cap_reached}
      [_row] -> {:ok, :open}
    end
  end

  defp bucket(ip) when is_binary(ip) and ip not in ["", @unknown] do
    case :inet.parse_strict_address(String.to_charlist(ip)) do
      {:ok, _tuple} -> {:network, IpAddress.network(ip)}
      {:error, _} -> :unknown
    end
  end

  defp bucket(_ip), do: :unknown

  defp option(opts, config, opt_key, config_key, default) do
    Keyword.get_lazy(opts, opt_key, fn -> Keyword.get(config, config_key, default) end)
  end
end
