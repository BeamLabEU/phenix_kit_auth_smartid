defmodule PhoenixKitAuthSmartID.Web.MobileIdFlow do
  @moduledoc """
  The step the "Continue" submit of the Mobile-ID page performs: from a phone
  number and a personal code to a running attempt.

  In order, and every refusal is an atom naming the category for the log (what the
  page says of it is `PhoenixKitAuthSmartID.Web.Reason`'s):

    1. the switches and the host (`PhoenixKitAuthSmartID.Web.Gate`);
    2. one submit at a time per browser (`PhoenixKitAuthSmartID.Web.FlowLock`);
    3. what costs nothing at SK: the environment, `PhoenixKitAuthSmartID.Web.Preflight`
       (the keys, the client configuration of Mobile-ID, the TLS pins, the
       countries, the display text and a trusted host), then the typed phone
       number and personal code (`PhoenixKitAuthSmartID.MobileId.parse_input/3`:
       format, checksum, an allowed country);
    4. the limits, all counted BEFORE SK is asked for anything: the address,
       the phone number, the personal code (`PhoenixKitAuthSmartID.Limits`), then
       the daily cap of Mobile-ID sessions;
    5. a fresh random hash (SHA-256: 32 bytes of `:crypto.strong_rand_bytes/1`,
       never derived from anything, never reused) and the keyed identity hash
       of what was typed;
    6. the SK call, the stored attempt (`PhoenixKitAuthSmartID.Attempts.create_mobile_id/2`)
       and its poller.

  The typed phone number and personal code exist only in this call: they go to
  SK and into two keyed bucket names, and are stored nowhere (the attempt keeps
  the keyed identity hash that the certificate must match), logged nowhere and
  not put in an assign.

  A second submit of the same browser replaces its pending attempt (a person
  who made a mistake in the number must be able to correct it), and costs
  another session like the first.

  `start_link/1` is the same step for a signed-in user who connects Mobile-ID in
  the profile (the intent `:link`): the same checks, limits and SK session, an
  attempt that belongs to the user and the session, resumed (uncharged) when that
  session already has one pending. Whether the user MAY link is not decided here
  (`PhoenixKitAuthSmartID.Links`).
  """

  alias PhoenixKitAuthSmartID.Attempts
  alias PhoenixKitAuthSmartID.IdentityHash
  alias PhoenixKitAuthSmartID.Limits
  alias PhoenixKitAuthSmartID.MobileId
  alias PhoenixKitAuthSmartID.Overrides
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Signals
  alias PhoenixKitAuthSmartID.Web.Flow
  alias PhoenixKitAuthSmartID.Web.FlowLock
  alias PhoenixKitAuthSmartID.Web.Gate
  alias PhoenixKitAuthSmartID.Web.Poller
  alias PhoenixKitAuthSmartID.Web.Preflight

  @display_text_max 50
  @hash_type :sha256
  @hash_bytes 32

  @type input :: %{
          required(:phone) => term(),
          required(:code) => term(),
          required(:binding_hash) => binary(),
          required(:host) => String.t() | nil,
          required(:ip) => String.t() | nil,
          required(:return_to) => String.t() | nil,
          optional(:locale) => String.t() | nil
        }

  @doc """
  Starts the attempt of this browser. `{:ok, attempt_uuid}` with the poller
  running, or `{:error, category}`.
  """
  @spec start(input()) :: {:ok, String.t()} | {:error, atom()}
  def start(%{binding_hash: binding_hash, host: host} = input) do
    with :ok <- check_open(host),
         {:ok, environment} <- Settings.environment() do
      {:mobile_id, binding_hash}
      |> FlowLock.run(fn -> create(environment, input, binding_hash, %{}) end)
      |> and_poller()
    end
  end

  @type link_input :: %{
          required(:phone) => term(),
          required(:code) => term(),
          required(:user) => PhoenixKit.Users.Auth.User.t(),
          required(:binding_hash) => binary(),
          required(:host) => String.t() | nil,
          required(:ip) => String.t() | nil,
          optional(:locale) => String.t() | nil
        }

  @doc """
  Starts or resumes the link attempt of a signed-in user in the session that
  `:binding_hash` stands for (the hash of its token). `{:ok, attempt_uuid}`
  with the poller running, or `{:error, category}`; a pending link attempt of
  the other method in that session is refused (`:other_method_pending`, uncharged), not resumed.
  """
  @spec start_link(link_input()) :: {:ok, String.t()} | {:error, atom()}
  def start_link(%{binding_hash: binding_hash, host: host} = input) do
    with :ok <- check_open(host),
         {:ok, environment} <- Settings.environment() do
      # the same guard as the Smart-ID link: either method's click in one session
      # waits for the other
      {:link, binding_hash}
      |> FlowLock.run(fn -> link_attempt(environment, input) end)
      |> and_poller()
    end
  end

  defp link_attempt(environment, %{user: user, binding_hash: binding_hash} = input) do
    case Attempts.get_pending_link(user.uuid, binding_hash) do
      %{uuid: uuid, method: :mobile_id} ->
        {:ok, uuid}

      # a pending link of the other method is not this submit's to resume: the
      # typed values would be dropped and the page would wait on nothing
      %{} ->
        {:error, :other_method_pending}

      nil ->
        create(environment, input, binding_hash, %{intent: :link, user: user})
    end
  end

  @doc """
  Whether today's cap of Mobile-ID sessions is used up, which switches the
  button off. `false` when the environment is unusable: that
  refuses at the submit. `true` when the settings cannot be read.
  """
  @spec cap_reached?() :: boolean()
  def cap_reached?, do: cap_reached_or(true)

  @doc """
  Like `cap_reached?/0`, for the failure path of a page: `fallback` (the value
  the page already shows) when the settings or the count cannot be read, so that
  reporting a failure can never raise a second one. The button that stays refuses
  at the click.
  """
  @spec cap_reached?(boolean()) :: boolean()
  def cap_reached?(fallback) when is_boolean(fallback) do
    cap_reached_or(fallback)
  rescue
    _ -> fallback
  catch
    :exit, _ -> fallback
  end

  defp cap_reached_or(unreadable) do
    case Settings.environment() do
      {:ok, environment} -> Limits.cap_state(environment, :mobile_id) != {:ok, :open}
      {:error, :settings_unreadable} -> unreadable
      {:error, _unusable} -> false
    end
  end

  @doc """
  The text the phone shows: the prompt to sign in or to connect with the site's host, a
  shorter prompt to connect or only the host when that does not fit; `:error` when even the
  host does not (a cut-off one would mislead). Plain ASCII on purpose: SK replaces characters
  outside the GSM 7-bit alphabet, so a translated prompt would not arrive as
  written.
  """
  @spec display_text(String.t() | nil, :login | :link) :: {:ok, String.t()} | :error
  def display_text(host, intent \\ :login)

  def display_text(host, intent) when is_binary(host) do
    host = Settings.normalize_host(host)

    if String.match?(host, ~r/\A[a-z0-9]([a-z0-9.-]*[a-z0-9])?\z/) do
      (Enum.map(prompts(intent), &(&1 <> host)) ++ [host])
      |> Enum.find(&(String.length(&1) <= @display_text_max))
      |> case do
        nil -> :error
        text -> {:ok, text}
      end
    else
      :error
    end
  end

  def display_text(_host, _intent), do: :error

  defp prompts(:login), do: ["Sign in to "]
  defp prompts(:link), do: ["Connect Mobile-ID to ", "Connect to "]

  @doc "The language SK shows the request in, from the locale of the page (default English)."
  @spec language(String.t() | nil) :: String.t()
  def language(locale) when is_binary(locale) do
    case locale |> String.downcase() |> String.split(["-", "_"]) |> hd() do
      "et" -> "EST"
      "ru" -> "RUS"
      "lt" -> "LIT"
      _ -> "ENG"
    end
  end

  def language(_locale), do: "ENG"

  defp check_open(host), do: if(Gate.open?(host, :mobile_id), do: :ok, else: {:error, :closed})

  # After the lock is released: the poller reads the attempt from its row, which
  # must be committed.
  defp and_poller({:ok, uuid}) do
    case Poller.ensure_started(uuid) do
      {:ok, _pid} -> {:ok, uuid}
      {:error, category} when is_atom(category) -> {:error, category}
      _ -> {:error, :unexpected}
    end
  end

  defp and_poller({:error, _category} = refused), do: refused

  defp create(environment, %{host: host, ip: ip} = input, binding_hash, extra) do
    client = Overrides.flow_option(:mobile_id_client, PhoenixKitAuthSmartID.Client.MobileId)

    with {:ok, config} <- Preflight.site(environment, :mobile_id),
         {:ok, text} <- Preflight.host(host, :mobile_id, Map.get(extra, :intent, :login)),
         {:ok, typed} <- parse_input(input),
         # The address first: a start it may not make must not use up the limit of
         # the phone number or the code of somebody else.
         :ok <- Limits.check_ip(ip, namespace: "mobile_id"),
         :ok <- Limits.check_ip_day(ip, namespace: "mobile_id"),
         :ok <- Limits.check_phone(typed.phone),
         :ok <- Limits.check_code(typed.code),
         :ok <- reserve(environment),
         {:ok, expected} <- expected_identity(environment, typed),
         hash = :crypto.strong_rand_bytes(@hash_bytes),
         {:ok, session_id} <-
           client.start_authentication(config,
             phone_number: typed.phone,
             national_identity_number: typed.code,
             hash: hash,
             hash_type: @hash_type,
             language: language(input[:locale]),
             display_text: text
           ),
         {:ok, attempt} <-
           Attempts.create_mobile_id(
             %PhoenixKitAuthSmartID.Client.MobileIdSession{
               session_id: session_id,
               hash: hash,
               hash_type: @hash_type,
               expected_identity_hash: expected,
               rp_name: config.relying_party_name
             },
             Map.merge(
               %{
                 binding_hash: binding_hash,
                 environment: environment,
                 return_to: Flow.clean_return_to(input[:return_to])
               },
               extra
             )
           ) do
      {:ok, attempt.uuid}
    else
      {:error, %Ecto.Changeset{}} -> {:error, :attempt_not_stored}
      {:error, category} when is_atom(category) -> {:error, category}
      _ -> {:error, :unexpected}
    end
  end

  defp expected_identity(environment, %{country: country, code: code}) do
    with {:ok, key} <- Settings.identity_key() do
      IdentityHash.compute(environment, MobileId.canonical(country, code), key)
    end
  end

  defp parse_input(%{phone: phone, code: code}) do
    with {:error, :invalid} <- MobileId.parse_input(phone, code, Settings.allowed_countries()),
         do: {:error, :invalid_input}
  end

  defp reserve(environment) do
    cap = Settings.daily_cap()

    case Limits.claim_session(environment, :mobile_id, cap: cap) do
      {:ok, :open} -> :ok
      {:ok, :cap_reached} -> Signals.daily_cap_reached(environment, :mobile_id, cap)
      {:error, :daily_cap_reached} = refused -> refused
    end
  end
end
