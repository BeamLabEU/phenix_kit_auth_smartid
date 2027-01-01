defmodule PhoenixKitAuthSmartID.Web.Flow do
  @moduledoc """
  The step the "Show QR code" click performs: from nothing to a running attempt.

  In order: the switches and the host, an existing attempt of this browser (a second
  click or a second tab resumes it instead of paying for another SK session; two
  clicks at the very same moment take turns, `PhoenixKitAuthSmartID.Web.FlowLock`), the
  checks that cost nothing at SK (the environment, then `PhoenixKitAuthSmartID.Web.Preflight`:
  the keys, the client configuration, the TLS pins, the display text, and that the host is
  one the site is itself served on), the per-address limit, the daily cap, the SK call, the
  stored attempt and its poller. The host is named in the Smart-ID app and a connected page
  takes it from a URL the browser sent, so it is never taken on trust.

  Every session carries a Web2App callback URL
  (`callback_url/2`, on that same trusted host: the session cookie that the
  callback needs is only there on the host the browser is on), so ONE SK session
  serves the QR and the "Open Smart-ID app" link, on the sign-in page and in the profile.

  Every refusal is an atom naming the category, for the log; what the page says of it is
  `PhoenixKitAuthSmartID.Web.Reason`'s.
  """

  use Gettext, backend: PhoenixKitAuthSmartID.Gettext

  alias PhoenixKit.Utils.Routes
  alias PhoenixKitAuthSmartID.Attempts
  alias PhoenixKitAuthSmartID.Limits
  alias PhoenixKitAuthSmartID.Overrides
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Signals
  alias PhoenixKitAuthSmartID.Web.FlowLock
  alias PhoenixKitAuthSmartID.Web.Gate
  alias PhoenixKitAuthSmartID.Web.Poller
  alias PhoenixKitAuthSmartID.Web.Preflight

  @display_text_max 60
  @return_to_max 2000
  @callback_path "/users/smart-id/callback"

  @type input :: %{
          required(:binding_hash) => binary(),
          required(:host) => String.t() | nil,
          required(:ip) => String.t() | nil,
          required(:return_to) => String.t() | nil,
          optional(:spent) => String.t() | nil
        }

  @type link_input :: %{
          required(:user) => PhoenixKit.Users.Auth.User.t(),
          required(:binding_hash) => binary(),
          required(:host) => String.t() | nil,
          required(:ip) => String.t() | nil,
          optional(:spent) => String.t() | nil
        }

  @doc """
  Starts or resumes the attempt of this browser. `{:ok, attempt_uuid}` with the
  poller running, or `{:error, category}`.

  `:spent` is the uuid of an attempt that the page knows SK has answered through the Web2App
  link: a resumed poller would only find it answered again, so it is replaced. Any other one
  is resumed, whatever the page has seen before: another tab may have started it.
  """
  @spec start(input()) :: {:ok, String.t()} | {:error, atom()}
  def start(%{binding_hash: binding_hash, host: host} = input) do
    with :ok <- check_open(host),
         {:ok, environment} <- Settings.environment() do
      # One click at a time per binding: a second one waits, then finds the
      # first one's attempt and resumes it, uncharged and unpaid.
      {:login, binding_hash}
      |> FlowLock.run(fn -> login_attempt(environment, input) end)
      |> and_poller()
    end
  end

  @doc """
  The same step for a signed-in user who links an identity: the same
  checks, limits and SK session, an attempt with the intent `:link` that
  belongs to the user and to the session that `:binding_hash` stands for (the hash of
  its token). A second click, or a second tab, resumes the pending link attempt of that
  session (also when it comes at the very same moment: the guard is per session), unless
  it is the `:spent` one (`start/1`), which is replaced; a
  pending one of the other method is refused with `:other_method_pending`, uncharged.
  Another session of the same user has attempts of its own. Whether the user MAY link
  is not decided here (`PhoenixKitAuthSmartID.Links`).
  """
  @spec start_link(link_input()) :: {:ok, String.t()} | {:error, atom()}
  def start_link(%{binding_hash: binding_hash, host: host} = input) do
    with :ok <- check_open(host),
         {:ok, environment} <- Settings.environment() do
      {:link, binding_hash}
      |> FlowLock.run(fn -> link_attempt(environment, input) end)
      |> and_poller()
    end
  end

  defp login_attempt(environment, %{binding_hash: binding_hash, host: host, ip: ip} = input) do
    spent = input[:spent]

    case Attempts.get_pending_by_binding_hash(binding_hash) do
      %{uuid: uuid} when uuid != spent -> {:ok, uuid}
      _none_or_spent -> create(environment, input, binding_hash, host, ip, %{})
    end
  end

  defp link_attempt(environment, %{user: user, binding_hash: binding_hash} = input) do
    spent = input[:spent]

    case Attempts.get_pending_link(user.uuid, binding_hash) do
      # a pending link of the other method is not this click's to resume, nor to replace
      %{method: :mobile_id} ->
        {:error, :other_method_pending}

      %{uuid: uuid} when uuid != spent ->
        {:ok, uuid}

      _none_or_spent ->
        extra = %{intent: :link, user: user}
        create(environment, input, binding_hash, input.host, input.ip, extra)
    end
  end

  @doc """
  The `initialCallbackUrl` of a session: `https`, the host (port and
  case dropped, as the host lists compare), the module's path under the URL
  prefix in the language of the page, and the random `value` of the attempt. The one place
  that builds it; the callback controller reads the stored URL back instead of
  rebuilding it.
  """
  @spec callback_url(String.t(), String.t()) :: String.t()
  def callback_url(host, value) do
    "https://" <>
      Settings.normalize_host(host) <>
      Routes.path(@callback_path) <> "?value=" <> value
  end

  @doc """
  Whether today's cap is used up, which switches the button off.
  `false` when the environment is unusable: that refuses at the click. `true` when the
  settings cannot be read.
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
      {:ok, environment} -> Limits.cap_state(environment, :smart_id) != {:ok, :open}
      {:error, :settings_unreadable} -> unreadable
      {:error, _unusable} -> false
    end
  end

  @doc """
  The text the Smart-ID app shows: the sign-in prompt with the site's host, or,
  for a link attempt, the prompt to connect Smart-ID to it (the text is all the
  holder of a relayed QR has to tell the two apart). When that does not fit the
  60 units SK allows, the prompt to connect without the name of the method, then the host
  alone; when even that does not, nothing (`:error`), because a cut-off host would mislead.
  """
  @spec display_text(String.t() | nil, :login | :link) :: {:ok, String.t()} | :error
  def display_text(host, intent \\ :login)

  def display_text(host, intent) when is_binary(host) do
    host = Settings.normalize_host(host)

    if String.match?(host, ~r/\A[a-z0-9]([a-z0-9.-]*[a-z0-9])?\z/) do
      (prompts(intent, host) ++ [host])
      |> Enum.find(&(utf16_length(&1) <= @display_text_max))
      |> case do
        nil -> :error
        text -> {:ok, text}
      end
    else
      :error
    end
  end

  def display_text(_host, _intent), do: :error

  defp prompts(:link, host) do
    [
      gettext("Connect Smart-ID to %{host}", host: host),
      gettext("Connect to %{host}", host: host)
    ]
  end

  defp prompts(:login, host), do: [gettext("Sign in to %{host}", host: host)]

  @doc "`return_to` as the attempt may keep it: a string within bounds, else `nil`."
  @spec clean_return_to(term()) :: String.t() | nil
  def clean_return_to(value) when is_binary(value) and byte_size(value) <= @return_to_max,
    do: value

  def clean_return_to(_value), do: nil

  defp check_open(host), do: if(Gate.open?(host), do: :ok, else: {:error, :closed})

  # After the lock is released: the poller reads the attempt from its row, which
  # must be committed, and nobody else needs to wait for it.
  defp and_poller({:ok, uuid}) do
    case Poller.ensure_started(uuid) do
      {:ok, _pid} -> {:ok, uuid}
      {:error, category} when is_atom(category) -> {:error, category}
      _ -> {:error, :unexpected}
    end
  end

  defp and_poller({:error, _category} = refused), do: refused

  defp create(environment, input, binding_hash, host, ip, extra) do
    client = Overrides.flow_option(:client, PhoenixKitAuthSmartID.Client)

    with {:ok, config} <- Preflight.site(environment, :smart_id),
         {:ok, text} <- Preflight.host(host, :smart_id, Map.get(extra, :intent, :login)),
         :ok <- Limits.check_ip(ip),
         :ok <- Limits.check_ip_day(ip),
         :ok <- reserve(environment),
         callback = new_callback(host),
         {:ok, session} <-
           client.start_anonymous_device_link_auth(config,
             display_text: text,
             initial_callback_url: callback.url
           ),
         {:ok, attempt} <-
           Attempts.create(
             session,
             Map.merge(
               %{
                 binding_hash: binding_hash,
                 environment: environment,
                 return_to: clean_return_to(input[:return_to]),
                 callback_value: callback.value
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

  defp new_callback(host) do
    value = Attempts.new_callback_value()
    %{value: value, url: callback_url(host, value)}
  end

  # The session that uses the cap up tells the owner, once; a click refused
  # after it is only told that sign-in is not available.
  defp reserve(environment) do
    cap = Settings.daily_cap()

    case Limits.claim_session(environment, :smart_id, cap: cap) do
      {:ok, :open} ->
        :ok

      {:ok, :cap_reached} ->
        Signals.daily_cap_reached(environment, :smart_id, cap)

      {:error, :daily_cap_reached} = refused ->
        refused
    end
  end

  defp utf16_length(text),
    do: div(byte_size(:unicode.characters_to_binary(text, :utf8, {:utf16, :big})), 2)
end
