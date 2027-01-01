defmodule PhoenixKitAuthSmartID.Web.Status do
  @moduledoc """
  Whether a visitor can sign in and register, for each method and each host of the site:
  what the settings page tells the owner.

  It decides nothing itself. Whether a button is shown is `PhoenixKitAuthSmartID.Web.Gate.shown/3`,
  whether an attempt can start is what the start asks before it charges anybody
  (`Settings.environment/0`, `PhoenixKitAuthSmartID.Web.Preflight`, `Limits.cap_state/2`), and
  whether a new account can be made at the end is `PhoenixKitAuthSmartID.SignUp.check/3`. A check
  added to a start belongs in one of those, not here; `status_test.exs` holds every answer
  against a start.

  Nothing here asks SK, counts a session or charges a limit, and the answers are atoms: the
  configuration that `Preflight.site/3` returns, with the UUID of the contract, goes no
  further. What does not depend on the host is asked once, so a site of many hosts costs no
  more queries than one of a single host.

  The accepted countries are told beside the state, not judged: which countries have people
  with Smart-ID is not known here. What depends on the visitor (the limits of an address, the
  account) is not known here, and that SK answers is not either.

  The switches are those of this node's cache, as for its visitors
  (`PhoenixKitAuthSmartID.Settings`).
  """

  alias PhoenixKit.Handoff
  alias PhoenixKit.Utils.Routes
  alias PhoenixKitAuthSmartID.Limits
  alias PhoenixKitAuthSmartID.MobileId
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.SignUp
  alias PhoenixKitAuthSmartID.Web.Gate
  alias PhoenixKitAuthSmartID.Web.Preflight

  @methods [:smart_id, :mobile_id]

  # The claim of an ordinary visitor: no setup link, and no developer at the machine itself.
  @visitor %{setup_token: nil, local: false}

  @typedoc """
  `{:fails, reason}`: the button is shown and every attempt is refused; `{:hidden, reason}`:
  the button is not shown.
  """
  @type state :: :works | {:fails, atom()} | {:hidden, atom()}

  @typedoc "`countries`: those whose people the method lets in, as far as the settings say."
  @type line :: %{
          method: Settings.method(),
          host: String.t(),
          current?: boolean(),
          sign_in: state(),
          registration: state(),
          countries: {:ok, [String.t()]} | {:error, :settings_unreadable}
        }

  @doc """
  One line for each method and host. `current` is the host the settings page is open on: it
  is listed first, also when the site does not know it (a visitor there is refused for that).
  """
  @spec lines(String.t() | nil) :: [line()]
  def lines(current) do
    current = current && Settings.normalize_host(current)
    environment = Settings.environment()
    countries = Settings.fetch_countries()

    shared = for question <- [:hosts, :demo_rule], into: %{}, do: {question, Gate.ask(question)}
    hosts = hosts(current, shared.hosts)
    trusted = Settings.trusted_hosts(shared.hosts)

    for method <- @methods,
        answers = answers(method, environment, trusted, shared),
        host <- hosts do
      sign_in = sign_in(method, host, answers)

      %{
        method: method,
        host: host,
        current?: host == current,
        sign_in: sign_in,
        registration: registration(sign_in, method, host, answers),
        countries: countries(method, countries)
      }
    end
  end

  defp hosts(current, listed) do
    listed = with {:error, :settings_unreadable} <- listed, do: {:ok, []}
    {:ok, listed} = listed

    [current | Settings.site_hosts() ++ listed] |> Enum.reject(&is_nil/1) |> Enum.uniq()
  end

  # What is the same for every host, asked once.
  defp answers(method, environment, trusted, shared) do
    asked =
      for question <- [switches: method, site_rules: method],
          into: shared,
          do: {question, Gate.ask(question)}

    %{
      ask: &Map.fetch!(asked, &1),
      trusted: trusted,
      site: in_environment(environment, &site(&1, method)),
      cap: in_environment(environment, &Limits.cap_state(&1, method)),
      sign_up: in_environment(environment, &SignUp.check(@visitor, &1, method))
    }
  end

  defp in_environment({:ok, environment}, answer), do: answer.(environment)
  defp in_environment({:error, _category} = refused, _answer), do: refused

  defp site(environment, method) do
    with {:ok, _config} <- Preflight.site(environment, method), do: :ok
  end

  defp countries(:smart_id, countries), do: countries

  defp countries(:mobile_id, countries) do
    with {:ok, countries} <- countries,
         do: {:ok, Enum.filter(countries, &(&1 in MobileId.countries()))}
  end

  defp sign_in(method, host, answers) do
    with :ok <- shown(:login, method, host, answers),
         :ok <- answers.site,
         {:ok, _text} <- Preflight.host(host, method, :login, answers.trusted),
         {:ok, :open} <- answers.cap do
      :works
    else
      {:hidden, _reason} = hidden -> hidden
      {:error, category} -> {:fails, category}
      {:ok, :used_up} -> {:fails, :cap_used_up}
      {:ok, :zero} -> {:fails, :cap_zero}
    end
  end

  # A registration begins as a sign-in does, so what stops the one stops the other.
  defp registration({:hidden, _reason} = hidden, _method, _host, _answers), do: hidden

  defp registration(sign_in, method, host, answers) do
    with :ok <- shown(:register, method, host, answers),
         :works <- sign_in,
         :ok <- answers.sign_up do
      :works
    else
      # the switches were asked by `shown/4`: what is left is that nobody owns the site
      {:error, :registration_closed} -> {:fails, :no_owner}
      {:error, :settings_unreadable} -> {:fails, :settings_unreadable}
      state -> state
    end
  end

  defp shown(page, method, host, answers) do
    case Gate.shown(%{page: page, host: host}, method, answers.ask) do
      :ok -> :ok
      {:closed, by} -> {:hidden, by}
      {:error, :settings_unreadable} -> {:hidden, :settings_unreadable}
    end
  end

  # ── where to try it ──────────────────────────────────────────────────────

  @type trial :: %{method: Settings.method(), url: String.t(), registration?: boolean()}

  @doc """
  For each method that works on one of the hosts of `lines/1`: the log-in page of such a host,
  the one the settings page is open on if it works there, and whether a new person can
  register on it.
  """
  @spec trials([line()]) :: [trial()]
  def trials(lines) do
    for method <- @methods,
        line = Enum.find(lines, &(&1.method == method and &1.sign_in == :works)) do
      %{method: method, url: login_url(line), registration?: line.registration == :works}
    end
  end

  # On another host by the addresses core builds for the site: that of the site URL, that of
  # a language (which has no segment in the path there), and for a host that only the owner's
  # list names, the scheme and the port of the site URL.
  defp login_url(%{current?: true}), do: Routes.path("/users/log-in")

  defp login_url(%{host: host}) do
    base = URI.parse(Routes.base_url())
    language_host = Enum.find(Handoff.allowed_hosts(), &(Settings.normalize_host(&1) == host))

    cond do
      language_host && host != Settings.normalize_host(base.host || "") ->
        Routes.canonical_scheme() <>
          "://" <> language_host <> Routes.path("/users/log-in", locale: :none)

      # an address without a scheme names no host: there is nothing to take over from it
      base.host in [nil, ""] ->
        Routes.canonical_scheme() <> "://" <> host <> Routes.path("/users/log-in")

      true ->
        URI.to_string(%{base | host: host}) <> Routes.path("/users/log-in")
    end
  end
end
