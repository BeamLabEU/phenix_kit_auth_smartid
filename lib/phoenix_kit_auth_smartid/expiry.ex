defmodule PhoenixKitAuthSmartID.Expiry do
  @moduledoc """
  When the certificates bundled with the module run out, and the daily signal
  that tells the Owner before they do.

  Every certificate the module relies on has a date: the TLS pins of the RP API
  hosts (SK replaces the production Smart-ID one about every six months), the
  trust anchors and the issuing CAs. A certificate that expires without a new one
  bundled stops sign-in (a pin that no longer matches, a chain that no longer
  builds), so the Owner is told in time.

  `findings/5` is the list of what is due, for the selected environment and each
  method that is switched on:

    * the TLS pins of a method count as ONE finding, decided by the pin that lasts
      longest: while a newer pin is bundled, an older one that lapses is no reason
      to worry (rotation puts the next pin in beside the current one, by a release or
      by the site's own configuration, `PhoenixKitAuthSmartID.ExtraPins`);
    * every anchor and every issuing CA counts on its own.

  A finding is `%{method, kind, file, not_after, days_left, expired?}`; it is due
  when the certificate expires within the warning days (the setting
  `PhoenixKitAuthSmartID.Settings.expiry_warning_days/0`, 30 by default) or has expired.

  `check/1` is what the daily worker (`PhoenixKitAuthSmartID.Workers.CheckExpiry`)
  runs: it tells the Owner through `PhoenixKitAuthSmartID.Signals.certificates_expiring/3`
  (an activity entry and an in-app notification), when the module and at least one
  method are switched on, and says so again after seven days while the same
  findings stand, at once when they change (a certificate that has expired since
  is a change). What was last told is one setting;
  there is no table.
  """

  require Logger

  alias PhoenixKitAuthSmartID.ExtraPins
  alias PhoenixKitAuthSmartID.Overrides
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Signals
  alias PhoenixKitAuthSmartID.Trust

  @type kind :: :tls_pin | :anchor | :issuer
  @type finding :: %{
          method: Trust.method(),
          kind: kind(),
          file: String.t(),
          not_after: DateTime.t(),
          days_left: non_neg_integer(),
          expired?: boolean()
        }

  @repeat_days 7

  @doc """
  What is due for `method` in `environment` at `now`, within `days` days. The
  `:priv_dir` option is that of `PhoenixKitAuthSmartID.Trust`.
  """
  @spec findings(Trust.environment(), Trust.method(), DateTime.t(), pos_integer(), keyword()) ::
          {:ok, [finding()]} | {:error, term()}
  def findings(environment, method, %DateTime{} = now, days, opts \\ []) do
    with {:ok, status} <- ExtraPins.certificate_status(environment, [{:method, method} | opts]) do
      {:ok, due(status, method, now, days)}
    end
  end

  @doc false
  @spec due(Trust.certificate_status(), Trust.method(), DateTime.t(), pos_integer()) ::
          [finding()]
  def due(status, method, %DateTime{} = now, days) do
    pins = status.tls_pins |> newest() |> List.wrap()
    anchors = Enum.map(status.anchors, &{:anchor, &1})
    issuers = Enum.map(status.issuers, &{:issuer, &1})

    for {kind, item} <- Enum.map(pins, &{:tls_pin, &1}) ++ anchors ++ issuers,
        due?(item, now, days) do
      finding(method, kind, item, now)
    end
  end

  defp newest(pins), do: Enum.max_by(pins, &DateTime.to_unix(&1.not_after), fn -> nil end)

  defp due?(%{not_after: not_after}, now, days),
    do: DateTime.diff(not_after, now, :second) <= days * 86_400

  defp finding(method, kind, %{file: file, not_after: not_after}, now) do
    seconds = DateTime.diff(not_after, now, :second)

    %{
      method: method,
      kind: kind,
      file: file,
      not_after: not_after,
      days_left: max(div(seconds, 86_400), 0),
      expired?: seconds <= 0
    }
  end

  @doc """
  The daily check. Options: `:now` (default the clock), `:priv_dir`. Answers
  `:off` (module or every method switched off: nobody to tell), `:quiet` (nothing
  due, or already told), `{:signalled, findings}`, or `{:error, reason}`: nothing is told
  while a setting it needs cannot be read (`:settings_unreadable`), or when a
  certificate cannot be read (or the site's own list of pins is not usable) and nothing
  else is due, and when neither the activity entry nor a notice could be written
  (`:not_told`: tried again on the next run). A method that cannot be checked is named in
  the log and does not keep the other one quiet.
  """
  @spec check(keyword()) :: :off | :quiet | {:signalled, [finding()]} | {:error, term()}
  def check(opts \\ []) do
    now = Keyword.get_lazy(opts, :now, &DateTime.utc_now/0)

    with {:ok, true} <- Settings.switch(:module),
         {:ok, [_ | _] = methods} <- Settings.switched_on_methods(),
         {:ok, environment} <- Settings.selected_environment(),
         {:ok, days} <- Settings.fetch_expiry_warning_days(),
         {:ok, last} <- Settings.expiry_last_signal() do
      case collect(environment, methods, now, days, opts) do
        {[], [reason | _]} -> {:error, reason}
        {findings, _failed} -> tell(environment, days, findings, last, now)
      end
    else
      {:ok, _nothing_on} -> :off
      {:error, :settings_unreadable} = unreadable -> unreadable
    end
  end

  defp collect(environment, methods, now, days, opts) do
    Enum.reduce(methods, {[], []}, fn method, {found, failed} ->
      case findings(environment, method, now, days, Keyword.take(opts, [:priv_dir])) do
        {:ok, more} ->
          {found ++ more, failed}

        {:error, reason} ->
          Logger.warning(
            "PhoenixKitAuthSmartID: the certificates of #{method} cannot be checked (#{category(reason)})"
          )

          {found, failed ++ [reason]}
      end
    end)
  end

  @doc "The category of an error of `check/1`, for a log line."
  @spec category(term()) :: String.t()
  def category({:trust_file, _file, reason}) when is_atom(reason), do: "trust_file:#{reason}"
  def category(reason) when is_atom(reason), do: Atom.to_string(reason)
  def category(_reason), do: "unexpected"

  defp tell(_environment, _days, [], _last, _now), do: :quiet

  defp tell(environment, days, findings, last, now) do
    digest = digest(findings)

    if due_to_signal?(last, digest, now) do
      case Signals.certificates_expiring(environment, days, findings) do
        :ok ->
          remember("#{Date.to_iso8601(DateTime.to_date(now))}:#{digest}")
          {:signalled, findings}

        # not remembered, so the next day's run tells it
        :error ->
          {:error, :not_told}
      end
    else
      :quiet
    end
  end

  # The state is one setting. When it cannot be written the Owner was still told,
  # and will be told again tomorrow: the log says so, by category only (the error
  # of a write can carry the value).
  defp remember(state) do
    store = Overrides.flow_option(:expiry_signal_store, &Settings.put_expiry_last_signal/1)

    case store.(state) do
      :ok ->
        :ok

      _failed ->
        Logger.warning("PhoenixKitAuthSmartID: the expiry signal state could not be stored")
    end
  end

  # What was told is the list of certificates and whether each has expired, not
  # their countdown: the countdown changes every day and would tell every day,
  # while a certificate that has now expired is news.
  defp digest(findings) do
    findings
    |> Enum.map(&"#{&1.method}|#{&1.kind}|#{&1.file}|#{&1.expired?}")
    |> Enum.sort()
    |> Enum.join("\n")
    |> then(&:crypto.hash(:sha256, &1))
    |> Base.encode16(case: :lower)
    |> binary_part(0, 16)
  end

  defp due_to_signal?(nil, _digest, _now), do: true

  defp due_to_signal?(last, digest, now) do
    with [date, last_digest] <- String.split(last, ":", parts: 2),
         {:ok, told_on} <- Date.from_iso8601(date),
         true <- last_digest == digest do
      Date.diff(DateTime.to_date(now), told_on) >= @repeat_days
    else
      _ -> true
    end
  end
end
