defmodule PhoenixKitAuthSmartID.Web.Preflight do
  @moduledoc """
  What a start checks before a limit is charged or SK is asked, and what does not depend on
  the visitor: the part of `PhoenixKitAuthSmartID.Web.Flow` and `PhoenixKitAuthSmartID.Web.MobileIdFlow`
  that the settings page asks too (`PhoenixKitAuthSmartID.Web.Status`). One definition, so that
  the page never says "works" where every start is refused, nor the other way round.

  `site/3` is the same for every host, `host/4` is about one. Both read settings and files
  only, and answer the category of the refusal.
  """

  alias PhoenixKitAuthSmartID.Attempts
  alias PhoenixKitAuthSmartID.Client.Config
  alias PhoenixKitAuthSmartID.Client.Pinning
  alias PhoenixKitAuthSmartID.MobileId
  alias PhoenixKitAuthSmartID.Overrides
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Trust
  alias PhoenixKitAuthSmartID.Verifier.Certificate
  alias PhoenixKitAuthSmartID.Web.Flow
  alias PhoenixKitAuthSmartID.Web.MobileIdFlow

  @doc """
  The configuration of the client, when an attempt can be stored and finished, SK's server
  and its certificates of persons could be recognised, and, for Mobile-ID, a phone number of
  some country is accepted. The configuration holds
  the UUID of the contract: it is for the start alone.

  The `:priv_dir` option is that of `PhoenixKitAuthSmartID.Trust`, for tests.
  """
  @spec site(Settings.environment(), Settings.method(), keyword()) ::
          {:ok, Config.t()} | {:error, atom()}
  def site(environment, method, opts \\ []) do
    with :ok <- Attempts.ready?(environment),
         {:ok, config} <- Settings.client_config(environment, method),
         :ok <- pins(config, [{:method, method} | opts]),
         :ok <- trust(environment, [{:method, method} | opts]),
         :ok <- country(method),
         do: {:ok, config}
  end

  # The list is the one the client connects with. TLS refuses a pinned certificate outside
  # its dates too, but only after the session was counted: with none that is valid now, every
  # call to SK fails. One that is valid is enough, as SK may present that one.
  defp pins(%Config{environment: environment, extra_pins: extra}, opts) do
    # TLS asks the clock of the machine, to the second
    now = Overrides.flow_option(:tls_clock, &DateTime.utc_now/0).() |> DateTime.truncate(:second)

    with {:ok, ders} <- Pinning.pins(environment, extra, opts) do
      if Enum.any?(ders, &valid?(&1, now)), do: :ok, else: {:error, :pins_expired}
    end
  end

  defp valid?(der, now) do
    case Certificate.decode(der) do
      {:ok, certificate} -> Certificate.check_time(certificate, now) == :ok
      {:error, _unreadable} -> false
    end
  end

  # What the verifier loads when the person has confirmed.
  defp trust(environment, opts) do
    case Trust.get(environment, opts) do
      {:ok, _trust} -> :ok
      {:error, _file} -> {:error, :trust_unavailable}
    end
  end

  # The country of a Smart-ID account is known from its certificate only. That of Mobile-ID
  # is in the phone number, and with none of its countries allowed every number is refused.
  defp country(:smart_id), do: :ok

  defp country(:mobile_id) do
    with {:ok, allowed} <- Settings.fetch_countries() do
      if Enum.any?(MobileId.countries(), &(&1 in allowed)), do: :ok, else: {:error, :no_country}
    end
  end

  @doc """
  The text the app or the phone shows for a page on `host`. The host is named there, and a
  connected page takes it from a URL the browser sent: only a host of the site itself may be
  (`PhoenixKitAuthSmartID.Settings.trusted_host?/1`). `trusted` is as for
  `PhoenixKitAuthSmartID.Settings.trusted_host/2`.
  """
  @spec host(
          String.t() | nil,
          Settings.method(),
          :login | :link,
          {:ok, [String.t()]} | Settings.unreadable()
        ) ::
          {:ok, String.t()} | {:error, :display_text | :untrusted_host | :settings_unreadable}
  def host(host, method, intent \\ :login, trusted \\ Settings.trusted_hosts()) do
    with {:ok, text} <- text(method, host, intent),
         {:ok, true} <- Settings.trusted_host(host, trusted) do
      {:ok, text}
    else
      :error -> {:error, :display_text}
      {:ok, false} -> {:error, :untrusted_host}
      {:error, :settings_unreadable} = unreadable -> unreadable
    end
  end

  defp text(:smart_id, host, intent), do: Flow.display_text(host, intent)
  defp text(:mobile_id, host, intent), do: MobileIdFlow.display_text(host, intent)
end
