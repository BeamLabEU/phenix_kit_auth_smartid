defmodule PhoenixKitAuthSmartID.Workers.CheckExpiry do
  @moduledoc """
  The daily check of the certificates bundled with the module
  (`PhoenixKitAuthSmartID.Expiry.check/1`): tells the Owner, through an activity entry
  and an in-app notification, when a TLS pin, an anchor or an issuing CA of the
  selected environment expires within the warning days or has expired.

  It reads only settings, and does nothing while the module or every method is
  switched off (nobody signs in, so there is nobody to warn about), or while its
  settings cannot be read. It never fails the job: that, and a certificate that cannot be
  read, is a warning in the log.

  Scheduled by `c:PhoenixKit.Module.oban_crons/0` once a day: `mix phoenix_kit.update`
  writes that entry into the host's Oban crontab. By hand it is
  `{"17 5 * * *", PhoenixKitAuthSmartID.Workers.CheckExpiry}` in the `Cron` plugin.
  The `default` queue must exist.
  """

  use Oban.Worker, queue: :default, max_attempts: 1

  require Logger

  alias PhoenixKitAuthSmartID.Expiry

  @impl Oban.Worker
  def perform(%Oban.Job{}) do
    case Expiry.check() do
      {:error, reason} ->
        Logger.warning("PhoenixKitAuthSmartID: expiry check failed (#{Expiry.category(reason)})")

      _ ->
        :ok
    end

    :ok
  rescue
    _ ->
      Logger.warning("PhoenixKitAuthSmartID: expiry check failed (raised)")
      :ok
  catch
    :exit, _ ->
      Logger.warning("PhoenixKitAuthSmartID: expiry check failed (exit)")
      :ok
  end
end
