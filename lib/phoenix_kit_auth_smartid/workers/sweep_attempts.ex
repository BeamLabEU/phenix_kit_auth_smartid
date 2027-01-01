defmodule PhoenixKitAuthSmartID.Workers.SweepAttempts do
  @moduledoc """
  Deletes sign-in attempts whose time is up (`PhoenixKitAuthSmartID.Attempts.sweep_expired/1`)
  and the pending registrations whose time is up
  (`PhoenixKitAuthSmartID.Registrations.sweep_expired/1`).

  Expiry is enforced when an attempt is read, so this is housekeeping, not a
  security control; it keeps encrypted session secrets from lingering. It runs
  whether or not the module is switched on (leftovers of a module that was
  turned off should go too) and does nothing while the tables are not migrated. Where
  their version cannot be read the job fails, and the next one tries again.

  Scheduled by `c:PhoenixKit.Module.oban_crons/0`. `mix phoenix_kit.update` writes
  that entry into the host's Oban crontab, so the host must run it (or add
  `{"*/10 * * * *", PhoenixKitAuthSmartID.Workers.SweepAttempts}` to its Oban
  `Cron` plugin by hand) and restart. The `default` queue must exist.
  """

  use Oban.Worker, queue: :default, max_attempts: 1

  alias PhoenixKitAuthSmartID.Attempts
  alias PhoenixKitAuthSmartID.Migrations
  alias PhoenixKitAuthSmartID.Registrations

  # The Postgres schema the install lives in, as the Ecto schemas read it
  # (`PhoenixKit.SchemaPrefix`): fixed at compile time, `nil` for `public`.
  @prefix Application.compile_env(:phoenix_kit, :prefix)

  @impl Oban.Worker
  def perform(%Oban.Job{}) do
    if Migrations.migrated_version_runtime(prefix: @prefix) >= 1 do
      Attempts.sweep_expired()
      Registrations.sweep_expired()
    end

    :ok
  end
end
