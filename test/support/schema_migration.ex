defmodule PhoenixKitAuthSmartID.Test.SchemaMigration do
  @moduledoc """
  Test-boot wrapper around the module-owned migration chain: the shape of the
  migration file `mix phoenix_kit.update` generates in a host app. Run through
  `Ecto.Migrator`, so the suite exercises `Migrations.up/1` itself.
  """

  use Ecto.Migration

  alias PhoenixKitAuthSmartID.Migrations

  @prefix Application.compile_env(:phoenix_kit, :prefix) || "public"

  def up, do: Migrations.up(prefix: @prefix, version: Migrations.current_version())
  def down, do: Migrations.down(prefix: @prefix, version: 0)
end
