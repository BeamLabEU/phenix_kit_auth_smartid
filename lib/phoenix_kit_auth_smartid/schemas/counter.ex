defmodule PhoenixKitAuthSmartID.Schemas.Counter do
  @moduledoc """
  Sessions created at SK on one UTC day, per environment and method
  (`phoenix_kit_auth_smartid_counters`): the durable count behind the daily cap.
  """

  use Ecto.Schema
  use PhoenixKit.SchemaPrefix

  @type t :: %__MODULE__{}

  @primary_key {:uuid, UUIDv7, autogenerate: true}

  schema "phoenix_kit_auth_smartid_counters" do
    field(:day, :date)
    field(:environment, Ecto.Enum, values: [:demo, :prod])
    field(:method, Ecto.Enum, values: [:smart_id, :mobile_id])
    field(:count, :integer, default: 0)

    timestamps(type: :utc_datetime_usec)
  end
end
