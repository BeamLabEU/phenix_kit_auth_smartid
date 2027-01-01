defmodule PhoenixKitAuthSmartID.Schemas.LinkedIdentity do
  @moduledoc """
  A verified identity linked to a user (`phoenix_kit_auth_smartid_identities`).

  Not to be confused with `PhoenixKitAuthSmartID.Identity`, the in-memory result of
  the verifier. This row holds the keyed `identity_hash` and the names from the
  certificate; the personal code and the document number are not stored. The
  hash, the names and the country do not show up in `inspect/1`, of the row or of a
  changeset of it.
  """

  use Ecto.Schema
  use PhoenixKit.SchemaPrefix

  @primary_key {:uuid, UUIDv7, autogenerate: true}
  @derive {Inspect, except: [:identity_hash, :given_name, :surname, :country]}

  @type t :: %__MODULE__{}

  schema "phoenix_kit_auth_smartid_identities" do
    belongs_to(:user, PhoenixKit.Users.Auth.User,
      foreign_key: :user_uuid,
      references: :uuid,
      type: UUIDv7
    )

    field(:identity_hash, :string, redact: true)
    field(:environment, Ecto.Enum, values: [:demo, :prod])
    field(:method, Ecto.Enum, values: [:smart_id, :mobile_id], default: :smart_id)
    field(:country, :string, redact: true)
    field(:given_name, :string, redact: true)
    field(:surname, :string, redact: true)
    field(:certificate_level, :string)
    field(:last_used_at, :utc_datetime_usec)
    # when the account was first signed in to by the method it was NOT linked with
    field(:other_method_used_at, :utc_datetime_usec)

    timestamps(type: :utc_datetime_usec)
  end
end
