defmodule PhoenixKitAuthSmartID.Schemas.Attempt do
  @moduledoc """
  A sign-in or link attempt (`phoenix_kit_auth_smartid_attempts`), which lives for
  minutes.

  Everything that must not leak is `redact: true` and so absent from
  `inspect/1`: the SK session id and token, the session secret, RP challenge
  and Web2App callback URL (which are also ENCRYPTED in the column,
  `PhoenixKitAuthSmartID.EncryptedString`), the three hashes, the verified result
  and the `return_to` target. Tokens and the callback value are kept as SHA-256
  hashes for lookup; the callback URL is kept whole (encrypted) because the
  Web2App `authCode` and the signature cover it.

    * `:status` - `:pending` while the SK session is open, `:verified` once the
      result is recorded and a finish token is out.
    * `:result` - after verification, a map with the `identity_hash`, `country`,
      `given_name`, `surname`, `certificate_level`, `environment` and `method` of
      the identity. The personal code is not in it.
    * `:flow` - `:qr` or `:web2app` for Smart-ID, `:phone` for Mobile-ID (the
      person typed a phone number and a personal code; neither is stored).
      For Mobile-ID `:sid_session_id` is the SK session, `:rp_challenge` (encrypted) the
      random hash that the phone signs, `:hash_algorithm` its type and
      `:expected_identity_hash` the keyed hash of the identity that was typed.
    * `:expires_at` - the end of the attempt's life; verification shortens it to
      the lifetime of the finish token.
  """

  use Ecto.Schema
  use PhoenixKit.SchemaPrefix

  alias PhoenixKitAuthSmartID.EncryptedString

  @type t :: %__MODULE__{}

  @primary_key {:uuid, UUIDv7, autogenerate: true}

  schema "phoenix_kit_auth_smartid_attempts" do
    field(:method, Ecto.Enum, values: [:smart_id, :mobile_id])
    field(:flow, Ecto.Enum, values: [:qr, :web2app, :phone])
    field(:intent, Ecto.Enum, values: [:login, :link])
    field(:environment, Ecto.Enum, values: [:demo, :prod])

    belongs_to(:user, PhoenixKit.Users.Auth.User,
      foreign_key: :user_uuid,
      references: :uuid,
      type: UUIDv7
    )

    field(:binding_hash, :binary, redact: true)
    field(:sid_session_id, :string, redact: true)
    field(:device_link_base, :string)
    field(:session_token, :string, redact: true)
    field(:session_secret, EncryptedString, redact: true)
    field(:rp_challenge, EncryptedString, redact: true)
    field(:rp_name, :string)
    field(:hash_algorithm, :string)
    field(:interactions, :string)
    field(:expected_identity_hash, :string, redact: true)
    field(:callback_value_hash, :binary, redact: true)
    field(:initial_callback_url, EncryptedString, redact: true)
    field(:finish_token_hash, :binary, redact: true)
    field(:result, :map, redact: true)
    field(:return_to, :string, redact: true)
    field(:status, Ecto.Enum, values: [:pending, :verified], default: :pending)
    field(:expires_at, :utc_datetime_usec)

    timestamps(type: :utc_datetime_usec)
  end
end
