defmodule PhoenixKitAuthSmartID.Schemas.Registration do
  @moduledoc """
  A pending registration (`phoenix_kit_auth_smartid_registrations`): a verified
  identity that is linked to no account, held for a short time while its holder is
  asked for an e-mail address.

  It carries what the verifier produced and nothing else about the person: the
  identity HASH, the names, the country, the certificate level and the method
  (Smart-ID or Mobile-ID) that proved the identity. The personal
  code is never stored. Everything is `redact: true`, so none of it reaches
  `inspect/1`.

    * `:binding_hash` - the SHA-256 of the browser binding of the sign-in that
      verified the identity: the registration is found by it and by nothing else,
      and the mail link works only in the browser that holds the binding.
    * `:email` and `:token_hash` - what the last submit asked for and the SHA-256
      of the link's token; both empty before the first submit. The holder of a taken
      address is sent a notice without a link: then there is an address and no hash.
    * `:submit_count` - how often the e-mail step was submitted.
    * `:mail_sent_at` - when the last mail (a confirmation or the notice to the
      holder of a taken address) went out, which is what limits mails.
    * `:expires_at` - the end of its life. Sending a mail moves it to one
      confirmation period from the moment of sending.
  """

  use Ecto.Schema
  use PhoenixKit.SchemaPrefix

  @type t :: %__MODULE__{}

  @primary_key {:uuid, UUIDv7, autogenerate: true}

  schema "phoenix_kit_auth_smartid_registrations" do
    field(:environment, Ecto.Enum, values: [:demo, :prod])
    field(:method, Ecto.Enum, values: [:smart_id, :mobile_id], default: :smart_id)
    field(:binding_hash, :binary, redact: true)
    field(:identity_hash, :string, redact: true)
    field(:country, :string, redact: true)
    field(:given_name, :string, redact: true)
    field(:surname, :string, redact: true)
    field(:certificate_level, :string)
    field(:return_to, :string, redact: true)
    field(:email, :string, redact: true)
    field(:token_hash, :binary, redact: true)
    field(:submit_count, :integer, default: 0)
    field(:mail_sent_at, :utc_datetime_usec)
    field(:expires_at, :utc_datetime_usec)

    timestamps(type: :utc_datetime_usec)
  end
end
