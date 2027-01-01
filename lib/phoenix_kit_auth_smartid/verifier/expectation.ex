defmodule PhoenixKitAuthSmartID.Verifier.Expectation do
  @moduledoc """
  What the verifier expects the session response to be about: the data stored
  for the attempt when the session was created.

    * `:environment` - `:demo` or `:prod`
    * `:rp_challenge` - the `rpChallenge` that was sent (Base64, as sent)
    * `:interactions` - the Base64 `interactions` string exactly as sent
    * `:rp_name` - the `relyingPartyName` that was sent
    * `:brokered_rp_name` - empty unless the RP acts as a broker
    * `:flow_types` - flow types offered in this attempt, e.g. `["QR"]`
    * `:callback_url` - the `initialCallbackUrl` that was sent, or `nil`
    * `:allowed_countries` - country codes whose certificates are accepted
    * `:hash_algorithm` - the hash algorithm requested for the signature
      (`"SHA-256"`, `"SHA-384"` or `"SHA-512"`, as stored in
      `PhoenixKitAuthSmartID.Client.Session`). When `nil` (the default) any
      allowlisted hash is accepted; when set, a response signed with another
      one is refused

  The interaction type the response reports as used must be one of the types in
  `:interactions`, which is decoded for that check.

  The RP challenge never shows up in `inspect/1`.
  """

  @derive {Inspect, except: [:rp_challenge]}
  @enforce_keys [
    :environment,
    :rp_challenge,
    :interactions,
    :rp_name,
    :flow_types,
    :allowed_countries
  ]
  defstruct [
    :environment,
    :rp_challenge,
    :interactions,
    :rp_name,
    :flow_types,
    :allowed_countries,
    callback_url: nil,
    brokered_rp_name: "",
    hash_algorithm: nil
  ]

  @type t :: %__MODULE__{
          environment: :demo | :prod,
          rp_challenge: String.t(),
          interactions: String.t(),
          rp_name: String.t(),
          brokered_rp_name: String.t(),
          flow_types: [String.t()],
          callback_url: String.t() | nil,
          allowed_countries: [String.t()],
          hash_algorithm: String.t() | nil
        }
end
