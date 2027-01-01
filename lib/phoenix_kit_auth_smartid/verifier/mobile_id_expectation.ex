defmodule PhoenixKitAuthSmartID.Verifier.MobileIdExpectation do
  @moduledoc """
  What the verifier expects a Mobile-ID session response to be about: the data
  stored for the attempt when the session was created.

    * `:environment` - `:demo` or `:prod`
    * `:hash` - the raw hash that was sent to be signed (a fresh random value
      of the size of `:hash_type`); the signature must be over exactly these
      bytes
    * `:hash_type` - `:sha256`, `:sha384` or `:sha512`
    * `:expected_identity_hash` - `PhoenixKitAuthSmartID.IdentityHash` of
      `PNO<CC>-<code>` for the phone prefix and personal code the person typed.
      The certificate must be of exactly that identity. The code itself is not
      kept anywhere, only this keyed hash
    * `:identity_key` - the key of `PhoenixKitAuthSmartID.IdentityHash`, to hash the
      identity of the certificate with
    * `:allowed_countries` - country codes whose certificates are accepted

  The hash, the expected identity hash and the key never show up in
  `inspect/1`.
  """

  @derive {Inspect, only: [:environment, :hash_type]}
  @enforce_keys [
    :environment,
    :hash,
    :hash_type,
    :expected_identity_hash,
    :identity_key,
    :allowed_countries
  ]
  defstruct @enforce_keys

  @type t :: %__MODULE__{
          environment: :demo | :prod,
          hash: binary(),
          hash_type: :sha256 | :sha384 | :sha512,
          expected_identity_hash: String.t(),
          identity_key: binary(),
          allowed_countries: [String.t()]
        }
end
