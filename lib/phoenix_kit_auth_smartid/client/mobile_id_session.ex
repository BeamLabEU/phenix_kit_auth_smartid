defmodule PhoenixKitAuthSmartID.Client.MobileIdSession do
  @moduledoc """
  What a Mobile-ID authentication that has been started at SK consists of, for
  `PhoenixKitAuthSmartID.Attempts.create_mobile_id/2`.

    * `:session_id` - the SK session id (poll with it)
    * `:hash` - the raw random hash that was sent to the phone to be signed
    * `:hash_type` - `:sha256`, `:sha384` or `:sha512`
    * `:expected_identity_hash` - the keyed identity hash
      (`PhoenixKitAuthSmartID.IdentityHash`) of the phone prefix's country and the
      personal code that was typed
    * `:rp_name` - the `relyingPartyName` that was sent

  Only the name and the hash type show up in `inspect/1`.
  """

  @derive {Inspect, only: [:rp_name, :hash_type]}
  @enforce_keys [:session_id, :hash, :hash_type, :expected_identity_hash, :rp_name]
  defstruct @enforce_keys

  @type t :: %__MODULE__{
          session_id: String.t(),
          hash: binary(),
          hash_type: :sha256 | :sha384 | :sha512,
          expected_identity_hash: String.t(),
          rp_name: String.t()
        }
end
