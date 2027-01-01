defmodule PhoenixKitAuthSmartID.Client.Session do
  @moduledoc """
  A freshly created device-link authentication session.

  `rp_challenge` and `interactions` are the exact strings that were sent to SK;
  the caller stores them and hands them back to `PhoenixKitAuthSmartID.DeviceLink`
  and `PhoenixKitAuthSmartID.Verifier` unchanged, which is what the signature check
  depends on. `rp_name` is the exact `relyingPartyName` that was sent.

  `created_at_ms` is `System.monotonic_time(:millisecond)` taken when the
  response arrived; QR links count `elapsedSeconds` from it. It is only
  meaningful on the node that created the session; `created_at` is the same
  moment as a UTC `DateTime`, which can be stored and compared across nodes.

  `initial_callback_url` is the `initialCallbackUrl` that was sent (`nil` for a
  QR-only session), exactly as sent: the Web2App `authCode` and the signature
  of a Web2App completion cover it.

  The session id, the session token, the session secret, the RP challenge and
  the callback URL (it carries a one-time random value) never show up in
  `inspect/1`.
  """

  @derive {Inspect,
           except: [
             :session_id,
             :session_token,
             :session_secret,
             :rp_challenge,
             :initial_callback_url
           ]}
  @enforce_keys [
    :session_id,
    :session_token,
    :session_secret,
    :device_link_base,
    :rp_challenge,
    :interactions,
    :rp_name,
    :hash_algorithm,
    :created_at_ms,
    :created_at
  ]
  defstruct @enforce_keys ++ [:initial_callback_url]

  @type t :: %__MODULE__{
          session_id: String.t(),
          session_token: String.t(),
          session_secret: String.t(),
          device_link_base: String.t(),
          rp_challenge: String.t(),
          interactions: String.t(),
          rp_name: String.t(),
          hash_algorithm: String.t(),
          created_at_ms: integer(),
          created_at: DateTime.t(),
          initial_callback_url: String.t() | nil
        }
end
