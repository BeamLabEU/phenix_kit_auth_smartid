defmodule PhoenixKitAuthSmartID.DeviceLink.Params do
  @moduledoc """
  Input of `PhoenixKitAuthSmartID.DeviceLink`: everything needed to assemble a
  device link and its `authCode`.

  The session secret and the RP challenge never show up in `inspect/1`.

    * `:type` - `:qr` or `:web2app`
    * `:environment` - `:demo` or `:prod`, selects the scheme name
    * `:device_link_base` - `deviceLinkBase` from the session creation response
    * `:session_token` - `sessionToken` from the session creation response
    * `:session_secret` - `sessionSecret` from the session creation response
      (Base64, as received)
    * `:rp_challenge` - the `rpChallenge` sent at session creation (Base64, as
      sent)
    * `:rp_name` - the `relyingPartyName` sent at session creation (plain text)
    * `:brokered_rp_name` - empty unless the RP acts as a broker
    * `:interactions` - the Base64 `interactions` string exactly as sent
    * `:callback_url` - the `initialCallbackUrl` sent at session creation;
      required for `:web2app`, must be `nil` for `:qr`
    * `:elapsed_seconds` - seconds since session creation; required for `:qr`,
      must be `nil` for `:web2app`
    * `:lang` - language shown on the fallback page (`eng` by default)
  """

  @derive {Inspect, except: [:session_secret, :rp_challenge, :session_token]}
  @enforce_keys [
    :type,
    :environment,
    :device_link_base,
    :session_token,
    :session_secret,
    :rp_challenge,
    :rp_name,
    :interactions
  ]
  defstruct [
    :type,
    :environment,
    :device_link_base,
    :session_token,
    :session_secret,
    :rp_challenge,
    :rp_name,
    :interactions,
    :callback_url,
    :elapsed_seconds,
    brokered_rp_name: "",
    lang: "eng"
  ]

  @type t :: %__MODULE__{
          type: :qr | :web2app,
          environment: :demo | :prod,
          device_link_base: String.t(),
          session_token: String.t(),
          session_secret: String.t(),
          rp_challenge: String.t(),
          rp_name: String.t(),
          brokered_rp_name: String.t(),
          interactions: String.t(),
          callback_url: String.t() | nil,
          elapsed_seconds: non_neg_integer() | nil,
          lang: String.t()
        }
end
