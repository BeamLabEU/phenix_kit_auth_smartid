defmodule PhoenixKitAuthSmartID.Client.Config do
  @moduledoc """
  Connection settings of `PhoenixKitAuthSmartID.Client`.

    * `:environment` - `:demo` or `:prod`; selects the RP API host, the bundled
      TLS pins and (in the verifier) the trust anchors
    * `:relying_party_uuid` - the `relyingPartyUUID` of the contract; never shows
      up in `inspect/1`
    * `:relying_party_name` - the `relyingPartyName`, as shown in the Smart-ID app
    * `:extra_pins` - additional pinned TLS server certificates, each a PEM
      string or a DER binary. They are accepted IN ADDITION to the bundled pins
      of the environment, so a current and a next certificate can coexist while
      SK rotates theirs
    * `:base_url` - replaces the RP API URL of the environment (an `https` URL
      without a trailing slash). A test seam: outside a build compiled with
      `allow_test_overrides: true` the call fails with `:invalid_config`. The
      pins still apply
    * `:cacerts` - DER certificates trusted to issue the server certificate,
      instead of the operating system store. A test seam, gated like
      `:base_url`; the pins and the hostname check still apply
  """

  @derive {Inspect, except: [:relying_party_uuid]}
  @enforce_keys [:environment, :relying_party_uuid, :relying_party_name]
  defstruct [
    :environment,
    :relying_party_uuid,
    :relying_party_name,
    :base_url,
    :cacerts,
    extra_pins: []
  ]

  @type t :: %__MODULE__{
          environment: :demo | :prod,
          relying_party_uuid: String.t(),
          relying_party_name: String.t(),
          extra_pins: [binary()],
          base_url: String.t() | nil,
          cacerts: [binary()] | nil
        }
end
