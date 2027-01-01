defmodule PhoenixKitAuthSmartID.Identity do
  @moduledoc """
  A verified Smart-ID or Mobile-ID identity.

  The only place that builds this struct is `PhoenixKitAuthSmartID.Verifier`, after
  every check of the session response has passed (a structural test enforces
  this). Anything holding an `%Identity{}` may therefore treat its fields as
  taken from a verified certificate.

    * `:canonical` - `PNO<CC>-<code>`, for example `PNOEE-40404040009`. This
      contains the personal code, so it is left out of `inspect/1`; so are the
      country and the names, because a process that holds a verified identity
      (the poller does) prints its state in a crash report, at error level.
    * `:country` - the country attribute (`C`) of the certificate.
    * `:given_name`, `:surname` - from the `givenName` and `surname` subject
      attributes; either may be `nil`. The common name is never parsed.
    * `:certificate_level` - `"QUALIFIED"` for a Smart-ID identity that passed
      the verifier (the response says so); `"MOBILE_ID"` for a Mobile-ID one
      (the Mobile-ID API reports no level).
    * `:environment` - `:demo` or `:prod`.
    * `:method` - `:smart_id` (the default) or `:mobile_id`: how the person
      authenticated. The same person is the SAME identity by either method
      (`canonical` and the key of `PhoenixKitAuthSmartID.IdentityHash` do not depend
      on it).
  """

  @derive {Inspect, only: [:certificate_level, :environment, :method]}
  @enforce_keys [:canonical, :country, :certificate_level, :environment]
  defstruct [
    :canonical,
    :country,
    :given_name,
    :surname,
    :certificate_level,
    :environment,
    method: :smart_id
  ]

  @type t :: %__MODULE__{
          canonical: String.t(),
          country: String.t(),
          given_name: String.t() | nil,
          surname: String.t() | nil,
          certificate_level: String.t(),
          environment: :demo | :prod,
          method: :smart_id | :mobile_id
        }
end
