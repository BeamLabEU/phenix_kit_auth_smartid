defmodule PhoenixKitAuthSmartID.Gettext do
  @moduledoc """
  Gettext backend of `phoenix_kit_auth_smartid`: the catalogues under
  `priv/gettext/`. The locale is set per request by the host (core's locale
  plug and hook); this module only looks msgids up in the active one.
  """
  use Gettext.Backend, otp_app: :phoenix_kit_auth_smartid
end
