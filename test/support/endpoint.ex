defmodule PhoenixKitAuthSmartID.Test.Endpoint do
  @moduledoc false
  # The smallest endpoint that serves the module's routes the way a host does:
  # a signed cookie session (same options as core's own endpoint), the LiveView
  # socket with the connect info the sign-in page reads, and the router.
  use Phoenix.Endpoint, otp_app: :phoenix_kit_auth_smartid

  @session_options [
    store: :cookie,
    key: "_smart_id_test_key",
    signing_salt: "smart-id-test-salt",
    same_site: "Lax"
  ]

  socket("/live", Phoenix.LiveView.Socket,
    websocket: [connect_info: [:peer_data, :x_headers, session: @session_options]],
    longpoll: false
  )

  # As a host has it: this is the plug that makes the endpoint log a request line.
  plug(Plug.Telemetry, event_prefix: [:phoenix, :endpoint])

  plug(Plug.Parsers,
    parsers: [:urlencoded, :multipart, :json],
    pass: ["*/*"],
    json_decoder: Phoenix.json_library()
  )

  plug(Plug.MethodOverride)
  plug(Plug.Head)
  plug(Plug.Session, @session_options)
  plug(PhoenixKitAuthSmartID.Test.Router)
end
