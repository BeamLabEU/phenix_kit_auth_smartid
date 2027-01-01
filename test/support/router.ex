defmodule PhoenixKitAuthSmartID.Test.Router do
  @moduledoc false
  # A host router in the smallest form: the `:browser` pipeline (as core's own
  # test router defines it, with a plain root layout) and core's `phoenix_kit_routes()`, which discovers
  # this package through `config :phoenix_kit, modules: [PhoenixKitAuthSmartID]`
  # and splices in `PhoenixKitAuthSmartID.Web.Routes`. No route of the module is
  # declared here.
  use PhoenixKitWeb, :router

  import PhoenixKitWeb.Integration
  import PhoenixKitWeb.Users.Auth

  pipeline :browser do
    plug(:accepts, ["html"])
    plug(:fetch_session)
    plug(:fetch_live_flash)
    plug(:put_root_layout, html: {PhoenixKitAuthSmartID.Test.Layouts, :root})
    plug(:protect_from_forgery)
    plug(:put_secure_browser_headers)
    plug(:fetch_phoenix_kit_current_user)
  end

  phoenix_kit_routes()
end
