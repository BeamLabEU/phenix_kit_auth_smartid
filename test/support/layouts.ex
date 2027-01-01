defmodule PhoenixKitAuthSmartID.Test.Layouts do
  @moduledoc false
  # The root layout of the test router. Core's own root layout asks core's
  # `PhoenixKitWeb.Endpoint` for static paths, which a host replaces with its
  # own; the pages under test need only a document around them.
  use Phoenix.Component

  def root(assigns) do
    ~H"""
    <!DOCTYPE html>
    <html lang="en">
      <head>
        <meta name="csrf-token" content={Plug.CSRFProtection.get_csrf_token()} />
        <title>{assigns[:page_title]}</title>
      </head>
      <body>
        {@inner_content}
      </body>
    </html>
    """
  end
end
