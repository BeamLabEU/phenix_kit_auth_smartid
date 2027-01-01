defmodule PhoenixKitAuthSmartID.Web.AppLink do
  @moduledoc """
  The address of the "Open Smart-ID app" link on its way from the poller to the `href` of the
  page. It carries the token of the SK session, and a page that crashes writes its last
  message and its assigns to the log: this shows nothing there.
  """

  @derive {Inspect, only: []}
  @enforce_keys [:url]
  defstruct [:url]

  @type t :: %__MODULE__{url: String.t()}
end
