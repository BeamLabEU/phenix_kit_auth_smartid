defmodule PhoenixKitAuthSmartID.DemoHttp do
  @moduledoc false
  # HTTP calls of the :demo tests to SK's demo environment (the RP API and the
  # mock service share the host sid.demo.sk.ee) over the same pinned TLS
  # connection the Client uses: no helper talks to that host unpinned.

  alias PhoenixKitAuthSmartID.Client.Pinning

  def post!(url, options), do: Req.post!(url, pinned(options))
  def get!(url, options), do: Req.get!(url, pinned(options))

  defp pinned(options) do
    {:ok, pins} = Pinning.pins(:demo, [])
    Keyword.put(options, :connect_options, transport_opts: Pinning.transport_opts(pins))
  end
end
