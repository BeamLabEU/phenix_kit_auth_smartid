defmodule PhoenixKitAuthSmartID.Web.DisplayTextTest do
  # The text on the phone: all that a person who was handed somebody else's code, or whose
  # phone somebody else made ask, has to tell a request to connect from one to sign in.
  use ExUnit.Case, async: true

  alias PhoenixKitAuthSmartID.Web.Flow
  alias PhoenixKitAuthSmartID.Web.MobileIdFlow

  # SK's bounds: 60 for Smart-ID, 50 for Mobile-ID
  @methods [{Flow, "Smart-ID", 60}, {MobileIdFlow, "Mobile-ID", 50}]

  defp host(length), do: String.duplicate("a", length - 8) <> ".example"

  test "a request to connect says so for as long as any wording of it fits" do
    for {flow, name, max} <- @methods do
      full = "Connect #{name} to "
      short = "Connect to "

      fits = host(max - String.length(full))
      assert flow.display_text(fits, :link) == {:ok, full <> fits}

      for length <- [max - String.length(full) + 1, max - String.length(short)] do
        assert flow.display_text(host(length), :link) == {:ok, short <> host(length)}, name
      end

      longer = host(max - String.length(short) + 1)
      assert flow.display_text(longer, :link) == {:ok, longer}
    end
  end

  test "a request to sign in never says that it connects" do
    for {flow, name, max} <- @methods, length <- [20, max - 11, max - 10, max] do
      {:ok, text} = flow.display_text(host(length), :login)
      refute text =~ "Connect", name
      assert text =~ host(length)
    end
  end
end
