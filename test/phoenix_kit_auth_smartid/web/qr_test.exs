defmodule PhoenixKitAuthSmartID.Web.QrTest do
  use ExUnit.Case, async: true

  alias PhoenixKitAuthSmartID.Web.Qr

  @link "https://smart-id.com/device-link?deviceLinkType=QR&elapsedSeconds=7&sessionToken=" <>
          "sYsg3QHOlLpB9s0c1Yq8bVCG&sessionType=auth&version=1.0&lang=eng&authCode=" <>
          "k1ZJ0fRFDt1cXr2p7yL9oWm4uQeN8sTgHvBzCxAaEdI"

  # The dark modules of the image, read back from the path alone.
  defp dark_modules(svg) do
    [_, path] = Regex.run(~r/<path fill="#000" d="([^"]+)"/, svg)

    runs = Regex.scan(~r/M(\d+) (\d+)h(\d+)v1h-(\d+)z/, path)
    assert Enum.map_join(runs, "", &hd/1) == path, "the path holds something else too"

    for [_, x, y, length, back] <- runs, reduce: MapSet.new() do
      modules ->
        assert length == back
        {x, y, length} = {int(x), int(y), int(length)}
        Enum.reduce(x..(x + length - 1), modules, &MapSet.put(&2, {&1, y}))
    end
  end

  defp int(text), do: String.to_integer(text)

  defp size(svg) do
    [_, size] = Regex.run(~r/viewBox="0 0 (\d+) \1"/, svg)
    int(size)
  end

  test "draws exactly the modules of the code, inside a quiet zone of four" do
    %{matrix: matrix} = EQRCode.encode(@link)
    svg = Qr.svg(@link)

    expected =
      for {row, y} <- matrix |> Tuple.to_list() |> Enum.with_index(),
          {1, x} <- row |> Tuple.to_list() |> Enum.with_index(),
          into: MapSet.new(),
          do: {x + 4, y + 4}

    assert dark_modules(svg) == expected
    assert size(svg) == tuple_size(matrix) + 8
  end

  test "is small, has a light square of its own and no inline style" do
    svg = Qr.svg(@link)

    assert byte_size(svg) < 40_000
    assert svg =~ ~s(<path fill="#fff" d="M0 0h#{size(svg)}v#{size(svg)}h-#{size(svg)}z"/>)
    refute svg =~ "style"
    refute svg =~ "<rect"
    refute svg =~ "<?xml"
  end

  test "is named for who cannot see it, with the name escaped" do
    named = Qr.named(Qr.svg(@link), ~s(a "name" <here>))

    assert named =~ ~s(<svg role="img" aria-label="a &quot;name&quot; &lt;here&gt;" )
    assert dark_modules(named) == dark_modules(Qr.svg(@link))
    assert Qr.named(nil, "name") == nil
    assert Qr.named("", "name") == ""
  end
end
