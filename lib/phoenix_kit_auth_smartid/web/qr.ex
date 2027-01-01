defmodule PhoenixKitAuthSmartID.Web.Qr do
  @moduledoc """
  The QR code of a device link, as an inline SVG.

  One path for the light square and one for all dark modules, instead of one
  rectangle for each module: the code is replaced every second, and it is about a
  tenth of the size. The square includes the quiet zone of four light modules that
  a scanner needs around the code (ISO/IEC 18004), so the code is read on a page of
  any colour. The colours are attributes, not styles: a strict
  Content-Security-Policy drops inline styles.
  """

  @quiet_zone 4

  @doc "The SVG of the QR code that says `text`."
  @spec svg(String.t()) :: String.t()
  def svg(text) when is_binary(text) do
    %{matrix: matrix} = EQRCode.encode(text)
    size = tuple_size(matrix) + 2 * @quiet_zone

    ~s(<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 #{size} #{size}" ) <>
      ~s(class="w-72 max-w-full h-auto" shape-rendering="crispEdges">) <>
      ~s(<path fill="#fff" d="M0 0h#{size}v#{size}h-#{size}z"/>) <>
      ~s(<path fill="#000" d="#{dark(matrix)}"/></svg>)
  end

  @doc """
  `svg` as an image with a name, for who cannot see it. The name is put in by the page, in
  its own language: the image is made by the poller, for every page that watches it.
  """
  @spec named(String.t() | nil, String.t()) :: String.t() | nil
  def named(nil, _name), do: nil

  def named(svg, name) do
    name = name |> Phoenix.HTML.html_escape() |> Phoenix.HTML.safe_to_string()
    String.replace(svg, "<svg ", ~s(<svg role="img" aria-label="#{name}" ), global: false)
  end

  # Each run of dark modules in a row is one rectangle of the path.
  defp dark(matrix) do
    for {row, y} <- matrix |> Tuple.to_list() |> Enum.with_index(@quiet_zone),
        {x, length} <- runs(row),
        into: "",
        do: "M#{x} #{y}h#{length}v1h-#{length}z"
  end

  defp runs(row) do
    row
    |> Tuple.to_list()
    |> Enum.with_index(@quiet_zone)
    |> Enum.chunk_by(fn {module, _x} -> module == 1 end)
    |> Enum.flat_map(fn
      [{1, x} | _] = run -> [{x, length(run)}]
      _light -> []
    end)
  end
end
