defmodule PhoenixKitAuthSmartID.Ocsp.Der do
  @moduledoc false
  # A reader for the few DER elements of an OCSP response that have to be taken
  # as the BYTES THAT WERE SENT, not as a decoded value: the signature of a
  # response covers the encoding the responder produced, and re-encoding a
  # decoded record can differ from it by a byte. Nothing here validates; it
  # only cuts elements out, and refuses what is not well-formed or too long.

  @type element :: %{tag: byte(), value: binary(), whole: binary()}

  # No OCSP response is anywhere near this size (SK's are about 1.5 KB).
  @max_length 1_048_576

  @doc "Reads the element at the head of `bin`: `{:ok, element, rest}`."
  @spec read(binary()) :: {:ok, element(), binary()} | :error
  def read(<<tag, 0::1, length::7, _::binary>> = bin), do: cut(bin, tag, 2, length)

  def read(<<tag, 1::1, count::7, rest::binary>> = bin)
      when count in 1..3 and byte_size(rest) >= count do
    <<length_bytes::binary-size(count), _::binary>> = rest
    cut(bin, tag, 2 + count, :binary.decode_unsigned(length_bytes))
  end

  def read(_bin), do: :error

  defp cut(bin, tag, header, length)
       when length <= @max_length and byte_size(bin) >= header + length do
    <<whole::binary-size(header + length), rest::binary>> = bin
    {:ok, %{tag: tag, value: binary_part(whole, header, length), whole: whole}, rest}
  end

  defp cut(_bin, _tag, _header, _length), do: :error

  @doc "The elements inside a constructed element's value, in order."
  @spec children(binary()) :: {:ok, [element()]} | :error
  def children(value), do: children(value, [])

  defp children(<<>>, acc), do: {:ok, Enum.reverse(acc)}

  defp children(bin, acc) do
    case read(bin) do
      {:ok, element, rest} -> children(rest, [element | acc])
      :error -> :error
    end
  end

  @doc "The elements of the constructed element that makes up all of `der`."
  @spec elements(binary()) :: {:ok, [element()]} | :error
  def elements(der) do
    with {:ok, %{value: value}, <<>>} <- read(der), do: children(value)
  end
end
