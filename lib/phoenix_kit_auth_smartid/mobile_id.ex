defmodule PhoenixKitAuthSmartID.MobileId do
  @moduledoc """
  Pure rules of the Mobile-ID sign-in that do not touch the network or the
  database.

  ## Input

  `parse_input/2` turns what the person typed into the values of a session:
  the phone number with its country prefix (`+372`, Estonia, or `+370`,
  Lithuania) and the Estonian or Lithuanian personal code (11 digits with SK's
  checksum and a possible birth date). Everything else is `{:error, :invalid}`:
  the page asks to check both, and does not tell which part was wrong.

  The country of the identity is the country of the phone prefix. A person with
  a phone of one country and a personal code of the other is not a Mobile-ID
  client of that country, which the certificate check (the code must be the one
  typed, under the prefix's country) enforces anyway.

  ## Verification code

  `verification_code/1` is SK's formula: the 6 leading bits and the 7 trailing
  bits of the hash make 13 bits, shown as 4 decimal digits. The phone shows the
  same code, so the person can see that the request on the phone is the one
  they started.
  """

  import Bitwise

  @countries %{"+372" => {"EE", ~r/\A[0-9]{7,8}\z/}, "+370" => {"LT", ~r/\A[0-9]{8}\z/}}
  @weights_1 [1, 2, 3, 4, 5, 6, 7, 8, 9, 1]
  @weights_2 [3, 4, 5, 6, 7, 8, 9, 1, 2, 3]

  @type input :: %{phone: String.t(), code: String.t(), country: String.t()}

  @doc "The countries Mobile-ID sign-in supports (the ones of the phone prefixes)."
  @spec countries() :: [String.t()]
  def countries, do: @countries |> Map.values() |> Enum.map(&elem(&1, 0)) |> Enum.sort()

  @doc """
  Parses the typed phone number and personal code. Spaces, dashes and
  parentheses in the phone number are ignored; the number must start with `+`
  and the prefix of a supported country, and `allowed` (country codes) must
  include that country.
  """
  @spec parse_input(term(), term(), [String.t()]) :: {:ok, input()} | {:error, :invalid}
  def parse_input(phone, code, allowed)
      when is_binary(phone) and is_binary(code) and is_list(allowed) do
    with {:ok, phone, country} <- parse_phone(phone),
         true <- country in allowed,
         {:ok, code} <- parse_code(code) do
      {:ok, %{phone: phone, code: code, country: country}}
    else
      _ -> {:error, :invalid}
    end
  end

  def parse_input(_phone, _code, _allowed), do: {:error, :invalid}

  defp parse_phone(phone) do
    cleaned = String.replace(phone, ~r/[\s\-()]/, "")

    Enum.find_value(@countries, :error, fn {prefix, {country, pattern}} ->
      with true <- String.starts_with?(cleaned, prefix),
           rest = String.replace_prefix(cleaned, prefix, ""),
           true <- Regex.match?(pattern, rest) do
        {:ok, prefix <> rest, country}
      else
        _ -> nil
      end
    end)
  end

  @doc "The personal code of 11 digits with a correct checksum and a possible birth date."
  @spec parse_code(String.t()) :: {:ok, String.t()} | :error
  def parse_code(code) when is_binary(code) do
    code = String.trim(code)

    if Regex.match?(~r/\A[0-9]{11}\z/, code) and checksum_ok?(code) and birth_date_ok?(code),
      do: {:ok, code},
      else: :error
  end

  defp checksum_ok?(code) do
    digits = code |> String.to_charlist() |> Enum.map(&(&1 - ?0))
    {body, [check]} = Enum.split(digits, 10)

    expected =
      case weighted(body, @weights_1) do
        10 ->
          case weighted(body, @weights_2) do
            10 -> 0
            value -> value
          end

        value ->
          value
      end

    expected == check
  end

  defp weighted(digits, weights) do
    digits |> Enum.zip(weights) |> Enum.map(fn {d, w} -> d * w end) |> Enum.sum() |> rem(11)
  end

  defp birth_date_ok?(
         <<century, yy::binary-size(2), mm::binary-size(2), dd::binary-size(2), _::binary>>
       ) do
    with {:ok, base} <- century_base(century),
         {year, ""} <- Integer.parse(yy),
         {month, ""} <- Integer.parse(mm),
         {day, ""} <- Integer.parse(dd),
         {:ok, _date} <- Date.new(base + year, month, day) do
      true
    else
      _ -> false
    end
  end

  defp century_base(digit) when digit in [?1, ?2], do: {:ok, 1800}
  defp century_base(digit) when digit in [?3, ?4], do: {:ok, 1900}
  defp century_base(digit) when digit in [?5, ?6], do: {:ok, 2000}
  defp century_base(_digit), do: :error

  @doc "The canonical identity of a country code and a personal code."
  @spec canonical(String.t(), String.t()) :: String.t()
  def canonical(country, code), do: "PNO" <> country <> "-" <> code

  @doc """
  The 4-digit verification code of a hash (SK's formula: the 6 leading bits and
  the 7 trailing bits of the hash as one number below 8192).
  """
  @spec verification_code(binary()) :: String.t()
  def verification_code(hash) when is_binary(hash) and byte_size(hash) > 0 do
    <<first, _::binary>> = hash
    last = :binary.last(hash)

    ((first >>> 2) <<< 7 ||| (last &&& 0x7F))
    |> Integer.to_string()
    |> String.pad_leading(4, "0")
  end
end
