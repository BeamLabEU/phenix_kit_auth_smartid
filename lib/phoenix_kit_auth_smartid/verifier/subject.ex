defmodule PhoenixKitAuthSmartID.Verifier.Subject do
  @moduledoc """
  Identity rules over the subject attributes of a verified certificate.
  Pure: it works on attribute values, so every rule
  can be tested without crafting a certificate.

    * exactly one `serialNumber` and one country `C`; at most one `givenName`
      and one `surname`;
    * the serial number is `PNO<CC>-<code>`; any other identifier type
      (`PAS`, `IDC`, ...) is rejected; a bare code without the prefix is
      completed from `C`;
    * the country inside the serial number must equal `C`, and `C` must be in
      the allowed list.

  The common name is never looked at.
  """

  @type attributes :: %{
          serial: [String.t()],
          country: [String.t()],
          given_name: [String.t()],
          surname: [String.t()]
        }

  @type result :: %{
          canonical: String.t(),
          country: String.t(),
          given_name: String.t() | nil,
          surname: String.t() | nil
        }

  @doc """
  Derives the canonical identity from subject attributes.

  Option `:require_pno` (default `false`): the serial number must carry the
  `PNO<CC>-` prefix as it stands, a bare code is not completed from `C`
  (Mobile-ID certificates always carry it).
  """
  @spec identity(attributes(), [String.t()], keyword()) ::
          {:ok, result()}
          | {:error,
             :bad_identity | :identity_type_not_allowed | :country_mismatch | :country_not_allowed}
  def identity(attributes, allowed, opts \\ [])

  def identity(
        %{serial: serial, country: country, given_name: given, surname: surname},
        allowed,
        opts
      )
      when is_list(allowed) do
    with {:ok, serial} <- single(serial),
         {:ok, country} <- single(country),
         {:ok, given_name} <- at_most_one(given),
         {:ok, surname} <- at_most_one(surname),
         :ok <- check_country_format(country),
         {:ok, serial_country, code} <- parse_serial(serial, country, opts),
         :ok <- check_same_country(serial_country, country),
         :ok <- check_allowed(country, allowed) do
      {:ok,
       %{
         canonical: "PNO" <> serial_country <> "-" <> code,
         country: country,
         given_name: given_name,
         surname: surname
       }}
    end
  end

  def identity(_attributes, _allowed, _opts), do: {:error, :bad_identity}

  defp single([value]) when value != "", do: {:ok, value}
  defp single(_), do: {:error, :bad_identity}

  defp at_most_one([]), do: {:ok, nil}
  defp at_most_one([value]) when value != "", do: {:ok, value}
  defp at_most_one(_), do: {:error, :bad_identity}

  defp check_country_format(country) do
    if country =~ ~r/\A[A-Z]{2}\z/, do: :ok, else: {:error, :bad_identity}
  end

  defp parse_serial(serial, country, opts) do
    cond do
      match = Regex.run(~r/\APNO([A-Z]{2})-([0-9A-Z][0-9A-Z-]*)\z/, serial) ->
        [_, serial_country, code] = match
        {:ok, serial_country, code}

      serial =~ ~r/\A(?!PNO)[A-Z]{3}[A-Z]{2}-/ ->
        {:error, :identity_type_not_allowed}

      serial =~ ~r/\A[0-9][0-9-]*\z/ and not Keyword.get(opts, :require_pno, false) ->
        {:ok, country, serial}

      true ->
        {:error, :bad_identity}
    end
  end

  defp check_same_country(same, same), do: :ok
  defp check_same_country(_serial_country, _country), do: {:error, :country_mismatch}

  defp check_allowed(country, allowed) do
    if country in allowed, do: :ok, else: {:error, :country_not_allowed}
  end
end
