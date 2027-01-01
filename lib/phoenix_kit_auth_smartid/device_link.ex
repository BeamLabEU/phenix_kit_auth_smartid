defmodule PhoenixKitAuthSmartID.DeviceLink do
  @moduledoc """
  Pure functions that build a Smart-ID device link and its `authCode` for the
  QR and Web2App flows (authentication sessions, signature protocol ACSP_V2).

  Everything here follows the "authCode calculation" page of the SK RP API v3
  documentation:

    * the query parameters come in a fixed order and are NOT URL-encoded;
    * `elapsedSeconds` is present for QR links only;
    * the `initialCallbackUrl` field of the payload is empty for QR (the
      separator stays), and is the URL sent at session creation for Web2App;
    * the scheme name depends on the environment: `smart-id-demo` for the demo
      environment, `smart-id` for production.

  The `authCode` is `Base64URL(HMAC-SHA256(sessionSecret, payload))` without
  padding, where the payload is the bar-joined list

      scheme | ACSP_V2 | rpChallenge | B64(rpName) | B64(brokeredRpName) |
      interactions | initialCallbackUrl | unprotectedDeviceLink
  """

  alias PhoenixKitAuthSmartID.DeviceLink.Params

  @doc "Scheme name of the environment, as used in the authCode and signature payloads."
  @spec scheme_name(:demo | :prod) :: String.t()
  def scheme_name(:demo), do: "smart-id-demo"
  def scheme_name(:prod), do: "smart-id"

  # The UI languages of this module as the ISO 639-2 codes of the `lang` query
  # parameter (SK's list); anything else is English. A fixed map, so that nothing
  # from a request ever reaches the (not URL-encoded) link.
  @langs %{
    "de" => "deu",
    "et" => "est",
    "fr" => "fra",
    "lt" => "lit",
    "lv" => "lav",
    "ru" => "rus"
  }

  @doc """
  The `lang` value of a link for a page shown in `locale` (`"et"`, `"pt-BR"`, ...):
  the ISO 639-2 code of its base language, or `"eng"`.
  """
  @spec lang(term()) :: String.t()
  def lang(locale) when is_binary(locale) do
    base = locale |> String.split(["-", "_"], parts: 2) |> hd() |> String.downcase()
    Map.get(@langs, base, "eng")
  end

  def lang(_locale), do: "eng"

  @doc """
  Builds the complete device link (`unprotectedDeviceLink` plus `&authCode=...`).
  """
  @spec build(Params.t()) :: {:ok, String.t()} | {:error, atom()}
  def build(%Params{} = params) do
    with :ok <- validate(params),
         {:ok, auth_code} <- auth_code(params) do
      {:ok, unprotected_link(params) <> "&authCode=" <> auth_code}
    end
  end

  @doc """
  The device link without the `authCode` parameter.
  """
  @spec unprotected_link(Params.t()) :: String.t()
  def unprotected_link(%Params{type: :qr} = p) do
    p.device_link_base <>
      "?deviceLinkType=QR" <>
      "&elapsedSeconds=" <>
      Integer.to_string(p.elapsed_seconds) <>
      common_query(p)
  end

  def unprotected_link(%Params{type: :web2app} = p) do
    p.device_link_base <> "?deviceLinkType=Web2App" <> common_query(p)
  end

  @doc """
  The exact byte string the `authCode` HMAC is computed over.
  """
  @spec auth_code_payload(Params.t()) :: String.t()
  def auth_code_payload(%Params{} = p) do
    Enum.join(
      [
        scheme_name(p.environment),
        "ACSP_V2",
        p.rp_challenge,
        Base.encode64(p.rp_name),
        Base.encode64(p.brokered_rp_name),
        p.interactions,
        callback_field(p),
        unprotected_link(p)
      ],
      "|"
    )
  end

  @doc """
  `Base64URL(HMAC-SHA256(sessionSecret, payload))`, no padding.
  """
  @spec auth_code(Params.t()) :: {:ok, String.t()} | {:error, :bad_session_secret}
  def auth_code(%Params{session_secret: secret} = p) do
    case Base.decode64(secret) do
      {:ok, key} when byte_size(key) > 0 ->
        mac = :crypto.mac(:hmac, :sha256, key, auth_code_payload(p))
        {:ok, Base.url_encode64(mac, padding: false)}

      _ ->
        {:error, :bad_session_secret}
    end
  end

  defp common_query(p) do
    "&sessionToken=" <>
      p.session_token <> "&sessionType=auth&version=1.0&lang=" <> p.lang
  end

  defp callback_field(%Params{type: :qr}), do: ""
  defp callback_field(%Params{type: :web2app, callback_url: url}), do: url

  defp validate(%Params{type: :qr} = p) do
    cond do
      not (is_integer(p.elapsed_seconds) and p.elapsed_seconds >= 0) ->
        {:error, :elapsed_seconds_required}

      p.callback_url not in [nil, ""] ->
        {:error, :callback_not_allowed_for_qr}

      true ->
        validate_common(p)
    end
  end

  defp validate(%Params{type: :web2app} = p) do
    cond do
      not (is_binary(p.callback_url) and p.callback_url != "") -> {:error, :callback_required}
      p.elapsed_seconds != nil -> {:error, :elapsed_seconds_not_allowed_for_web2app}
      true -> validate_common(p)
    end
  end

  defp validate(%Params{}), do: {:error, :unknown_link_type}

  defp validate_common(p) do
    cond do
      p.environment not in [:demo, :prod] -> {:error, :unknown_environment}
      blank?(p.device_link_base) -> {:error, :device_link_base_required}
      blank?(p.session_token) -> {:error, :session_token_required}
      blank?(p.rp_challenge) -> {:error, :rp_challenge_required}
      blank?(p.rp_name) -> {:error, :rp_name_required}
      blank?(p.interactions) -> {:error, :interactions_required}
      true -> :ok
    end
  end

  defp blank?(value), do: not (is_binary(value) and value != "")
end
