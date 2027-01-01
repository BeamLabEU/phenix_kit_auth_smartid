defmodule PhoenixKitAuthSmartID.Client.MobileId do
  @moduledoc """
  Client of the Mobile-ID REST API (SK ID Solutions, MID): the authentication of
  a person who types a phone number and a personal code.

  Two calls:

    * `start_authentication/2` creates a session
      (`POST /authentication`);
    * `get_session_status/3` long-polls it
      (`GET /authentication/session/{id}?timeoutMs=...`).

  The transport is the one of the Smart-ID client
  (`client/transport.ex`): a pinned TLS connection to the host of
  `config.environment` (`tsp.demo.sk.ee` or `mid.sk.ee`, pins of their own in
  `priv/certs/tls/mobile_id`), bounded timeouts, a bounded body. Failures are
  atoms and never carry a response body or any request value, so neither the
  phone number nor the personal code can end up in a log or an error page.

  The answer of a status call is a `PhoenixKitAuthSmartID.Client.SessionStatus`
  whose `end_result` is the string `result` of the Mobile-ID API (`"OK"`,
  `"TIMEOUT"`, `"NOT_MID_CLIENT"`, ...; unlike Smart-ID, a plain string).
  """

  alias PhoenixKitAuthSmartID.Client.Config
  alias PhoenixKitAuthSmartID.Client.SessionStatus
  alias PhoenixKitAuthSmartID.Client.Transport
  alias PhoenixKitAuthSmartID.Overrides

  @base_urls %{
    demo: "https://tsp.demo.sk.ee/mid-api",
    prod: "https://mid.sk.ee/mid-api"
  }

  @hash_types %{sha256: "SHA256", sha384: "SHA384", sha512: "SHA512"}
  @hash_sizes %{sha256: 32, sha384: 48, sha512: 64}
  @languages ["EST", "ENG", "RUS", "LIT"]
  @display_text_max 100
  @create_receive_timeout 15_000
  # The HTTP receive timeout lies this far above the `timeoutMs` the server waits.
  @poll_margin 10_000
  @request_margin 10_000
  @min_timeout_ms 1_000
  @max_timeout_ms 60_000

  @doc "The host of the API of `environment`, which the server certificate must name."
  @spec host(:demo | :prod) :: String.t()
  def host(environment),
    do: @base_urls |> Map.fetch!(environment) |> URI.parse() |> Map.fetch!(:host)

  @type error ::
          :bad_request
          | :unauthorized
          | :forbidden
          | :not_found
          | :maintenance
          | :transport
          | :server_error
          | :unexpected_response
          | :invalid_params
          | :invalid_config
          | :pins_unavailable

  @doc """
  The `hashType` value of a hash type (`:sha256`, `:sha384`, `:sha512`), or
  `nil`.
  """
  @spec hash_type(atom()) :: String.t() | nil
  def hash_type(type), do: Map.get(@hash_types, type)

  @doc "The size in bytes of a hash of that type, or `nil`."
  @spec hash_size(atom()) :: pos_integer() | nil
  def hash_size(type), do: Map.get(@hash_sizes, type)

  @doc """
  Starts an authentication. Params:

    * `:phone_number` - with the country prefix (`+37200000766`)
    * `:national_identity_number` - the personal code, digits only
    * `:hash` - the raw bytes the phone signs (the size of `:hash_type`)
    * `:hash_type` - `:sha256`, `:sha384` or `:sha512`
    * `:language` - `"EST"`, `"ENG"`, `"RUS"` or `"LIT"`
    * `:display_text` - shown on the phone (at most #{@display_text_max} characters)

  Returns the session id.
  """
  @spec start_authentication(Config.t(), map() | keyword()) ::
          {:ok, String.t()} | {:error, error()}
  def start_authentication(%Config{} = config, params) do
    with {:ok, params} <- normalize(params),
         {:ok, base_url} <- Transport.base_url(config, @base_urls),
         {:ok, transport_opts} <- Transport.transport_opts(config, :mobile_id) do
      body = %{
        "relyingPartyUUID" => config.relying_party_uuid,
        "relyingPartyName" => config.relying_party_name,
        "phoneNumber" => params.phone_number,
        "nationalIdentityNumber" => params.national_identity_number,
        "hash" => Base.encode64(params.hash),
        "hashType" => Map.fetch!(@hash_types, params.hash_type),
        "language" => params.language,
        "displayText" => params.display_text
      }

      request = [
        method: :post,
        url: base_url <> "/authentication",
        json: body,
        timeouts: timeouts(:create, nil)
      ]

      with {:ok, json} <- Transport.perform(request, transport_opts) do
        session_id(json)
      end
    end
  end

  @doc """
  Long-polls a session. `timeout_ms` (#{@min_timeout_ms} to #{@max_timeout_ms}) is the
  `timeoutMs` the server waits for the state to change; the HTTP receive
  timeout is larger.
  """
  @spec get_session_status(Config.t(), String.t(), pos_integer()) ::
          {:ok, SessionStatus.t()} | {:error, error()}
  def get_session_status(%Config{} = config, session_id, timeout_ms) do
    with :ok <- check_session_id(session_id),
         :ok <- check_timeout(timeout_ms),
         {:ok, base_url} <- Transport.base_url(config, @base_urls),
         {:ok, transport_opts} <- Transport.transport_opts(config, :mobile_id),
         {:ok, json} <-
           Transport.perform(
             [
               method: :get,
               url: base_url <> "/authentication/session/" <> session_id,
               params: [timeoutMs: timeout_ms],
               timeouts: timeouts(:poll, timeout_ms)
             ],
             transport_opts
           ) do
      status(json)
    end
  end

  defp timeouts(kind, timeout_ms) do
    receive_ms =
      case kind do
        :create -> @create_receive_timeout
        :poll -> timeout_ms + @poll_margin
      end

    %{
      receive: receive_ms,
      request: Overrides.flow_option(:request_timeout, receive_ms + @request_margin)
    }
  end

  defp normalize(params) when is_list(params) do
    if Keyword.keyword?(params), do: normalize(Map.new(params)), else: invalid()
  end

  defp normalize(
         %{
           phone_number: phone,
           national_identity_number: code,
           hash: hash,
           hash_type: hash_type,
           language: language,
           display_text: text
         } = params
       )
       when map_size(params) == 6 do
    if valid?(phone, code, hash, hash_type, language, text), do: {:ok, params}, else: invalid()
  end

  defp normalize(_params), do: invalid()

  defp valid?(phone, code, hash, hash_type, language, text) do
    phone?(phone) and code?(code) and hash?(hash, hash_type) and language in @languages and
      text?(text)
  end

  defp phone?(phone), do: is_binary(phone) and Regex.match?(~r/\A\+[0-9]{8,30}\z/, phone)
  defp code?(code), do: is_binary(code) and Regex.match?(~r/\A[0-9]{11}\z/, code)

  defp hash?(hash, hash_type),
    do: is_binary(hash) and byte_size(hash) == Map.get(@hash_sizes, hash_type)

  defp text?(text),
    do: is_binary(text) and text != "" and String.length(text) <= @display_text_max

  defp invalid, do: {:error, :invalid_params}

  defp check_session_id(id) when is_binary(id) do
    if Regex.match?(~r/\A[A-Za-z0-9_-]{1,100}\z/, id), do: :ok, else: invalid()
  end

  defp check_session_id(_id), do: invalid()

  defp check_timeout(ms) when is_integer(ms) and ms in @min_timeout_ms..@max_timeout_ms, do: :ok
  defp check_timeout(_ms), do: invalid()

  defp session_id(%{"sessionID" => id}) when is_binary(id) do
    if Regex.match?(~r/\A[A-Za-z0-9_-]{1,100}\z/, id),
      do: {:ok, id},
      else: {:error, :unexpected_response}
  end

  defp session_id(_json), do: {:error, :unexpected_response}

  defp status(%{"state" => state} = json) when is_binary(state) do
    case json do
      %{"result" => result} when is_binary(result) ->
        {:ok, %SessionStatus{state: state, end_result: result, response: json}}

      _ ->
        {:ok, %SessionStatus{state: state, end_result: nil, response: json}}
    end
  end

  defp status(_json), do: {:error, :unexpected_response}
end
