defmodule PhoenixKitAuthSmartID.Client do
  @moduledoc """
  Client of the Smart-ID RP API v3 (device-link authentication sessions).

  Two calls:

    * `start_anonymous_device_link_auth/2` creates an anonymous authentication
      session (`POST /authentication/device-link/anonymous`);
    * `get_session_status/3` long-polls it (`GET /session/{id}`).

  Both talk to the host of `config.environment` over a pinned TLS connection
  (see `PhoenixKitAuthSmartID.Client.Pinning`); a connection that fails the pin
  never carries a request.

  Failures are atoms and never carry a response body, so nothing SK sent can end
  up in a log or an error page:

    * `:bad_request`, `:unauthorized`, `:forbidden`, `:not_found`,
      `:client_too_old` (HTTP 480), `:maintenance` (HTTP 580) - the documented
      RFC 9457 error statuses of the RP API;
    * `:transport` - no connection, TLS failure (including a pin mismatch), a
      timeout;
    * `:server_error` - any other 5xx status;
    * `:unexpected_response` - any other status, or a 200 whose body is not the
      expected JSON object;
    * `:invalid_params`, `:invalid_config`, `:pins_unavailable` - nothing was
      sent: the arguments or the configuration are unusable, or the bundled pins
      could not be loaded.

  The client does not retry. Unknown fields in a response are ignored.
  """

  alias PhoenixKitAuthSmartID.Client.Config
  alias PhoenixKitAuthSmartID.Client.Session
  alias PhoenixKitAuthSmartID.Client.SessionStatus
  alias PhoenixKitAuthSmartID.Client.Transport
  alias PhoenixKitAuthSmartID.Overrides

  @base_urls %{
    demo: "https://sid.demo.sk.ee/smart-id-rp/v3",
    prod: "https://rp-api.smart-id.com/v3"
  }

  @hash_algorithms ["SHA-256", "SHA-384", "SHA-512"]
  @display_text_max 60
  @rp_challenge_bytes 64
  @create_receive_timeout 15_000
  # Slack on top of the long-poll timeout, so the HTTP receive timeout always
  # exceeds `timeoutMs` and a quiet long poll is not mistaken for a dead socket.
  @poll_margin 10_000
  # The bound on a WHOLE call (Finch's `request_timeout`) lies this far above the
  # socket receive timeout: a server that keeps the socket alive with a trickle
  # of bytes never trips the receive timeout, and would hold the caller for good.
  @request_margin 10_000
  @min_timeout_ms 1_000
  @max_timeout_ms 120_000

  @doc "The host of the API of `environment`, which the server certificate must name."
  @spec host(:demo | :prod) :: String.t()
  def host(environment),
    do: @base_urls |> Map.fetch!(environment) |> URI.parse() |> Map.fetch!(:host)

  @type error ::
          :bad_request
          | :unauthorized
          | :forbidden
          | :not_found
          | :client_too_old
          | :maintenance
          | :transport
          | :server_error
          | :unexpected_response
          | :invalid_params
          | :invalid_config
          | :pins_unavailable

  @doc """
  Starts an anonymous device-link authentication session. Without
  `:initial_callback_url` the session serves the QR flow only; with it, ONE
  session serves the QR and the Web2App link (SK's rule: never two sessions for
  one sign-in).

  `params`:

    * `:display_text` (required) - text of the `displayTextAndPIN` interaction,
      1 to 60 characters (counted in UTF-16 units, so an emoji counts as two)
    * `:hash_algorithm` - `"SHA-256"`, `"SHA-384"` or `"SHA-512"` (default)
    * `:initial_callback_url` - the `initialCallbackUrl` of the Web2App flow:
      `https`, no `|` and no fragment, at most 1800 characters (SK's pattern)

  A fresh 64-byte `rpChallenge` is generated for every call. The returned
  `PhoenixKitAuthSmartID.Client.Session` carries the exact `rpChallenge` and
  `interactions` strings that were sent, for storage and later verification.
  """
  @spec start_anonymous_device_link_auth(Config.t(), map() | keyword()) ::
          {:ok, Session.t()} | {:error, error()}
  def start_anonymous_device_link_auth(%Config{} = config, params) do
    with {:ok, params} <- normalize_params(params),
         {:ok, base_url} <- Transport.base_url(config, @base_urls),
         {:ok, transport_opts} <- Transport.transport_opts(config) do
      rp_challenge = Base.encode64(:crypto.strong_rand_bytes(@rp_challenge_bytes))
      interactions = interactions(params.display_text)

      body =
        %{
          "relyingPartyUUID" => config.relying_party_uuid,
          "relyingPartyName" => config.relying_party_name,
          "certificateLevel" => "QUALIFIED",
          "signatureProtocol" => "ACSP_V2",
          "signatureProtocolParameters" => %{
            "rpChallenge" => rp_challenge,
            "signatureAlgorithm" => "rsassa-pss",
            "signatureAlgorithmParameters" => %{"hashAlgorithm" => params.hash_algorithm}
          },
          "interactions" => interactions
        }
        |> put_callback(params.initial_callback_url)

      request = [
        method: :post,
        url: base_url <> "/authentication/device-link/anonymous",
        json: body,
        timeouts: timeouts(:create, nil)
      ]

      with {:ok, json} <- Transport.perform(request, transport_opts),
           {:ok, session} <- session(json) do
        {:ok,
         %Session{
           session_id: session.id,
           session_token: session.token,
           session_secret: session.secret,
           device_link_base: session.device_link_base,
           rp_challenge: rp_challenge,
           interactions: interactions,
           rp_name: config.relying_party_name,
           hash_algorithm: params.hash_algorithm,
           initial_callback_url: params.initial_callback_url,
           created_at_ms: System.monotonic_time(:millisecond),
           created_at: DateTime.utc_now()
         }}
      end
    end
  end

  @doc """
  Long-polls a session. `timeout_ms` (1000 to 120000) is the `timeoutMs` the
  server waits for the state to change; the HTTP receive timeout is larger.
  """
  @spec get_session_status(Config.t(), String.t(), pos_integer()) ::
          {:ok, SessionStatus.t()} | {:error, error()}
  def get_session_status(%Config{} = config, session_id, timeout_ms) do
    with :ok <- check_session_id(session_id),
         :ok <- check_timeout(timeout_ms),
         {:ok, base_url} <- Transport.base_url(config, @base_urls),
         {:ok, transport_opts} <- Transport.transport_opts(config),
         {:ok, json} <-
           Transport.perform(
             [
               method: :get,
               url: base_url <> "/session/" <> session_id,
               params: [timeoutMs: timeout_ms],
               timeouts: timeouts(:poll, timeout_ms)
             ],
             transport_opts
           ) do
      status(json)
    end
  end

  @doc false
  # The socket receive timeout and the bound on the whole call, in ms, of a
  # `:create` call or of a `:poll` that asks SK to wait `timeout_ms`. Both exceed
  # the long-poll window; the second exceeds the first.
  @spec timeouts(:create | :poll, pos_integer() | nil) :: %{
          receive: pos_integer(),
          request: pos_integer()
        }
  def timeouts(kind, timeout_ms) do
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

  @doc false
  @spec max_body_bytes() :: pos_integer()
  def max_body_bytes, do: Transport.max_body_bytes()

  defp normalize_params(params) when is_list(params) do
    if Keyword.keyword?(params), do: normalize_params(Map.new(params)), else: invalid()
  end

  defp normalize_params(%{display_text: text} = params) when is_binary(text) do
    hash = Map.get(params, :hash_algorithm, "SHA-512")
    callback = Map.get(params, :initial_callback_url)

    if hash in @hash_algorithms and String.valid?(text) and
         display_text_length(text) in 1..@display_text_max and callback_url?(callback) do
      {:ok, %{display_text: text, hash_algorithm: hash, initial_callback_url: callback}}
    else
      invalid()
    end
  end

  defp normalize_params(_params), do: invalid()

  # The limit is counted in UTF-16 code units, the strictest of the plausible
  # readings of "characters": a grapheme or a code point can be several units, so
  # a text that passes here cannot be too long for SK under any of them.
  defp display_text_length(text),
    do: div(byte_size(:unicode.characters_to_binary(text, :utf8, {:utf16, :big})), 2)

  defp invalid, do: {:error, :invalid_params}

  # SK's pattern for `initialCallbackUrl`: https, nothing after it that is `|` or
  # `#`, and at most 1800 characters. No callback at all is a QR-only session.
  defp callback_url?(nil), do: true

  defp callback_url?(url) when is_binary(url),
    do: byte_size(url) <= 1800 and Regex.match?(~r/\Ahttps:\/\/[^|#\s]+\z/, url)

  defp callback_url?(_url), do: false

  defp put_callback(body, nil), do: body
  defp put_callback(body, url), do: Map.put(body, "initialCallbackUrl", url)

  defp check_session_id(id) when is_binary(id) do
    if Regex.match?(~r/\A[A-Za-z0-9_-]{1,100}\z/, id), do: :ok, else: invalid()
  end

  defp check_session_id(_id), do: invalid()

  defp check_timeout(ms) when is_integer(ms) and ms in @min_timeout_ms..@max_timeout_ms, do: :ok
  defp check_timeout(_ms), do: invalid()

  # The interactions are built once and the very same string is sent and
  # returned: the signature covers its hash.
  defp interactions(display_text) do
    ~s([{"type":"displayTextAndPIN","displayText60":#{JSON.encode!(display_text)}}])
    |> Base.encode64()
  end

  defp session(%{
         "sessionID" => id,
         "sessionToken" => token,
         "sessionSecret" => secret,
         "deviceLinkBase" => device_link_base
       })
       when is_binary(id) and is_binary(token) and is_binary(secret) and
              is_binary(device_link_base) do
    if plain_https_url?(device_link_base),
      do: {:ok, %{id: id, token: token, secret: secret, device_link_base: device_link_base}},
      else: {:error, :unexpected_response}
  end

  defp session(_json), do: {:error, :unexpected_response}

  # The base is put in front of the query of a device link that a page renders as
  # a clickable link: an https URL with a host and nothing after the path, and no
  # character that could leave an attribute or the bar-separated authCode payload.
  defp plain_https_url?(base) do
    printable? =
      String.match?(base, ~r/\A[\x21-\x7e]+\z/) and
        not String.contains?(base, ["|", "\"", "<", ">", "\\", "'", "`"])

    printable? and
      match?(
        %URI{scheme: "https", host: host, userinfo: nil, query: nil, fragment: nil}
        when is_binary(host) and host != "",
        URI.parse(base)
      )
  end

  defp status(%{"state" => state} = json) when is_binary(state) do
    case json do
      %{"result" => %{"endResult" => end_result}} when is_binary(end_result) ->
        {:ok, %SessionStatus{state: state, end_result: end_result, response: json}}

      _ ->
        {:ok, %SessionStatus{state: state, end_result: nil, response: json}}
    end
  end

  defp status(_json), do: {:error, :unexpected_response}
end
