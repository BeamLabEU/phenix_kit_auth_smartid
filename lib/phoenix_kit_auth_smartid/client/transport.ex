defmodule PhoenixKitAuthSmartID.Client.Transport do
  @moduledoc false
  # The one HTTP path of every SK client (Smart-ID RP API, Mobile-ID REST API):
  # a pinned TLS connection, bounded timeouts, a bounded body, and answers that
  # are an `{:ok, json_object}` or an atom (never a response body).

  alias PhoenixKitAuthSmartID.Client.Config
  alias PhoenixKitAuthSmartID.Client.Pinning
  alias PhoenixKitAuthSmartID.Overrides

  @connect_timeout 10_000
  # How long a call waits for a connection of Finch's pool (its default, said out loud).
  @pool_timeout 5_000
  # Nothing SK answers is anywhere near this: a session is a few hundred bytes
  # and a completed status (certificate and signature) a few kilobytes.
  @max_body_bytes 65_536

  @spec max_body_bytes() :: pos_integer()
  def max_body_bytes, do: @max_body_bytes

  # `:base_url` and `:cacerts` of the config are test seams; outside a build that
  # allows them the endpoint is always the environment's own host (`base_urls`),
  # authenticated by the operating system store AND the pin.
  @spec base_url(Config.t(), %{atom() => String.t()}) :: {:ok, String.t()} | {:error, atom()}
  def base_url(%Config{} = config, base_urls) do
    with :ok <- check_overrides(config), do: endpoint(config, base_urls)
  end

  defp check_overrides(%Config{base_url: nil, cacerts: nil}), do: :ok

  defp check_overrides(%Config{}),
    do: if(Overrides.allowed?(), do: :ok, else: {:error, :invalid_config})

  defp endpoint(%Config{base_url: nil, environment: env}, base_urls) do
    case base_urls do
      %{^env => url} -> {:ok, url}
      _ -> {:error, :invalid_config}
    end
  end

  defp endpoint(%Config{base_url: url, environment: env}, _base_urls)
       when is_binary(url) and env in [:demo, :prod] do
    case URI.parse(url) do
      %URI{scheme: "https", host: host, query: nil, fragment: nil} when is_binary(host) ->
        {:ok, String.trim_trailing(url, "/")}

      _ ->
        {:error, :invalid_config}
    end
  end

  defp endpoint(_config, _base_urls), do: {:error, :invalid_config}

  @doc false
  # `method` selects the bundled pins (`PhoenixKitAuthSmartID.Trust`).
  @spec transport_opts(Config.t(), :smart_id | :mobile_id) :: {:ok, keyword()} | {:error, atom()}
  def transport_opts(
        %Config{environment: env, extra_pins: extra, cacerts: cacerts},
        method \\ :smart_id
      ) do
    with {:ok, pins} <- Pinning.pins(env, extra, method: method),
         true <- is_nil(cacerts) or is_list(cacerts) do
      {:ok, Pinning.transport_opts(pins, cacerts)}
    else
      false -> {:error, :invalid_config}
      {:error, _} = error -> error
    end
  end

  # The request is built with `Req.Request.new/1` and run with no request or
  # response steps, straight into the Finch adapter. `Req.new/1` is avoided on
  # purpose: it merges the VM-global `Req.default_options/0` into every request,
  # and a host default (a test `:plug`, another `:adapter`, `follow_redirects`,
  # `:auth`, a `:cache`) could send the call around the pinned connection or
  # make it leave the pinned host. With no steps there are no redirects, no
  # retries, no body decoding, no caching and no error raising to switch off:
  # the only options the adapter sees are the two set here.
  @spec perform(keyword(), keyword()) :: {:ok, map()} | {:error, atom()}
  def perform(request, transport_opts) do
    {body, headers} =
      case Keyword.fetch(request, :json) do
        {:ok, json} ->
          {JSON.encode!(json),
           [{"accept", "application/json"}, {"content-type", "application/json"}]}

        :error ->
          {nil, [{"accept", "application/json"}]}
      end

    timeouts = Keyword.fetch!(request, :timeouts)

    url =
      case Keyword.get(request, :params, []) do
        [] -> Keyword.fetch!(request, :url)
        params -> Keyword.fetch!(request, :url) <> "?" <> URI.encode_query(params)
      end

    req =
      Req.Request.new(
        method: Keyword.fetch!(request, :method),
        url: url,
        headers: headers,
        body: body,
        adapter: Req.Finch,
        options: %{
          connect_options: [timeout: @connect_timeout, transport_opts: transport_opts],
          receive_timeout: timeouts.receive,
          request_timeout: timeouts.request,
          pool_timeout: Overrides.flow_option(:pool_timeout, @pool_timeout)
        }
      )

    # `Req.Request.new/1` takes no `:into`; the field is set on the struct
    run(%{req | into: &collect_body/2})
  end

  # Finch does not return a failure to check a connection out of its pool in
  # time: it raises (or exits). That is a failed call like any other, and the
  # caller, a click handler or a poll task, must see an atom.
  defp run(req) do
    case run_request(req) do
      {_req, %Req.Response{status: 200, private: %{body_too_large: true}}} ->
        {:error, :unexpected_response}

      {_req, %Req.Response{status: 200, body: body}} ->
        decode(body)

      {_req, %Req.Response{status: status}} ->
        {:error, error_for_status(status)}

      _failed ->
        {:error, :transport}
    end
  end

  # The body is gathered here, not by Req, so that it can be cut off: past the
  # bound the transfer is abandoned and the answer is `:unexpected_response`.
  defp collect_body({:data, data}, {req, resp}) do
    body = resp.body <> data

    if byte_size(body) > @max_body_bytes do
      {:halt, {req, Req.Response.put_private(resp, :body_too_large, true)}}
    else
      {:cont, {req, %{resp | body: body}}}
    end
  end

  defp run_request(req) do
    Req.Request.run_request(req)
  rescue
    _error -> :failed
  catch
    :exit, _reason -> :failed
  end

  defp decode(body) when is_binary(body) do
    case JSON.decode(body) do
      {:ok, %{} = json} -> {:ok, json}
      _ -> {:error, :unexpected_response}
    end
  end

  defp decode(_body), do: {:error, :unexpected_response}

  defp error_for_status(400), do: :bad_request
  defp error_for_status(401), do: :unauthorized
  defp error_for_status(403), do: :forbidden
  defp error_for_status(404), do: :not_found
  defp error_for_status(480), do: :client_too_old
  defp error_for_status(580), do: :maintenance
  defp error_for_status(status) when status in 500..599, do: :server_error
  defp error_for_status(_status), do: :unexpected_response
end
