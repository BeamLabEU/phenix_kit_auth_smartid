defmodule PhoenixKitAuthSmartID.Ocsp.Transport do
  @moduledoc false
  # The one HTTP call of the revocation check: POST the OCSP request, get the
  # response bytes. Built like `client/transport.ex` (a request
  # with no steps, straight into the Finch adapter: no redirects, no retries, no
  # body decoding, nothing a host's `Req.default_options/0` can change), with
  # bounded timeouts and a bounded body.
  #
  # SK's OCSP responders are plain HTTP (the Authority Information Access URL of
  # every certificate is `http://aia.sk.ee/...`), so nothing here can be pinned
  # or authenticated at the transport. What makes an answer trustworthy is its
  # signature, nonce and age, judged by `PhoenixKitAuthSmartID.Ocsp`; this module
  # only carries bytes, and what comes back is an atom or those bytes.

  alias PhoenixKitAuthSmartID.Overrides

  # A sign-in waits for this call, in a poller or in the Web2App callback, so it
  # is short. A healthy responder answers in well under a second.
  @connect_timeout 3_000
  @receive_timeout 4_000
  @request_timeout 6_000
  @pool_timeout 3_000
  # An answer is about 2 KB; nothing legitimate is near this.
  @max_body_bytes 32_768

  @spec fetch(String.t(), binary()) :: {:ok, binary()} | {:error, :ocsp_unreachable}
  def fetch(url, request_der) when is_binary(url) and is_binary(request_der) do
    req =
      Req.Request.new(
        method: :post,
        url: url,
        headers: [
          {"content-type", "application/ocsp-request"},
          {"accept", "application/ocsp-response"}
        ],
        body: request_der,
        adapter: Req.Finch,
        options: %{
          connect_options: [timeout: @connect_timeout],
          receive_timeout: @receive_timeout,
          request_timeout: @request_timeout,
          pool_timeout: Overrides.flow_option(:pool_timeout, @pool_timeout)
        }
      )

    # `Req.Request.new/1` takes no `:into`; the field is set on the struct
    case run(%{req | into: &collect_body/2}) do
      {_req, %Req.Response{status: 200, private: %{body_too_large: true}}} ->
        {:error, :ocsp_unreachable}

      {_req, %Req.Response{status: 200, body: body}} when is_binary(body) and body != "" ->
        {:ok, body}

      _ ->
        {:error, :ocsp_unreachable}
    end
  end

  defp collect_body({:data, data}, {req, resp}) do
    body = resp.body <> data

    if byte_size(body) > @max_body_bytes do
      {:halt, {req, Req.Response.put_private(resp, :body_too_large, true)}}
    else
      {:cont, {req, %{resp | body: body}}}
    end
  end

  defp run(req) do
    Req.Request.run_request(req)
  rescue
    _error -> :failed
  catch
    :exit, _reason -> :failed
  end
end
