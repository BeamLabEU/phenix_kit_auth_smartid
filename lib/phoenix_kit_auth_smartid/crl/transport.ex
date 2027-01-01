defmodule PhoenixKitAuthSmartID.Crl.Transport do
  @moduledoc false
  # The one HTTP call of the issuing-CA revocation check: GET the root's CRL.
  # Built like `ocsp/transport.ex` (a request with no steps,
  # straight into the Finch adapter: no redirects, no retries, no body decoding,
  # nothing a host's `Req.default_options/0` can change), with bounded timeouts
  # and a bounded body. SK's CRL addresses are plain HTTP, so nothing here can be
  # pinned: what makes a list trustworthy is its signature by the bundled root,
  # judged by `PhoenixKitAuthSmartID.Crl`. This module only carries bytes.

  alias PhoenixKitAuthSmartID.Overrides

  @connect_timeout 3_000
  @receive_timeout 4_000
  @request_timeout 6_000
  @pool_timeout 3_000
  # The lists of the roots are under 2 KB (they list issuing CAs, not people);
  # nothing legitimate is near this.
  @max_body_bytes 262_144

  @spec fetch(String.t()) :: {:ok, binary()} | {:error, :crl_unreachable}
  def fetch(url) when is_binary(url) do
    req =
      Req.Request.new(
        method: :get,
        url: url,
        headers: [{"accept", "application/pkix-crl"}],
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
        {:error, :crl_unreachable}

      {_req, %Req.Response{status: 200, body: body}} when is_binary(body) and body != "" ->
        {:ok, body}

      _ ->
        {:error, :crl_unreachable}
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
