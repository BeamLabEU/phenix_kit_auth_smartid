defmodule PhoenixKitAuthSmartID.OcspTransportTest do
  # The one HTTP call of the revocation check, against a throwaway HTTP server on
  # the loopback address: what it sends, what it refuses, and that it cannot wait
  # for ever.
  use ExUnit.Case, async: true

  alias PhoenixKitAuthSmartID.Ocsp.Transport

  # An HTTP server for ONE request: tells the test what it received and sends
  # what `reply` gives (`:hang` reads the request and never answers).
  defp serve(reply) do
    parent = self()

    {:ok, listen} =
      :gen_tcp.listen(0, [:binary, active: false, reuseaddr: true, ip: {127, 0, 0, 1}])

    {:ok, port} = :inet.port(listen)

    pid =
      spawn_link(fn ->
        {:ok, socket} = :gen_tcp.accept(listen, 10_000)
        received = read_request(socket, <<>>)
        send(parent, {:received, received})

        case reply do
          :hang -> Process.sleep(15_000)
          iodata -> :gen_tcp.send(socket, iodata)
        end

        :gen_tcp.close(socket)
      end)

    on_exit(fn -> :gen_tcp.close(listen) end)
    {"http://127.0.0.1:#{port}/ocsp", pid}
  end

  defp read_request(socket, acc) do
    case :gen_tcp.recv(socket, 0, 5_000) do
      {:ok, data} ->
        acc = acc <> data

        with [head, body] <- String.split(acc, "\r\n\r\n", parts: 2),
             [_, length] <- Regex.run(~r/content-length: (\d+)/i, head),
             true <- byte_size(body) >= String.to_integer(length) do
          acc
        else
          _ -> read_request(socket, acc)
        end

      {:error, _} ->
        acc
    end
  end

  defp http(status, body, headers \\ []) do
    ["HTTP/1.1 #{status}\r\n", "content-length: #{byte_size(body)}\r\n", "connection: close\r\n"] ++
      Enum.map(headers, fn {k, v} -> "#{k}: #{v}\r\n" end) ++ ["\r\n", body]
  end

  test "posts the request bytes as an OCSP request and returns the response bytes" do
    {url, _} =
      serve(http("200 OK", <<1, 2, 3, 255>>, [{"content-type", "application/ocsp-response"}]))

    assert {:ok, <<1, 2, 3, 255>>} = Transport.fetch(url, <<48, 3, 2, 1, 0>>)
    assert_received {:received, received}
    assert received =~ "POST /ocsp HTTP/1.1"
    assert received =~ ~r/content-type: application\/ocsp-request/i
    assert String.ends_with?(received, <<48, 3, 2, 1, 0>>)
  end

  test "an answer larger than the bound is unreachable, not read to the end" do
    {url, _} = serve(http("200 OK", :binary.copy("x", 40_000)))
    assert {:error, :ocsp_unreachable} = Transport.fetch(url, "request")
  end

  test "an empty answer and an error status are unreachable" do
    for reply <- [
          http("200 OK", ""),
          http("404 Not Found", "nope"),
          http("500 Internal Server Error", "nope")
        ] do
      {url, _} = serve(reply)
      assert {:error, :ocsp_unreachable} = Transport.fetch(url, "request")
    end
  end

  test "a redirect is unreachable and is not followed" do
    parent = self()
    {:ok, target} = :gen_tcp.listen(0, [:binary, active: false, ip: {127, 0, 0, 1}])
    {:ok, target_port} = :inet.port(target)

    spawn_link(fn ->
      with {:ok, socket} <- :gen_tcp.accept(target, 3_000) do
        send(parent, :redirect_followed)
        :gen_tcp.close(socket)
      end
    end)

    {url, _} =
      serve(http("302 Found", "", [{"location", "http://127.0.0.1:#{target_port}/other"}]))

    assert {:error, :ocsp_unreachable} = Transport.fetch(url, "request")
    refute_receive :redirect_followed, 500
    :gen_tcp.close(target)
  end

  test "a refused connection is unreachable" do
    {:ok, listen} = :gen_tcp.listen(0, [:binary, ip: {127, 0, 0, 1}])
    {:ok, port} = :inet.port(listen)
    :gen_tcp.close(listen)

    assert {:error, :ocsp_unreachable} =
             Transport.fetch("http://127.0.0.1:#{port}/ocsp", "request")
  end

  test "a responder that never answers is given up on, within the bound" do
    {url, _} = serve(:hang)
    started = System.monotonic_time(:millisecond)

    assert {:error, :ocsp_unreachable} = Transport.fetch(url, "request")
    assert System.monotonic_time(:millisecond) - started < 8_000
  end
end
