defmodule PhoenixKitAuthSmartID.TlsStub do
  @moduledoc false
  # A local HTTPS server for tests: a throwaway root CA and a server certificate
  # for "localhost" generated per call, and a minimal HTTP/1.1 responder.
  #
  # Messages sent to the owner process:
  #   {:stub_request, request}          an HTTP request was read (a handler ran)
  #   {:stub_handshake_failed, reason}  a TLS handshake did not complete
  #
  # `request` is %{method:, target:, headers:, body:}; header names are
  # lowercased. Every response closes the connection, so each request is a new
  # TLS handshake with a new certificate check.

  @doc """
  Generates a root and a server certificate.

  Options: `:dns` (SAN of the server certificate, default `"localhost"`) and `:validity`
  (its first and last day, `{Date, Date}`, default around today).
  Returns `%{root: der, leaf: der, key: {:RSAPrivateKey, der}}`.
  """
  def pki(opts \\ []) do
    dns = String.to_charlist(Keyword.get(opts, :dns, "localhost"))
    san = {:Extension, {2, 5, 29, 17}, false, [dNSName: dns]}

    validity =
      case opts[:validity] do
        nil -> []
        {from, to} -> [validity: {Date.to_erl(from), Date.to_erl(to)}]
      end

    config =
      :public_key.pkix_test_data(%{
        root: [key: {:rsa, 2048, 65_537}],
        peer: [key: {:rsa, 2048, 65_537}, extensions: [san]] ++ validity
      })

    root = Enum.find(config[:cacerts], &self_signed?/1)

    %{root: root, leaf: config[:cert], key: config[:key]}
  end

  @doc """
  Starts the server on a free port of 127.0.0.1 and returns its base URL for
  `PhoenixKitAuthSmartID.Client.Config` (`https://localhost:PORT/prefix`).

  `handler` is `fn request -> {status, body} end`; a third element, a list of
  `{name, value}` header tuples, adds response headers. The listener and the
  acceptor die with the calling process. `opts[:versions]` limits the TLS
  versions the server offers (default TLS 1.3 and 1.2).
  """
  def start(pki, owner, handler, prefix \\ "/smart-id-rp/v3", opts \\ []) do
    {:ok, listen} =
      :ssl.listen(0,
        ip: {127, 0, 0, 1},
        active: false,
        mode: :binary,
        reuseaddr: true,
        versions: Keyword.get(opts, :versions, [:"tlsv1.3", :"tlsv1.2"]),
        certs_keys: [%{cert: pki.leaf, key: pki.key}]
      )

    {:ok, {_, port}} = :ssl.sockname(listen)
    acceptor = spawn_link(fn -> accept_loop(listen, owner, handler) end)
    :ok = :ssl.controlling_process(listen, acceptor)

    "https://localhost:#{port}" <> prefix
  end

  defp accept_loop(listen, owner, handler) do
    case :ssl.transport_accept(listen) do
      {:ok, transport} ->
        # the handshake is for the owner of the socket, so it waits until it is the owner
        pid = spawn(fn -> receive do: (:yours -> serve(transport, owner, handler)) end)
        _ = :ssl.controlling_process(transport, pid)
        send(pid, :yours)
        accept_loop(listen, owner, handler)

      {:error, _} ->
        :ok
    end
  end

  defp serve(transport, owner, handler) do
    case :ssl.handshake(transport, 5_000) do
      {:ok, socket} ->
        respond(socket, owner, handler)

      {:error, reason} ->
        send(owner, {:stub_handshake_failed, reason})
    end
  end

  defp respond(socket, owner, handler) do
    case read_request(socket, "") do
      {:ok, request} ->
        send(owner, {:stub_request, request})
        {status, body, extra} = normalize(handler.(request))

        extra = Enum.map_join(extra, fn {name, value} -> "#{name}: #{value}\r\n" end)
        {data, pause_ms} = split_body(body)

        head =
          "HTTP/1.1 #{status} X\r\ncontent-type: application/json\r\n" <>
            extra <>
            "content-length: #{byte_size(data)}\r\nconnection: close\r\n\r\n"

        send_body(socket, head, data, pause_ms)
        :ssl.close(socket)

      :error ->
        :ssl.close(socket)
    end
  end

  # A body given as `{:trickle, data, pause_ms}` is sent one byte at a time with
  # a pause in between: the socket never goes quiet for long, so only a bound
  # on the WHOLE response can end the call.
  defp split_body({:trickle, data, pause_ms}), do: {data, pause_ms}
  defp split_body(data), do: {data, nil}

  defp send_body(socket, head, data, nil), do: :ssl.send(socket, head <> data)

  defp send_body(socket, head, data, pause_ms) do
    :ssl.send(socket, head)

    data
    |> :binary.bin_to_list()
    |> Enum.reduce_while(:ok, fn byte, :ok ->
      Process.sleep(pause_ms)

      case :ssl.send(socket, <<byte>>) do
        :ok -> {:cont, :ok}
        {:error, _} -> {:halt, :closed}
      end
    end)
  end

  defp normalize({status, body}), do: {status, body, []}
  defp normalize({status, body, headers}), do: {status, body, headers}

  defp read_request(socket, buffer) do
    case String.split(buffer, "\r\n\r\n", parts: 2) do
      [head, rest] ->
        with_body(socket, head, rest)

      [_] ->
        case :ssl.recv(socket, 0, 5_000) do
          {:ok, data} -> read_request(socket, buffer <> data)
          {:error, _} -> :error
        end
    end
  end

  defp with_body(socket, head, rest) do
    [request_line | header_lines] = String.split(head, "\r\n")
    [method, target | _] = String.split(request_line, " ")

    headers =
      Map.new(header_lines, fn line ->
        [name, value] = String.split(line, ":", parts: 2)
        {String.downcase(name), String.trim(value)}
      end)

    length = headers |> Map.get("content-length", "0") |> String.to_integer()

    case read_body(socket, rest, length) do
      {:ok, body} -> {:ok, %{method: method, target: target, headers: headers, body: body}}
      :error -> :error
    end
  end

  defp read_body(_socket, rest, length) when byte_size(rest) >= length,
    do: {:ok, binary_part(rest, 0, length)}

  defp read_body(socket, rest, length) do
    case :ssl.recv(socket, 0, 5_000) do
      {:ok, data} -> read_body(socket, rest <> data, length)
      {:error, _} -> :error
    end
  end

  defp self_signed?(der) do
    tbs = der |> then(&:public_key.pkix_decode_cert(&1, :otp)) |> elem(1)
    elem(tbs, 4) == elem(tbs, 6)
  end
end
