defmodule PhoenixKitAuthSmartID.Client.Pinning do
  @moduledoc """
  TLS certificate pinning for the SK RP API connection.

  SK requires an RP to accept the HTTPS endpoint only if its certificate is one
  of the published ones. A connection is accepted when ALL of these hold:

    * the certificate chain is valid and ends in a trusted root (the operating
      system store unless the `:cacerts` option says otherwise);
    * the certificate matches the host name that was connected to;
    * the peer (leaf) certificate is byte for byte one of the pinned
      certificates.

  The pin is checked inside the TLS handshake (`verify_fun`), so an endpoint
  with another certificate is refused BEFORE any HTTP request is written.

  The pins are the bundled certificates of the environment
  (`PhoenixKitAuthSmartID.Trust.tls_pins/1`) plus the extra ones a caller supplies
  (those of the site's configuration, `PhoenixKitAuthSmartID.ExtraPins`).
  Nothing a caller passes can replace `verify`, `verify_fun`, the host name
  check or the TLS versions.

  The verify function takes the original DER of the certificate, so it needs an
  OTP whose `:ssl` supports a `verify_fun` of arity 4. The module requires OTP 28,
  the release it is tested on, and refuses to compile on an older one.
  """

  alias PhoenixKitAuthSmartID.Trust

  require Logger

  @versions [:"tlsv1.3", :"tlsv1.2"]

  @doc """
  The DER encodings of every certificate the connection may present: the bundled
  pins of `env` plus `extra_pins` (PEM strings or DER binaries).

  The bundled certificates are fingerprint-checked on every load; when that
  fails the result is `{:error, :pins_unavailable}`. `:priv_dir` points the
  lookup at another `priv` directory (see `PhoenixKitAuthSmartID.Trust.tls_pins/2`).
  """
  @spec pins(Trust.environment(), [binary()], keyword()) ::
          {:ok, [binary()]} | {:error, atom()}
  def pins(env, extra_pins, opts \\ [])

  def pins(env, extra_pins, opts) when is_list(extra_pins) do
    with {:ok, bundled} <- bundled(env, opts),
         {:ok, extra} <- decode(extra_pins) do
      {:ok, Enum.uniq(bundled ++ extra)}
    end
  end

  def pins(_env, _extra_pins, _opts), do: {:error, :invalid_config}

  @doc """
  The `:ssl` options of a pinned connection, for `connect_options:
  [transport_opts: ...]` of Req (Mint) or for `:ssl.connect/3`.

  `cacerts` are the DER certificates trusted to issue the server certificate;
  when `nil` the option is left out and Mint fills in the system store.
  """
  @spec transport_opts([binary()], [binary()] | nil) :: keyword()
  def transport_opts([_ | _] = pins, cacerts \\ nil) do
    base = [
      verify: :verify_peer,
      verify_fun: {&__MODULE__.verify_pin/4, pins},
      depth: 4,
      versions: @versions,
      # A resumed TLS 1.2 session carries no Certificate message, so the pin
      # would never be checked, and the client session cache is keyed by host
      # and port only: a session made by any earlier connection to the same
      # endpoint (one that did not pin) could be resumed.
      reuse_sessions: false
    ]

    case cacerts do
      nil -> base
      list when is_list(list) -> Keyword.put(base, :cacerts, list)
    end
  end

  @doc false
  # The :ssl verify_fun. Path validation errors and the host name check come in
  # as {:bad_cert, _} and always fail; only the peer certificate decides on the
  # pin, and only after the chain and the host name were accepted.
  def verify_pin(_cert, _der, {:bad_cert, _} = reason, _pins), do: {:fail, reason}
  def verify_pin(_cert, _der, {:extension, _}, pins), do: {:unknown, pins}
  def verify_pin(_cert, _der, :valid, pins), do: {:valid, pins}

  def verify_pin(_cert, der, :valid_peer, pins) do
    if der in pins do
      {:valid, pins}
    else
      Logger.error(
        "PhoenixKitAuthSmartID: TLS pin mismatch: the RP API endpoint presented a certificate " <>
          "that is not pinned (sha256 #{fingerprint(der)})"
      )

      {:fail, :pin_mismatch}
    end
  end

  @doc "Lowercase hex SHA-256 of a DER certificate."
  @spec fingerprint(binary()) :: String.t()
  def fingerprint(der), do: :sha256 |> :crypto.hash(der) |> Base.encode16(case: :lower)

  defp bundled(env, opts) do
    case Trust.tls_pins(env, opts) do
      {:ok, [_ | _]} = ok -> ok
      {:ok, []} -> {:error, :invalid_config}
      {:error, :unknown_environment} -> {:error, :invalid_config}
      {:error, _} -> {:error, :pins_unavailable}
    end
  end

  @doc "The DER encodings of `entries`, each a PEM text (one or more certificates) or a DER binary."
  @spec decode([binary()]) :: {:ok, [binary()]} | {:error, :invalid_config}
  def decode(entries) when is_list(entries) do
    entries
    |> Enum.reduce_while({:ok, []}, fn entry, {:ok, acc} ->
      case decode_entry(entry) do
        {:ok, ders} -> {:cont, {:ok, acc ++ ders}}
        :error -> {:halt, {:error, :invalid_config}}
      end
    end)
  end

  defp decode_entry(entry) when is_binary(entry) do
    ders = if String.contains?(entry, "-----BEGIN"), do: pem_certificates(entry), else: [entry]

    if ders != [] and Enum.all?(ders, &certificate?/1), do: {:ok, ders}, else: :error
  end

  defp decode_entry(_entry), do: :error

  defp pem_certificates(pem),
    do: for({:Certificate, der, :not_encrypted} <- pem_decode(pem), do: der)

  defp pem_decode(pem) do
    :public_key.pem_decode(pem)
  rescue
    _ -> []
  end

  defp certificate?(der) do
    match?({:Certificate, _, _, _}, :public_key.pkix_decode_cert(der, :plain))
  rescue
    _ -> false
  end
end
