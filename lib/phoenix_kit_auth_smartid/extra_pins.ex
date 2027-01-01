defmodule PhoenixKitAuthSmartID.ExtraPins do
  @moduledoc """
  TLS pins the site adds in its own configuration, beside the bundled ones.

  The connection to SK is accepted only with a server certificate that is
  pinned. SK replaces those certificates from time to time and publishes the next
  one beforehand; normally a release of this module brings it. A site that cannot
  wait for the release names the new certificate itself:

      # config/runtime.exs
      config :phoenix_kit_auth_smartid,
        extra_tls_pins: [
          smart_id: [prod: [File.read!("/etc/my_app/rp-api.smart-id.com.pem")]],
          mobile_id: [prod: [File.read!("/etc/my_app/mid.sk.ee.pem")]]
        ]

  Each entry is a PEM text or a DER binary of a SERVER certificate of the host it
  is for. They are accepted in addition to the bundled ones, so the current and the
  next certificate work side by side. The chain, the host name and the dates of
  the certificate are still checked by TLS: an extra pin adds one certificate, it
  switches nothing off.

  This is configuration on purpose, and not a setting of the admin page: whoever
  can add a pin decides which server is SK.

  An entry that is not a certificate, or is a certificate of another host (a CA
  certificate, the other method's), makes the whole list unusable:
  `{:error, :invalid_extra_pins}`, and sign-in by that method is refused until
  it is corrected. The settings page and the production checklist say so. A
  mistake is found on the day it is made, not on the day SK changes the
  certificate.
  """

  alias PhoenixKitAuthSmartID.Client
  alias PhoenixKitAuthSmartID.Client.Pinning
  alias PhoenixKitAuthSmartID.Trust
  alias PhoenixKitAuthSmartID.Verifier.Certificate

  @doc "The extra pins (DER) of `method` in `environment`, from the site's configuration."
  @spec get(Trust.environment(), Trust.method()) ::
          {:ok, [binary()]} | {:error, :invalid_extra_pins}
  def get(environment, method) do
    with {:ok, entries} <- configured(environment, method),
         {:ok, ders} <- Pinning.decode(entries),
         true <- Enum.all?(ders, &for_host?(&1, host(environment, method))) do
      {:ok, ders}
    else
      _ -> {:error, :invalid_extra_pins}
    end
  end

  @doc """
  `PhoenixKitAuthSmartID.Trust.certificate_status/2` with the extra pins among the TLS
  pins, each named after its fingerprint (`config:1a2b3c...`). Takes the same options.
  """
  @spec certificate_status(Trust.environment(), keyword()) ::
          {:ok, Trust.certificate_status()} | {:error, term()}
  def certificate_status(environment, opts \\ []) do
    method = Keyword.get(opts, :method, :smart_id)

    with {:ok, status} <- Trust.certificate_status(environment, opts),
         {:ok, ders} <- get(environment, method) do
      extra = Enum.map(ders, &status/1)
      {:ok, %{status | tls_pins: Enum.uniq_by(status.tls_pins ++ extra, & &1.fingerprint)}}
    end
  end

  defp configured(environment, method) do
    with config when is_list(config) <-
           Application.get_env(:phoenix_kit_auth_smartid, :extra_tls_pins, []),
         true <- Keyword.keyword?(config),
         of_method when is_list(of_method) <- Keyword.get(config, method, []),
         true <- Keyword.keyword?(of_method),
         entries when is_list(entries) <- Keyword.get(of_method, environment, []) do
      {:ok, entries}
    else
      _ -> :error
    end
  end

  defp host(environment, :smart_id), do: Client.host(environment)
  defp host(environment, :mobile_id), do: Client.MobileId.host(environment)

  # A certificate for `*.example.org` covers one label, as it does for the connection
  # itself (Mint matches the name by the same rule).
  defp for_host?(der, host) do
    :public_key.pkix_verify_hostname(der, [dns_id: String.to_charlist(host)],
      match_fun: :public_key.pkix_verify_hostname_match_fun(:https)
    ) and dated?(der)
  rescue
    _ -> false
  end

  defp dated?(der), do: match?({:ok, _}, not_after(der))

  defp status(der) do
    {:ok, not_after} = not_after(der)
    fingerprint = Pinning.fingerprint(der)

    %{
      file: "config:" <> binary_part(fingerprint, 0, 12),
      fingerprint: fingerprint,
      not_after: not_after
    }
  end

  defp not_after(der) do
    with {:ok, cert} <- Certificate.decode(der),
         {:ok, {_not_before, not_after}} <- Certificate.validity(cert),
         do: {:ok, not_after}
  end
end
