defmodule PhoenixKitAuthSmartID.Crl do
  @moduledoc """
  Whether an ISSUING CA has been revoked, by the Certificate Revocation List of
  its root.

  ## Why

  SK's response verification says "Intermediate CA certificates can be revoked
  and must be checked". The status of the end-entity certificate comes from SK's
  OCSP responder (`PhoenixKitAuthSmartID.Revocation`); the responder for the
  issuing CAs (`ocsp.sk.ee`) needs a contract and a registered IP address, but
  every issuing CA names a free root CRL in its own `CRL Distribution Points`
  (`http://c.sk.ee/SK_ROOT_G1E.crl`, `.../SK_ROOT_G1R.crl`,
  `http://www.sk.ee/repository/crls/eeccrca.crl`, and the TEST ones for the
  demo). The CRLs are a few hundred bytes and are valid for a year.

  ## What is checked

  `check_issuer/3` takes the issuing CA and the bundled trust anchors. The root
  that issued the CA is found among the anchors (the anchors are the
  fingerprint-checked bundled files, or a test's own), and the CRL must:

    * be a DER `CertificateList` that is issued by that root (name) and signed by
      its key (`:public_key.pkix_crl_verify/2`);
    * carry a `nextUpdate`, and `now` must lie between `thisUpdate` (a small
      clock skew allowed) and `nextUpdate`: a stale CRL is refused, not used;
    * have no critical extension this module does not read: an issuing
      distribution point that says `onlyContainsUserCerts`, `indirectCRL`,
      `onlySomeReasons` or attribute certificates, and a delta CRL indicator,
      are `:crl_unsupported`;
    * not list the serial number of the issuing CA (`:crl_revoked`).

  ## Where the CRL comes from

  The address is taken from the issuing CA's own extension and is still
  restricted: `http`/`https`, each on its default port, no credentials, and only
  `c.sk.ee` or `www.sk.ee`. Redirects are not followed and the body is bounded.

  A CRL is not fetched for every sign-in. A verified CRL is kept in the node's memory
  (`:persistent_term`) and used until it is 24 hours old; then the next sign-in
  fetches it again (one small request). When the fetch fails, the copy that is held is
  used for as long as its `nextUpdate` has not passed, and the next attempt is not
  made for ten minutes. With no usable copy an unreachable server is
  `:crl_unreachable`, which production refuses. Each node holds its own copy and
  fetches it on its own.

  ## Errors

  `:crl_no_distribution_point`, `:crl_no_anchor`, `:crl_unreachable`,
  `:crl_malformed`, `:crl_bad_signature`, `:crl_not_yet_valid`, `:crl_stale`,
  `:crl_unsupported` and `:crl_revoked`; atoms only, nothing of a CRL is logged. A list
  made before the one that is held (`:crl_older`) is a line in the log, and the held one
  is used while it is valid.
  """

  require Logger

  alias PhoenixKitAuthSmartID.Crl.Transport
  alias PhoenixKitAuthSmartID.Ocsp
  alias PhoenixKitAuthSmartID.Overrides
  alias PhoenixKitAuthSmartID.Verifier.Certificate

  @type environment :: :demo | :prod

  @id_ce_crl_distribution_points {2, 5, 29, 31}
  @id_ce_issuing_distribution_point {2, 5, 29, 28}

  @hosts ["c.sk.ee", "www.sk.ee"]
  # A scheme only with its own default port.
  @schemes_and_ports [{"http", 80}, {"https", 443}]

  @refresh_seconds 86_400
  @retry_seconds 600
  @no_list_retry_seconds 60
  @skew_seconds 300

  @doc """
  `:ok` when the issuing CA `issuer_der` is not revoked, judged by the CRL its
  extension names. `anchors` are the DER certificates of the roots that may have
  issued it. Options: `:environment` (`:demo` or `:prod`) and `:now` (a
  `DateTime`) are required; `:fetch` is a `(url -> {:ok, binary} | {:error,
  atom})` standing in for the HTTP call, a test seam honoured only in a build
  compiled with `allow_test_overrides: true` (elsewhere `{:error,
  :bad_revocation}`); `:cache` names the memory the verified CRLs are kept in
  (default `:default`; a test uses its own, to be sure of a fresh fetch).
  """
  @spec check_issuer(binary(), [binary()], keyword()) :: :ok | {:error, atom()}
  def check_issuer(issuer_der, anchors, opts) when is_binary(issuer_der) and is_list(anchors) do
    environment = Keyword.fetch!(opts, :environment)
    now = Keyword.fetch!(opts, :now)

    urls = urls(environment, issuer_der)

    with {:ok, fetch} <- fetcher(opts),
         {:ok, serial} <- serial(issuer_der),
         {:ok, anchor} <- anchor_of(issuer_der, anchors),
         :ok <- if(urls == [], do: {:error, :crl_no_distribution_point}, else: :ok),
         {:ok, revoked} <-
           first_crl(urls, issuer_der, anchor, fetch, now, Keyword.get(opts, :cache, :default)) do
      if MapSet.member?(revoked, serial), do: {:error, :crl_revoked}, else: :ok
    end
  end

  def check_issuer(_issuer_der, _anchors, _opts), do: {:error, :bad_revocation}

  defp serial(issuer_der) do
    case Ocsp.serial(issuer_der) do
      {:ok, _} = ok -> ok
      _ -> {:error, :crl_malformed}
    end
  end

  # ── where ────────────────────────────────────────────────────────────────

  @doc """
  The CRL addresses of the certificate (its `CRL Distribution Points`), those
  that may be fetched for `environment`, in the order they are listed.
  """
  @spec urls(environment(), binary()) :: [String.t()]
  def urls(environment, cert_der) when environment in [:demo, :prod] do
    with {:ok, cert} <- Certificate.decode(cert_der),
         {:ok, value} <- Certificate.extension_value(cert, @id_ce_crl_distribution_points),
         points when is_list(points) <- distribution_points(value) do
      # a point that names another CRL issuer or only some reasons is not the
      # full list of this CA's root
      for {:DistributionPoint, {:fullName, names}, :asn1_NOVALUE, :asn1_NOVALUE} <- points,
          {:uniformResourceIdentifier, chars} <- names,
          is_list(chars),
          allowed_url?(List.to_string(chars)),
          do: List.to_string(chars)
    else
      _ -> []
    end
  rescue
    _ -> []
  end

  def urls(_environment, _cert_der), do: []

  # OTP leaves this extension as the bytes of its DER value
  defp distribution_points(value) when is_binary(value),
    do: :public_key.der_decode(:CRLDistributionPoints, value)

  defp distribution_points(value), do: value

  @doc false
  @spec allowed_url?(String.t()) :: boolean()
  def allowed_url?(url) do
    case URI.parse(url) do
      %URI{scheme: scheme, host: host, port: port} = uri
      when is_binary(scheme) and is_binary(host) ->
        uri.userinfo == nil and uri.fragment == nil and {scheme, port} in @schemes_and_ports and
          String.downcase(host) in @hosts

      _ ->
        false
    end
  end

  defp anchor_of(issuer_der, anchors) do
    case Enum.find(anchors, &issued_by?(issuer_der, &1)) do
      nil -> {:error, :crl_no_anchor}
      anchor -> {:ok, anchor}
    end
  end

  defp issued_by?(cert_der, issuer_der) do
    :public_key.pkix_is_issuer(cert_der, issuer_der)
  rescue
    _ -> false
  end

  # ── the memory ───────────────────────────────────────────────────────────

  # The first address that gives a usable list; the last error when none does.
  defp first_crl(urls, issuer_der, anchor, fetch, now, cache) do
    Enum.reduce_while(urls, {:error, :crl_unreachable}, fn url, _previous ->
      case crl(url, issuer_der, anchor, fetch, now, cache) do
        {:ok, _} = ok -> {:halt, ok}
        {:error, _} = error -> {:cont, error}
      end
    end)
  end

  defp crl(url, issuer_der, anchor, fetch, now, cache) do
    key = {__MODULE__, cache, url, :crypto.hash(:sha256, issuer_der)}
    held = :persistent_term.get(key, nil)

    cond do
      usable?(held, now) and fresh?(held, now) -> {:ok, held.revoked}
      usable?(held, now) and waiting?(held, now) -> {:ok, held.revoked}
      failure = not usable?(held, now) && recent_failure(key, now) -> failure
      true -> refresh(key, url, held, anchor, fetch, now)
    end
  end

  # With no usable list to fall back on, every sign-in would wait for a server that is
  # down, one after the other. The failure stands for a minute instead.
  defp recent_failure(key, now) do
    case :persistent_term.get({:failed, key}, nil) do
      {reason, failed_at} ->
        if DateTime.diff(now, failed_at, :second) in 0..(@no_list_retry_seconds - 1),
          do: {:error, reason}

      nil ->
        nil
    end
  end

  defp usable?(nil, _now), do: false

  defp usable?(held, now) do
    DateTime.compare(now, DateTime.add(held.this_update, -@skew_seconds)) != :lt and
      DateTime.compare(now, held.next_update) != :gt
  end

  defp fresh?(held, now), do: DateTime.diff(now, held.fetched_at, :second) < @refresh_seconds

  defp waiting?(held, now),
    do: held.retry_at != nil and DateTime.compare(now, held.retry_at) == :lt

  defp refresh(key, url, held, anchor, fetch, now) do
    case fetch |> fetch_and_verify(url, anchor, now) |> not_older_than(held) do
      {:ok, parsed} ->
        :persistent_term.put(key, Map.merge(parsed, %{fetched_at: now, retry_at: nil}))
        {:ok, parsed.revoked}

      {:error, _reason} when held != nil ->
        # a list that is still valid stands in; do not ask again for a while
        if usable?(held, now) do
          :persistent_term.put(key, %{held | retry_at: DateTime.add(now, @retry_seconds)})
          {:ok, held.revoked}
        else
          failed(key, :crl_stale, now)
        end

      {:error, reason} ->
        failed(key, reason, now)
    end
  end

  # Signed and in its period, but made before the list that is held: replayed, or a
  # server that lags. A CA revoked in between must not come back.
  defp not_older_than({:ok, parsed}, %{this_update: held_since}) do
    if DateTime.compare(parsed.this_update, held_since) == :lt do
      Logger.warning(
        "PhoenixKitAuthSmartID: SK's server gave a CRL made before the one that is held; it is not used (crl_older)"
      )

      {:error, :crl_older}
    else
      {:ok, parsed}
    end
  end

  defp not_older_than(result, _held), do: result

  defp failed(key, reason, now) do
    :persistent_term.put({:failed, key}, {reason, now})
    {:error, reason}
  end

  defp fetch_and_verify(fetch, url, anchor, now) do
    with {:ok, der} <- get(fetch, url) do
      verify(der, anchor, now)
    end
  end

  # The fetcher is a seam and must not be able to crash a sign-in: whatever it
  # does wrong is "unreachable".
  defp get(fetch, url) do
    case fetch.(url) do
      {:ok, der} when is_binary(der) -> {:ok, der}
      _ -> {:error, :crl_unreachable}
    end
  rescue
    _ -> {:error, :crl_unreachable}
  catch
    _kind, _value -> {:error, :crl_unreachable}
  end

  # ── the list ─────────────────────────────────────────────────────────────

  @doc """
  Judges the CRL `der` as the list of the root `anchor_der` at `now`: `{:ok, %{revoked:
  MapSet of serial numbers, this_update, next_update}}` or an error (see the
  moduledoc). Nothing is fetched.
  """
  @spec verify(binary(), binary(), DateTime.t()) :: {:ok, map()} | {:error, atom()}
  def verify(der, anchor_der, %DateTime{} = now) when is_binary(der) do
    with {:ok, {:CertificateList, tbs, _alg, _signature} = crl} <- decode(der),
         :ok <- signed_by(crl, der, anchor_der),
         {:ok, this_update} <- time(elem(tbs, 4)),
         {:ok, next_update} <- next_update(elem(tbs, 5)),
         :ok <- in_period(now, this_update, next_update),
         :ok <- supported(elem(tbs, 7)),
         {:ok, revoked} <- serials(elem(tbs, 6)) do
      {:ok, %{revoked: revoked, this_update: this_update, next_update: next_update}}
    end
  end

  defp decode(der) do
    {:ok, :public_key.der_decode(:CertificateList, der)}
  rescue
    _ -> {:error, :crl_malformed}
  end

  # name and signature: the CRL names the root as its issuer and is signed by its key
  defp signed_by(crl, der, anchor_der) do
    if issued_by?(crl, anchor_der) and :public_key.pkix_crl_verify(der, anchor_der),
      do: :ok,
      else: {:error, :crl_bad_signature}
  rescue
    _ -> {:error, :crl_bad_signature}
  end

  defp time(value) do
    case Certificate.parse_time(value) do
      {:ok, _} = ok -> ok
      _ -> {:error, :crl_malformed}
    end
  end

  # a CRL with no nextUpdate has no end to its validity: not used
  defp next_update(:asn1_NOVALUE), do: {:error, :crl_malformed}
  defp next_update(value), do: time(value)

  defp in_period(now, this_update, next_update) do
    cond do
      DateTime.compare(now, DateTime.add(this_update, -@skew_seconds)) == :lt ->
        {:error, :crl_not_yet_valid}

      DateTime.compare(now, next_update) == :gt ->
        {:error, :crl_stale}

      true ->
        :ok
    end
  end

  # What this module reads. A critical extension it does not understand makes
  # the list unusable (RFC 5280, 5.2): a delta CRL indicator, or an issuing
  # distribution point that narrows what the list covers.
  defp supported(:asn1_NOVALUE), do: :ok

  defp supported(extensions) when is_list(extensions) do
    if Enum.all?(extensions, &extension_supported?/1), do: :ok, else: {:error, :crl_unsupported}
  end

  defp supported(_other), do: {:error, :crl_malformed}

  defp extension_supported?({:Extension, @id_ce_issuing_distribution_point, _critical, value}) do
    case :public_key.der_decode(:IssuingDistributionPoint, value) do
      {:IssuingDistributionPoint, _point, false, _ca, :asn1_NOVALUE, false, false} -> true
      _ -> false
    end
  rescue
    _ -> false
  end

  defp extension_supported?({:Extension, _oid, false, _value}), do: true
  defp extension_supported?({:Extension, {2, 5, 29, 35}, _critical, _value}), do: true
  defp extension_supported?({:Extension, {2, 5, 29, 20}, _critical, _value}), do: true
  defp extension_supported?(_critical_and_unknown), do: false

  @doc false
  # The serial numbers of the list. An entry of a shape this module does not know
  # (the record names are `public_key`'s and may differ between OTP releases) is
  # an error, never skipped: a skipped entry would make a revoked CA look clean.
  @spec serials(term()) :: {:ok, MapSet.t()} | {:error, :crl_malformed}
  def serials(:asn1_NOVALUE), do: {:ok, MapSet.new()}

  def serials(entries) when is_list(entries) do
    Enum.reduce_while(entries, {:ok, MapSet.new()}, fn
      {:TBSCertList_revokedCertificates_SEQOF, serial, _date, _extensions}, {:ok, acc}
      when is_integer(serial) ->
        {:cont, {:ok, MapSet.put(acc, serial)}}

      _unknown, _acc ->
        {:halt, {:error, :crl_malformed}}
    end)
  end

  def serials(_other), do: {:error, :crl_malformed}

  # ── the seam ─────────────────────────────────────────────────────────────

  defp fetcher(opts) do
    case Keyword.fetch(opts, :fetch) do
      :error -> {:ok, &Transport.fetch/1}
      {:ok, fun} when is_function(fun, 1) -> if Overrides.allowed?(), do: {:ok, fun}, else: bad()
      {:ok, _} -> bad()
    end
  end

  defp bad, do: {:error, :bad_revocation}
end
