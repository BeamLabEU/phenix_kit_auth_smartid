defmodule PhoenixKitAuthSmartID.Trust do
  @moduledoc """
  Trust anchors (roots) and allowed issuing CAs of SK ID Solutions, per
  environment.

  The certificates live in `priv/certs/{demo,prod}`. Their SHA-256 fingerprints
  (over the DER encoding) are committed in this module and checked every time a
  set is loaded: a file that was swapped, truncated or put into the wrong
  directory makes `get/1` fail instead of widening trust. Each environment reads
  only its own directory and only its own fingerprints, so demo certificates are
  never part of a `:prod` set. `priv/certs/SOURCES.md` records where every file
  came from.

  A trust set is `%{anchors: [der], issuers: [der]}`:

    * `anchors` are the only roots a chain may end in. The system store is never
      consulted.
    * `issuers` are the intermediate CAs allowed to issue Smart-ID certificates.
      The Smart-ID session response carries only the end-entity certificate, so
      the chain is always built from these locally held certificates.

  `tls_pins/2` returns the third kind of certificate held here: the TLS server
  certificates of the SK RP API host that `PhoenixKitAuthSmartID.Client` pins. They
  live in `priv/certs/tls/{demo,prod}`, are fingerprint-checked the same way and
  are NOT part of a trust set: they say which host certificate to accept, not
  whom to trust to issue certificates.

  ## Two methods, two sets

  Mobile-ID has its own host (`tsp.demo.sk.ee`, `mid.sk.ee`), its own issuing
  CAs and its own roots (the Estonian ones plus G1E again), so every function
  takes a `:method` option (`:smart_id`, the default, or `:mobile_id`) that
  selects a separate manifest and a separate directory:
  `priv/certs/mobile_id/{demo,prod}` and `priv/certs/tls/mobile_id/{demo,prod}`.
  A set never reads the directory of the other method; what both need is a copy in each:
  ROOT G1E, and in production `EID-SK 2016` with its root, which issued for both
  methods. So a chain alone does not tell the method of a certificate: the policies in it
  do (`PhoenixKitAuthSmartID.Verifier.Certificate.check_profile/1` and
  `check_mobile_id_profile/1`).
  """

  alias PhoenixKitAuthSmartID.Verifier.Certificate

  @type environment :: :demo | :prod
  @type method :: :smart_id | :mobile_id
  @type t :: %{anchors: [binary()], issuers: [binary()]}

  # {file name, lowercase hex SHA-256 of the DER encoding}
  @manifest %{
    demo: %{
      anchors: [
        {"test_root_g1e.pem", "84242dd8e1a1878f76ff2b5ca0c8ef22c8a8863cf072e56a9f0dc28add96b143"},
        {"test_root_g1r.pem", "97290dfb07895a3501a5e5564a0dd4d89cd6a9fded5bae7ff6e0e747002e23c9"}
      ],
      issuers: [
        {"test_eid_q_2024e.pem",
         "063a4e908785a2b45fba27a22d45d9f2bbaa9a382e5b103e1d1036832cee6ac2"},
        {"test_eid_q_2024r.pem",
         "913d3009b08e7ca3095f6732f38397b3132eb77f9905cf2c0de82c780ccb64df"}
      ],
      tls_pins: [
        {"sid_demo_sk_ee_2026.pem",
         "5f832330caf640f3ec066531113c0c786c62c1f2ac3820499b629a1f330cf065"}
      ]
    },
    prod: %{
      anchors: [
        {"root_g1e.pem", "a272de102a8038f7e100eacfb6db1c930d3cb9f51d76b218de3a4a433bcfd182"},
        {"root_g1r.pem", "d012da1a62193928c5b4d89d2a72495b1f77ea5d54f23956bc1df2f75528fefb"},
        {"ee_root.pem", "3e84ba4342908516e77573c0992f0979ca084e4685681ff195ccba8a229b8a76"}
      ],
      issuers: [
        {"eid_q_2024e.pem", "95c4e7e2b5c2617e877442f4276146f8895cee8baa33340efa03e45a66d62d25"},
        {"eid_q_2024r.pem", "c66244d29cf8033b1d4a6f16d8b0f9db7b27cdabce5ad0c05eff70eda1257235"},
        # the accounts made before the 2024 CAs: their certificates last three years, so it
        # and `ee_root.pem` can go in 2028. There is no TEST twin in the demo set, because
        # SK's demo writes another policy number into those (see SOURCES.md).
        {"eid_sk_2016.pem", "e73f1f19a4459a6067a45e84db585d6c1df8f12a739d733f5b28996546f1875a"}
      ],
      tls_pins: [
        {"rp_api_smart_id_com_2026.pem",
         "594e4fe717dbb30fb94889c13e765f0c43dd97b41f3f2cce5a4b8e798e7dc8f9"}
      ]
    }
  }

  # Mobile-ID: the issuers SK lists for the Mobile-ID RP (EID-Q 2021E, EID-SK
  # 2016, ESTEID-SK 2015) and their roots (see priv/certs/SOURCES.md).
  @mobile_id_manifest %{
    demo: %{
      anchors: [
        {"test_ee_root.pem", "8740698fa393e60179e94a18795ea7dba3d081fdc15479a78fc561b42da2c70d"},
        {"test_root_g1e.pem", "84242dd8e1a1878f76ff2b5ca0c8ef22c8a8863cf072e56a9f0dc28add96b143"}
      ],
      issuers: [
        {"test_esteid_sk_2015.pem",
         "2a44120f27cbfe8dca1b062456e62e35aae0e22c77ca344fca2666c46c0ab684"},
        {"test_eid_sk_2016.pem",
         "716462333ed0f116ac4d7a9edf461b9a21127edaa70345cc2214892ba32a6d33"},
        {"test_eid_q_2021e.pem",
         "994477a5a63d1087bbcfa0d6721c401c8e1a778987503b0e202777b3c3cb1ff6"}
      ],
      tls_pins: [
        {"tsp_demo_sk_ee_2026.pem",
         "3f11a49be6cb6f74ae217281acec7bbef6345c3bd15ac9d8a300e3c6c6f17845"}
      ]
    },
    prod: %{
      anchors: [
        {"ee_root.pem", "3e84ba4342908516e77573c0992f0979ca084e4685681ff195ccba8a229b8a76"},
        {"root_g1e.pem", "a272de102a8038f7e100eacfb6db1c930d3cb9f51d76b218de3a4a433bcfd182"}
      ],
      issuers: [
        {"esteid_sk_2015.pem",
         "74d992d3910bcf7e34b8b5cd28f91eaeb4f41f3da6394d78b8c43672d43f4f0f"},
        {"eid_sk_2016.pem", "e73f1f19a4459a6067a45e84db585d6c1df8f12a739d733f5b28996546f1875a"},
        {"eid_q_2021e.pem", "3b355e9b664df0fa3fcc9222725a9411d72207e318ac9ef1028b211fe03a1052"}
      ],
      tls_pins: [
        {"mid_sk_ee_2026.pem", "b30b591c193f8bb05666d4832ea3257bac04e0d23d727e64105ad725897cb0c8"}
      ]
    }
  }

  # The OCSP responder the readiness probe asks, per method and environment: the
  # AIA address SK's certificates of that issuing CA carry (observed on
  # 2026-12-20; the Smart-ID `EID-Q 2024R` issuer has no production AIA path
  # yet, so the probe uses `2024E`), with the bundled issuing CA it is asked
  # about. A path that stops answering makes the probe fail, which keeps
  # production from being selected: that is the safe direction.
  @ocsp_probes %{
    smart_id: %{
      demo: {"test_eid_q_2024e.pem", "http://aia.demo.sk.ee/eidq2024e"},
      prod: {"eid_q_2024e.pem", "http://aia.sk.ee/eidq2024e"}
    },
    mobile_id: %{
      demo: {"test_eid_q_2021e.pem", "http://aia.demo.sk.ee/eidq2021e"},
      prod: {"eid_q_2021e.pem", "http://aia.sk.ee/eidq2021e"}
    }
  }

  defp manifest(opts) do
    case Keyword.get(opts, :method, :smart_id) do
      :smart_id -> {@manifest, ""}
      :mobile_id -> {@mobile_id_manifest, "mobile_id"}
      _ -> {%{}, ""}
    end
  end

  defp priv_dir(opts) do
    Keyword.get_lazy(opts, :priv_dir, fn ->
      Application.app_dir(:phoenix_kit_auth_smartid, "priv")
    end)
  end

  @doc "The environments a trust set exists for."
  @spec environments() :: [environment()]
  def environments, do: Map.keys(@manifest)

  @doc """
  The committed fingerprints of an environment, as `%{anchors: [hex], issuers: [hex]}`.
  """
  @spec fingerprints(environment(), keyword()) ::
          %{anchors: [String.t()], issuers: [String.t()]} | nil
  def fingerprints(env, opts \\ []) do
    {manifest, _dir} = manifest(opts)

    case manifest do
      %{^env => %{anchors: anchors, issuers: issuers}} ->
        %{anchors: Enum.map(anchors, &elem(&1, 1)), issuers: Enum.map(issuers, &elem(&1, 1))}

      _ ->
        nil
    end
  end

  @doc """
  Loads and fingerprint-checks the trust set of `env`.

  The `:method` option selects the set (`:smart_id`, the default, or `:mobile_id`);
  the other functions here take it too. The `:priv_dir` option points the lookup at
  another `priv` directory; it exists so tests can prove that a tampered file is
  refused.

  Returns `{:error, :unknown_environment}` for anything but `:demo` and `:prod`
  and `{:error, {:trust_file, file, reason}}` when a file is missing,
  unreadable, does not hold exactly one certificate, or has a different
  fingerprint than the one committed here.
  """
  @spec get(environment(), keyword()) :: {:ok, t()} | {:error, term()}
  def get(env, opts \\ [])

  def get(env, opts) when is_atom(env) do
    priv_dir = priv_dir(opts)
    {manifest, method_dir} = manifest(opts)

    case manifest do
      %{^env => %{anchors: anchors, issuers: issuers}} ->
        dir = Path.join(method_dir, "#{env}")

        with {:ok, anchor_ders} <- load_all(priv_dir, dir, anchors),
             {:ok, issuer_ders} <- load_all(priv_dir, dir, issuers) do
          {:ok, %{anchors: anchor_ders, issuers: issuer_ders}}
        end

      _ ->
        {:error, :unknown_environment}
    end
  end

  def get(_env, _opts), do: {:error, :unknown_environment}

  @doc """
  Loads and fingerprint-checks the bundled TLS pins of `env`: the DER encodings
  of the server certificates `PhoenixKitAuthSmartID.Client` accepts for the RP API
  host of that environment. Takes the same `:priv_dir` option as `get/2` and
  fails the same way.
  """
  @spec tls_pins(environment(), keyword()) :: {:ok, [binary()]} | {:error, term()}
  def tls_pins(env, opts \\ [])

  def tls_pins(env, opts) when is_atom(env) do
    {manifest, method_dir} = manifest(opts)

    case manifest do
      %{^env => %{tls_pins: pins}} ->
        load_all(priv_dir(opts), Path.join(["tls", method_dir, "#{env}"]), pins)

      _ ->
        {:error, :unknown_environment}
    end
  end

  def tls_pins(_env, _opts), do: {:error, :unknown_environment}

  @doc """
  The issuing CA (DER, fingerprint-checked) and the OCSP responder URL that the
  readiness probe of `env` uses; the `:method` and `:priv_dir` options are those
  of `get/2`.
  """
  @spec ocsp_probe(environment(), keyword()) ::
          {:ok, %{issuer: binary(), url: String.t()}} | {:error, term()}
  def ocsp_probe(env, opts \\ []) do
    method = Keyword.get(opts, :method, :smart_id)
    {manifest, method_dir} = manifest(opts)

    with {:ok, {file, url}} <- fetch_in(@ocsp_probes, [method, env]),
         {:ok, %{issuers: issuers}} <- fetch_in(manifest, [env]),
         {^file, fingerprint} <- List.keyfind(issuers, file, 0) || {:error, :unknown_environment},
         {:ok, der} <- load(priv_dir(opts), Path.join(method_dir, "#{env}"), file, fingerprint) do
      {:ok, %{issuer: der, url: url}}
    else
      {:error, _} = error -> error
      _ -> {:error, :unknown_environment}
    end
  end

  defp fetch_in(map, [key | rest]) when is_map(map) do
    case Map.fetch(map, key) do
      {:ok, value} when rest == [] -> {:ok, value}
      {:ok, value} -> fetch_in(value, rest)
      :error -> {:error, :unknown_environment}
    end
  end

  defp fetch_in(_map, _keys), do: {:error, :unknown_environment}

  @type pin_status :: %{
          file: String.t(),
          fingerprint: String.t(),
          not_after: DateTime.t()
        }

  @doc """
  The bundled TLS pins of `env` with the date each one expires: for the admin
  page, so that a pin that is about to lapse is noticed before the RP API's
  certificate changes. Loaded and fingerprint-checked like `tls_pins/2`, which
  is also where its `:priv_dir` option and its errors come from. A pin whose
  certificate cannot be read is `{:error, {:trust_file, file, :bad_certificate}}`.
  """
  @spec tls_pin_status(environment(), keyword()) :: {:ok, [pin_status()]} | {:error, term()}
  def tls_pin_status(env, opts \\ [])

  def tls_pin_status(env, opts) when is_atom(env) do
    {manifest, method_dir} = manifest(opts)

    case manifest do
      %{^env => %{tls_pins: pins}} ->
        pin_statuses(priv_dir(opts), Path.join(["tls", method_dir, "#{env}"]), pins)

      _ ->
        {:error, :unknown_environment}
    end
  end

  def tls_pin_status(_env, _opts), do: {:error, :unknown_environment}

  defp pin_statuses(priv_dir, dir, pins) do
    pins
    |> Enum.reduce_while({:ok, []}, fn {file, fingerprint}, {:ok, acc} ->
      case pin_status(priv_dir, dir, file, fingerprint) do
        {:ok, status} -> {:cont, {:ok, [status | acc]}}
        {:error, _} = error -> {:halt, error}
      end
    end)
    |> then(fn
      {:ok, statuses} -> {:ok, Enum.reverse(statuses)}
      error -> error
    end)
  end

  defp pin_status(priv_dir, dir, file, fingerprint) do
    with {:ok, der} <- load(priv_dir, dir, file, fingerprint),
         {:ok, cert} <- Certificate.decode(der),
         {:ok, {_not_before, not_after}} <- Certificate.validity(cert) do
      {:ok, %{file: file, fingerprint: fingerprint, not_after: not_after}}
    else
      {:error, :bad_certificate} -> {:error, {:trust_file, file, :bad_certificate}}
      {:error, _} = error -> error
    end
  end

  @type certificate_status :: %{
          tls_pins: [pin_status()],
          anchors: [pin_status()],
          issuers: [pin_status()]
        }

  @doc """
  Every bundled certificate of `env` that has to be valid for the module to work
  (the TLS pins, the anchors and the issuing CAs), each with the date it expires,
  loaded and fingerprint-checked like `get/2`, for the expiry signal and the
  admin page. Takes the `:method` and `:priv_dir` options.
  """
  @spec certificate_status(environment(), keyword()) ::
          {:ok, certificate_status()} | {:error, term()}
  def certificate_status(env, opts \\ [])

  def certificate_status(env, opts) when is_atom(env) do
    {manifest, method_dir} = manifest(opts)

    case manifest do
      %{^env => %{anchors: anchors, issuers: issuers, tls_pins: pins}} ->
        priv_dir = priv_dir(opts)
        dir = Path.join(method_dir, "#{env}")

        with {:ok, tls_pins} <-
               pin_statuses(priv_dir, Path.join(["tls", method_dir, "#{env}"]), pins),
             {:ok, anchors} <- pin_statuses(priv_dir, dir, anchors),
             {:ok, issuers} <- pin_statuses(priv_dir, dir, issuers) do
          {:ok, %{tls_pins: tls_pins, anchors: anchors, issuers: issuers}}
        end

      _ ->
        {:error, :unknown_environment}
    end
  end

  def certificate_status(_env, _opts), do: {:error, :unknown_environment}

  @doc """
  What to tell the owner about a list of pins (`tls_pin_status/2`), at `now`:

    * `:ok` - the pin that lasts longest has more than `days` days left
      (default 30);
    * `{:expiring, days_left}` - it expires within `days` days;
    * `:expired` - it has expired, or there is no pin at all.

  The NEWEST pin decides: while a newer certificate is bundled, an older one
  that is about to lapse is no reason to worry.
  """
  @spec pin_warning([pin_status()], DateTime.t(), pos_integer()) ::
          :ok | {:expiring, non_neg_integer()} | :expired
  def pin_warning(pins, %DateTime{} = now, days \\ 30) when is_list(pins) do
    case Enum.max_by(pins, &DateTime.to_unix(&1.not_after), fn -> nil end) do
      nil -> :expired
      %{not_after: not_after} -> warning(DateTime.diff(not_after, now, :second), days)
    end
  end

  defp warning(seconds_left, _days) when seconds_left <= 0, do: :expired

  defp warning(seconds_left, days) when seconds_left <= days * 86_400,
    do: {:expiring, div(seconds_left, 86_400)}

  defp warning(_seconds_left, _days), do: :ok

  defp load_all(priv_dir, dir, entries) do
    entries
    |> Enum.reduce_while({:ok, []}, fn {file, fingerprint}, {:ok, acc} ->
      case load(priv_dir, dir, file, fingerprint) do
        {:ok, der} -> {:cont, {:ok, [der | acc]}}
        {:error, _} = error -> {:halt, error}
      end
    end)
    |> case do
      {:ok, ders} -> {:ok, Enum.reverse(ders)}
      error -> error
    end
  end

  defp load(priv_dir, dir, file, fingerprint) do
    path = Path.join([priv_dir, "certs", dir, file])

    with {:ok, pem} <- read(path, file),
         {:ok, der} <- single_certificate(pem, file),
         :ok <- check_fingerprint(der, fingerprint, file) do
      {:ok, der}
    end
  end

  defp read(path, file) do
    case File.read(path) do
      {:ok, pem} -> {:ok, pem}
      {:error, reason} -> {:error, {:trust_file, file, reason}}
    end
  end

  defp single_certificate(pem, file) do
    case :public_key.pem_decode(pem) do
      [{:Certificate, der, :not_encrypted}] -> {:ok, der}
      _ -> {:error, {:trust_file, file, :not_exactly_one_certificate}}
    end
  end

  defp check_fingerprint(der, expected, file) do
    actual = :sha256 |> :crypto.hash(der) |> Base.encode16(case: :lower)

    if actual == expected do
      :ok
    else
      {:error, {:trust_file, file, :fingerprint_mismatch}}
    end
  end
end
