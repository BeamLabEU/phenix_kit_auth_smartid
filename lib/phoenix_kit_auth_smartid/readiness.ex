defmodule PhoenixKitAuthSmartID.Readiness do
  @moduledoc """
  Whether the module may run in PRODUCTION: the checklist without which the
  production environment cannot be selected.

  There is one environment and two contracts with SK (Smart-ID and Mobile-ID),
  so a check belongs to the module as a whole or to one method. The methods that
  count are the ones that are switched on (`Settings.switched_on_methods/1`, read
  from the table, as an administrator decides by them); at least one must be.
  `checks/1` is a list of `%{item, method, status}`, `status` being `:ok`,
  `:failed` or `:unchecked`:

  | item | what it asks |
  |------|--------------|
  | `:method_switch` | at least one method is switched on (failed also while the switches cannot be read) |
  | `:rp_uuid` | the production relying party UUID of the method is stored and decrypts (it is stored encrypted) |
  | `:rp_name` | the production relying party name of the method is stored (`DEMO` does not count) |
  | `:encryption_key` | the site's encryption key works |
  | `:identity_key` | the identity HMAC key is there |
  | `:certificates` | the bundled production TLS pin, trust anchor and issuing CA of the method are valid at `now` (one of each is enough: a pin or CA that lapses beside a valid one is the expiry signal's business, `PhoenixKitAuthSmartID.Expiry`) |
  | `:ocsp` | one real OCSP exchange with SK's production responder succeeds, and the CRL of the probe issuer's root can be fetched and verified (`PhoenixKitAuthSmartID.Revocation.probe/2`): only when asked for |

  Revocation checking has no switch to be "on": production always enforces it
  (`PhoenixKitAuthSmartID.Revocation`), so the one thing to prove is that the
  responder can be reached. The probe asks ONE issuing CA per method (see
  `PhoenixKitAuthSmartID.Trust.ocsp_probe/2`); the other bundled issuing CAs are not
  probed, so a green `:ocsp` is not a proof for them (`guides/operations.md`).

  Two depths, so that a page or a sign-in never makes a network call by
  accident:

    * `checks/1` without `probe: true` reads settings and files only;
    * `allow_selection/1` is what `Settings.set_environment(:prod)` runs, and it
      DOES probe. The decision is always made again there, whatever a page
      showed: a "passed" result in a page is never what allows the switch.

  `production_usable/0` is the cheap part that `Settings.environment/0` asks on
  every use of a stored `prod` (the method contracts), so that a UUID or a name
  that stops being usable after the switch fails closed instead of calling SK
  with a demo name. The certificates are not part of it: the verifier checks the
  validity of the anchor, the issuing CA and the certificate at its own `now`
  (`verifier_synthetic_test.exs`, "refused for a clock after it expired"), and
  the TLS pinning refuses an expired server certificate
  (`client/pinning_test.exs`, `:cert_expired`).

  The results are atoms and booleans only; nothing of a contract is in them.
  """

  alias PhoenixKitAuthSmartID.EncryptedString
  alias PhoenixKitAuthSmartID.ExtraPins
  alias PhoenixKitAuthSmartID.Overrides
  alias PhoenixKitAuthSmartID.Revocation
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Trust

  @methods [:smart_id, :mobile_id]
  @demo_rp_name "DEMO"

  @type item ::
          :method_switch
          | :rp_uuid
          | :rp_name
          | :encryption_key
          | :identity_key
          | :certificates
          | :ocsp
  @type check :: %{
          item: item(),
          method: Settings.method() | nil,
          status: :ok | :failed | :unchecked
        }

  @doc """
  The checklist. Options: `:probe` (default `false`, see the moduledoc), `:now`
  (default the clock of the flow), `:priv_dir` (as for `PhoenixKitAuthSmartID.Trust`).
  """
  @spec checks(keyword()) :: [check()]
  def checks(opts \\ []) do
    methods =
      case Settings.switched_on_methods(:table) do
        {:ok, methods} -> methods
        {:error, :settings_unreadable} -> []
      end

    [
      check(:method_switch, nil, methods != []),
      check(:encryption_key, nil, EncryptedString.key_ready?()),
      check(:identity_key, nil, match?({:ok, _}, Settings.identity_key()))
    ] ++ Enum.flat_map(methods, &method_checks(&1, opts))
  end

  defp method_checks(method, opts) do
    [
      check(:rp_uuid, method, rp_uuid?(method)),
      check(:rp_name, method, rp_name?(method)),
      check(:certificates, method, certificates?(method, opts)),
      ocsp_check(method, opts)
    ]
  end

  defp check(item, method, true), do: %{item: item, method: method, status: :ok}
  defp check(item, method, false), do: %{item: item, method: method, status: :failed}

  defp ocsp_check(method, opts) do
    if Keyword.get(opts, :probe, false),
      do: check(:ocsp, method, probe(method, opts)),
      else: %{item: :ocsp, method: method, status: :unchecked}
  end

  @doc "The `{item, method}` of every check that failed."
  @spec failed([check()]) :: [{item(), Settings.method() | nil}]
  def failed(checks),
    do: for(%{status: :failed, item: item, method: method} <- checks, do: {item, method})

  @doc """
  `:ok` when production may be selected now, else `{:error, {:prod_not_ready,
  failed}}` with the failed items. Probes SK's production responder once for
  each method that is switched on; takes `checks/1`'s options (`:probe` is
  always on). `{:error, :settings_unreadable}` while it cannot be read which
  methods are on.
  """
  @spec allow_selection(keyword()) ::
          :ok
          | {:error,
             :settings_unreadable | {:prod_not_ready, [{item(), Settings.method() | nil}]}}
  def allow_selection(opts \\ []) do
    with {:ok, _methods} <- Settings.switched_on_methods(:table) do
      case opts |> Keyword.put(:probe, true) |> checks() |> failed() do
        [] -> :ok
        failed -> {:error, {:prod_not_ready, failed}}
      end
    end
  end

  @doc """
  `:ok` when `method` may be switched ON while production is selected, else
  `{:error, {:prod_not_ready, failed}}`: the same items as for the method in
  `checks/1` (its contract, the certificates and one OCSP probe of its
  responder), asked again at the moment of the switch. Takes `checks/1`'s
  options (`:probe` is always on).
  """
  @spec allow_method(Settings.method(), keyword()) ::
          :ok | {:error, {:prod_not_ready, [{item(), Settings.method() | nil}]}}
  def allow_method(method, opts \\ []) when method in @methods do
    case method |> method_checks(Keyword.put(opts, :probe, true)) |> failed() do
      [] -> :ok
      failed -> {:error, {:prod_not_ready, failed}}
    end
  end

  @doc """
  The cheap part, asked by `Settings.environment/0` for a stored `prod`, as `{:ok, usable?}`:
  every method that is switched on has its contract (UUID and name). No network, no files.
  An error while it cannot be read which methods are on, or what a contract holds.
  """
  @spec production_usable() :: {:ok, boolean()} | {:error, :settings_unreadable}
  def production_usable do
    with {:ok, methods} <- Settings.switched_on_methods(), do: all_usable(methods)
  end

  defp all_usable([]), do: {:ok, true}

  defp all_usable([method | rest]) do
    with {:ok, true} <- contract_usable(method), do: all_usable(rest)
  end

  defp contract_usable(method) do
    with {:ok, name} <- Settings.fetch_prod_rp_name(method) do
      case Settings.rp_uuid(:prod, method) do
        {:ok, _uuid} -> {:ok, real_name?(name)}
        {:error, :settings_unreadable} = unreadable -> unreadable
        {:error, _missing} -> {:ok, false}
      end
    end
  end

  # ── the checks ───────────────────────────────────────────────────────────

  defp rp_uuid?(method), do: match?({:ok, _}, Settings.rp_uuid(:prod, method))

  defp rp_name?(method) do
    case Settings.fetch_prod_rp_name(method) do
      {:ok, name} -> real_name?(name)
      {:error, :settings_unreadable} -> false
    end
  end

  defp real_name?(name) when is_binary(name),
    do: String.upcase(String.trim(name)) != @demo_rp_name

  defp real_name?(_name), do: false

  defp certificates?(method, opts) do
    now =
      Keyword.get_lazy(opts, :now, fn -> Overrides.flow_option(:clock, &DateTime.utc_now/0).() end)

    given = Keyword.take(opts, [:priv_dir])

    case ExtraPins.certificate_status(:prod, [{:method, method} | given]) do
      {:ok, status} -> valid?(status, now)
      {:error, _} -> false
    end
  end

  @doc false
  @spec valid?(Trust.certificate_status(), DateTime.t()) :: boolean()
  def valid?(status, %DateTime{} = now) do
    Enum.all?([status.tls_pins, status.anchors, status.issuers], fn certificates ->
      Enum.any?(certificates, &(DateTime.compare(&1.not_after, now) == :gt))
    end)
  end

  defp probe(method, opts) do
    given = Keyword.take(opts, [:now, :priv_dir])
    probe = Overrides.readiness_probe() || (&Revocation.probe(:prod, [method: &1] ++ given))
    match?({:ok, _}, probe.(method))
  end
end
