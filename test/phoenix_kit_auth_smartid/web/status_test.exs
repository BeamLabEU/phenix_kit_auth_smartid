defmodule PhoenixKitAuthSmartID.Web.StatusTest do
  # What the settings page says of each method and host, held against what a visitor meets
  # there: the buttons core shows, a start with the stub client, and for a new person the
  # e-mail form at the end. Every answer is written out here as well, so that the page and
  # the start cannot be wrong together.
  use PhoenixKitAuthSmartID.WebCase

  import PhoenixKitAuthSmartID.AdminFixtures

  alias PhoenixKit.Dashboard.Registry
  alias PhoenixKit.Modules.Languages
  alias PhoenixKit.Settings, as: CoreSettings
  alias PhoenixKit.SignInMethod
  alias PhoenixKit.Users.Auth.User
  alias PhoenixKitAuthSmartID.Limits
  alias PhoenixKitAuthSmartID.Policy
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Test.FailingRead
  alias PhoenixKitAuthSmartID.TlsStub
  alias PhoenixKitAuthSmartID.Web.Flow
  alias PhoenixKitAuthSmartID.Web.MobileIdFlow
  alias PhoenixKitAuthSmartID.Web.Preflight
  alias PhoenixKitAuthSmartID.Web.Status
  alias PhoenixKitAuthSmartID.Web.StatusCard

  @methods [:smart_id, :mobile_id]
  # the host of the site URL, on which the page is opened, and that of a language
  @site "www.example.com"
  @other "magasin.example"
  @hosts [@site, @other]
  @uuid "6f0c1c52-8a31-4d0b-9f0e-5d3b0a2e7c11"
  @mobile_uuid "66666666-7777-4888-8999-000000000000"

  setup do
    {:ok, _} = start_supervised(PhoenixKit.ModuleRegistry)
    :ok = Settings.set_method_enabled(:mobile_id, true)
    Application.put_env(:phoenix_kit, :canonical_host_resolver, {__MODULE__, :resolve})

    previous =
      for {app, key} <- [
            {:phoenix_kit_auth_smartid, :identity_key},
            {:phoenix_kit_auth_smartid, :extra_tls_pins},
            {:phoenix_kit, :integration_encryption_enabled}
          ],
          do: {app, key, Application.fetch_env(app, key)}

    on_exit(fn ->
      Application.delete_env(:phoenix_kit, :canonical_host_resolver)

      for {app, key, value} <- previous do
        case value do
          {:ok, value} -> Application.put_env(app, key, value)
          :error -> Application.delete_env(app, key)
        end
      end
    end)

    # not the Owner, who some of the setups take away
    %{owner: confirmed(owner_fixture()), admin: admin_with_permission()}
  end

  def resolve(_language), do: @other <> ":4443"

  # ── the page ─────────────────────────────────────────────────────────────

  defp open(user, host \\ @site) do
    conn = %{build_conn() | host: host} |> log_in(user) |> with_peer()
    {:ok, view, html} = live(conn, Routes.path("/admin/settings/smart-id"))
    %{view: view, html: html}
  end

  # %{{method, host} => {sign-in, registration}}, each `:works`, `{:fails, reason}` or
  # `{:hidden, reason}`, as the page has it
  defp shown(view) do
    lines = view |> render() |> LazyHTML.from_fragment() |> LazyHTML.query("#smart-id-status li")

    for line <- lines, into: %{} do
      [method] = LazyHTML.attribute(line, "data-method")
      [host] = LazyHTML.attribute(line, "data-host")

      {{String.to_existing_atom(method), host},
       {state(line, "data-sign-in"), state(line, "data-registration")}}
    end
  end

  defp state(line, name) do
    case {LazyHTML.attribute(line, name), LazyHTML.attribute(line, name <> "-reason")} do
      {["works"], []} -> :works
      {[kind], [reason]} -> {String.to_existing_atom(kind), String.to_existing_atom(reason)}
    end
  end

  # ── what a visitor meets ─────────────────────────────────────────────────

  defp offered?(page, method, host) do
    id = %{smart_id: "smart-id", mobile_id: "mobile-id"}[method]
    offered = SignInMethod.list(%{page: page, host: host, scope: nil})
    Enum.any?(offered, &(&1.module == PhoenixKitAuthSmartID and &1.id == id))
  end

  # A new browser, address, phone and person each time: no limit of a visitor is met.
  defp start(method, host) do
    {198, 51, c, d} = unique_ip()
    binding = Attempts.new_binding()

    input = %{
      binding_hash: Attempts.binding_hash(binding),
      host: host,
      ip: "198.51.#{c}.#{d}",
      return_to: nil
    }

    case method do
      :smart_id ->
        Flow.start(input)

      :mobile_id ->
        typed = %{phone: phone_fixture(), code: personal_code_fixture()}
        MobileIdFlow.start(Map.merge(input, typed))
    end
  end

  # Whether a person nobody knows gets the form that makes an account.
  defp form?(method, host, environment) do
    n = System.unique_integer([:positive]) |> Integer.to_string() |> String.pad_leading(10, "0")
    binding = Attempts.new_binding()

    identity =
      identity_fixture(canonical: "PNOEE-3#{n}", method: method, environment: environment)

    token = verified_token(binding, identity, method: method, environment: environment)
    path = %{smart_id: "smart-id", mobile_id: "mobile-id"}[method]

    %{build_conn() | host: host}
    |> with_session(%{"smart_id_binding" => binding})
    |> with_peer()
    |> get(smart_path("/users/#{path}/finish") <> "?token=" <> token)
    |> shown_page()
    |> response(200) =~ "smart-id-register-form"
  end

  # The category a start answers where the page has another word for it.
  defp category(:cap_used_up), do: :daily_cap_reached
  defp category(:cap_zero), do: :daily_cap_reached
  defp category(reason), do: reason

  defp hold_against_a_visitor(states) do
    {:ok, environment} = Settings.selected_environment()

    for {{method, host}, {sign_in, registration}} = line <- states do
      assert {line, offered?(:login, method, host)} == {line, not hidden?(sign_in)}
      assert {line, offered?(:register, method, host)} == {line, not hidden?(registration)}

      case {sign_in, start(method, host)} do
        {:works, answer} -> assert {^line, {:ok, _uuid}} = {line, answer}
        {{:fails, reason}, answer} -> assert {line, answer} == {line, {:error, category(reason)}}
        {{:hidden, _}, answer} -> assert {line, answer} == {line, {:error, :closed}}
      end

      if sign_in == :works,
        do: assert({line, form?(method, host, environment)} == {line, registration == :works})
    end
  end

  defp hidden?(state), do: match?({:hidden, _reason}, state)

  # ── the setups, and what the page must say of each ───────────────────────

  @works {:works, :works}

  defp store(key, value) do
    {:ok, _} = CoreSettings.update_setting(key, value)
    :ok
  end

  # The clock of the machine, which TLS asks.
  defp clock(at) do
    flow = Application.get_env(:phoenix_kit_auth_smartid, :test_flow)
    flow = Keyword.put(flow, :tls_clock, fn -> at end)
    Application.put_env(:phoenix_kit_auth_smartid, :test_flow, flow)
  end

  # Extra pins of both methods, each valid from its first to its last day.
  defp extra_pins(validities) do
    pins = fn host ->
      for {from, to} <- validities,
          do: TlsStub.pki(dns: host, validity: {from, to}).leaf
    end

    Application.put_env(:phoenix_kit_auth_smartid, :extra_tls_pins,
      smart_id: [demo: pins.("sid.demo.sk.ee")],
      mobile_id: [demo: pins.("tsp.demo.sk.ee")]
    )
  end

  defp production do
    :ok = Settings.set_prod_rp_uuid(@uuid)
    :ok = Settings.set_prod_rp_name("Shop Smart-ID")
    :ok = Settings.set_mobile_id_prod_rp_uuid(@mobile_uuid)
    :ok = Settings.set_mobile_id_prod_rp_name("Shop Mobile-ID")
    store("auth_smartid_environment", "prod")
  end

  defp no_owner(owner),
    do: Repo.update_all(from(u in User, where: u.uuid == ^owner.uuid), set: [is_active: false])

  defp used_up(method) do
    :ok = Settings.set_daily_cap(5)
    for _ <- 1..5, do: {:ok, _} = Limits.claim_session(:demo, method)
  end

  # One state is that of sign-in and of registration.
  defp everywhere(smart_id, mobile_id) do
    for host <- @hosts,
        {method, answer} <- [smart_id: smart_id, mobile_id: mobile_id],
        into: %{} do
      {{method, host}, answer}
    end
  end

  defp everywhere(answer), do: everywhere(answer, answer)

  defp same(state), do: {state, state}
  defp registration(reason), do: {:works, {:hidden, reason}}

  @setups [
    "nothing to complain of",
    "production",
    "Smart-ID off",
    "Mobile-ID off",
    "one host listed",
    "registration by Smart-ID off",
    "registration by Mobile-ID off",
    "sign-ups closed",
    "organizations only",
    "the demo without an Owner",
    "production without an Owner",
    "an unknown environment",
    "production without a contract",
    "production with one contract of two",
    "no identity key",
    "no encryption",
    "an extra pin of Smart-ID that is none",
    "an extra pin of Mobile-ID that is none",
    "the pin of Mobile-ID expired",
    "both pins expired",
    "both pins expired, with a usable extra one",
    "both pins expired, with an extra one that is not valid yet",
    "an expired extra pin, and one that is not valid yet",
    "no country of Mobile-ID",
    "one country of Mobile-ID",
    "a cap of 0",
    "the cap of Smart-ID used up",
    "the cap of Mobile-ID used up"
  ]

  defp arrange("nothing to complain of", _owner), do: everywhere(@works)

  defp arrange("production", _owner) do
    production()
    everywhere(@works)
  end

  defp arrange("Smart-ID off", _owner) do
    :ok = Settings.set_method_enabled(:smart_id, false)
    everywhere(same({:hidden, :method_off}), @works)
  end

  defp arrange("Mobile-ID off", _owner) do
    :ok = Settings.set_method_enabled(:mobile_id, false)
    everywhere(@works, same({:hidden, :method_off}))
  end

  defp arrange("one host listed", _owner) do
    :ok = Settings.set_allowed_hosts([@other])

    for method <- @methods,
        {host, answer} <- [{@site, same({:hidden, :host_not_listed})}, {@other, @works}],
        into: %{} do
      {{method, host}, answer}
    end
  end

  defp arrange("registration by Smart-ID off", _owner) do
    :ok = Settings.set_registration_enabled(:smart_id, false)
    everywhere(registration(:registration_off), @works)
  end

  defp arrange("registration by Mobile-ID off", _owner) do
    :ok = Settings.set_registration_enabled(:mobile_id, false)
    everywhere(@works, registration(:registration_off))
  end

  defp arrange("sign-ups closed", _owner) do
    store("allow_registration", "false")
    everywhere(registration(:sign_ups_closed))
  end

  defp arrange("organizations only", _owner) do
    store("enable_organization_accounts", "true")
    store("registration_account_type", "organization")
    everywhere(registration(:organizations_only))
  end

  defp arrange("the demo without an Owner", owner) do
    no_owner(owner)
    everywhere(registration(:demo_without_owner))
  end

  defp arrange("production without an Owner", owner) do
    production()
    no_owner(owner)
    everywhere({:works, {:fails, :no_owner}})
  end

  defp arrange("an unknown environment", _owner) do
    store("auth_smartid_environment", "staging")
    everywhere(same({:fails, :invalid_environment}))
  end

  defp arrange("production without a contract", _owner) do
    store("auth_smartid_environment", "prod")
    everywhere(same({:fails, :prod_not_available}))
  end

  # The method whose contract is whole is closed with the other.
  defp arrange("production with one contract of two", _owner) do
    production()
    store("auth_smartid_mobile_id_prod_rp_name", "DEMO")
    everywhere(same({:fails, :prod_not_available}))
  end

  defp arrange("no identity key", _owner) do
    Application.put_env(:phoenix_kit_auth_smartid, :identity_key, "too short")
    everywhere(same({:fails, :identity_key_missing}))
  end

  defp arrange("no encryption", _owner) do
    Application.put_env(:phoenix_kit, :integration_encryption_enabled, false)
    everywhere(same({:fails, :encryption_unavailable}))
  end

  defp arrange("an extra pin of Smart-ID that is none", _owner) do
    Application.put_env(:phoenix_kit_auth_smartid, :extra_tls_pins,
      smart_id: [demo: ["nonsense"]]
    )

    everywhere(same({:fails, :invalid_extra_pins}), @works)
  end

  defp arrange("an extra pin of Mobile-ID that is none", _owner) do
    Application.put_env(:phoenix_kit_auth_smartid, :extra_tls_pins,
      mobile_id: [demo: ["nonsense"]]
    )

    everywhere(@works, same({:fails, :invalid_extra_pins}))
  end

  # bundled until 2027-02-06 and 2027-03-21
  defp arrange("the pin of Mobile-ID expired", _owner) do
    clock(~U[2027-03-01 00:00:00Z])
    everywhere(@works, same({:fails, :pins_expired}))
  end

  defp arrange("both pins expired", _owner) do
    clock(~U[2027-04-01 00:00:00Z])
    everywhere(same({:fails, :pins_expired}))
  end

  defp arrange("both pins expired, with a usable extra one", _owner) do
    extra_pins([{~D[2027-01-01], ~D[2028-01-01]}])
    clock(~U[2027-04-01 00:00:00Z])
    everywhere(@works)
  end

  defp arrange("both pins expired, with an extra one that is not valid yet", _owner) do
    extra_pins([{~D[2027-05-01], ~D[2028-01-01]}])
    clock(~U[2027-04-01 00:00:00Z])
    everywhere(same({:fails, :pins_expired}))
  end

  defp arrange("an expired extra pin, and one that is not valid yet", _owner) do
    extra_pins([{~D[2025-01-01], ~D[2026-01-01]}, {~D[2027-05-01], ~D[2028-01-01]}])
    clock(~U[2027-01-15 00:00:00Z])
    everywhere(@works)
  end

  defp arrange("no country of Mobile-ID", _owner) do
    :ok = Settings.set_allowed_countries(["LV"])
    everywhere(@works, same({:fails, :no_country}))
  end

  defp arrange("one country of Mobile-ID", _owner) do
    :ok = Settings.set_allowed_countries(["LV", "EE"])
    everywhere(@works)
  end

  defp arrange("a cap of 0", _owner) do
    :ok = Settings.set_daily_cap(0)
    everywhere(same({:fails, :cap_zero}))
  end

  defp arrange("the cap of Smart-ID used up", _owner) do
    used_up(:smart_id)
    everywhere(same({:fails, :cap_used_up}), @works)
  end

  defp arrange("the cap of Mobile-ID used up", _owner) do
    used_up(:mobile_id)
    everywhere(@works, same({:fails, :cap_used_up}))
  end

  describe "the page and a visitor agree:" do
    for setup <- @setups do
      test setup, %{owner: owner, admin: admin} do
        expected = arrange(unquote(setup), owner)
        %{view: view} = open(admin)
        assert shown(view) == expected
        hold_against_a_visitor(expected)
      end
    end

    # Core closes the page itself on the next load, so it is said on the page that is open.
    test "the module off", %{admin: admin} do
      %{view: view} = open(admin)
      view |> element("#smart-id-switch-module") |> render_click()
      states = shown(view)
      assert states == everywhere(same({:hidden, :module_off}))
      hold_against_a_visitor(states)
    end

    test "a page on a host that the site does not know", %{admin: admin} do
      %{view: view} = open(admin, "stranger.example")
      states = shown(view)

      for method <- @methods do
        assert states[{method, "stranger.example"}] == same({:fails, :untrusted_host})
        for host <- @hosts, do: assert(states[{method, host}] == @works)
      end

      hold_against_a_visitor(states)
      assert has_element?(view, "li[data-host='stranger.example'][data-current=true]")
      refute has_element?(view, "li[data-host='#{@site}'][data-current=true]")
      assert has_element?(view, "li[data-host='#{@site}'][data-current=false]")
    end

    test "a host too long for the text on the phone, which is shorter for Mobile-ID", %{
      admin: admin
    } do
      long = String.duplicate("a", 47) <> ".example"
      longer = String.duplicate("b", 57) <> ".example"
      :ok = Settings.set_allowed_hosts([@site, @other, long, longer])
      %{view: view} = open(admin)
      states = shown(view)

      assert states[{:smart_id, long}] == @works
      assert states[{:mobile_id, long}] == same({:fails, :display_text})

      for method <- @methods,
          do: assert(states[{method, longer}] == same({:fails, :display_text}))

      hold_against_a_visitor(states)
    end
  end

  # A copy of the bundled certificates, for a test that damages one.
  defp certificates do
    dir = Path.join(System.tmp_dir!(), "smart-id-certs-#{System.unique_integer([:positive])}")
    on_exit(fn -> File.rm_rf!(dir) end)
    File.mkdir_p!(dir)

    File.cp_r!(
      Application.app_dir(:phoenix_kit_auth_smartid, "priv/certs"),
      Path.join(dir, "certs")
    )

    for method <- @methods, do: assert({:ok, _} = Preflight.site(:demo, method, priv_dir: dir))
    dir
  end

  test "bundled pins that were changed refuse the start, as the client would" do
    dir = certificates()
    File.write!(Path.join(dir, "certs/tls/demo/sid_demo_sk_ee_2026.pem"), "changed")
    assert Preflight.site(:demo, :smart_id, priv_dir: dir) == {:error, :pins_unavailable}
    assert {:ok, _config} = Preflight.site(:demo, :mobile_id, priv_dir: dir)
  end

  test "an anchor or an issuer that was changed refuses the start, as the verifier would" do
    for {file, damaged, other} <- [
          {"demo/test_root_g1r.pem", :smart_id, :mobile_id},
          {"mobile_id/demo/test_eid_q_2021e.pem", :mobile_id, :smart_id}
        ] do
      dir = certificates()
      File.write!(Path.join([dir, "certs", file]), "changed")
      assert Preflight.site(:demo, damaged, priv_dir: dir) == {:error, :trust_unavailable}
      assert {:ok, _config} = Preflight.site(:demo, other, priv_dir: dir)
    end
  end

  test "a pin is good to the last second TLS takes it" do
    for {method, last} <- [
          smart_id: ~U[2027-03-21 23:59:59.900000Z],
          mobile_id: ~U[2027-02-06 23:59:59.900000Z]
        ] do
      clock(last)
      assert {:ok, _config} = Preflight.site(:demo, method)
      clock(DateTime.add(last, 1))
      assert Preflight.site(:demo, method) == {:error, :pins_expired}
    end
  end

  test "a refusal of these is not charged: not to the cap, not to the address" do
    clock(~U[2027-04-01 00:00:00Z])

    input = %{
      binding_hash: Attempts.binding_hash("x"),
      host: @site,
      ip: "198.51.100.77",
      return_to: nil
    }

    for _ <- 1..30, do: assert(Flow.start(input) == {:error, :pins_expired})
    assert Limits.used_today(:demo, :smart_id) == 0

    clock(~U[2027-01-15 00:00:00Z])
    assert {:ok, _uuid} = Flow.start(input)
  end

  test "nor for Mobile-ID, whatever is typed: not to the number or the code either" do
    typed = %{phone: phone_fixture(), code: personal_code_fixture()}

    input = %{
      binding_hash: Attempts.binding_hash("y"),
      host: @site,
      ip: "198.51.100.78",
      return_to: nil
    }

    refused = fn category ->
      for typed <- [typed, %{phone: "", code: "nonsense"}], _ <- 1..30 do
        assert MobileIdFlow.start(Map.merge(input, typed)) == {:error, category}
      end
    end

    clock(~U[2027-04-01 00:00:00Z])
    refused.(:pins_expired)

    clock(~U[2027-01-15 00:00:00Z])
    :ok = Settings.set_allowed_countries(["LV"])
    refused.(:no_country)
    assert Limits.used_today(:demo, :mobile_id) == 0

    :ok = Settings.set_allowed_countries(["EE", "LT", "LV"])
    assert {:ok, _uuid} = MobileIdFlow.start(Map.merge(input, typed))
  end

  # What is wrong with the host is told before what was typed, and before anything is counted.
  test "a host the site is not served on is refused first, and nothing is charged" do
    input = %{
      binding_hash: Attempts.binding_hash("z"),
      host: "stranger.example",
      ip: "198.51.100.79",
      return_to: nil
    }

    typed = %{phone: phone_fixture(), code: personal_code_fixture()}
    nonsense = %{phone: "", code: "nonsense"}

    for _ <- 1..60 do
      assert Flow.start(input) == {:error, :untrusted_host}

      for typed <- [typed, nonsense],
          do: assert(MobileIdFlow.start(Map.merge(input, typed)) == {:error, :untrusted_host})
    end

    for method <- @methods, do: assert(Limits.used_today(:demo, method) == 0)

    # the same address, number and code, on a host of the site
    here = %{input | host: @site}
    assert {:ok, _uuid} = Flow.start(here)
    assert MobileIdFlow.start(Map.merge(here, nonsense)) == {:error, :invalid_input}
    assert {:ok, _uuid} = MobileIdFlow.start(Map.merge(here, typed))
  end

  # The calls of this process to the database while `fun` runs.
  defp queries(fun) do
    test = self()
    tracer = spawn_link(fn -> count(0, test) end)
    on = {Ecto.Adapters.Postgres, :execute, 5}
    :erlang.trace_pattern(on, true, [:local])
    :erlang.trace(test, true, [:call, {:tracer, tracer}])
    fun.()
    :erlang.trace(test, false, [:call])
    :erlang.trace_pattern(on, false, [:local])
    delivered = :erlang.trace_delivered(test)
    assert_receive {:trace_delivered, ^test, ^delivered}
    send(tracer, :done)
    assert_receive {:queries, n}
    n
  end

  defp count(n, test) do
    receive do
      {:trace, _pid, :call, _call} -> count(n + 1, test)
      :done -> send(test, {:queries, n})
    end
  end

  test "more hosts cost no more queries" do
    [one, five] =
      for n <- [1, 5] do
        :ok = Settings.set_allowed_hosts([@site | for(i <- 2..n//1, do: "h#{i}.example")])
        # the switches are in the cache of the node after this
        assert length(Status.lines(@site)) >= 2 * n
        queries(fn -> Status.lines(@site) end)
      end

    assert one > 0
    assert five == one
  end

  describe "a setting that cannot be read" do
    # Each read of the status fails once, the others work.
    test "is told as such, whichever it is, and nothing is told in its place" do
      # with nothing in the cache of the node the switches are read as well, and the reads are
      # the same ones each time
      read = fn ->
        PhoenixKit.Cache.clear(:settings)
        Status.lines(@site)
      end

      {whole, keys} = FailingRead.reads(read)

      decisive =
        for {key, n} <- Enum.with_index(keys, 1), FailingRead.decisive?(key), do: {n, key}

      asked = decisive |> Enum.map(&elem(&1, 1)) |> Enum.uniq()

      for key <-
            ~w(auth_smartid_enabled allow_registration auth_smartid_environment auth_smartid_allowed_hosts auth_smartid_allowed_countries
            auth_smartid_daily_cap auth_smartid_rp_name),
          do: assert(key in asked, key)

      countries = for {n, "auth_smartid_allowed_countries"} <- decisive, do: n
      unreadable = {:error, :settings_unreadable}

      ExUnit.CaptureLog.capture_log(fn ->
        told =
          for n <- countries,
              do: Enum.any?(FailingRead.fail(n, read), &(&1.countries == unreadable))

        assert true in told
      end)

      ExUnit.CaptureLog.capture_log(fn ->
        for {n, key} <- decisive, how <- [:raise, :exit] do
          answers =
            for line <- FailingRead.fail(n, read, how), do: {line.sign_in, line.registration}

          before = for line <- whole, do: {line.sign_in, line.registration}

          told = Enum.reject(answers, &(&1 == @works))
          # the accepted countries stand beside the state, and are no part of it
          if key != "auth_smartid_allowed_countries", do: assert({n, key, told} != {n, key, []})
          assert Enum.all?(before, &(&1 == @works))

          for {sign_in, registration} <- told,
              state <- [sign_in, registration],
              state != :works,
              do: assert({key, elem(state, 1)} == {key, :settings_unreadable})
        end
      end)
    end

    test "is told on the page, which stays", %{admin: admin} do
      %{view: view} = open(admin)
      answer = fn -> render_hook(view, "save_ocsp_mode", %{"ocsp" => %{"mode" => "enforce"}}) end
      answer.()
      {_html, keys} = FailingRead.reads(answer, view.pid)
      # the first one is that of the card of the lists; the status asks twice, for its own
      # words and as the start of Mobile-ID does
      [_card | status] =
        for {"auth_smartid_allowed_countries", nth} <- Enum.with_index(keys, 1), do: nth

      seen =
        for nth <- status do
          ExUnit.CaptureLog.capture_log(fn -> FailingRead.fail(nth, answer, :raise, view.pid) end)
          refute has_element?(view, "#smart-id-settings-unreadable")
          unread = has_element?(view, "li[data-method=smart_id][data-countries=unreadable]")

          if unread,
            do: assert(has_element?(view, "li[data-method=smart_id]", "countries cannot"))

          {shown(view), unread}
        end

      assert Enum.sort(seen) ==
               Enum.sort([
                 {everywhere(@works), true},
                 {everywhere(@works, same({:fails, :settings_unreadable})), false}
               ])
    end
  end

  test "opening the page asks SK nothing and counts nothing", %{admin: admin} do
    open(admin)
    production()
    open(admin)

    for stub <- [StubClient, StubMobileIdClient],
        do: assert({stub.start_count(), stub.poll_count()} == {0, 0})

    for environment <- [:demo, :prod],
        method <- @methods,
        do: assert(Limits.used_today(environment, method) == 0)

    assert Repo.aggregate(Attempt, :count) == 0
  end

  test "the state follows the switches at once", %{admin: admin} do
    %{view: view} = open(admin)
    assert shown(view) == everywhere(@works)

    view |> element("#smart-id-switch-method-registration") |> render_click()
    assert shown(view) == everywhere(registration(:registration_off), @works)

    view |> element("#smart-id-switch-mobile-id") |> render_click()

    assert shown(view) ==
             everywhere(registration(:registration_off), same({:hidden, :method_off}))

    view |> element("#smart-id-switch-method-registration") |> render_click()
    view |> element("#smart-id-switch-mobile-id") |> render_click()
    assert shown(view) == everywhere(@works)
  end

  describe "the accepted countries" do
    defp countries(view, method) do
      line = view |> render() |> LazyHTML.from_fragment()

      line =
        LazyHTML.query(line, "#smart-id-status li[data-method=#{method}][data-host='#{@site}']")

      LazyHTML.attribute(line, "data-countries")
    end

    test "stand beside the state, those of Mobile-ID only where it exists", %{admin: admin} do
      %{view: view} = open(admin)
      assert countries(view, :smart_id) == ["EE, LV, LT"]
      assert countries(view, :mobile_id) == ["EE, LT"]
      line = "#smart-id-status li[data-method=smart_id][data-host='#{@site}']"
      assert has_element?(view, line, "Accounts of: EE, LV, LT")
      assert has_element?(view, line <> " a[href='#smart-id-card-limits']")
    end

    test "are said as they are, also when nobody is of them, and the start is not refused", %{
      admin: admin
    } do
      :ok = Settings.set_allowed_countries(["XX"])
      %{view: view} = open(admin)
      assert shown(view) == everywhere(@works, same({:fails, :no_country}))
      hold_against_a_visitor(shown(view))
      assert countries(view, :smart_id) == ["XX"]
      # the reason says it already
      assert countries(view, :mobile_id) == []
      refute has_element?(view, "li[data-method=mobile_id]", "Accounts of:")
    end

    test "are not said of a method that is not shown", %{admin: admin} do
      :ok = Settings.set_method_enabled(:smart_id, false)
      %{view: view} = open(admin)
      assert countries(view, :smart_id) == []
      refute has_element?(view, "li[data-method=smart_id]", "Accounts of:")
    end
  end

  describe "the card" do
    test "with one host and everything in order is one line for each method", %{admin: admin} do
      Application.delete_env(:phoenix_kit, :canonical_host_resolver)
      %{view: view, html: html} = open(admin)
      assert Map.keys(shown(view)) == [{:mobile_id, @site}, {:smart_id, @site}]

      card = html |> LazyHTML.from_fragment() |> LazyHTML.query("#smart-id-status")

      lines =
        for line <- LazyHTML.query(card, "li"),
            do: for(span <- LazyHTML.query(line, "span"), do: LazyHTML.text(span))

      assert lines == [
               ["Smart-ID", @site, "Sign-in and registration:", "Works"],
               ["Mobile-ID", @site, "Sign-in and registration:", "Works"]
             ]
    end

    test "says what it does not know, and leads to the check that asks SK", %{admin: admin} do
      %{view: view} = open(admin)
      assert has_element?(view, "#smart-id-status-scope a[href='#smart-id-readiness-title']")
      assert has_element?(view, "#smart-id-card-environment #smart-id-readiness-title")
    end

    test "is the first of the page, and the others follow in their order", %{admin: admin} do
      %{html: html} = open(admin)

      headings =
        for heading <- html |> LazyHTML.from_fragment() |> LazyHTML.query("#smart-id-admin h2"),
            do: heading |> LazyHTML.text() |> String.trim()

      assert Enum.take(headings, 4) == ["Status", "Try it", "Switches", "Environment"]
    end

    test "has words of its own for every reason, and leads to a card that is there", %{
      admin: admin
    } do
      reasons = ~w(module_off method_off host_not_listed settings_unreadable sign_ups_closed
        registration_off organizations_only demo_without_owner no_owner prod_not_available
        invalid_environment identity_key_missing encryption_unavailable invalid_extra_pins
        pins_expired pins_unavailable trust_unavailable no_country display_text untrusted_host
        cap_used_up cap_zero)a

      texts = Enum.map(reasons, &StatusCard.reason_text/1)
      assert texts == Enum.uniq(texts)
      refute StatusCard.reason_text(:never_heard_of) in texts

      %{html: html} = open(admin)
      page = LazyHTML.from_fragment(html)

      for reason <- reasons do
        line = %{method: :smart_id, host: @site, current?: true, countries: {:ok, ["EE"]}}
        line = Map.merge(line, %{sign_in: {:fails, reason}, registration: {:hidden, reason}})
        card = render_component(&StatusCard.status/1, lines: [line]) |> LazyHTML.from_fragment()

        for "#" <> id <- card |> LazyHTML.query("a") |> LazyHTML.attribute("href"),
            do: assert(page |> LazyHTML.query("##{id}") |> Enum.count() == 1, id)
      end
    end
  end

  describe "a holder of the permission who is not an Owner" do
    test "sees the card, and nothing of a contract reaches the page or its process", %{
      admin: admin
    } do
      production()
      %{view: view, html: html} = open(admin)
      assert shown(view) == everywhere(@works)

      {:ok, key} = Settings.identity_key()
      state = view.pid |> :sys.get_state() |> :erlang.term_to_binary()

      for secret <- [@uuid, @mobile_uuid, key] do
        refute html =~ secret
        refute render(view) =~ secret
        assert :binary.match(state, secret) == :nomatch
      end

      # the search finds what is there
      assert :binary.match(state, "Shop Smart-ID") != :nomatch
      card = view |> element("#smart-id-status") |> render()
      refute card =~ "Shop"
    end
  end

  describe "how to try the demo" do
    test "mentions the methods that are on, and is gone when none is", %{admin: admin} do
      %{view: view} = open(admin)
      assert has_element?(view, "#smart-id-try-it", "+37200000766")
      assert has_element?(view, "#smart-id-try-it", "60001019906")
      assert has_element?(view, "#smart-id-try-smart-id")

      view |> element("#smart-id-switch-method") |> render_click()
      refute has_element?(view, "#smart-id-try-smart-id")
      assert has_element?(view, "#smart-id-try-mobile-id")

      view |> element("#smart-id-switch-method") |> render_click()
      view |> element("#smart-id-switch-mobile-id") |> render_click()
      assert has_element?(view, "#smart-id-try-smart-id")
      refute has_element?(view, "#smart-id-try-mobile-id")

      view |> element("#smart-id-switch-method") |> render_click()
      refute has_element?(view, "#smart-id-try-it")
    end

    test "is gone with the module", %{admin: admin} do
      %{view: view} = open(admin)
      view |> element("#smart-id-switch-module") |> render_click()
      refute has_element?(view, "#smart-id-try-it")
    end

    defp login_links(view) do
      links = view |> element("#smart-id-try-login") |> render() |> LazyHTML.from_fragment()
      links |> LazyHTML.query("a") |> LazyHTML.attribute("href")
    end

    test "is one sentence while every attempt would be refused", %{admin: admin} do
      Application.put_env(:phoenix_kit_auth_smartid, :identity_key, "too short")
      %{view: view} = open(admin)
      assert has_element?(view, "#smart-id-try-it #smart-id-try-not-yet")
      refute has_element?(view, "#smart-id-try-it li")
      refute has_element?(view, "#smart-id-try-it a")
    end

    test "has the steps of a method only where it works", %{admin: admin} do
      used_up(:smart_id)
      %{view: view} = open(admin)
      refute has_element?(view, "#smart-id-try-smart-id")
      assert has_element?(view, "#smart-id-try-mobile-id")
      refute has_element?(view, "#smart-id-try-not-yet")
    end

    test "leads to a host where it works, by the site's own address", %{admin: admin} do
      login = Routes.path("/users/log-in")
      assert URI.parse(Routes.base_url()).host == @site

      # this one works: its own page
      assert login_links(open(admin, @other).view) == [login]

      # another one of the site
      :ok = Settings.set_allowed_hosts([@site])
      assert login_links(open(admin, @other).view) == [Routes.base_url() <> login]

      # that of a language, which has no segment there, with the port the resolver names
      :ok = Settings.set_allowed_hosts([@other])
      assert login_links(open(admin).view) == ["https://#{@other}:4443" <> login]
      store("site_url", "http://#{@site}")
      assert login_links(open(admin).view) == ["http://#{@other}:4443" <> login]

      # one the owner listed: as the address of the site
      :ok = Settings.set_allowed_hosts(["shop.example"])
      store("site_url", "http://#{@site}:4004")
      assert login_links(open(admin).view) == ["http://shop.example:4004" <> login]
    end

    # core's form refuses such an address, a direct write does not
    test "leads to a listed host when the site's own address has no scheme", %{admin: admin} do
      login = Routes.path("/users/log-in")
      :ok = Settings.set_allowed_hosts(["shop.example"])

      for address <- [@site, "#{@site}:4004"] do
        store("site_url", address)
        %{view: view} = open(admin)
        assert has_element?(view, "#smart-id-card-switches")
        assert login_links(view) == [Routes.canonical_scheme() <> "://shop.example" <> login]
      end
    end

    test "leads to the host of a language without the language of this page in the path" do
      {:ok, _} = Languages.enable_system()
      {:ok, _} = Languages.add_language("de-DE")
      :ok = Settings.set_allowed_hosts([@other])
      none = Routes.path("/users/log-in", locale: :none)
      Gettext.put_locale(PhoenixKitWeb.Gettext, "de")
      assert Routes.path("/users/log-in") != none

      assert [%{url: url}, %{url: url}] = Status.trials(Status.lines(@site))
      assert url == "https://#{@other}:4443" <> none
      assert [%{url: url}, _] = Status.trials(Status.lines(@other))
      assert url == Routes.path("/users/log-in")
    end

    test "names the method beside a log-in page that is only for it", %{admin: admin} do
      # too long for the text of Mobile-ID, not for that of Smart-ID
      long = String.duplicate("a", 47) <> ".example"
      :ok = Settings.set_allowed_hosts([long, @other])
      %{view: view} = open(admin, long)
      login = Routes.path("/users/log-in")
      assert login_links(view) == [login, "https://#{@other}:4443" <> login]
      assert has_element?(view, "#smart-id-try-login", "Smart-ID")
      assert has_element?(view, "#smart-id-try-login", "Mobile-ID")
    end

    test "goes on to the end: the mail, or the profile where nobody can register", %{
      admin: admin
    } do
      key = :magic_link_for_registration_expiry_minutes
      previous = Application.fetch_env(:phoenix_kit, key)
      Application.put_env(:phoenix_kit, key, 47)

      on_exit(fn ->
        case previous do
          {:ok, minutes} -> Application.put_env(:phoenix_kit, key, minutes)
          :error -> Application.delete_env(:phoenix_kit, key)
        end
      end)

      %{view: view} = open(admin)
      assert has_element?(view, "#smart-id-try-register", "47 minutes")
      refute has_element?(view, "#smart-id-try-connect")

      view |> element("#smart-id-switch-method-registration") |> render_click()
      assert has_element?(view, "#smart-id-try-register", "Mobile-ID")
      assert has_element?(view, "#smart-id-try-connect", "Smart-ID")
      refute has_element?(view, "#smart-id-try-connect", "Mobile-ID")

      view |> element("#smart-id-switch-mobile-id-registration") |> render_click()
      refute has_element?(view, "#smart-id-try-register")
      # the words of the button of that page
      assert has_element?(view, "#smart-id-try-connect", "I already have an account")
    end

    test "names all who cannot use test identities", %{admin: admin} do
      # holds a permission, and is neither Owner nor Admin
      assert Policy.check(admin, :demo) == {:error, :privileged_in_demo}
      assert has_element?(open(admin).view, "#smart-id-try-it", "can open the admin area")
    end

    test "links to SK open in a new tab and tell it nothing", %{admin: admin} do
      %{html: html} = open(admin)
      links = html |> LazyHTML.from_fragment() |> LazyHTML.query("#smart-id-try-it a")
      outside = LazyHTML.query(links, "a[target=_blank][rel='noopener noreferrer']")

      assert LazyHTML.attribute(outside, "href") == [
               "https://sk-eid.github.io/smart-id-documentation/demo.html",
               "https://sid.demo.sk.ee/portal/login",
               "https://demo.sk.ee/upload_cert/"
             ]

      assert LazyHTML.attribute(links, "href") -- LazyHTML.attribute(outside, "href") ==
               [Routes.path("/users/log-in")]
    end

    test "says that SK refuses until the upload only while the check is made", %{admin: admin} do
      %{view: view} = open(admin)
      assert has_element?(view, "#smart-id-try-refused")
      view |> form("#smart-id-ocsp-form", ocsp: %{mode: "off"}) |> render_submit()
      assert has_element?(view, "#smart-id-try-smart-id")
      refute has_element?(view, "#smart-id-try-refused")
    end

    test "is on no page of production, nor of an unknown environment", %{admin: admin} do
      production()
      %{view: view, html: html} = open(admin)
      refute has_element?(view, "#smart-id-try-it")

      for demo <- ["demo.sk.ee", "smart-id-documentation", "+37200000766"],
          do: refute(html =~ demo)

      store("auth_smartid_environment", "staging")
      refute has_element?(open(admin).view, "#smart-id-try-it")
    end

    test "says what README.md says" do
      readme = File.read!("README.md")

      for fact <- [
            "+37200000766",
            "60001019906",
            "https://sid.demo.sk.ee/portal/login",
            "https://demo.sk.ee/upload_cert/",
            "https://sk-eid.github.io/smart-id-documentation/demo.html"
          ],
          do: assert(readme =~ fact, fact)
    end
  end

  test "the tab stands right after Authorization in core's own list" do
    start_supervised!(Registry)
    _ = :sys.get_state(Registry)
    tabs = Registry.get_admin_tabs(include_hidden: true)
    ids = for %{parent: :admin_settings, id: id} <- tabs, do: id
    at = Enum.find_index(ids, &(&1 == :admin_settings_authorization))
    assert Enum.at(ids, at + 1) == :admin_settings_auth_smartid
  end
end
