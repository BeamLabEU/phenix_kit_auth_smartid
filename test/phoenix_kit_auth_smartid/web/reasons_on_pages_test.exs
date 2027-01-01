defmodule PhoenixKitAuthSmartID.Web.ReasonsOnPagesTest do
  # What a page says of a refusal, from SK's answer to the text: that Mobile-ID says one
  # thing whatever SK answers, that the demo explains a certificate it does not know, and
  # that no page of production points to SK's demo. (`reason_test.exs` has the table.)
  use PhoenixKitAuthSmartID.WebCase

  import ExUnit.CaptureLog

  alias PhoenixKit.Users.Auth
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Test.FailingRead
  alias PhoenixKitAuthSmartID.Web.Flow

  @failed "Mobile-ID did not work. Check the phone number and the personal code, keep the phone on and in coverage, and enter PIN1 when it asks. If it keeps failing, wait ten minutes."
  @demo_hosts ["sid.demo.sk.ee", "demo.sk.ee"]
  @verifier "XtPfaGa8JnGtYrJjboooUf0KfY9sMEHrWFpSQrsUv9c"

  setup do
    {:ok, _} = start_supervised(PhoenixKit.ModuleRegistry)
    :ok = Settings.set_method_enabled(:mobile_id, true)
    :ok
  end

  defp profile, do: Routes.path("/profile/settings/smart-id")

  defp profile_of(user) do
    {:ok, view, _html} = build_conn() |> log_in(user) |> with_peer() |> live(profile())
    view
  end

  defp sign_in_page(:smart_id) do
    {browser, _binding, _to} = start_browser(build_conn())
    {:ok, view, _html} = live(browser, smart_path("/users/smart-id/qr"))
    view
  end

  defp sign_in_page(:mobile_id) do
    browser =
      build_conn() |> get(smart_path("/users/mobile-id/start")) |> recycle() |> with_peer()

    {:ok, view, _html} = live(browser, smart_path("/users/mobile-id/new"))
    view
  end

  defp flow(extra) do
    Application.put_env(
      :phoenix_kit_auth_smartid,
      :test_flow,
      StubClient.flow_config(StubMobileIdClient.flow_config(extra))
    )
  end

  # ── Mobile-ID says one thing ─────────────────────────────────────────────

  describe "Mobile-ID" do
    # How each outcome comes about: {name, what SK's client is told before the submit,
    # what happens while the page waits (nil: refused at the start)}.
    defp outcomes do
      results =
        for result <- ~w(TIMEOUT NOT_MID_CLIENT USER_CANCELLED SIGNATURE_HASH_MISMATCH
                         PHONE_ABSENT DELIVERY_ERROR SIM_ERROR SOMETHING_NEW),
            do: {result, fn -> :ok end, fn -> StubMobileIdClient.end_with(result) end}

      # the HTTP answers of SK that may depend on what was typed: that is SK's to know
      starts =
        for status <- ~w(bad_request not_found server_error unexpected_response)a,
            do: {status, fn -> StubMobileIdClient.fail_next_start(status) end, nil}

      polls =
        for status <- ~w(not_found server_error)a,
            do: {{:poll, status}, fn -> :ok end, fn -> StubMobileIdClient.poll_error(status) end}

      # what is found out after the person has confirmed
      certificates =
        for status <- [:revoked, :unknown, :not_issued] do
          {{:ocsp, status}, fn -> check_revocation(status: status) end,
           fn -> StubMobileIdClient.approve(leaf: naming_responder()) end}
        end

      unreachable =
        {{:ocsp, :unreachable}, fn -> check_revocation(:unreachable) end,
         fn -> StubMobileIdClient.approve(leaf: naming_responder()) end}

      somebody_else =
        {:somebody_else, fn -> :ok end,
         fn -> StubMobileIdClient.approve(serial: "PNOEE-#{personal_code_fixture()}") end}

      results ++ starts ++ polls ++ certificates ++ [unreachable, somebody_else]
    end

    defp naming_responder, do: StubMobileIdClient.naming_responder("http://aia.demo.sk.ee/test")

    defp check_revocation(:unreachable),
      do: check_revocation(fn _url, _request -> {:error, :ocsp_unreachable} end)

    defp check_revocation(opts) when is_list(opts),
      do: opts |> StubMobileIdClient.responder() |> check_revocation()

    defp check_revocation(fetch) when is_function(fetch) do
      list = StubMobileIdClient.crl()
      flow(revocation: nil, ocsp_fetch: fetch, crl_fetch: fn _url -> {:ok, list} end, poll_ms: 5)
    end

    # A page of its own for every outcome, `place` as in `open_form/1`.
    defp after_outcome(place, {_name, before, meanwhile}) do
      StubMobileIdClient.approve_nobody()
      flow(poll_ms: 5)
      {view, form, _user} = open_form(place)
      before.()
      type(view, form, phone_fixture(), personal_code_fixture())

      if meanwhile do
        eventually(fn -> has_element?(view, "#mobile-id-waiting") end)
        meanwhile.()
      end

      eventually(fn -> has_element?(view, form) end)
      body(place, view)
    end

    defp open_form(:sign_in), do: {sign_in_page(:mobile_id), "#mobile-id-form", nil}

    defp open_form(:profile) do
      user = confirmed_user_fixture()
      {profile_of(user), "#mobile-id-connect-form", user}
    end

    defp type(view, form, phone, code) do
      view |> form(form, %{phone: phone, code: code}) |> render_submit()
      settled(view)
    end

    # The whole of what the module draws, but the ids LiveView numbers.
    defp body(:sign_in, view) do
      assert has_element?(view, "#mobile-id-reason", @failed)
      view |> render() |> comparable("#mobile-id-start")
    end

    defp body(:profile, view) do
      assert has_element?(view, "#smart-id-message", @failed)
      view |> render() |> comparable("#smart-id-profile")
    end

    defp comparable(html, selector) do
      box = html |> LazyHTML.from_fragment() |> LazyHTML.query(selector) |> LazyHTML.to_html()
      assert box != ""
      String.replace(box, ~r/ (?:data-phx|phx-ref)[\w-]*="[^"]*"/, "")
    end

    for place <- [:sign_in, :profile] do
      test "#{place}: the body is one for every outcome of SK and for the limits" do
        place = unquote(place)

        {bodies, log} =
          with_log(fn ->
            ended =
              for outcome <- outcomes(), do: {elem(outcome, 0), after_outcome(place, outcome)}

            ended ++ [phone_limit: limited(place, :phone), code_limit: limited(place, :code)]
          end)

        [{_name, one} | _] = bodies
        for {name, body} <- bodies, do: assert({name, body} == {name, one})

        # each came about as it says, and the log has them apart
        for category <- ~w(not_mid_client phone_absent session_timeout end_result_not_ok
                           ocsp_revoked ocsp_unknown ocsp_not_issued ocsp_unreachable
                           identity_mismatch poll_failed:server_error),
            do: assert(log =~ "attempt refused (#{category})", category)
      end
    end

    # The number, or the code, has used up its limit on other pages.
    defp limited(place, which) do
      StubMobileIdClient.approve_nobody()
      {view, form, _user} = open_form(place)
      phone = phone_fixture()
      code = personal_code_fixture()

      case which do
        :phone -> for _ <- 1..3, do: :ok = PhoenixKitAuthSmartID.Limits.check_phone(phone)
        :code -> for _ <- 1..5, do: :ok = PhoenixKitAuthSmartID.Limits.check_code(code)
      end

      asked = StubMobileIdClient.start_count()
      type(view, form, phone, code)
      assert StubMobileIdClient.start_count() == asked
      body(place, view)
    end

    test "what was typed wrongly, and what the site cannot do, are told apart" do
      for {place, id, away} <- [
            {:sign_in, "#mobile-id-reason", "Sign in another way."},
            {:profile, "#smart-id-message", "Try again later."}
          ] do
        {view, form, _user} = open_form(place)
        type(view, form, "+372 12", "123")
        assert has_element?(view, id, "Check the country prefix of the number and all 11 digits")
        assert has_element?(view, form)

        for of_the_site <- [:transport, :maintenance, :unauthorized, :forbidden, :client_too_old] do
          {view, form, _user} = open_form(place)
          StubMobileIdClient.fail_next_start(of_the_site)
          type(view, form, phone_fixture(), personal_code_fixture())
          assert has_element?(view, id, "Mobile-ID is not available right now. " <> away)
        end
      end
    end

    # The number's limit is asked before the cap: a page that told the two apart would say
    # whether the number has been used today.
    test "a cap that is reached says the same whether the number has a limit left or not" do
      :ok = Settings.set_daily_cap(1)

      for {place, id} <- [{:sign_in, "#mobile-id-reason"}, {:profile, "#smart-id-message"}] do
        used = phone_fixture()
        for _ <- 1..3, do: :ok = PhoenixKitAuthSmartID.Limits.check_phone(used)

        pages = for phone <- [used, phone_fixture()], do: {open_form(place), phone}
        :ok = PhoenixKitAuthSmartID.Limits.reserve_session(:demo, :mobile_id, cap: 9)

        [one, other] =
          for {{view, form, _user}, phone} <- pages do
            type(view, form, phone, personal_code_fixture())
            view |> element(id) |> render()
          end

        assert one == other
        assert one =~ "Mobile-ID is not available right now."
        Repo.delete_all(PhoenixKitAuthSmartID.Schemas.Counter)
      end
    end
  end

  test "a list of countries that cannot be read says the same whatever SK answers" do
    pages =
      for answer <- [
            &StubMobileIdClient.approve/0,
            fn -> StubMobileIdClient.end_with("NOT_MID_CLIENT") end,
            fn -> StubMobileIdClient.end_with("USER_CANCELLED") end
          ] do
        StubMobileIdClient.approve_nobody()
        {view, form, _user} = open_form(:profile)
        type(view, form, phone_fixture(), personal_code_fixture())
        eventually(fn -> has_element?(view, "#mobile-id-waiting") end)
        poller = poller_with_unread_answer(StubMobileIdClient, answer)
        ref = Process.monitor(poller)

        verify = fn ->
          PhoenixKit.Cache.clear(:settings)
          :sys.resume(poller)
          assert_receive {:DOWN, ^ref, :process, _pid, _reason}, 5_000
        end

        nth = countries_read()
        log = capture_log(fn -> FailingRead.fail(nth, verify, :raise, poller) end)
        assert log =~ "link attempt refused (settings_unreadable)"
        eventually(fn -> has_element?(view, "#smart-id-message") end)
        view |> element("#smart-id-message") |> render()
      end

    assert [one] = Enum.uniq(pages)
    assert one =~ "Mobile-ID is not available right now."
  end

  # Which read of a verification is the one of the countries.
  defp countries_read do
    {:ok, attempt} =
      Attempts.create_mobile_id(mobile_id_session_fixture(), %{
        binding: Attempts.new_binding(),
        environment: :demo
      })

    {_expectation, keys} =
      FailingRead.reads(fn ->
        PhoenixKit.Cache.clear(:settings)
        Attempts.expectation(attempt)
      end)

    Repo.delete!(attempt)
    Enum.find_index(keys, &(&1 == "auth_smartid_allowed_countries")) + 1
  end

  # ── the certificate SK's demo does not know ──────────────────────────────

  @prod_uuid "11111111-2222-4333-8444-555555555555"

  # As it is when it runs there; the switch itself asks SK whether it can be made.
  defp site_in_production do
    :ok = Settings.set_prod_rp_uuid(@prod_uuid)
    :ok = Settings.set_prod_rp_name("Shop")
    :ok = Settings.set_mobile_id_prod_rp_uuid(@prod_uuid)
    :ok = Settings.set_mobile_id_prod_rp_name("Shop")
    {:ok, _} = PhoenixKit.Settings.update_setting("auth_smartid_environment", "prod")
    assert {:ok, :prod} = Settings.environment()
    :ok
  end

  defp responder_url(:demo), do: "http://aia.demo.sk.ee/test"
  defp responder_url(:prod), do: "http://aia.sk.ee/test"

  defp scheme(:demo), do: "smart-id-demo"
  defp scheme(:prod), do: "smart-id"

  # SK answers of the next Smart-ID certificate what `opts` say.
  defp certificate(environment, opts) do
    fetch = StubClient.ask_responder(responder_url(environment), opts)
    flow(revocation: nil, ocsp_fetch: fetch, poll_ms: 5)
  end

  defp refused_page(:sign_in, environment, before_answer) do
    view = sign_in_page(:smart_id)
    view |> element("#smart-id-show-qr") |> render_click()
    eventually(fn -> has_element?(view, "#smart-id-qr svg") end)
    before_answer.()
    StubClient.approve(scheme: scheme(environment))
    eventually(fn -> has_element?(view, "#smart-id-reason") end)
    render(view)
  end

  defp refused_page(:profile, environment, before_answer) do
    view = profile_of(confirmed_user_fixture())
    view |> element("#smart-id-connect") |> render_click()
    eventually(fn -> has_element?(view, "#smart-id-qr svg") end)
    before_answer.()
    StubClient.approve(scheme: scheme(environment))
    eventually(fn -> has_element?(view, "#smart-id-message") end)
    render(view)
  end

  defp refused_page(:callback, environment, before_answer) do
    binding = Attempts.new_binding()
    value = Attempts.new_callback_value()
    {:ok, config} = Settings.client_config(environment)

    {:ok, session} =
      StubClient.start_anonymous_device_link_auth(config,
        display_text: "Sign in to www.example.com",
        initial_callback_url: Flow.callback_url("www.example.com", value)
      )

    {:ok, _attempt} =
      Attempts.create(session, %{
        binding: binding,
        environment: environment,
        callback_value: value
      })

    digest = fn data -> :crypto.hash(:sha256, data) |> Base.url_encode64(padding: false) end

    before_answer.()

    StubClient.approve(
      scheme: scheme(environment),
      flow_type: "Web2App",
      user_challenge: digest.(@verifier)
    )

    query =
      URI.encode_query(%{
        "value" => value,
        "sessionSecretDigest" => digest.(Base.decode64!(session.session_secret)),
        "userChallengeVerifier" => @verifier
      })

    build_conn()
    |> with_session(%{"smart_id_binding" => binding})
    |> get(smart_path("/users/smart-id/callback") <> "?" <> query)
    |> html_response(400)
  end

  defp refused_page(:link_callback, environment, before_answer) do
    user = confirmed_user_fixture()
    browser = build_conn() |> log_in(user) |> with_peer()
    {:ok, view, _html} = live(browser, profile())
    view |> element("#smart-id-connect") |> render_click()
    eventually(fn -> has_element?(view, "#smart-id-open-app") end)
    [attempt] = Repo.all(from(a in Attempt, where: a.user_uuid == ^user.uuid))
    stop_pollers()
    before_answer.()
    approve_in_app(scheme: scheme(environment))
    conn = get(browser, app_return(attempt))
    {:ok, view, _html} = conn |> recycle() |> with_peer() |> live(redirected_to(conn))
    assert has_element?(view, "#smart-id-message")
    render(view)
  end

  # `before_answer` runs while SK is asked about the certificate.
  defp after_answer(place, environment, opts, before_answer \\ fn -> :ok end) do
    StubClient.approve_nobody()
    certificate(environment, opts)
    log = fn -> send(self(), {:page, refused_page(place, environment, before_answer)}) end
    log = capture_log([level: :info], fn -> with_info(log) end)
    assert_received {:page, page}
    {page, log}
  end

  defp with_info(fun) do
    level = Logger.level()
    Logger.configure(level: :info)

    try do
      fun.()
    after
      Logger.configure(level: level)
    end
  end

  defp hrefs(html, id) do
    html |> LazyHTML.from_document() |> LazyHTML.query(id) |> LazyHTML.attribute("href")
  end

  @places [:sign_in, :callback, :profile, :link_callback]
  @revoked "SK ID Solutions says that this certificate is revoked. Look in the Smart-ID app or ask SK ID Solutions."

  describe "a certificate that SK never issued" do
    for place <- @places do
      test "#{place}, in the demo: how to make it known" do
        # SK's demo sends the extension of RFC 6960 for one of its issuing CAs only
        for extended <- [true, false] do
          opts = [status: :not_issued, extended_revoke: extended]
          {page, log} = after_answer(unquote(place), :demo, opts)

          assert log =~ "refused (ocsp_not_issued)"
          assert page =~ "demo does not know this certificate."

          assert hrefs(
                   page,
                   "#smart-id-demo-certificate a[target='_blank'][rel='noopener noreferrer']"
                 ) == [
                   "https://sid.demo.sk.ee/portal/login",
                   "https://demo.sk.ee/upload_cert/"
                 ]
        end
      end

      test "#{place}, in the demo: an ordinary revocation is not explained away" do
        for opts <- [
              [status: :revoked],
              [status: :not_issued, revocation_reason: :keyCompromise],
              [status: :not_issued, revoked_at: ~U[2001-01-01 00:00:00Z]]
            ] do
          {page, log} = after_answer(unquote(place), :demo, opts)
          assert log =~ "refused (ocsp_revoked)"
          assert page =~ @revoked
          refute page =~ "smart-id-demo-certificate"
        end
      end

      # the page of an attempt that was started before the switch is one of production
      test "#{place}, in the demo until the site is switched: an ordinary revocation" do
        {page, log} =
          after_answer(unquote(place), :demo, [status: :not_issued], &site_in_production/0)

        assert log =~ "refused (ocsp_not_issued)"
        assert page =~ @revoked
        for host <- @demo_hosts, do: refute(page =~ host)
      end

      test "#{place}, in production: an ordinary revocation" do
        site_in_production()
        {page, log} = after_answer(unquote(place), :prod, status: :not_issued)

        assert log =~ "refused (ocsp_not_issued)"
        assert page =~ @revoked
        for host <- @demo_hosts, do: refute(page =~ host)
      end
    end

    test "an answer of `unknown` is not a revocation" do
      {page, log} = after_answer(:sign_in, :demo, status: :unknown)
      assert log =~ "refused (ocsp_unknown)"

      assert page =~
               "SK ID Solutions did not confirm this certificate. Try again, or ask SK ID Solutions."

      assert page =~ "smart-id-retry"
    end
  end

  # ── every page of the module ─────────────────────────────────────────────

  # {name, html} of each page in the state it is opened in.
  defp every_page(environment) do
    owner = owner_fixture()
    {:ok, owner} = Auth.admin_confirm_user(owner)
    admin = build_conn() |> log_in(owner) |> with_peer()
    {:ok, settings, _html} = live(admin, Routes.path("/admin/settings/smart-id"))

    finished = fn identity ->
      binding = Attempts.new_binding()
      token = verified_token(binding, identity, environment: environment)

      build_conn()
      |> with_session(%{"smart_id_binding" => binding})
      |> with_peer()
      |> get(smart_path("/users/smart-id/finish") <> "?token=" <> token)
      |> shown_page()
    end

    nobody = fn ->
      identity_fixture(
        canonical: "PNOEE-4#{System.unique_integer([:positive])}",
        environment: environment
      )
    end

    form = finished.(nobody.())
    assert form.resp_body =~ "smart-id-register-form"
    address = "page-#{System.unique_integer([:positive])}@example.com"

    mailbox =
      form
      |> recycle()
      |> with_peer()
      |> post(smart_path("/users/smart-id/register"), %{"email" => address})

    assert mailbox.resp_body =~ "smart-id-check-mailbox"

    :ok = Settings.set_registration_enabled(:smart_id, false)
    not_connected = finished.(nobody.())
    :ok = Settings.set_registration_enabled(:smart_id, true)
    assert not_connected.resp_body =~ "smart-id-unknown-identity"

    unanswered = get(build_conn(), smart_path("/users/smart-id/callback") <> "?value=none")
    assert unanswered.resp_body =~ "smart-id-other-browser"

    refused = get(build_conn(), smart_path("/users/smart-id/register/confirm") <> "?token=none")
    assert refused.resp_body =~ "smart-id-registration-refused"

    [
      settings: render(settings),
      profile: render(profile_of(confirmed_user_fixture())),
      sign_in: render(sign_in_page(:smart_id)),
      mobile_id: render(sign_in_page(:mobile_id)),
      log_in: build_conn() |> get(smart_path("/users/log-in")) |> html_response(200),
      register: build_conn() |> get(smart_path("/users/register")) |> html_response(200),
      form: form.resp_body,
      mailbox: mailbox.resp_body,
      not_connected: not_connected.resp_body,
      other_browser: unanswered.resp_body,
      registration_refused: refused.resp_body
    ] ++
      for path <- ["/users/smart-id/finish", "/users/mobile-id/finish"] do
        {path, build_conn() |> get(smart_path(path)) |> html_response(400)}
      end
  end

  test "no page of production names a host of SK's demo" do
    site_in_production()

    for {name, page} <- every_page(:prod), host <- @demo_hosts do
      refute page =~ host, "#{name} names #{host}"
    end
  end

  test "the settings page explains the demo's responder in the demo" do
    assert every_page(:demo)[:settings] =~ "demo.sk.ee/upload_cert"
  end
end
