defmodule PhoenixKitAuthSmartID.Web.MobileIdSignInLiveTest do
  # The Mobile-ID page and the flow behind it, against the stubbed SK client:
  # nothing paid on mount, one session per submit, the verification code, one
  # message for every answer of SK, the limits counted before SK is asked, the
  # finish through the one-time token, and no phone number or personal code
  # anywhere it should not be.
  use PhoenixKitAuthSmartID.WebCase

  alias Ecto.Adapters.SQL
  alias PhoenixKit.Users.Roles
  alias PhoenixKitAuthSmartID.Limits
  alias PhoenixKitAuthSmartID.MobileId
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Web.MobileIdFlow
  alias PhoenixKitAuthSmartID.Web.Poller

  @page "/users/mobile-id/new"
  @failed "Mobile-ID did not work. Check the phone number and the personal code, keep the phone on and in coverage, and enter PIN1 when it asks. If it keeps failing, wait ten minutes."
  @unavailable "Mobile-ID is not available right now. Sign in another way."
  @check_input "This phone number or personal code cannot be used. Check the country prefix of the number and all 11 digits of the code."

  setup do
    :ok = Settings.set_method_enabled(:mobile_id, true)
    %{phone: phone_fixture(), code: personal_code_fixture()}
  end

  defp open(conn, query \\ "") do
    start = get(conn, smart_path("/users/mobile-id/start") <> query)
    assert redirected_to(start) =~ smart_path(@page)
    binding = Plug.Conn.get_session(start, "smart_id_binding")
    browser = start |> recycle() |> with_peer()
    {:ok, view, html} = live(browser, smart_path(@page) <> query)
    %{view: view, html: html, browser: browser, binding: binding}
  end

  defp submit(view, phone, code) do
    view |> form("#mobile-id-form", %{phone: phone, code: code}) |> render_submit()
    settled(view)
  end

  defp attempt!, do: Repo.one!(Attempt)

  defp waiting(view), do: eventually(fn -> has_element?(view, "#mobile-id-waiting") end)

  defp failed(view), do: eventually(fn -> has_element?(view, "#mobile-id-error") end)

  defp shown_code(view),
    do:
      eventually(fn ->
        text = view |> element("#mobile-id-verification-code") |> render() |> text_of()
        if text =~ ~r/\A\d{4}\z/, do: text
      end)

  defp text_of(html), do: html |> LazyHTML.from_fragment() |> LazyHTML.text() |> String.trim()

  defp message(view), do: view |> element("#mobile-id-reason") |> render() |> text_of()

  describe "mount" do
    test "creates no SK session and no attempt", %{conn: conn} do
      %{view: view, html: html} = open(conn)

      assert has_element?(view, "#mobile-id-form")
      assert has_element?(view, "#mobile-id-phone")
      assert has_element?(view, "#mobile-id-code")
      assert has_element?(view, "#mobile-id-submit")
      refute has_element?(view, "#mobile-id-waiting")
      refute html =~ "mobile-id-error"

      assert StubMobileIdClient.start_count() == 0
      assert Repo.aggregate(Attempt, :count) == 0
    end

    test "the form never leaves a typed value in a URL or in the server's state", %{conn: conn} do
      %{html: html} = open(conn)
      document = LazyHTML.from_fragment(html)

      [form] = LazyHTML.to_tree(LazyHTML.query(document, "#mobile-id-form"))
      {"form", attributes, _children} = form
      attributes = Map.new(attributes)

      # a browser without JavaScript would otherwise submit by GET, with the values in the URL
      assert attributes["method"] == "post"
      assert attributes["phx-submit"] == "start"
      refute Map.has_key?(attributes, "phx-change")

      # nothing is pre-filled
      refute html =~ ~r/<input[^>]*\svalue=/
      assert html =~ ~s(autocomplete="off")
    end

    test "a page without a binding shows the one message and a way to start", %{conn: conn} do
      {:ok, view, _html} = live(conn |> with_session() |> with_peer(), smart_path(@page))

      assert has_element?(view, "#mobile-id-unavailable")
      refute has_element?(view, "#mobile-id-form")
      assert has_element?(view, "#mobile-id-restart")
      assert StubMobileIdClient.start_count() == 0
    end

    test "the DEMO marker is visible in the demo environment", %{conn: conn} do
      %{view: view} = open(conn)
      assert has_element?(view, "#mobile-id-demo-badge", "DEMO")
    end
  end

  describe "the submit" do
    test "creates one session, sends SK what it needs and shows the verification code",
         %{conn: conn, phone: phone, code: code} do
      %{view: view} = open(conn)
      submit(view, phone, code)
      waiting(view)

      assert StubMobileIdClient.start_count() == 1
      [sent] = StubMobileIdClient.start_params()

      assert sent.phone_number == phone
      assert sent.national_identity_number == code
      assert sent.hash_type == :sha256
      assert byte_size(sent.hash) == 32
      assert sent.language == "ENG"
      assert sent.display_text == "Sign in to www.example.com"

      # the code on the page is the one the phone shows for the hash it was sent
      assert shown_code(view) == MobileId.verification_code(sent.hash)
    end

    test "every submit signs a different, fresh hash", %{conn: conn, code: code} do
      %{view: view} = open(conn)
      submit(view, phone_fixture(), code)
      waiting(view)
      submit_again_after_cancel(view, phone_fixture(), code)

      hashes = Enum.map(StubMobileIdClient.start_params(), & &1.hash)
      assert length(hashes) == 2
      assert length(Enum.uniq(hashes)) == 2
    end

    test "the phone number is written as the prefix and digits, with spaces and dashes taken out",
         %{conn: conn, code: code} do
      %{view: view} = open(conn)
      submit(view, "+372 5" <> String.slice(phone_fixture(), 5..-1//1) <> "", code)
      waiting(view)

      [sent] = StubMobileIdClient.start_params()
      assert sent.phone_number =~ ~r/\A\+3725\d{7}\z/
    end

    test "the page's language goes to SK as its own language code" do
      for {locale, language} <- [{"et", "EST"}, {"ru", "RUS"}, {"lt", "LIT"}, {"de", "ENG"}] do
        assert MobileIdFlow.language(locale) == language
      end

      assert MobileIdFlow.language(nil) == "ENG"
    end

    test "the attempt keeps neither the phone number nor the personal code",
         %{conn: conn, phone: phone, code: code} do
      %{view: view} = open(conn)
      submit(view, phone, code)
      waiting(view)

      assert attempt!().method == :mobile_id
      everything = inspect(raw_attempt_row(attempt!().uuid), limit: :infinity)
      refute everything =~ code
      refute everything =~ String.trim_leading(phone, "+")
    end

    test "the page and the server state hold neither, only the 4-digit code",
         %{conn: conn, phone: phone, code: code} do
      %{view: view} = open(conn)
      html = submit(view, phone, code)
      waiting(view)
      html = html <> render(view)

      refute html =~ code
      refute html =~ String.trim_leading(phone, "+")

      state = :sys.get_state(view.pid)
      assigns = inspect(state.socket.assigns, limit: :infinity)
      refute assigns =~ code
      refute assigns =~ String.trim_leading(phone, "+")
    end

    test "nothing is created for an input that is not a phone number and a personal code",
         %{conn: conn, phone: phone, code: code} do
      %{view: view} = open(conn)

      bad = [
        {phone, "12345678901"},
        {phone, String.slice(code, 0..9)},
        {"+3725", code},
        {"+37155551234", code},
        {"5551234", code},
        {String.replace(phone, "+372", "+1"), code},
        {"", ""}
      ]

      for {p, c} <- bad do
        submit(view, p, c)
        assert has_element?(view, "#mobile-id-error")
      end

      assert StubMobileIdClient.start_count() == 0
      assert Repo.aggregate(Attempt, :count) == 0
    end

    test "a country that is not allowed is refused before SK is asked",
         %{conn: conn, phone: phone, code: code} do
      :ok = Settings.set_allowed_countries(["LT"])
      %{view: view} = open(conn)
      submit(view, phone, code)

      assert message(view) == @check_input
      assert StubMobileIdClient.start_count() == 0
    end

    test "a return_to of the page is kept on the attempt for log_in_user",
         %{conn: conn, phone: phone, code: code} do
      %{view: view} = open(conn, "?return_to=" <> URI.encode_www_form("/phoenix_kit/dashboard"))
      submit(view, phone, code)
      waiting(view)

      assert attempt!().return_to == "/phoenix_kit/dashboard"
    end

    test "SK refusing to start is the one message, and the page can try again",
         %{conn: conn, phone: phone, code: code} do
      %{view: view} = open(conn)
      StubMobileIdClient.fail_next_start(:bad_request)
      submit(view, phone, code)

      assert message(view) == @failed
      assert has_element?(view, "#mobile-id-form")
      assert Repo.aggregate(Attempt, :count) == 0

      submit(view, phone, code)
      waiting(view)
    end
  end

  # the stub is an Agent: a cancelled attempt frees the browser for another submit
  defp submit_again_after_cancel(view, phone, code) do
    view |> element("#mobile-id-cancel") |> render_click()
    submit(view, phone, code)
    waiting(view)
  end

  defp raw_attempt_row(uuid) do
    {:ok, dumped} = Ecto.UUID.dump(uuid)

    %{columns: columns, rows: [row]} =
      SQL.query!(
        Repo,
        "SELECT * FROM #{table("phoenix_kit_auth_smartid_attempts")} WHERE uuid = $1",
        [dumped]
      )

    Enum.zip(columns, row)
  end

  describe "the verification" do
    test "an approved session redirects to the Mobile-ID finish with a one-time token",
         %{conn: conn, phone: phone, code: code} do
      %{view: view, binding: binding} = open(conn)
      submit(view, phone, code)
      waiting(view)

      StubMobileIdClient.approve()
      {path, _flash} = assert_redirect(view, 3_000)

      assert %URI{path: finish_path, query: query} = URI.parse(path)
      assert finish_path == smart_path("/users/mobile-id/finish")
      assert %{"token" => token} = URI.decode_query(query)
      assert token =~ ~r/\A[A-Za-z0-9_-]{43}\z/

      attempt = attempt!()
      assert attempt.status == :verified
      assert attempt.result["method"] == "mobile_id"
      assert attempt.result["certificate_level"] == "MOBILE_ID"
      refute inspect(attempt.result) =~ code
      assert {:ok, _} = Attempts.consume_finish_token(token, binding)
    end

    test "both key types of the phone's certificate sign in", %{conn: conn} do
      for key <- [:ec, :ec384, :rsa] do
        # the answer of the round before would settle this attempt at once
        StubMobileIdClient.approve_nobody()
        phone = phone_fixture()
        code = personal_code_fixture()
        %{view: view} = open(build_conn())
        submit(view, phone, code)
        waiting(view)

        StubMobileIdClient.approve(key: key)
        assert {_path, _flash} = assert_redirect(view, 3_000)
      end

      _ = conn
    end

    test "a RUNNING session keeps waiting until the phone answers",
         %{conn: conn, phone: phone, code: code} do
      %{view: view} = open(conn)
      StubMobileIdClient.approve_after(4)
      submit(view, phone, code)
      waiting(view)

      assert {_path, _flash} = assert_redirect(view, 3_000)
      assert StubMobileIdClient.poll_count() >= 5
    end
  end

  describe "every answer of SK is the same message" do
    @results ~w(USER_REFUSED TIMEOUT DOCUMENT_UNUSABLE WRONG_VC NOT_MID_CLIENT SIGNATURE_HASH_MISMATCH
                PHONE_ABSENT DELIVERY_ERROR SIM_ERROR USER_CANCELLED SOMETHING_NEW)

    test "whatever result SK ends the session with", %{conn: conn} do
      messages =
        for result <- @results do
          # the answer of the round before would settle this attempt at once
          StubMobileIdClient.approve_nobody()
          %{view: view} = open(build_conn())
          submit(view, phone_fixture(), personal_code_fixture())
          waiting(view)

          StubMobileIdClient.end_with(result)
          failed(view)

          html = render(view)
          refute html =~ result
          refute html =~ String.downcase(result)
          assert has_element?(view, "#mobile-id-form")
          refute has_element?(view, "#mobile-id-waiting")
          assert Repo.aggregate(Attempt, :count) == 0
          message(view)
        end

      assert Enum.uniq(messages) == [@failed]
      _ = conn
    end

    test "SK keeps failing to answer the poll", %{conn: conn, phone: phone, code: code} do
      Application.put_env(
        :phoenix_kit_auth_smartid,
        :test_flow,
        StubClient.flow_config(StubMobileIdClient.flow_config(poll_ms: 5))
      )

      %{view: view} = open(conn)
      submit(view, phone, code)
      waiting(view)
      StubMobileIdClient.poll_error(:transport)

      # no answer at all: nothing of what was typed
      failed(view)
      assert message(view) == @unavailable
    end

    test "an answer that is not a signed one is refused with the same message and no token",
         %{conn: conn} do
      forged = [
        {"a signature over another hash", [response: [signed_over: :crypto.hash(:sha256, "x")]]},
        {"a certificate of another code", [serial: "PNOEE-#{personal_code_fixture()}"]},
        {"a certificate of another country", [serial: "PNOLT-#{personal_code_fixture()}"]},
        {"a certificate from another CA", [leaf: [signer: unknown_signer()]]}
      ]

      for {label, opts} <- forged do
        # the answer of the round before would settle this attempt at once
        StubMobileIdClient.approve_nobody()
        %{view: view} = open(build_conn())
        submit(view, phone_fixture(), personal_code_fixture())
        waiting(view)

        StubMobileIdClient.approve(opts)
        failed(view)

        assert message(view) == @failed, label
        assert Repo.aggregate(Attempt, :count) == 0, label
      end

      _ = conn
    end

    test "an answer whose certificate is of a country that is no longer allowed",
         %{conn: conn, phone: phone, code: code} do
      %{view: view} = open(conn)
      submit(view, phone, code)
      waiting(view)

      # switched between the submit and the answer
      :ok = Settings.set_allowed_countries(["LT"])
      StubMobileIdClient.approve()
      failed(view)

      assert message(view) == @failed
    end

    test "the floor of a real site is three seconds" do
      assert Poller.failure_floor_ms() == 3_000
    end

    test "a failure is reported no earlier than the floor, however fast SK answered",
         %{conn: conn, phone: phone, code: code} do
      Application.put_env(
        :phoenix_kit_auth_smartid,
        :test_flow,
        StubClient.flow_config(StubMobileIdClient.flow_config(failure_floor_ms: 400))
      )

      %{view: view} = open(conn)
      StubMobileIdClient.end_with("NOT_MID_CLIENT")
      started = System.monotonic_time(:millisecond)
      submit(view, phone, code)

      failed(view)
      elapsed = System.monotonic_time(:millisecond) - started
      assert elapsed >= 350, "reported after only #{elapsed} ms"
      assert message(view) == @failed
    end
  end

  defp unknown_signer, do: :public_key.generate_key({:namedCurve, :secp256r1})

  describe "cancel and resume" do
    test "cancel discards the attempt and the person can submit again",
         %{conn: conn, phone: phone, code: code} do
      %{view: view} = open(conn)
      submit(view, phone, code)
      waiting(view)
      uuid = attempt!().uuid

      view |> element("#mobile-id-cancel") |> render_click()

      assert has_element?(view, "#mobile-id-form")
      refute has_element?(view, "#mobile-id-waiting")
      eventually(fn -> Registry.lookup(PhoenixKitAuthSmartID.PollerRegistry, uuid) == [] end)
      assert Repo.aggregate(Attempt, :count) == 0
    end

    test "a remounted page resumes the attempt with the same code and pays nothing",
         %{conn: conn, phone: phone, code: code} do
      %{view: view, browser: browser} = open(conn)
      submit(view, phone, code)
      waiting(view)
      first = shown_code(view)

      {:ok, again, _html} = live(browser, smart_path(@page))
      waiting(again)

      assert shown_code(again) == first
      assert StubMobileIdClient.start_count() == 1
      assert Repo.aggregate(Attempt, :count) == 1
    end

    test "a Smart-ID attempt of the same browser is not resumed on this page, and vice versa",
         %{conn: conn} do
      %{view: view, browser: browser} = open(conn)
      {:ok, smart_view, _} = live(browser, smart_path("/users/smart-id/qr"))
      smart_view |> element("#smart-id-show-qr") |> render_click()
      eventually(fn -> render(smart_view) =~ "<svg" end)

      {:ok, mobile_again, _} = live(browser, smart_path(@page))
      refute has_element?(mobile_again, "#mobile-id-waiting")
      assert has_element?(mobile_again, "#mobile-id-form")
      _ = view
    end
  end

  describe "limits are counted before SK is asked" do
    test "the fourth request for a phone number is refused with no SK call", %{conn: conn} do
      phone = phone_fixture()
      %{view: view} = open(conn)

      for _ <- 1..3 do
        submit(view, phone, personal_code_fixture())
        waiting(view)
        view |> element("#mobile-id-cancel") |> render_click()
      end

      assert StubMobileIdClient.start_count() == 3

      submit(view, phone, personal_code_fixture())
      assert message(view) == @failed
      assert StubMobileIdClient.start_count() == 3
    end

    test "the spellings of one phone number share one bucket", %{conn: conn} do
      # "+372 5000 0002", "+372-5000-0002", "(+372) 50000002" and "+37250000002"
      "+372" <> digits = phone = phone_fixture()
      {head, tail} = String.split_at(digits, 4)

      spellings = [
        "+372 #{head} #{tail}",
        "+372-#{head}-#{tail}",
        "(+372) #{digits}",
        phone
      ]

      %{view: view} = open(conn)

      for spelling <- Enum.take(spellings, 3) do
        submit(view, spelling, personal_code_fixture())
        waiting(view)
        view |> element("#mobile-id-cancel") |> render_click()
      end

      assert StubMobileIdClient.start_count() == 3
      assert Enum.uniq(Enum.map(StubMobileIdClient.start_params(), & &1.phone_number)) == [phone]

      submit(view, List.last(spellings), personal_code_fixture())
      assert message(view) == @failed
      assert StubMobileIdClient.start_count() == 3
    end

    test "the sixth request for a personal code is refused with no SK call", %{conn: conn} do
      code = personal_code_fixture()
      %{view: view} = open(conn)

      for _ <- 1..5 do
        submit(view, phone_fixture(), code)
        waiting(view)
        view |> element("#mobile-id-cancel") |> render_click()
      end

      assert StubMobileIdClient.start_count() == 5

      submit(view, phone_fixture(), code)
      assert message(view) == @failed
      assert StubMobileIdClient.start_count() == 5
    end

    test "the per-address limit refuses a third session from one address",
         %{conn: conn} do
      put_limits(ip_limit: 2)
      ip = unique_ip()

      views =
        for _ <- 1..3 do
          start = get(build_conn(), smart_path("/users/mobile-id/start"))
          browser = start |> recycle() |> with_peer(ip)
          {:ok, view, _} = live(browser, smart_path(@page))
          view
        end

      for view <- views, do: submit(view, phone_fixture(), personal_code_fixture())

      assert StubMobileIdClient.start_count() == 2
      assert message(List.last(views)) == @unavailable
      refute has_element?(List.last(views), "#mobile-id-form")
      _ = conn
    end

    test "an address whose day is used up does not use up the phone number of somebody else" do
      put_limits(ip_limit: 100, ip_day_limit: 1)
      phone = phone_fixture()

      start_from = fn ip, phone ->
        start = get(build_conn(), smart_path("/users/mobile-id/start"))
        {:ok, view, _} = start |> recycle() |> with_peer(ip) |> live(smart_path(@page))
        submit(view, phone, personal_code_fixture())
        view
      end

      ip = unique_ip()
      waiting(start_from.(ip, phone_fixture()))

      # refused by the day, with a category of its own in the log
      {_, log} =
        PhoenixKitAuthSmartID.DebugLog.capture(fn ->
          for _ <- 1..4, do: assert(message(start_from.(ip, phone)) == @unavailable)
        end)

      assert log =~ "ip_day_limit"
      assert StubMobileIdClient.start_count() == 1

      # the holder of that number signs in from another address
      waiting(start_from.(unique_ip(), phone))
      assert StubMobileIdClient.start_count() == 2
    end

    test "the address bucket of Mobile-ID is not Smart-ID's", %{conn: conn} do
      put_limits(ip_limit: 1)
      ip = unique_ip()

      start = get(build_conn(), smart_path("/users/smart-id/start"))
      browser = start |> recycle() |> with_peer(ip)
      {:ok, smart_view, _} = live(browser, smart_path("/users/smart-id/qr"))
      smart_view |> element("#smart-id-show-qr") |> render_click()
      eventually(fn -> render(smart_view) =~ "<svg" end)

      mid_start = get(build_conn(), smart_path("/users/mobile-id/start"))
      mid_browser = mid_start |> recycle() |> with_peer(ip)
      {:ok, view, _} = live(mid_browser, smart_path(@page))
      submit(view, phone_fixture(), personal_code_fixture())
      waiting(view)
      _ = conn
    end

    test "the daily cap is Mobile-ID's own: used up, the form is gone and SK is not asked",
         %{conn: conn, phone: phone, code: code} do
      :ok = Settings.set_daily_cap(1)

      %{view: view} = open(conn)
      submit(view, phone, code)
      waiting(view)
      assert Limits.used_today(:demo, :mobile_id) == 1
      assert Limits.used_today(:demo, :smart_id) == 0

      %{view: other} = open(build_conn())
      refute has_element?(other, "#mobile-id-form")
      assert has_element?(other, "#mobile-id-unavailable")

      # a Smart-ID session today is still served: its cap is counted apart
      %{browser: smart_browser} = open(build_conn())
      {:ok, smart_view, _} = live(smart_browser, smart_path("/users/smart-id/qr"))
      smart_view |> element("#smart-id-show-qr") |> render_click()
      eventually(fn -> render(smart_view) =~ "<svg" end)

      assert StubMobileIdClient.start_count() == 1
    end

    test "an input refused before SK never uses a session of the day (the cap is claimed last)",
         %{conn: conn} do
      # input checks, address, phone and code come first; the cap is claimed last, so
      # an input that was refused earlier never uses a session of the day
      :ok = Settings.set_daily_cap(1)
      %{view: view} = open(conn)

      submit(view, "not a phone", "not a code")
      assert Limits.used_today(:demo, :mobile_id) == 0
    end
  end

  describe "the switches" do
    test "with Mobile-ID off its routes answer 404 and Smart-ID is unaffected", %{conn: conn} do
      :ok = Settings.set_method_enabled(:mobile_id, false)

      assert conn |> get(smart_path("/users/mobile-id/start")) |> response(404)
      assert conn |> get(smart_path(@page)) |> response(404)
      assert conn |> get(smart_path("/users/mobile-id/finish") <> "?token=x") |> response(404)
      assert conn |> get(smart_path("/users/smart-id/start")) |> response(302)
    end

    test "with Smart-ID off and Mobile-ID on, Mobile-ID works and Smart-ID is 404",
         %{conn: conn, phone: phone, code: code} do
      :ok = Settings.set_method_enabled(:smart_id, false)

      assert conn |> get(smart_path("/users/smart-id/start")) |> response(404)

      %{view: view} = open(conn)
      submit(view, phone, code)
      waiting(view)
    end

    test "with the module off both are 404", %{conn: conn} do
      PhoenixKitAuthSmartID.disable_system()

      assert conn |> get(smart_path("/users/smart-id/start")) |> response(404)
      assert conn |> get(smart_path("/users/mobile-id/start")) |> response(404)
    end

    test "a switch turned off while the page is open stops the submit and the finish",
         %{conn: conn, phone: phone, code: code} do
      %{view: view} = open(conn)
      :ok = Settings.set_method_enabled(:mobile_id, false)
      submit(view, phone, code)

      assert message(view) == @unavailable
      refute has_element?(view, "#mobile-id-form")
      assert StubMobileIdClient.start_count() == 0
    end

    test "a host that is not in the list of allowed hosts is 404", %{conn: conn} do
      :ok = Settings.set_allowed_hosts(["only.example.org"])
      conn = Map.put(conn, :host, "www.example.com")

      assert conn |> get(smart_path("/users/mobile-id/start")) |> response(404)
    end
  end

  describe "the end of the sign-in" do
    defp finish(conn, token, path \\ "/users/mobile-id/finish"),
      do: get(conn, smart_path(path) <> "?" <> URI.encode_query(%{"token" => token}))

    defp mobile_identity(code, overrides \\ []) do
      identity_fixture(
        Keyword.merge(
          [
            canonical: "PNOEE-" <> code,
            method: :mobile_id,
            certificate_level: "MOBILE_ID"
          ],
          overrides
        )
      )
    end

    defp mobile_token(binding, identity) do
      {:ok, attempt} =
        Attempts.create_mobile_id(mobile_id_session_fixture(), %{
          binding: binding,
          environment: :demo
        })

      {:ok, token} = Attempts.record_verified(attempt, identity)
      token
    end

    test "signs a user whose account is linked in, through the shared end",
         %{conn: conn, phone: phone, code: code} do
      user = user_fixture()
      {:ok, _} = Identities.link(user, mobile_identity(code), :demo)

      %{view: view, browser: browser} = open(conn)
      submit(view, phone, code)
      waiting(view)
      StubMobileIdClient.approve()
      {path, _flash} = assert_redirect(view, 3_000)

      signed_in = get(browser, path)
      assert redirected_to(signed_in)
      assert get_session(signed_in, :user_token)
      assert Phoenix.Flash.get(signed_in.assigns.flash, :info) == "Signed in with Mobile-ID."
    end

    test "an account linked by Smart-ID is the same person: the identity is one",
         %{conn: conn, phone: phone, code: code} do
      user = user_fixture()
      {:ok, _} = Identities.link(user, identity_fixture(canonical: "PNOEE-" <> code), :demo)

      %{view: view, browser: browser} = open(conn)
      submit(view, phone, code)
      waiting(view)
      StubMobileIdClient.approve()
      {path, _flash} = assert_redirect(view, 3_000)

      assert get_session(get(browser, path), :user_token)
    end

    test "an unknown identity is not signed in, and nothing is put in the session",
         %{conn: conn, phone: phone, code: code} do
      %{view: view, browser: browser} = open(conn)
      submit(view, phone, code)
      waiting(view)
      StubMobileIdClient.approve()
      {path, _flash} = assert_redirect(view, 3_000)

      response = get(browser, path)
      refute get_session(response, :user_token)
      assert response.status in [200, 400]
    end

    test "the Smart-ID finish does not take a Mobile-ID token, nor the reverse", %{conn: conn} do
      binding = Attempts.new_binding()
      browser = fn -> conn |> with_session(%{"smart_id_binding" => binding}) |> with_peer() end
      user = user_fixture()
      code = personal_code_fixture()
      {:ok, _} = Identities.link(user, mobile_identity(code), :demo)

      token = mobile_token(binding, mobile_identity(code))
      refused = finish(browser.(), token, "/users/smart-id/finish")
      assert refused.status == 400
      refute get_session(refused, :user_token)

      # the token was spent by the refused attempt
      assert finish(browser.(), token).status == 400

      smart_token = verified_token(binding, identity_fixture(canonical: "PNOEE-" <> code))
      refused = finish(browser.(), smart_token, "/users/mobile-id/finish")
      assert refused.status == 400
      refute get_session(refused, :user_token)
    end

    test "the Mobile-ID finish is a 404 while its switch is off, and the token is not spent",
         %{conn: conn} do
      binding = Attempts.new_binding()
      code = personal_code_fixture()
      token = mobile_token(binding, mobile_identity(code))
      browser = conn |> with_session(%{"smart_id_binding" => binding}) |> with_peer()

      :ok = Settings.set_method_enabled(:mobile_id, false)
      assert finish(browser, token).status == 404

      :ok = Settings.set_method_enabled(:mobile_id, true)
      assert {:ok, _} = Attempts.consume_finish_token(token, binding)
    end

    test "the demo environment never signs a privileged account in: the answer is the unknown one",
         %{conn: conn} do
      # an Owner exists, as on a running site: an unknown identity gets the e-mail form
      owner_fixture()

      for grant <- [
            &Roles.assign_role(&1, "Admin"),
            &Roles.grant_owner/1
          ] do
        code = personal_code_fixture()
        user = user_fixture()
        {:ok, _} = Identities.link(user, mobile_identity(code), :demo)
        {:ok, _} = grant.(user)

        unknown_binding = Attempts.new_binding()
        other = conn |> with_session(%{"smart_id_binding" => unknown_binding}) |> with_peer()

        unknown =
          finish(other, mobile_token(unknown_binding, mobile_identity(personal_code_fixture())))

        binding = Attempts.new_binding()
        browser = conn |> with_session(%{"smart_id_binding" => binding}) |> with_peer()
        response = finish(browser, mobile_token(binding, mobile_identity(code)))

        refute get_session(response, :user_token)
        assert response.status == unknown.status
        assert strip(response.resp_body) == strip(unknown.resp_body)
      end
    end

    defp strip(body),
      do:
        body
        |> String.replace(~r/csrf-token" content="[^"]*"/, "")
        |> String.replace(~r/<input name="_csrf_token"[^>]*>/, "")
  end

  describe "a first sign-in with Mobile-ID (the e-mail step both methods share)" do
    defp mid_registration_state(conn, code) do
      owner_fixture()
      start = get(conn, smart_path("/users/mobile-id/start"))
      binding = Plug.Conn.get_session(start, "smart_id_binding")
      browser = start |> recycle() |> with_peer()

      token = mobile_token(binding, mobile_identity(code))
      response = browser |> finish(token) |> shown_page()
      %{conn: response |> recycle() |> with_peer(), response: response, binding: binding}
    end

    defp mailed_token do
      mails_sent()
      assert_received {:email, mail}
      [_, token] = Regex.run(~r/register\/confirm\?token=([A-Za-z0-9_-]+)/, mail.text_body)
      token
    end

    test "with only Mobile-ID on the e-mail step works end to end and signs in with Mobile-ID",
         %{conn: conn} do
      :ok = Settings.set_method_enabled(:smart_id, false)
      code = personal_code_fixture()
      state = mid_registration_state(conn, code)

      assert html_response(state.response, 200) =~ "smart-id-register-form"
      registration = Repo.one!(PhoenixKitAuthSmartID.Schemas.Registration)
      assert registration.method == :mobile_id

      address = "mid-#{System.unique_integer([:positive])}@example.com"

      posted = post(state.conn, smart_path("/users/smart-id/register"), %{"email" => address})
      assert html_response(posted, 200) =~ "smart-id-check-mailbox"

      link =
        get(
          state.conn,
          smart_path("/users/smart-id/register/confirm") <> "?token=" <> mailed_token()
        )

      assert get_session(link, :user_token)
      assert Phoenix.Flash.get(link.assigns.flash, :info) == "Signed in with Mobile-ID."

      assert [%{method: :mobile_id}] =
               Repo.all(PhoenixKitAuthSmartID.Schemas.LinkedIdentity)
    end

    test "a Mobile-ID registration is refused while Mobile-ID is off, whatever else is on",
         %{conn: conn} do
      code = personal_code_fixture()
      state = mid_registration_state(conn, code)
      :ok = Settings.set_method_enabled(:mobile_id, false)

      posted =
        post(state.conn, smart_path("/users/smart-id/register"), %{"email" => "x@example.com"})

      refute html_response(posted, 400) =~ "smart-id-check-mailbox"
      mails_sent()
      refute_received {:email, _}
    end

    test "with both methods off the shared routes are 404", %{conn: conn} do
      :ok = Settings.set_method_enabled(:mobile_id, false)
      :ok = Settings.set_method_enabled(:smart_id, false)

      assert conn |> post(smart_path("/users/smart-id/register"), %{}) |> response(404)
      assert conn |> get(smart_path("/users/smart-id/register/confirm")) |> response(404)
    end
  end

  defp put_limits(opts) do
    previous = Application.get_env(:phoenix_kit_auth_smartid, PhoenixKitAuthSmartID.Limits)
    Application.put_env(:phoenix_kit_auth_smartid, PhoenixKitAuthSmartID.Limits, opts)

    on_exit(fn ->
      if previous,
        do:
          Application.put_env(:phoenix_kit_auth_smartid, PhoenixKitAuthSmartID.Limits, previous),
        else: Application.delete_env(:phoenix_kit_auth_smartid, PhoenixKitAuthSmartID.Limits)
    end)
  end

  describe "what the page offers around the form" do
    test "the language switcher keeps where to return to", %{conn: conn} do
      with_german()
      %{view: view} = open(conn, "?return_to=%2Fcheckout")

      assert [german] = german_links(view)
      assert german =~ "/de" <> @page <> "?return_to=%2Fcheckout"
    end

    test "the waiting view and the verification code are announced", %{
      conn: conn,
      phone: phone,
      code: code
    } do
      %{view: view} = open(conn)
      assert has_element?(view, "#mobile-id-live[aria-live=polite]")

      submit(view, phone, code)
      waiting(view)

      assert has_element?(view, "#mobile-id-live > #mobile-id-waiting")

      assert has_element?(
               view,
               "#mobile-id-verification-code[aria-live=polite][aria-atomic=true]"
             )
    end
  end
end
