defmodule PhoenixKitAuthSmartID.Web.ProfileLiveMobileIdTest do
  # Connecting Mobile-ID from the profile tab: the same rules as Smart-ID,
  # the same one identity per person, a phone number and a personal
  # code that live for one submit only, and the person told in the words of the
  # method.
  use PhoenixKitAuthSmartID.WebCase

  import Swoosh.TestAssertions

  alias Ecto.Adapters.SQL.Sandbox
  alias PhoenixKit.Activity.Entry
  alias PhoenixKit.Notifications.Notification
  alias PhoenixKit.Users.Auth
  alias PhoenixKit.Users.Auth.UserToken
  alias PhoenixKit.Users.Roles
  alias PhoenixKitAuthSmartID.Limits
  alias PhoenixKitAuthSmartID.Links
  alias PhoenixKitAuthSmartID.Schemas.LinkedIdentity
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Test.FailingRead
  alias PhoenixKitAuthSmartID.Web.Flow
  alias PhoenixKitAuthSmartID.Web.MobileIdFlow
  alias PhoenixKitAuthSmartID.Web.ProfileLive
  alias PhoenixKitAuthSmartID.Web.Reason

  defp page, do: Routes.path("/profile/settings/smart-id")

  defp open(conn, user, fun \\ & &1) do
    conn = conn |> log_in(user) |> with_peer() |> fun.()
    {:ok, view, html} = live(conn, page())
    %{view: view, html: html, conn: conn}
  end

  defp submit(view, phone, code) do
    view |> form("#mobile-id-connect-form", %{phone: phone, code: code}) |> render_submit()
    settled(view)
  end

  defp waiting(view), do: eventually(fn -> has_element?(view, "#mobile-id-waiting") end)

  defp message(view), do: eventually(fn -> has_element?(view, "#smart-id-message") end)

  defp text(view, selector),
    do:
      view
      |> element(selector)
      |> render()
      |> LazyHTML.from_fragment()
      |> LazyHTML.text()
      |> String.trim()

  defp links(user), do: Repo.all(from(l in LinkedIdentity, where: l.user_uuid == ^user.uuid))

  defp notice_texts(user),
    do:
      Repo.all(from(n in Notification, where: n.recipient_uuid == ^user.uuid))
      |> Enum.map(& &1.metadata["notification_text"])

  defp entries(action, user),
    do: Repo.all(from(e in Entry, where: e.action == ^action and e.target_uuid == ^user.uuid))

  defp age_session(user, minutes) do
    old = DateTime.add(DateTime.utc_now(), -minutes * 60, :second)

    Repo.update_all(
      from(t in UserToken, where: t.user_uuid == ^user.uuid and t.context == "session"),
      set: [inserted_at: old]
    )
  end

  defp borrowed(conn) do
    root = confirmed_user_fixture()
    root_token = Auth.generate_user_session_token(root)
    active_token = get_session(conn, :user_token)
    put_session(conn, :pk_session_accounts, [root_token, active_token])
  end

  @failed "Mobile-ID did not work. Check the phone number and the personal code, keep the phone on and in coverage, and enter PIN1 when it asks. If it keeps failing, wait ten minutes."

  setup do
    {:ok, _} = start_supervised(PhoenixKit.ModuleRegistry)
    :ok = Settings.set_method_enabled(:mobile_id, true)

    {:ok, user: confirmed_user_fixture(), phone: phone_fixture(), code: personal_code_fixture()}
  end

  describe "the tab" do
    test "names the methods that are on", %{conn: conn, user: user} do
      assert ProfileLive.tab_label() == "Smart-ID / Mobile-ID"
      %{html: html} = open(conn, user)
      assert html =~ "Smart-ID / Mobile-ID"

      :ok = Settings.set_method_enabled(:smart_id, false)
      assert ProfileLive.tab_label() == "Mobile-ID"
      assert ProfileLive.visible?(nil)

      :ok = Settings.set_method_enabled(:smart_id, true)
      :ok = Settings.set_method_enabled(:mobile_id, false)
      assert ProfileLive.tab_label() == "Smart-ID"
    end

    test "is not offered when neither method is on", %{conn: conn, user: user} do
      :ok = Settings.set_method_enabled(:smart_id, false)
      :ok = Settings.set_method_enabled(:mobile_id, false)
      refute ProfileLive.visible?(nil)

      conn = conn |> log_in(user) |> with_peer()
      assert {:error, {:redirect, _}} = live(conn, page())
    end

    test "with only Mobile-ID on the page offers the form and no QR button",
         %{conn: conn, user: user} do
      :ok = Settings.set_method_enabled(:smart_id, false)
      %{view: view} = open(conn, user)

      assert has_element?(view, "#mobile-id-connect-form")
      refute has_element?(view, "#smart-id-connect")
    end

    test "with both on the page offers both, and creates nothing on mount",
         %{conn: conn, user: user} do
      %{view: view} = open(conn, user)

      assert has_element?(view, "#mobile-id-connect-form")
      assert has_element?(view, "#smart-id-connect")
      assert StubMobileIdClient.start_count() == 0
      assert Repo.aggregate(Attempt, :count) == 0
    end

    test "the form is plain HTML that never submits by GET and holds no value",
         %{conn: conn, user: user} do
      %{html: html} = open(conn, user)

      document = LazyHTML.from_fragment(html)

      [{"form", attributes, _}] =
        LazyHTML.to_tree(LazyHTML.query(document, "#mobile-id-connect-form"))

      attributes = Map.new(attributes)

      assert attributes["method"] == "post"
      refute Map.has_key?(attributes, "phx-change")
      refute html =~ ~r/<input[^>]*id="mobile-id-connect-[^>]*\svalue=/
    end
  end

  describe "connecting" do
    test "one submit creates one SK session and one link attempt of this user",
         %{conn: conn, user: user, phone: phone, code: code} do
      %{view: view} = open(conn, user)
      submit(view, phone, code)
      waiting(view)

      assert StubMobileIdClient.start_count() == 1
      [sent] = StubMobileIdClient.start_params()
      assert sent.display_text == "Connect Mobile-ID to www.example.com"
      assert sent.phone_number == phone
      assert sent.national_identity_number == code

      attempt = Repo.one!(Attempt)
      assert attempt.intent == :link
      assert attempt.method == :mobile_id
      assert attempt.user_uuid == user.uuid
      assert attempt.status == :pending

      shown = text(view, "#mobile-id-verification-code")
      assert shown == PhoenixKitAuthSmartID.MobileId.verification_code(sent.hash)
      refute has_element?(view, "#mobile-id-connect-form")
    end

    test "the phone approves: the identity is linked, the person is told in Mobile-ID's words",
         %{conn: conn, user: user, phone: phone, code: code} do
      %{view: view} = open(conn, user)
      submit(view, phone, code)
      waiting(view)
      StubMobileIdClient.approve()
      message(view)

      assert text(view, "#smart-id-message") == "Mobile-ID connected to your account."

      assert [link] = links(user)
      assert link.method == :mobile_id
      assert link.certificate_level == "MOBILE_ID"
      assert link.country == "EE"

      assert {:ok, %{uuid: uuid}} =
               Identities.find_user(identity_fixture(canonical: "PNOEE-" <> code))

      assert uuid == user.uuid

      assert [entry] = entries("auth_smartid.linked", user)
      assert entry.metadata["method"] == "mobile_id"
      assert Enum.any?(notice_texts(user), &(&1 =~ "Mobile-ID was connected to your account"))
      mails_sent()
      assert_email_sent(subject: "Mobile-ID was connected to your account")
    end

    test "the list names the method and never shows the personal code or the hash",
         %{conn: conn, user: user, phone: phone, code: code} do
      %{view: view} = open(conn, user)
      submit(view, phone, code)
      waiting(view)
      StubMobileIdClient.approve()
      message(view)

      html = render(view)
      [link] = links(user)
      assert has_element?(view, "#smart-id-link-#{link.uuid}", "Mobile-ID")
      refute html =~ code
      refute html =~ link.identity_hash
      refute html =~ String.trim_leading(phone, "+")
    end

    test "the person who already has the identity by Smart-ID is refreshed, not linked twice",
         %{conn: conn, user: user, phone: phone, code: code} do
      {:ok, first} = Identities.link(user, identity_fixture(canonical: "PNOEE-" <> code), :demo)

      %{view: view} = open(conn, user)
      submit(view, phone, code)
      waiting(view)
      StubMobileIdClient.approve()
      message(view)

      assert text(view, "#smart-id-message") =~ "already connected"
      assert [link] = links(user)
      assert link.uuid == first.uuid
      assert link.method == :smart_id
      assert link.certificate_level == "QUALIFIED"
      assert entries("auth_smartid.linked", user) == []
    end

    test "another account's identity cannot be taken, and the page says nothing of who holds it",
         %{conn: conn, user: user, phone: phone, code: code} do
      holder = confirmed_user_fixture()
      {:ok, _} = Identities.link(holder, identity_fixture(canonical: "PNOEE-" <> code), :demo)

      %{view: view} = open(conn, user)
      submit(view, phone, code)
      waiting(view)
      StubMobileIdClient.approve()
      message(view)

      assert text(view, "#smart-id-message") ==
               "This Mobile-ID cannot be connected to your account. It may be connected to " <>
                 "another account of yours: sign in there and remove it, or contact the site's " <>
                 "administrator."

      assert links(user) == []
      assert [_only_the_holders] = Repo.all(LinkedIdentity)
    end

    test "an answer for another person's code is not linked",
         %{conn: conn, user: user, phone: phone, code: code} do
      %{view: view} = open(conn, user)
      submit(view, phone, code)
      waiting(view)
      StubMobileIdClient.approve(serial: "PNOEE-" <> personal_code_fixture())
      message(view)

      assert has_element?(view, "#smart-id-message.alert-error")
      assert links(user) == []
    end

    test "cancel discards the attempt and the form is back", %{
      conn: conn,
      user: user,
      phone: phone,
      code: code
    } do
      %{view: view} = open(conn, user)
      submit(view, phone, code)
      waiting(view)

      view |> element("#mobile-id-cancel") |> render_click()

      assert has_element?(view, "#mobile-id-connect-form")
      eventually(fn -> Repo.aggregate(Attempt, :count) == 0 end)
    end

    test "a second tab resumes the pending attempt with the same code and pays nothing",
         %{conn: conn, user: user, phone: phone, code: code} do
      %{view: view, conn: browser} = open(conn, user)
      submit(view, phone, code)
      waiting(view)
      shown = text(view, "#mobile-id-verification-code")

      {:ok, second, _html} = live(browser, page())
      waiting(second)

      eventually(fn ->
        has_element?(second, "#mobile-id-verification-code") and
          text(second, "#mobile-id-verification-code") == shown
      end)

      assert StubMobileIdClient.start_count() == 1
    end

    test "every SK refusal is one message and the form comes back",
         %{conn: conn, user: user} do
      texts =
        for result <- ~w(USER_REFUSED TIMEOUT NOT_MID_CLIENT SIM_ERROR) do
          # the answer of the round before would settle this attempt at once
          StubMobileIdClient.approve_nobody()
          %{view: view} = open(build_conn(), confirmed_user_fixture())
          submit(view, phone_fixture(), personal_code_fixture())
          waiting(view)
          StubMobileIdClient.end_with(result)
          message(view)
          refute render(view) =~ result
          assert has_element?(view, "#mobile-id-connect-form")
          text(view, "#smart-id-message")
        end

      assert Enum.uniq(texts) == [@failed]
      _ = {conn, user}
    end
  end

  describe "the rules are Smart-ID's" do
    test "a borrowed session cannot connect, and the forged event is refused with no SK call",
         %{conn: conn, user: user, phone: phone, code: code} do
      %{view: view} = open(conn, user, &borrowed/1)
      refute has_element?(view, "#mobile-id-connect-form")

      render_hook(view, "connect_mobile_id", %{"phone" => phone, "code" => code})
      settled(view)
      assert StubMobileIdClient.start_count() == 0
      assert has_element?(view, "#smart-id-message.alert-error")
    end

    test "a stale session is refused at the page and at the submit",
         %{conn: conn, user: user, phone: phone, code: code} do
      %{view: view} = open(conn, user)
      age_session(user, Links.fresh_session_minutes() + 1)

      submit(view, phone, code)
      assert StubMobileIdClient.start_count() == 0
      assert text(view, "#smart-id-message") =~ "To connect Mobile-ID, sign out and sign in again"
    end

    test "an administrator cannot connect during the demo",
         %{conn: conn, phone: phone, code: code} do
      admin = confirmed_user_fixture()
      {:ok, _} = Roles.assign_role(admin, "Admin")
      %{view: view} = open(conn, admin)

      refute has_element?(view, "#mobile-id-connect-form")
      render_hook(view, "connect_mobile_id", %{"phone" => phone, "code" => code})
      settled(view)

      assert StubMobileIdClient.start_count() == 0
      assert links(admin) == []
    end

    test "a method that is switched off cannot be started by a forged event",
         %{conn: conn, user: user, phone: phone, code: code} do
      %{view: view} = open(conn, user)
      :ok = Settings.set_method_enabled(:mobile_id, false)

      render_hook(view, "connect_mobile_id", %{"phone" => phone, "code" => code})
      settled(view)
      assert StubMobileIdClient.start_count() == 0
    end

    test "the limits are counted before SK: the fourth request for a phone is refused unpaid",
         %{conn: conn, user: user} do
      phone = phone_fixture()
      %{view: view} = open(conn, user)

      for _ <- 1..3 do
        submit(view, phone, personal_code_fixture())
        waiting(view)
        view |> element("#mobile-id-cancel") |> render_click()
      end

      assert StubMobileIdClient.start_count() == 3
      submit(view, phone, personal_code_fixture())
      assert StubMobileIdClient.start_count() == 3
      assert has_element?(view, "#smart-id-message.alert-error")
    end
  end

  describe "the rest of the limits, on the profile path too" do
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

    test "the sixth request for a personal code is refused with no SK call",
         %{conn: conn, user: user, code: code} do
      %{view: view} = open(conn, user)

      for _ <- 1..5 do
        submit(view, phone_fixture(), code)
        waiting(view)
        view |> element("#mobile-id-cancel") |> render_click()
      end

      assert StubMobileIdClient.start_count() == 5
      submit(view, phone_fixture(), code)
      assert StubMobileIdClient.start_count() == 5
      assert has_element?(view, "#smart-id-message.alert-error")
    end

    test "the per-address limit is counted for the profile too", %{conn: conn} do
      put_limits(ip_limit: 1)
      ip = unique_ip()
      first = confirmed_user_fixture()
      second = confirmed_user_fixture()

      {:ok, one, _} = live(conn |> log_in(first) |> with_peer(ip), page())
      {:ok, two, _} = live(build_conn() |> log_in(second) |> with_peer(ip), page())

      submit(one, phone_fixture(), personal_code_fixture())
      waiting(one)
      submit(two, phone_fixture(), personal_code_fixture())

      assert StubMobileIdClient.start_count() == 1
      assert has_element?(two, "#smart-id-message.alert-error")
    end

    test "the daily cap of Mobile-ID is counted for the profile too, and SK is not asked",
         %{conn: conn, user: user} do
      :ok = Settings.set_daily_cap(1)
      %{view: view} = open(conn, user)
      submit(view, phone_fixture(), personal_code_fixture())
      waiting(view)
      assert Limits.used_today(:demo, :mobile_id) == 1

      other = confirmed_user_fixture()
      %{view: second} = open(build_conn(), other)
      refute has_element?(second, "#mobile-id-connect-form")

      render_hook(second, "connect_mobile_id", %{
        "phone" => phone_fixture(),
        "code" => personal_code_fixture()
      })

      settled(second)
      assert StubMobileIdClient.start_count() == 1
    end
  end

  describe "a forged event for the method that is off" do
    test "Smart-ID off, Mobile-ID on: the QR connect event starts nothing", %{
      conn: conn,
      user: user
    } do
      :ok = Settings.set_method_enabled(:smart_id, false)
      %{view: view} = open(conn, user)
      refute has_element?(view, "#smart-id-connect")

      render_hook(view, "connect", %{})
      settled(view)

      assert StubClient.start_count() == 0
      assert Repo.aggregate(Attempt, :count) == 0
    end
  end

  describe "a method switched off while its link is waiting" do
    # The answer is judged by the method of the ATTEMPT, not by whichever method is
    # still on: the other one's switch neither refuses it nor lets it through.
    test "Mobile-ID off, Smart-ID on: the approved link is refused and nothing is linked",
         %{conn: conn, user: user, phone: phone, code: code} do
      %{view: view} = open(conn, user)
      submit(view, phone, code)
      waiting(view)

      :ok = Settings.set_method_enabled(:mobile_id, false)
      StubMobileIdClient.approve()
      message(view)

      assert text(view, "#smart-id-message") ==
               "Mobile-ID is not available right now. Try again later."

      assert links(user) == []
      assert Repo.aggregate(LinkedIdentity, :count) == 0
    end

    test "Smart-ID off, Mobile-ID on: the approved Mobile-ID link still completes",
         %{conn: conn, user: user, phone: phone, code: code} do
      %{view: view} = open(conn, user)
      submit(view, phone, code)
      waiting(view)

      :ok = Settings.set_method_enabled(:smart_id, false)
      StubMobileIdClient.approve()
      message(view)

      assert text(view, "#smart-id-message") == "Mobile-ID connected to your account."
      assert [%{method: :mobile_id}] = links(user)
    end
  end

  describe "two tabs, two methods" do
    # One pending link attempt per user: a start of the OTHER method does not
    # resume it (the typed values would be dropped and the page would wait on
    # nothing to act on) and is not charged; the attempt of the first tab goes on.
    setup %{conn: conn, user: user} do
      %{view: first, conn: browser} = open(conn, user)
      {:ok, second, _html} = live(browser, page())
      {:ok, first: first, second: second}
    end

    test "a Mobile-ID submit during a pending Smart-ID link is refused and costs nothing",
         %{first: first, second: second, phone: phone, code: code} do
      first |> element("#smart-id-connect") |> render_click()
      eventually(fn -> has_element?(first, "#smart-id-waiting") end)
      assert StubClient.start_count() == 1

      submit(second, phone, code)

      assert text(second, "#smart-id-message") == Reason.text(:still_open, :smart_id)
      assert has_element?(second, "#smart-id-cancel-open")
      refute has_element?(second, "#mobile-id-waiting")
      assert has_element?(second, "#mobile-id-connect-form")
      assert StubMobileIdClient.start_count() == 0
      assert [%{method: :smart_id, status: :pending}] = Repo.all(Attempt)
      assert has_element?(first, "#smart-id-waiting")
    end

    test "a Smart-ID click during a pending Mobile-ID link is refused and costs nothing",
         %{first: first, second: second, user: user, phone: phone, code: code} do
      submit(first, phone, code)
      waiting(first)
      assert StubMobileIdClient.start_count() == 1

      second |> element("#smart-id-connect") |> render_click()
      settled(second)

      assert text(second, "#smart-id-message") == Reason.text(:still_open, :smart_id)
      assert has_element?(second, "#smart-id-cancel-open")
      refute has_element?(second, "#smart-id-waiting")
      assert StubClient.start_count() == 0
      assert [%{method: :mobile_id, status: :pending}] = Repo.all(Attempt)

      # the first tab still completes, in Mobile-ID's words
      StubMobileIdClient.approve()
      message(first)
      assert text(first, "#smart-id-message") == "Mobile-ID connected to your account."
      assert [%{method: :mobile_id}] = links(user)
    end

    test "the refused tab cancels the request of the other one, and can start its own",
         %{first: first, second: second, user: user, phone: phone, code: code} do
      submit(first, phone, code)
      waiting(first)
      [%{uuid: uuid}] = Repo.all(Attempt)
      [{poller, _}] = Registry.lookup(PhoenixKitAuthSmartID.PollerRegistry, uuid)
      ref = Process.monitor(poller)
      second |> element("#smart-id-connect") |> render_click()
      settled(second)

      second |> element("#smart-id-cancel-open") |> render_click()

      assert Repo.all(Attempt) == []
      assert_receive {:DOWN, ^ref, :process, _pid, :normal}, 2_000
      # neither tab speaks of a failure: the person has ended it
      for tab <- [first, second] do
        eventually(fn -> has_element?(tab, "#mobile-id-connect-form") end)
        refute has_element?(tab, "#smart-id-message")
        refute has_element?(tab, "#smart-id-cancel-open")
      end

      second |> element("#smart-id-connect") |> render_click()
      eventually(fn -> has_element?(second, "#smart-id-waiting") end)
      assert [%{method: :smart_id, status: :pending}] = Repo.all(Attempt)
      assert links(user) == []
    end

    test "and in the other direction", %{
      first: first,
      second: second,
      user: user,
      phone: phone,
      code: code
    } do
      first |> element("#smart-id-connect") |> render_click()
      settled(first)
      assert has_element?(first, "#smart-id-waiting")
      submit(second, phone, code)
      settled(second)

      second |> element("#smart-id-cancel-open") |> render_click()

      assert Repo.all(Attempt) == []
      eventually(fn -> not has_element?(first, "#smart-id-waiting") end)
      for tab <- [first, second], do: refute(has_element?(tab, "#smart-id-message"))

      submit(second, phone, code)
      waiting(second)
      assert [%{method: :mobile_id, status: :pending}] = Repo.all(Attempt)
      assert links(user) == []
    end

    test "a request that cannot be deleted is still open, and can be cancelled again",
         %{first: first, second: second, user: user, phone: phone, code: code} do
      submit(first, phone, code)
      waiting(first)
      second |> element("#smart-id-connect") |> render_click()
      settled(second)

      {_html, log} =
        ExUnit.CaptureLog.with_log(fn ->
          FailingRead.lose(
            {:delete_all, Attempt},
            fn -> second |> element("#smart-id-cancel-open") |> render_click() end,
            :raise,
            second.pid
          )
        end)

      assert log =~ "an attempt could not be cancelled (DBConnection.ConnectionError)"
      # the request that is open is the other one, and the phone can still complete it
      assert has_element?(second, "#smart-id-message.alert-error")
      assert text(second, "#smart-id-message") == Reason.text(:still_open, :smart_id)
      assert has_element?(first, "#mobile-id-waiting")

      assert has_element?(first, "#smart-id-profile-live > #mobile-id-waiting")

      assert has_element?(
               first,
               "#mobile-id-verification-code[aria-live=polite][aria-atomic=true]"
             )

      assert [_still] = Repo.all(Attempt)

      second |> element("#smart-id-cancel-open") |> render_click()
      assert Repo.all(Attempt) == []
      refute has_element?(second, "#smart-id-message")
      refute has_element?(second, "#smart-id-cancel-open")
      assert links(user) == []
    end

    test "a request that is gone although the cancel failed is not said to be open",
         %{first: first, second: second, phone: phone, code: code} do
      submit(first, phone, code)
      waiting(first)
      second |> element("#smart-id-connect") |> render_click()
      settled(second)

      gone = fn ->
        Repo.delete_all(Attempt)
        raise DBConnection.ConnectionError, "the answer was lost"
      end

      ExUnit.CaptureLog.with_log(fn ->
        FailingRead.lose(
          {:delete_all, Attempt},
          fn -> second |> element("#smart-id-cancel-open") |> render_click() end,
          gone,
          second.pid
        )
      end)

      refute has_element?(second, "#smart-id-message")
      refute has_element?(second, "#smart-id-cancel-open")
      assert has_element?(second, "#smart-id-connect")
    end

    test "without a database the refused tab does not say that it was cancelled",
         %{first: first, second: second, phone: phone, code: code} do
      submit(first, phone, code)
      waiting(first)
      second |> element("#smart-id-connect") |> render_click()
      settled(second)
      Process.flag(:trap_exit, true)

      Sandbox.mode(Repo, :manual)

      {_html, log} =
        ExUnit.CaptureLog.with_log(fn ->
          second |> element("#smart-id-cancel-open") |> render_click()
        end)

      assert log =~ "an open attempt could not be looked up (DBConnection.OwnershipError)"
      assert text(second, "#smart-id-message") == Reason.text(:still_open, :smart_id)
      assert has_element?(second, "#smart-id-cancel-open")
    end

    test "a second tab of the SAME method still resumes", %{
      first: first,
      second: second,
      phone: phone,
      code: code
    } do
      submit(first, phone, code)
      waiting(first)

      submit(second, phone_fixture(), personal_code_fixture())

      waiting(second)
      assert StubMobileIdClient.start_count() == 1
      assert Repo.aggregate(Attempt, :count) == 1
    end
  end

  describe "each layer refuses a method that is off, on its own" do
    # The page, `Links` and the flow each check the method; a forged event is
    # refused by whichever is reached first, so each is asked directly.
    @host "www.example.com"

    test "Links.check_may_add judges the method it is asked about", %{user: user} do
      rules = [
        host: @host,
        impersonated: false,
        session_token: Auth.generate_user_session_token(user)
      ]

      :ok = Settings.set_method_enabled(:smart_id, false)

      assert {:error, :disabled} = Links.check_may_add(user.uuid, rules ++ [method: :smart_id])
      assert {:ok, _user} = Links.check_may_add(user.uuid, rules ++ [method: :mobile_id])

      :ok = Settings.set_method_enabled(:smart_id, true)
      :ok = Settings.set_method_enabled(:mobile_id, false)

      assert {:ok, _user} = Links.check_may_add(user.uuid, rules ++ [method: :smart_id])
      assert {:error, :disabled} = Links.check_may_add(user.uuid, rules ++ [method: :mobile_id])
    end

    test "the QR link flow is closed when Smart-ID is off, whatever Links was told", %{user: user} do
      :ok = Settings.set_method_enabled(:smart_id, false)

      assert {:error, :closed} =
               Flow.start_link(%{
                 user: user,
                 binding_hash: Attempts.binding_hash("the session"),
                 host: @host,
                 ip: "198.51.100.9"
               })

      assert StubClient.start_count() == 0
    end

    test "the Mobile-ID link flow is closed when Mobile-ID is off, whatever Links was told", %{
      user: user,
      phone: phone,
      code: code
    } do
      :ok = Settings.set_method_enabled(:mobile_id, false)

      assert {:error, _closed} =
               MobileIdFlow.start_link(%{
                 user: user,
                 binding_hash: Attempts.binding_hash("the session"),
                 host: @host,
                 ip: "198.51.100.9",
                 phone: phone,
                 code: code,
                 locale: "en"
               })

      assert StubMobileIdClient.start_count() == 0
    end
  end

  describe "a borrowed or stale page during a Mobile-ID wait" do
    test "does not resume the owner's wait and shows no code", %{
      conn: conn,
      user: user,
      phone: phone,
      code: code
    } do
      %{view: view, conn: browser} = open(conn, user)
      submit(view, phone, code)
      waiting(view)

      {:ok, borrowed_view, _html} = live(borrowed(browser), page())
      refute has_element?(borrowed_view, "#mobile-id-waiting")
      refute has_element?(borrowed_view, "#mobile-id-verification-code")
      assert has_element?(borrowed_view, "#smart-id-refusal")

      age_session(user, Links.fresh_session_minutes() + 1)
      {:ok, stale_view, _html} = live(browser, page())
      refute has_element?(stale_view, "#mobile-id-waiting")
      refute has_element?(stale_view, "#mobile-id-verification-code")
      assert has_element?(stale_view, "#smart-id-refusal")
    end
  end

  describe "what the page keeps of the typed values" do
    test "neither is in the page or the server state", %{
      conn: conn,
      user: user,
      phone: phone,
      code: code
    } do
      %{view: view} = open(conn, user)
      html = submit(view, phone, code)
      waiting(view)
      html = html <> render(view)

      refute html =~ code
      refute html =~ String.trim_leading(phone, "+")

      assigns = inspect(:sys.get_state(view.pid).socket.assigns, limit: :infinity)
      refute assigns =~ code
      refute assigns =~ String.trim_leading(phone, "+")
    end

    test "a client that crashes holding them neither prints them nor takes the page down",
         %{conn: conn, user: user, phone: phone, code: code} do
      %{view: view} = open(conn, user)
      StubMobileIdClient.crash_next_start("boom #{phone} #{code}")

      {_html, log} =
        PhoenixKitAuthSmartID.DebugLog.capture(fn ->
          submit(view, phone, code)
        end)

      refute log =~ code
      refute log =~ phone
      assert log =~ "link start failed (RuntimeError)"
      assert Process.alive?(view.pid)
      assert has_element?(view, "#smart-id-message.alert-error")
    end
  end

  describe "removing" do
    test "a link made with Mobile-ID is removed, the person is told in Mobile-ID's words, and neither method signs in any more",
         %{conn: conn, user: user, phone: phone, code: code} do
      %{view: view} = open(conn, user)
      submit(view, phone, code)
      waiting(view)
      StubMobileIdClient.approve()
      message(view)
      [link] = links(user)

      view |> element("#smart-id-unlink-#{link.uuid}") |> render_click()
      view |> element("#smart-id-unlink-modal button[phx-click=confirm_unlink]") |> render_click()

      assert text(view, "#smart-id-message") == "Mobile-ID removed."
      assert links(user) == []
      assert {:ok, nil} = Identities.find_user(identity_fixture(canonical: "PNOEE-" <> code))
      assert Enum.any?(notice_texts(user), &(&1 =~ "Mobile-ID was removed from your account"))
      assert [entry] = entries("auth_smartid.unlinked", user)
      assert entry.metadata["method"] == "mobile_id"
    end

    test "the confirmation says that both methods end", %{conn: conn, user: user} do
      {:ok, link} = Identities.link(user, identity_fixture(), :demo)
      %{view: view} = open(conn, user)

      html = view |> element("#smart-id-unlink-#{link.uuid}") |> render_click()
      assert html =~ "by Smart-ID or Mobile-ID"
    end
  end
end
