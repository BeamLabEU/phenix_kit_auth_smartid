defmodule PhoenixKitAuthSmartID.Web.ProfileLiveTest do
  # The profile tab, through core's real authenticated live_session: the tab,
  # connecting (the sign-in's own QR flow with intent :link), the rules,
  # unlinking and what the person is told.
  use PhoenixKitAuthSmartID.WebCase

  import Swoosh.TestAssertions

  alias Ecto.Adapters.SQL

  alias PhoenixKit.Activity.Entry
  alias PhoenixKit.Notifications.Notification
  alias PhoenixKit.Users.Auth
  alias PhoenixKit.Users.Auth.User
  alias PhoenixKit.Users.Auth.UserToken
  alias PhoenixKit.Users.Passkeys
  alias PhoenixKit.Users.Roles
  alias PhoenixKitAuthSmartID.Limits
  alias PhoenixKitAuthSmartID.Links
  alias PhoenixKitAuthSmartID.Schemas.LinkedIdentity
  alias PhoenixKitAuthSmartID.Settings

  # the identity the stub's certificate carries
  @code "40404040009"

  defp page, do: Routes.path("/profile/settings/smart-id")

  defp identity,
    do: identity_fixture(canonical: "PNOEE-#{@code}", given_name: "OK", surname: "TEST")

  defp open(conn, user, fun \\ & &1) do
    conn = conn |> log_in(user) |> with_peer() |> fun.()
    {:ok, view, html} = live(conn, page())
    %{view: view, html: html, conn: conn}
  end

  defp connect(view) do
    view |> element("#smart-id-connect") |> render_click()
    settled(view)
  end

  defp qr_svg(view), do: eventually(fn -> render(view) =~ "<svg" and render(view) end)

  defp links(user), do: Repo.all(from(l in LinkedIdentity, where: l.user_uuid == ^user.uuid))
  defp attempt!, do: Repo.one!(Attempt)

  defp session_tokens(user),
    do: Repo.aggregate(from(t in UserToken, where: t.user_uuid == ^user.uuid), :count)

  defp entries(action, user),
    do: Repo.all(from(e in Entry, where: e.action == ^action and e.target_uuid == ^user.uuid))

  defp notices(user),
    do: Repo.all(from(n in Notification, where: n.recipient_uuid == ^user.uuid))

  defp notice_texts(user), do: Enum.map(notices(user), & &1.metadata["notification_text"])

  defp session_token_of(conn), do: get_session(conn, :user_token)

  defp age_session(user, minutes) do
    old = DateTime.add(DateTime.utc_now(), -minutes * 60, :second)

    Repo.update_all(
      from(t in UserToken, where: t.user_uuid == ^user.uuid and t.context == "session"),
      set: [inserted_at: old]
    )
  end

  defp stale_minutes, do: Links.fresh_session_minutes() + 1

  defp borrowed(conn) do
    root = confirmed_user_fixture()
    root_token = Auth.generate_user_session_token(root)
    active_token = get_session(conn, :user_token)
    put_session(conn, :pk_session_accounts, [root_token, active_token])
  end

  # the whole way: click, the phone approves, the page links
  defp connect_and_approve(%{view: view}) do
    connect(view)
    qr_svg(view)
    StubClient.approve()
    eventually(fn -> has_element?(view, "#smart-id-message") end)
    render(view)
  end

  # The registry the tab strip asks for the tabs of the modules
  # (`PhoenixKit.ProfileSettingsTab.all/0`); a host's supervisor starts it, this
  # suite starts it per test (it finds this package by itself).
  setup do
    {:ok, _} = start_supervised(PhoenixKit.ModuleRegistry)
    {:ok, user: confirmed_user_fixture()}
  end

  describe "the tab" do
    test "is offered next to the security tab while the module and the method are on", %{
      conn: conn,
      user: user
    } do
      %{html: html} = open(conn, user)

      assert html =~ ~s(href="#{page()}")
    end

    test "is not offered when the method is switched off, and the page sends the user back", %{
      conn: conn,
      user: user
    } do
      :ok = Settings.set_method_enabled(:smart_id, false)

      conn = conn |> log_in(user) |> with_peer()
      assert {:error, {:redirect, %{to: to}}} = live(conn, page())
      assert to == Routes.path("/profile/settings")

      {:ok, _view, html} = live(conn, Routes.path("/profile/settings/security"))
      refute html =~ ~s(href="#{page()}")
    end

    test "is not offered when the module is switched off", %{conn: conn, user: user} do
      {:ok, _} = PhoenixKitAuthSmartID.disable_system()

      conn = conn |> log_in(user) |> with_peer()
      assert {:error, {:redirect, _}} = live(conn, page())

      {:ok, _view, html} = live(conn, Routes.path("/profile/settings/security"))
      refute html =~ ~s(href="#{page()}")
    end

    test "is closed on a host that is not in the list of allowed hosts", %{
      conn: conn,
      user: user
    } do
      :ok = Settings.set_allowed_hosts(["shop.example.org"])

      conn = conn |> log_in(user) |> with_peer()
      assert {:error, {:redirect, _}} = live(conn, page())
    end

    test "a signed-out visitor is sent to the sign-in page, not to the tab", %{conn: conn} do
      assert {:error, {:redirect, %{to: to}}} = live(conn |> with_peer(), page())
      assert to =~ "/users/log-in"
    end

    test "shows the DEMO marker in the demo environment and creates nothing on mount", %{
      conn: conn,
      user: user
    } do
      %{view: view} = open(conn, user)

      assert has_element?(view, "#smart-id-demo-badge", "DEMO")
      assert has_element?(view, "#smart-id-connect")
      assert has_element?(view, "#smart-id-links-empty")
      assert StubClient.start_count() == 0
      assert Repo.aggregate(Attempt, :count) == 0
    end
  end

  describe "the list" do
    test "shows names, country, method, dates and the DEMO marker, never the personal code", %{
      conn: conn,
      user: user
    } do
      {:ok, link} = Identities.link(user, identity(), :demo)
      %{view: view, html: html} = open(conn, user)

      assert has_element?(view, "#smart-id-link-#{link.uuid}", "OK TEST")
      assert has_element?(view, "#smart-id-link-#{link.uuid} .badge", "DEMO")
      assert has_element?(view, "#smart-id-link-#{link.uuid}", "EE · Smart-ID")
      refute html =~ "QUALIFIED"
      refute html =~ @code
      refute html =~ link.identity_hash
    end

    test "shows only the links of the user", %{conn: conn, user: user} do
      other = confirmed_user_fixture()

      {:ok, theirs} =
        Identities.link(other, identity_fixture(given_name: "NOT", surname: "MINE"), :demo)

      %{view: view, html: html} = open(conn, user)

      refute has_element?(view, "#smart-id-link-#{theirs.uuid}")
      refute html =~ "MINE"
    end
  end

  describe "connecting" do
    test "one click creates one SK session and one link attempt of this user, shows a QR", %{
      conn: conn,
      user: user
    } do
      %{view: view} = open(conn, user)

      connect(view)
      qr_svg(view)

      assert StubClient.start_count() == 1

      # the app must not say "Sign in": a relayed QR would attach the holder's
      # identity to someone else's account under a sign-in prompt
      assert [%{display_text: text}] = StubClient.start_params()
      assert text == "Connect Smart-ID to www.example.com"

      attempt = attempt!()
      assert attempt.intent == :link
      assert attempt.user_uuid == user.uuid
      assert attempt.status == :pending
      assert is_nil(attempt.finish_token_hash)
      assert has_element?(view, "#smart-id-qr[aria-live=off] svg[role=img][aria-label]")
      assert has_element?(view, "#smart-id-profile-live[aria-live=polite] > #smart-id-waiting")
      refute has_element?(view, "#smart-id-connect")
    end

    test "a second tab resumes the pending attempt instead of paying for another session", %{
      conn: conn,
      user: user
    } do
      %{view: view, conn: browser} = open(conn, user)
      connect(view)
      qr_svg(view)

      {:ok, second, _html} = live(browser, page())
      assert eventually(fn -> has_element?(second, "#smart-id-qr svg") end)

      assert StubClient.start_count() == 1
      assert Repo.aggregate(Attempt, :count) == 1
    end

    test "a borrowed or stale page of the same user does not resume the owner's QR", %{
      conn: conn,
      user: user
    } do
      %{view: view, conn: browser} = open(conn, user)
      connect(view)
      qr_svg(view)

      # an administrator signed in as the user, in another tab
      {:ok, borrowed_view, _html} = live(borrowed(browser), page())
      refute has_element?(borrowed_view, "#smart-id-qr")
      refute has_element?(borrowed_view, "#smart-id-waiting")
      assert has_element?(borrowed_view, "#smart-id-refusal", "someone else")

      # a session that has grown stale, likewise
      age_session(user, stale_minutes())
      {:ok, stale_view, _html} = live(browser, page())
      refute has_element?(stale_view, "#smart-id-qr")
      assert has_element?(stale_view, "#smart-id-refusal", "sign out and sign in again")
    end

    test "the owner's page still links when others looked at the page", %{
      conn: conn,
      user: user
    } do
      %{view: view, conn: browser} = open(conn, user)
      connect(view)
      qr_svg(view)
      {:ok, borrowed_view, _html} = live(borrowed(browser), page())

      StubClient.approve()
      eventually(fn -> has_element?(view, "#smart-id-message") end)

      assert has_element?(view, "#smart-id-message", "connected")
      assert [_] = links(user)
      refute has_element?(borrowed_view, "#smart-id-message")
    end

    test "the sign-in page cannot resume or see a link attempt", %{conn: conn, user: user} do
      %{view: view} = open(conn, user)
      connect(view)
      qr_svg(view)

      # a sign-in browser whose binding is, by whatever means, the attempt's own hash
      attempt = attempt!()
      assert Attempts.get_pending_by_binding_hash(attempt.binding_hash) == nil
      hash = attempt.binding_hash
      assert Attempts.get_pending_link(user.uuid, hash).uuid == attempt.uuid
      assert Attempts.get_pending_link(confirmed_user_fixture().uuid, hash) == nil
    end

    test "success links the identity to the page's user: no finish token, no new session", %{
      conn: conn,
      user: user
    } do
      %{view: view} = open(conn, user)
      tokens_before = session_tokens(user)

      html = connect_and_approve(%{view: view})

      assert [link] = links(user)
      assert link.given_name == "OK"
      assert link.surname == "TEST"
      assert link.country == "EE"
      assert link.environment == :demo
      assert has_element?(view, "#smart-id-link-#{link.uuid}", "OK TEST")
      assert has_element?(view, "#smart-id-message", "connected")
      refute has_element?(view, "#smart-id-qr")
      assert has_element?(view, "#smart-id-connect")

      # the attempt is gone with its result; no finish token was ever made, and
      # the user's tokens are as they were
      assert Repo.aggregate(Attempt, :count) == 0
      assert session_tokens(user) == tokens_before
      refute html =~ @code
    end

    test "the user can sign in with the new link afterwards", %{conn: conn, user: user} do
      %{view: view} = open(conn, user)
      connect_and_approve(%{view: view})

      assert %User{uuid: uuid} = Identities.find_user_by_hash(hd(links(user)).identity_hash)
      assert uuid == user.uuid
    end

    test "tells the person: activity, a notice and an e-mail naming the method and the time", %{
      conn: conn,
      user: user
    } do
      %{view: view} = open(conn, user)
      connect_and_approve(%{view: view})

      assert [entry] = entries("auth_smartid.linked", user)
      assert entry.actor_uuid == user.uuid
      assert entry.metadata == %{"method" => "smart_id", "environment" => "demo"}

      assert [text] = notice_texts(user)
      assert text =~ "Smart-ID was connected to your account"
      assert text =~ ~r/\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC/

      mails_sent()

      assert_email_sent(fn email ->
        assert email.to == [{"", user.email}]
        assert email.subject == "Smart-ID was connected to your account"
        assert email.text_body =~ ~r/\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC/
        refute email.text_body =~ @code
        refute (email.html_body || "") =~ @code
        true
      end)
    end

    test "a mailer that cannot send does not undo the link, and the rest is recorded", %{
      conn: conn,
      user: user
    } do
      previous = Application.get_env(:phoenix_kit, PhoenixKit.Mailer)
      Application.put_env(:phoenix_kit, PhoenixKit.Mailer, [])
      on_exit(fn -> Application.put_env(:phoenix_kit, PhoenixKit.Mailer, previous) end)

      %{view: view} = open(conn, user)
      connect_and_approve(%{view: view})

      assert [_] = links(user)
      assert has_element?(view, "#smart-id-message", "connected")
      assert [_] = entries("auth_smartid.linked", user)
      assert [_] = notices(user)
    end

    # Only a confirmed account connects; its address can lose that later.
    test "no e-mail goes to an address that is not confirmed, the rest is still recorded" do
      {:ok, _} = PhoenixKit.Settings.update_setting("require_email_confirmation", "true")
      user = confirmed_user_fixture()
      assert {:ok, :linked, link} = link_through_context(user)
      mails_sent()
      assert_email_sent()

      {:ok, unconfirmed} = Auth.admin_unconfirm_user(user)
      refute Auth.unsolicited_mail_allowed?(unconfirmed)

      # an unconfirmed user cannot open the page, so this goes through the context
      assert :ok = Links.unlink(user.uuid, link.uuid, impersonated: false)

      assert [_] = entries("auth_smartid.unlinked", unconfirmed)
      assert [_, _] = notices(unconfirmed)
      mails_sent()
      refute_email_sent()
    end
  end

  # An attempt of the session of `token`, verified for `user`, to be completed by
  # `Links.complete/3`.
  defp verified_link_attempt(user, token) do
    {:ok, attempt} =
      Attempts.create(session_fixture(), %{
        binding_hash: Attempts.binding_hash(token),
        environment: :demo,
        intent: :link,
        user: user
      })

    :ok = Attempts.record_link_verified(attempt, identity())
    attempt.uuid
  end

  defp link_through_context(user) do
    token = Auth.generate_user_session_token(user)

    Links.complete(verified_link_attempt(user, token), user.uuid,
      host: "www.example.com",
      impersonated: false,
      session_token: token
    )
  end

  describe "rules at the click " do
    test "an impersonated session shows the refusal and creates nothing", %{
      conn: conn,
      user: user
    } do
      %{view: view, html: html} = open(conn, user, &borrowed/1)

      refute has_element?(view, "#smart-id-connect")
      assert has_element?(view, "#smart-id-refusal", "someone else")
      assert html =~ "someone else"
      assert StubClient.start_count() == 0
    end

    test "a borrowed page that forges the connect event gets the refusal and no session", %{
      conn: conn,
      user: user
    } do
      %{view: view} = open(conn, user, &borrowed/1)

      render_click(view, "connect", %{})
      settled(view)

      assert has_element?(view, "#smart-id-refusal", "someone else")
      assert StubClient.start_count() == 0
      assert Repo.aggregate(Attempt, :count) == 0
    end

    test "a session older than the core's limit shows the re-authentication message", %{
      conn: conn,
      user: user
    } do
      %{view: view} = open(conn, user, fn conn -> age_session(user, stale_minutes()) && conn end)

      refute has_element?(view, "#smart-id-connect")
      assert has_element?(view, "#smart-id-refusal", "sign out and sign in again")
      assert has_element?(view, "#smart-id-refusal", "#{Links.fresh_session_minutes()} minutes")
      assert StubClient.start_count() == 0
    end

    test "the limit is core's own number", %{} do
      assert Links.fresh_session_minutes() == Passkeys.fresh_session_minutes()
    end

    test "a session that turns stale after the page opened is refused at the click", %{
      conn: conn,
      user: user
    } do
      %{view: view} = open(conn, user)
      age_session(user, Links.fresh_session_minutes() + 1)

      render_click(view, "connect", %{})
      settled(view)

      assert has_element?(view, "#smart-id-refusal", "sign out and sign in again")
      assert StubClient.start_count() == 0
      assert Repo.aggregate(Attempt, :count) == 0
    end

    test "an account that was deactivated after the page opened is refused at the click", %{
      conn: conn,
      user: user
    } do
      %{view: view} = open(conn, user)
      Repo.update_all(from(u in User, where: u.uuid == ^user.uuid), set: [is_active: false])

      render_click(view, "connect", %{})
      settled(view)

      assert has_element?(view, "#smart-id-refusal")
      assert StubClient.start_count() == 0
    end

    test "api_only, managed and inactive accounts are refused by the rule itself", %{user: user} do
      opts = [host: "www.example.com", impersonated: false, session_token: nil]

      for {name, changes, undo} <- [
            {:api_only, [api_only: true], [api_only: false]},
            {:managed, [account_type: "organization", managed_by_members: true],
             [managed_by_members: false, account_type: "person"]},
            {:inactive, [is_active: false], [is_active: true]}
          ] do
        Repo.update_all(from(u in User, where: u.uuid == ^user.uuid), set: changes)
        assert {:error, :not_allowed} = Links.check_may_add(user.uuid, opts), "#{name}"
        Repo.update_all(from(u in User, where: u.uuid == ^user.uuid), set: undo)
      end

      assert {:error, :stale_session} = Links.check_may_add(user.uuid, opts)
    end

    test "in the demo environment an administrator cannot connect", %{conn: conn} do
      admin = admin_fixture()
      {:ok, admin} = Auth.admin_confirm_user(admin)
      %{view: view} = open(conn, admin)

      refute has_element?(view, "#smart-id-connect")
      assert has_element?(view, "#smart-id-refusal", "Use an ordinary account to try it.")
      assert StubClient.start_count() == 0
    end

    # Signing in again would not help them.
    test "an administrator in the demo is told that first, whatever the age of the session", %{
      conn: conn
    } do
      {:ok, admin} = Auth.admin_confirm_user(admin_fixture())
      %{conn: browser} = open(conn, admin)
      age_session(admin, Links.fresh_session_minutes() + 1)
      {:ok, view, _html} = live(browser, page())

      assert has_element?(view, "#smart-id-refusal", "can open the admin area")
      refute has_element?(view, "#smart-id-refusal", "sign in again")
    end

    test "a user who is given the Admin role after the page opened is refused at the click", %{
      conn: conn,
      user: user
    } do
      %{view: view} = open(conn, user)
      {:ok, _} = Roles.assign_role(user, "Admin")

      render_click(view, "connect", %{})
      settled(view)

      assert has_element?(view, "#smart-id-refusal", "can open the admin area")
      assert StubClient.start_count() == 0
    end

    test "the rule is a refusal of this environment only: an administrator may in production" do
      # the site runs in demo here, so the rule is read at its source
      assert :ok = PhoenixKitAuthSmartID.Policy.check(admin_fixture(), :prod)
    end
  end

  describe "rules at completion" do
    test "an attempt of one user and session cannot be completed for another", %{user: user} do
      other = confirmed_user_fixture()
      token = Auth.generate_user_session_token(user)
      uuid = verified_link_attempt(user, token)

      for {completer, session} <- [
            {other, Auth.generate_user_session_token(other)},
            # the same person, signed in elsewhere
            {user, Auth.generate_user_session_token(user)}
          ] do
        assert {:error, :unknown_attempt} =
                 Links.complete(uuid, completer.uuid,
                   host: "www.example.com",
                   impersonated: false,
                   session_token: session
                 )

        assert links(completer) == []
      end

      # the attempt was not spent by either: its owner still gets it

      assert {:ok, :linked, _} =
               Links.complete(uuid, user.uuid,
                 host: "www.example.com",
                 impersonated: false,
                 session_token: token
               )
    end

    test "a borrowed session cannot complete a link (the rule is checked again)", %{user: user} do
      token = Auth.generate_user_session_token(user)
      uuid = verified_link_attempt(user, token)

      assert {:error, :impersonated} =
               Links.complete(uuid, user.uuid,
                 host: "www.example.com",
                 impersonated: true,
                 session_token: token
               )

      assert links(user) == []
      assert entries("auth_smartid.linked", user) == []
    end

    test "a session without a fresh token cannot complete a link", %{user: user} do
      stale = Auth.generate_user_session_token(user)
      uuid = verified_link_attempt(user, stale)
      age_session(user, stale_minutes())

      for token <- [stale, nil, "not-a-token"] do
        assert {:error, :stale_session} =
                 Links.check_may_add(user.uuid,
                   host: "www.example.com",
                   impersonated: false,
                   session_token: token
                 )
      end

      assert {:error, :stale_session} =
               Links.complete(uuid, user.uuid,
                 host: "www.example.com",
                 impersonated: false,
                 session_token: stale
               )

      assert links(user) == []
    end

    test "the rule is asked as a flag the caller computed: absent or nil is a refusal", %{
      user: user
    } do
      token = Auth.generate_user_session_token(user)

      for opts <- [
            [host: "www.example.com", session_token: token],
            [host: "www.example.com", impersonated: nil, session_token: token]
          ] do
        assert {:error, :impersonated} = Links.check_may_add(user.uuid, opts)
      end

      assert {:ok, _} =
               Links.check_may_add(user.uuid,
                 host: "www.example.com",
                 impersonated: false,
                 session_token: token
               )
    end

    test "the page's attempt moved to another user in the table is not completed", %{
      conn: conn,
      user: user
    } do
      other = confirmed_user_fixture()
      %{view: view} = open(conn, user)
      connect(view)
      qr_svg(view)

      Repo.update_all(from(a in Attempt), set: [user_uuid: other.uuid])
      StubClient.approve()

      # gone, as far as this page can see
      eventually(fn -> has_element?(view, "#smart-id-connect") end)
      refute has_element?(view, "#smart-id-message")
      assert links(user) == []
      assert links(other) == []
    end

    test "a link attempt is not a login: it has no finish token to spend", %{user: user} do
      uuid = verified_link_attempt(user, "the session")

      assert %Attempt{intent: :link, status: :verified, finish_token_hash: nil} =
               Repo.get!(Attempt, uuid)
    end

    test "a user who signed out in between is refused", %{conn: conn, user: user} do
      %{view: view, conn: browser} = open(conn, user)
      connect(view)
      qr_svg(view)

      Repo.delete_all(from(t in UserToken, where: t.token == ^session_token_of(browser)))
      StubClient.approve()
      eventually(fn -> has_element?(view, "#smart-id-message") end)

      assert has_element?(view, "#smart-id-message", "sign out and sign in again")
      assert links(user) == []
    end

    test "a user who got the Admin role in between is refused at completion", %{
      conn: conn,
      user: user
    } do
      %{view: view} = open(conn, user)
      connect(view)
      qr_svg(view)

      {:ok, _} = Roles.assign_role(user, "Admin")
      StubClient.approve()
      eventually(fn -> has_element?(view, "#smart-id-message") end)

      assert has_element?(view, "#smart-id-message", "can open the admin area")
      assert links(user) == []
    end

    test "at the link itself: an administrator is refused by the insert", %{} do
      admin = admin_fixture()
      uuid = verified_link_attempt(admin, "the session")
      session = Attempts.binding_hash("the session")
      {:ok, attempt} = Attempts.consume_link(uuid, admin.uuid, session)

      assert {:error, :privileged_in_demo} =
               Identities.link_verified(admin, attempt.result, :demo)

      assert links(admin) == []
    end

    test "a result of another environment is refused by the insert", %{user: user} do
      uuid = verified_link_attempt(user, "the session")
      session = Attempts.binding_hash("the session")
      {:ok, attempt} = Attempts.consume_link(uuid, user.uuid, session)

      assert {:error, :environment_mismatch} =
               Identities.link_verified(user, attempt.result, :prod)
    end

    test "an identity linked to ANOTHER account is refused with a neutral message", %{
      conn: conn,
      user: user
    } do
      holder = confirmed_user_fixture()
      {:ok, held} = Identities.link(holder, identity(), :demo)
      %{view: view} = open(conn, user)

      html = connect_and_approve(%{view: view})

      assert has_element?(view, "#smart-id-message", "cannot be connected")
      refute html =~ holder.email
      # a guess that is the same for every holder, not what the module knows
      assert has_element?(view, "#smart-id-message", "It may be connected to another account")
      assert links(user) == []
      assert [still] = links(holder)
      assert still.uuid == held.uuid
      assert still.last_used_at == held.last_used_at
      assert entries("auth_smartid.linked", user) == []
      assert notices(user) == []
      mails_sent()
      refute_email_sent()
    end

    test "an identity already linked to THIS account is refreshed, and nobody is told", %{
      conn: conn,
      user: user
    } do
      {:ok, old} =
        Identities.link(
          user,
          identity_fixture(canonical: "PNOEE-#{@code}", given_name: "OLD", surname: "NAME"),
          :demo
        )

      Repo.update_all(from(l in LinkedIdentity, where: l.uuid == ^old.uuid),
        set: [last_used_at: ~U[2020-01-01 00:00:00.000000Z]]
      )

      %{view: view} = open(conn, user)
      connect_and_approve(%{view: view})

      assert [link] = links(user)
      assert link.uuid == old.uuid
      assert link.given_name == "OK"
      assert link.surname == "TEST"
      assert DateTime.compare(link.last_used_at, ~U[2020-01-01 00:00:00.000000Z]) == :gt
      assert has_element?(view, "#smart-id-message", "already connected")
      assert entries("auth_smartid.linked", user) == []
      assert notices(user) == []
      mails_sent()
      refute_email_sent()
    end

    test "a refusal of the verifier says how it ended and links nothing", %{
      conn: conn,
      user: user
    } do
      %{view: view} = open(conn, user)
      connect(view)
      qr_svg(view)
      StubClient.end_with("USER_REFUSED")

      eventually(fn -> has_element?(view, "#smart-id-message") end)

      assert has_element?(
               view,
               "#smart-id-message",
               "The request was cancelled in the Smart-ID app. You can try again."
             )

      refute render(view) =~ "USER_REFUSED"
      assert links(user) == []
      assert has_element?(view, "#smart-id-connect")
    end
  end

  describe "limits" do
    test "linking counts against the daily cap of the sign-in", %{conn: conn, user: user} do
      :ok = Settings.set_daily_cap(1)

      # a sign-in visitor uses the cap up
      {browser, _binding, _to} = start_browser(build_conn())
      {:ok, sign_in, _} = live(browser, smart_path("/users/smart-id/qr"))
      sign_in |> element("#smart-id-show-qr") |> render_click()
      settled(sign_in)
      assert Limits.used_today(:demo, :smart_id) == 1

      %{view: view} = open(conn, user)
      refute has_element?(view, "#smart-id-connect")
      assert has_element?(view, "#smart-id-unavailable")
      assert StubClient.start_count() == 1
    end

    test "a link session counts for the sign-in's cap too", %{conn: conn, user: user} do
      :ok = Settings.set_daily_cap(1)
      %{view: view} = open(conn, user)
      connect(view)
      qr_svg(view)
      assert Limits.used_today(:demo, :smart_id) == 1

      {browser, _binding, _to} = start_browser(build_conn())
      {:ok, sign_in, _} = live(browser, smart_path("/users/smart-id/qr"))
      refute has_element?(sign_in, "#smart-id-show-qr")
    end

    test "linking counts against the per-address limit of the sign-in", %{user: user} do
      Application.put_env(:phoenix_kit_auth_smartid, PhoenixKitAuthSmartID.Limits, ip_limit: 1)

      on_exit(fn ->
        Application.delete_env(:phoenix_kit_auth_smartid, PhoenixKitAuthSmartID.Limits)
      end)

      ip = unique_ip()

      first = confirmed_user_fixture()
      second = user
      {:ok, one, _} = live(log_in(build_conn(), first) |> with_peer(ip), page())
      {:ok, two, _} = live(log_in(build_conn(), second) |> with_peer(ip), page())

      connect(one)
      render_click(two, "connect", %{})
      settled(two)

      assert StubClient.start_count() == 1
      assert has_element?(two, "#smart-id-message", "Smart-ID is not available right now.")
    end

    test "a failed SK start says that it is not available", %{conn: conn, user: user} do
      %{view: view} = open(conn, user)
      StubClient.fail_next_start(:transport)

      connect(view)

      assert has_element?(view, "#smart-id-message", "Smart-ID is not available right now.")
      assert Repo.aggregate(Attempt, :count) == 0
      assert has_element?(view, "#smart-id-connect")
    end
  end

  describe "removing" do
    setup %{user: user} do
      {:ok, link} = Identities.link(user, identity(), :demo)
      {:ok, link: link}
    end

    test "asks first, then removes, and tells the person", %{conn: conn, user: user, link: link} do
      %{view: view} = open(conn, user)

      view |> element("#smart-id-unlink-#{link.uuid}") |> render_click()
      assert has_element?(view, "#smart-id-unlink-modal")
      assert links(user) != []

      view |> element("#smart-id-unlink-modal-confirm") |> render_click()

      assert links(user) == []
      refute has_element?(view, "#smart-id-link-#{link.uuid}")
      assert has_element?(view, "#smart-id-links-empty")
      assert has_element?(view, "#smart-id-message", "removed")

      assert [entry] = entries("auth_smartid.unlinked", user)
      assert entry.metadata == %{"method" => "smart_id", "environment" => "demo"}
      assert [text] = notice_texts(user)
      assert text =~ "Smart-ID was removed from your account"

      mails_sent()

      assert_email_sent(fn email ->
        assert email.subject == "Smart-ID was removed from your account"
        refute email.text_body =~ @code
        true
      end)
    end

    test "cancelling removes nothing", %{conn: conn, user: user, link: link} do
      %{view: view} = open(conn, user)

      view |> element("#smart-id-unlink-#{link.uuid}") |> render_click()
      render_click(view, "cancel_unlink", %{})
      render_click(view, "confirm_unlink", %{})

      assert [_] = links(user)
      assert entries("auth_smartid.unlinked", user) == []
    end

    test "only the user's own link can be asked for removal", %{conn: conn, user: user} do
      other = confirmed_user_fixture()
      {:ok, theirs} = Identities.link(other, identity_fixture(), :demo)
      %{view: view} = open(conn, user)

      render_click(view, "ask_unlink", %{"id" => theirs.uuid})
      render_click(view, "confirm_unlink", %{})

      assert [_] = links(other)
      assert [_] = links(user)
    end

    test "a link removed meanwhile is reported, not an error", %{
      conn: conn,
      user: user,
      link: link
    } do
      %{view: view} = open(conn, user)
      view |> element("#smart-id-unlink-#{link.uuid}") |> render_click()
      Repo.delete_all(LinkedIdentity)

      view |> element("#smart-id-unlink-modal-confirm") |> render_click()

      assert has_element?(view, "#smart-id-message", "no longer exists")
      assert entries("auth_smartid.unlinked", user) == []
    end

    test "a borrowed session cannot remove", %{conn: conn, user: user, link: link} do
      %{view: view} = open(conn, user, &borrowed/1)

      render_click(view, "ask_unlink", %{"id" => link.uuid})
      render_click(view, "confirm_unlink", %{})

      assert [_] = links(user)
      assert has_element?(view, "#smart-id-message", "someone else")
    end

    test "there is always a password to sign in with: the column is not null", %{user: user} do
      # there is no "last method" lock; the claim behind that is that the account keeps a
      # password hash whatever else is unlinked (an account made through OAuth or checkout gets a
      # random one, and signs in by e-mail instead)
      assert is_binary(Repo.get!(User, user.uuid).hashed_password)

      assert %{rows: [["NO"]]} =
               SQL.query!(
                 Repo,
                 "SELECT is_nullable FROM information_schema.columns WHERE table_schema = $1 AND table_name = 'phoenix_kit_users' AND column_name = 'hashed_password'",
                 [Application.get_env(:phoenix_kit, :prefix) || "public"]
               )
    end
  end

  describe "secrets stay out of the page" do
    test "no secret of the SK session or the person is in the HTML, the assigns or the log", %{
      conn: conn,
      user: user
    } do
      import ExUnit.CaptureLog

      # the suite runs at :warning; without this the capture sees nothing below it
      previous = Logger.level()
      Logger.configure(level: :debug)
      on_exit(fn -> Logger.configure(level: previous) end)

      log =
        capture_log([level: :debug], fn ->
          %{view: view} = open(conn, user)
          connect(view)
          html = qr_svg(view)

          attempt = attempt!()

          secrets = [
            attempt.session_secret,
            attempt.rp_challenge,
            attempt.sid_session_id,
            attempt.initial_callback_url,
            callback_value(attempt),
            @code
          ]

          assigns =
            inspect(:sys.get_state(view.pid).socket.assigns,
              limit: :infinity,
              printable_limit: :infinity
            )

          for secret <- secrets, is_binary(secret) do
            refute html =~ secret, "a secret is in the HTML"
            refute assigns =~ secret, "a secret is in the assigns"
          end

          # the token of the SK session is in the app link by design, and nowhere else
          [link] = Regex.run(~r/id="smart-id-open-app"[^>]*>/, html)
          assert link =~ attempt.session_token
          refute String.replace(html, link, "") =~ attempt.session_token

          StubClient.approve()
          eventually(fn -> has_element?(view, "#smart-id-message") end)
          html = render(view)
          assigns = inspect(:sys.get_state(view.pid).socket.assigns, limit: :infinity)

          for secret <- secrets, is_binary(secret) do
            refute html =~ secret
            refute assigns =~ secret
          end

          # the identity hash is not shown either
          [link] = links(user)
          refute html =~ link.identity_hash
          refute assigns =~ link.identity_hash
        end)

      assert log =~ "[debug]", "the capture saw no debug line, so it proves nothing about them"
      refute log =~ @code
    end
  end
end
