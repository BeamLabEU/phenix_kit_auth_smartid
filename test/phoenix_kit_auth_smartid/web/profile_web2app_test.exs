defmodule PhoenixKitAuthSmartID.Web.ProfileWeb2AppTest do
  # Connecting on a phone: the "Open Smart-ID app" button of the profile, in the session that
  # started the attempt only, and the page that waits behind the app. What the app's return
  # may do is callback_link_test.exs.
  use PhoenixKitAuthSmartID.WebCase

  import ExUnit.CaptureLog

  alias PhoenixKit.Users.Auth
  alias PhoenixKitAuthSmartID.Schemas.LinkedIdentity
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Web.AppLink
  alias PhoenixKitAuthSmartID.Web.Flow
  alias PhoenixKitAuthSmartID.Web.Poller

  setup do
    {:ok, _} = start_supervised(PhoenixKit.ModuleRegistry)
    {:ok, user: confirmed_user_fixture()}
  end

  defp tab, do: Routes.path("/profile/settings/smart-id")
  defp signed_in(user), do: build_conn() |> log_in(user) |> with_peer()

  defp open(browser) do
    {:ok, view, _html} = live(browser, tab())
    view
  end

  defp connect(view) do
    view |> element("#smart-id-connect") |> render_click()
    eventually(fn -> has_element?(view, "#smart-id-open-app") end)
    Repo.one!(from(a in Attempt, order_by: [desc: a.inserted_at], limit: 1))
  end

  defp returned(view), do: eventually(fn -> has_element?(view, "#smart-id-returned") end)
  defp links(user), do: Repo.all(from(l in LinkedIdentity, where: l.user_uuid == ^user.uuid))

  defp href(view) do
    [href] =
      view
      |> element("#smart-id-open-app")
      |> render()
      |> LazyHTML.from_fragment()
      |> LazyHTML.attribute("href")

    href
  end

  describe "the button" do
    test "is beside the code, of one and the same SK session", %{user: user} do
      view = user |> signed_in() |> open()
      refute has_element?(view, "#smart-id-open-app")
      attempt = connect(view)

      assert {attempt.intent, attempt.flow} == {:link, :web2app}
      assert has_element?(view, "#smart-id-qr svg")
      assert {:ok, href(view)} == Poller.web2app_link(attempt)
      assert StubClient.start_count() == 1
      assert [%{display_text: "Connect Smart-ID to www.example.com"}] = StubClient.start_params()

      # LiveView 1.1 disconnects a page whose plain link is followed
      assert has_element?(view, ~s(#smart-id-open-app[phx-click="[]"]))
      assert has_element?(view, ~s(#smart-id-open-app[rel="noopener noreferrer"]))
      assert has_element?(view, ~s(#smart-id-open-app[referrerpolicy="no-referrer"]))
      refute render(view) =~ "on a computer"
    end

    test "tells the app the language of the page", %{user: user} do
      previous = Application.get_env(:phoenix_kit, :default_locale)
      Application.put_env(:phoenix_kit, :default_locale, "ru")

      on_exit(fn ->
        if previous,
          do: Application.put_env(:phoenix_kit, :default_locale, previous),
          else: Application.delete_env(:phoenix_kit, :default_locale)
      end)

      view = user |> signed_in() |> open()
      connect(view)
      assert href(view) =~ "&lang=rus&"
    end

    test "comes back with a page of the same session", %{user: user} do
      browser = signed_in(user)
      first = open(browser)
      connect(first)
      link = href(first)
      GenServer.stop(first.pid)

      again = open(browser)
      eventually(fn -> has_element?(again, "#smart-id-open-app") end)
      assert href(again) == link
      assert StubClient.start_count() == 1
    end

    # Pressed on a computer, then opened on the phone.
    test "is not in another session of the person, which starts an attempt of its own", %{
      user: user
    } do
      computer = open(signed_in(user))
      first = connect(computer)

      phone = open(signed_in(user))
      refute has_element?(phone, "#smart-id-waiting")
      refute has_element?(phone, "#smart-id-open-app")

      second = connect(phone)
      assert second.uuid != first.uuid
      assert second.binding_hash != first.binding_hash
      assert href(phone) != href(computer)
      assert Repo.reload(first)
      assert StubClient.start_count() == 2
    end

    test "nor in a borrowed one with the very same session", %{user: user} do
      browser = signed_in(user)
      connect(open(browser))
      root = Auth.generate_user_session_token(confirmed_user_fixture())
      stack = [root, get_session(browser, :user_token)]

      borrowed = browser |> put_session(:pk_session_accounts, stack) |> open()
      refute has_element?(borrowed, "#smart-id-open-app")
    end
  end

  describe "the page behind the app" do
    test "says where it goes on, connects nothing itself, and the callback does", %{user: user} do
      browser = signed_in(user)
      view = open(browser)
      attempt = connect(view)

      approve_in_app()
      returned(view)

      refute has_element?(view, "#smart-id-waiting")
      refute has_element?(view, "#smart-id-cancel")
      refute has_element?(view, "#smart-id-message")
      assert has_element?(view, "#smart-id-connect")
      # the poller has verified nothing
      assert %{status: :pending, result: nil} = Repo.reload(attempt)
      assert links(user) == []
      render_hook(view, "cancel", %{})
      assert Repo.reload(attempt)

      conn = get(browser, app_return(attempt))
      assert redirected_to(conn) == tab()
      assert [link] = links(user)

      next = conn |> recycle() |> with_peer() |> open()
      assert has_element?(next, "#smart-id-link-#{link.uuid}")
    end

    # Another tab has started an attempt that is alive: it is not the one that is spent.
    test "\"Connect\" goes on with what another tab has started meanwhile", %{user: user} do
      browser = signed_in(user)
      one = open(browser)
      spent = connect(one)
      two = open(browser)
      eventually(fn -> has_element?(two, "#smart-id-open-app") end)
      approve_in_app()
      for view <- [one, two], do: returned(view)

      StubClient.approve_nobody()
      live = connect(two)
      assert live.uuid != spent.uuid

      connect(one)
      assert [%{uuid: uuid}] = Repo.all(Attempt)
      assert uuid == live.uuid
      assert href(one) == href(two)
      assert StubClient.start_count() == 2
    end

    test "a start that SK refused does not make the spent attempt worth anything again", %{
      user: user
    } do
      view = open(signed_in(user))
      spent = connect(view)
      approve_in_app()
      returned(view)

      StubClient.fail_next_start(:transport)
      view |> element("#smart-id-connect") |> render_click()
      settled(view)
      assert has_element?(view, "#smart-id-message.alert-error", "not available right now")

      StubClient.start_again()
      StubClient.approve_nobody()
      assert connect(view).uuid != spent.uuid
      assert has_element?(view, "#smart-id-waiting")
      refute Repo.reload(spent)
    end

    # As soon as the callback has the attempt: SK can take ten seconds.
    test "is told at once when the callback has taken the attempt", %{user: user} do
      browser = signed_in(user)
      view = open(browser)
      attempt = connect(view)
      StubClient.hold(:poll, self())
      task = Task.async(fn -> get(browser, app_return(attempt)) end)

      returned(view)
      refute has_element?(view, "#smart-id-cancel")
      refute Task.yield(task, 0)
      Task.shutdown(task, :brutal_kill)
    end

    test "\"Connect\" then starts a fresh attempt, which can be cancelled", %{user: user} do
      browser = signed_in(user)
      view = open(browser)
      spent = connect(view)
      approve_in_app()
      returned(view)

      StubClient.approve_nobody()
      fresh = connect(view)
      assert fresh.uuid != spent.uuid
      refute has_element?(view, "#smart-id-returned")
      # it replaced the one that SK has answered, whose address is worth nothing now
      assert [_one] = Repo.all(Attempt)
      assert StubClient.start_count() == 2

      view |> element("#smart-id-cancel") |> render_click()
      assert Repo.all(Attempt) == []
      refute has_element?(view, "#smart-id-open-app")
      assert has_element?(view, "#smart-id-connect")

      approve_in_app()

      for attempt <- [spent, fresh] do
        conn = get(browser, app_return(attempt))
        assert html_response(conn, 400) =~ "smart-id-other-browser"
      end

      assert links(user) == []
    end

    test "a late word of an attempt that the page does not wait for changes nothing", %{
      user: user
    } do
      view = open(signed_in(user))
      connect(view)
      link = href(view)
      other = Ecto.UUID.generate()
      send(view.pid, {:smart_id, :returned, other})
      send(view.pid, {:smart_id, :web2app, other, %AppLink{url: "https://example.org/other"}})
      assert href(view) == link
      assert has_element?(view, "#smart-id-waiting")
    end

    test "a fresh start does not take the place of an open Mobile-ID request", %{user: user} do
      :ok = Settings.set_method_enabled(:mobile_id, true)
      hash = Attempts.binding_hash("the session")

      {:ok, pending} =
        Attempts.create_mobile_id(mobile_id_session_fixture(), %{
          binding_hash: hash,
          environment: :demo,
          intent: :link,
          user: user
        })

      input = %{
        user: user,
        binding_hash: hash,
        host: "www.example.com",
        ip: "198.51.100.40",
        spent: pending.uuid
      }

      assert {:error, :other_method_pending} = Flow.start_link(input)
      assert Repo.reload(pending)
      assert StubClient.start_count() == 0
    end

    test "Mobile-ID can be asked for from there, and says that the request is open", %{user: user} do
      :ok = Settings.set_method_enabled(:mobile_id, true)
      view = open(signed_in(user))
      connect(view)
      approve_in_app()
      returned(view)

      view
      |> form("#mobile-id-connect-form", %{phone: phone_fixture(), code: personal_code_fixture()})
      |> render_submit()

      settled(view)
      assert has_element?(view, "#smart-id-cancel-open")
      view |> element("#smart-id-cancel-open") |> render_click()
      assert Repo.all(Attempt) == []
    end
  end

  # The callback works in another tab, for as long as SK and the revocation service take.
  describe "the page that was left behind" do
    # Now, and not when its time has come.
    defp look(view) do
      send(view.pid, look_message(view))
      render(view)
    end

    defp look_message(view) do
      assert {ref, _left} = looking(view)
      {:smart_id, :look, ref}
    end

    defp looking(view), do: :sys.get_state(view.pid).socket.assigns[:looking]

    defp left_behind(user) do
      browser = signed_in(user)
      view = open(browser)
      attempt = connect(view)
      approve_in_app()
      returned(view)
      %{browser: browser, view: view, attempt: attempt}
    end

    test "says by itself that the identity is connected, and shows it", %{user: user} do
      %{browser: browser, view: view, attempt: attempt} = left_behind(user)
      look(view)
      assert has_element?(view, "#smart-id-returned")

      get(browser, app_return(attempt))
      look(view)

      assert has_element?(
               view,
               "#smart-id-message.alert-success",
               "Smart-ID connected to your account."
             )

      assert [link] = links(user)
      assert has_element?(view, "#smart-id-link-#{link.uuid}")
      refute has_element?(view, "#smart-id-returned")
      assert looking(view) == nil
    end

    test "or that its details were updated", %{user: user} do
      %{browser: browser, view: first, attempt: attempt} = left_behind(user)
      get(browser, app_return(attempt))
      look(first)

      %{browser: browser, view: view, attempt: attempt} = left_behind(user)
      get(browser, app_return(attempt))
      look(view)
      assert has_element?(view, "#smart-id-message", "Its details were updated.")
    end

    test "stops looking after a while, and stays as it is", %{user: user} do
      %{view: view} = left_behind(user)

      # one of an earlier attempt does not start a second round
      waiting = looking(view)
      send(view.pid, {:smart_id, :look, make_ref()})
      render(view)
      assert looking(view) == waiting

      looks = Enum.take_while(1..100, fn _ -> looking(view) && look(view) end)

      assert length(looks) in 10..30
      assert has_element?(view, "#smart-id-returned")
      refute has_element?(view, "#smart-id-message")
    end

    test "says nothing of it once the person has started again, or removed one", %{user: user} do
      {:ok, old} = Identities.link(user, identity_fixture(), :demo)

      again = fn view ->
        StubClient.approve_nobody()
        attempt = connect(view)
        # the QR code is drawn anew all the time
        [{poller, _}] = Registry.lookup(PhoenixKitAuthSmartID.PollerRegistry, attempt.uuid)
        :sys.suspend(poller)
        render(view)
      end

      remove = fn view ->
        render_hook(view, "ask_unlink", %{"id" => old.uuid})
        render_hook(view, "confirm_unlink", %{})
      end

      for {act, shown} <- [{again, "#smart-id-waiting"}, {remove, "#smart-id-message"}] do
        %{view: view} = left_behind(user)
        late = look_message(view)
        act.(view)
        before = view |> element(shown) |> render()
        {:ok, new} = Identities.link(user, identity_fixture(canonical: new_person()), :demo)

        send(view.pid, late)
        assert view |> element(shown) |> render() == before
        assert looking(view) == nil
        Repo.delete!(new)
        stop_pollers()
        Repo.delete_all(Attempt)
      end
    end

    defp new_person, do: "PNOEE-5#{System.unique_integer([:positive])}"
  end

  # The person closed the page, then took the phone; the poller has given up by then.
  test "a code that is confirmed after the page was closed is taken up in the same session", %{
    user: user
  } do
    flow = StubClient.flow_config(StubMobileIdClient.flow_config(idle_ms: 50, poll_ms: 20))
    Application.put_env(:phoenix_kit_auth_smartid, :test_flow, flow)
    browser = signed_in(user)
    view = open(browser)
    attempt = connect(view)
    GenServer.stop(view.pid)
    registry = PhoenixKitAuthSmartID.PollerRegistry
    eventually(fn -> Registry.lookup(registry, attempt.uuid) == [] end)
    StubClient.approve()

    assert Repo.reload(attempt).status == :pending
    again = open(browser)
    eventually(fn -> has_element?(again, "#smart-id-message.alert-success") end)
    assert [_link] = links(user)
  end

  # An attacker connects their own identity to the account of somebody who is signed in.
  test "an attacker's address, opened by the victim, does nothing anywhere", %{user: attacker} do
    attackers = signed_in(attacker)
    page = open(attackers)
    attempt = connect(page)
    approve_in_app()
    address = app_return(attempt)

    victim = confirmed_user_fixture()
    victims = signed_in(victim)
    # the victim is in the middle of the same thing
    waiting = open(victims)
    own = connect(waiting)

    {conn, log} = with_log(fn -> get(victims, address) end)

    assert html_response(conn, 400) =~ "smart-id-other-browser"
    assert get_session(conn, :user_token) == get_session(victims, :user_token)
    assert Repo.all(LinkedIdentity) == []
    assert Repo.reload(own)
    refute log =~ callback_value(attempt)

    # dead for the attacker as well
    returned(page)
    assert html_response(get(attackers, address), 400) =~ "smart-id-other-browser"
    assert Repo.all(LinkedIdentity) == []
  end
end
