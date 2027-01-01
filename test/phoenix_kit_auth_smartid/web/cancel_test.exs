defmodule PhoenixKitAuthSmartID.Web.CancelTest do
  # "Cancel" while the poller verifies SK's answer (up to about 13 seconds when OCSP is
  # slow): the poller hears of it only after it has recorded the result. What the person
  # cancelled must not be completed, neither by this page nor by the next one, and its late
  # messages must not reach the request that was started after it.
  use PhoenixKitAuthSmartID.WebCase

  import ExUnit.CaptureLog

  alias Ecto.Adapters.SQL.Sandbox
  alias PhoenixKitAuthSmartID.Schemas.LinkedIdentity
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Test.FailingRead
  alias PhoenixKitAuthSmartID.Web.AppLink
  alias PhoenixKitAuthSmartID.Web.Reason

  setup do
    {:ok, _} = start_supervised(PhoenixKit.ModuleRegistry)
    :ok = Settings.set_method_enabled(:mobile_id, true)
    {:ok, user: confirmed_user_fixture(), code: personal_code_fixture()}
  end

  defp submit(view, form, code) do
    view |> form(form, %{phone: phone_fixture(), code: code}) |> render_submit()
    settled(view)
    assert has_element?(view, "#mobile-id-waiting")
  end

  # Cancels while the poller has the answer and has not read it; returns once it has ended.
  defp cancel_while_verifying(view) do
    poller = poller_with_unread_answer(StubMobileIdClient)
    ref = Process.monitor(poller)
    view |> element("#mobile-id-cancel") |> render_click()
    assert Repo.aggregate(Attempt, :count) == 0
    fn -> resume(poller, ref) end
  end

  defp resume(poller, ref) do
    :sys.resume(poller)
    assert_receive {:DOWN, ^ref, :process, ^poller, _reason}, 3_000
  end

  describe "the sign-in page" do
    setup %{user: user, code: code} do
      {:ok, _} = Identities.link(user, identity_fixture(canonical: "PNOEE-" <> code), :demo)
      browser = build_conn() |> get(smart_path("/users/mobile-id/start")) |> recycle()
      browser = with_peer(browser)
      {:ok, view, _html} = live(browser, smart_path("/users/mobile-id/new"))
      submit(view, "#mobile-id-form", code)
      {:ok, view: view, browser: browser}
    end

    test "a cancelled request signs nobody in", %{view: view, browser: browser} do
      finish = cancel_while_verifying(view)
      finish.()

      assert render(view)
      assert has_element?(view, "#mobile-id-form")
      refute has_element?(view, "#mobile-id-error")
      assert Repo.aggregate(Attempt, :count) == 0

      assert {:ok, again, _html} = live(browser, smart_path("/users/mobile-id/new"))
      assert has_element?(again, "#mobile-id-form")
    end

    test "a request that is confirmed already is cancelled too", %{view: view, browser: browser} do
      attempt = Repo.one!(Attempt)
      {:ok, _} = Attempts.record_verified(attempt, identity_fixture(method: :mobile_id))

      view |> element("#mobile-id-cancel") |> render_click()

      assert Repo.aggregate(Attempt, :count) == 0
      assert {:ok, again, _html} = live(browser, smart_path("/users/mobile-id/new"))
      assert has_element?(again, "#mobile-id-form")
    end

    test "its late end does not end the next request", %{view: view} do
      finish = cancel_while_verifying(view)
      StubMobileIdClient.approve_nobody()
      submit(view, "#mobile-id-form", personal_code_fixture())
      finish.()

      assert render(view)
      assert has_element?(view, "#mobile-id-waiting")
      assert %{status: :pending} = Repo.one!(Attempt)
    end

    test "the token of another request does not finish this one", %{view: view} do
      send(view.pid, {:smart_id, :done, Ecto.UUID.generate(), "another-token"})

      assert render(view)
      assert has_element?(view, "#mobile-id-waiting")
    end

    test "without a database the page stays, and the log has the kind only", %{view: view} do
      Process.flag(:trap_exit, true)
      Sandbox.mode(Repo, :manual)

      log =
        capture_log(fn ->
          view |> element("#mobile-id-cancel") |> render_click()
        end)

      assert log =~ "an attempt could not be cancelled (DBConnection.OwnershipError)"
      # and it does not look like a cancel
      assert has_element?(view, "#mobile-id-form")
      assert has_element?(view, "#mobile-id-error")
    end
  end

  describe "the profile page" do
    setup %{user: user, code: code} do
      browser = build_conn() |> log_in(user) |> with_peer()
      {:ok, view, _html} = live(browser, Routes.path("/profile/settings/smart-id"))
      submit(view, "#mobile-id-connect-form", code)
      {:ok, view: view, browser: browser}
    end

    test "a cancelled request connects nothing", %{view: view, browser: browser, user: user} do
      finish = cancel_while_verifying(view)
      finish.()

      assert render(view)
      assert has_element?(view, "#mobile-id-connect-form")
      refute has_element?(view, "#smart-id-message")
      assert Repo.aggregate(Attempt, :count) == 0

      {:ok, again, _html} = live(browser, Routes.path("/profile/settings/smart-id"))
      refute has_element?(again, "#smart-id-message")
      assert Repo.all(from(l in LinkedIdentity, where: l.user_uuid == ^user.uuid)) == []
    end

    test "its late end does not end the next request", %{view: view} do
      finish = cancel_while_verifying(view)
      StubMobileIdClient.approve_nobody()
      submit(view, "#mobile-id-connect-form", personal_code_fixture())
      finish.()

      assert render(view)
      assert has_element?(view, "#mobile-id-waiting")
      assert %{status: :pending} = Repo.one!(Attempt)
    end

    test "without a database the page stays, and the log has the kind only", %{view: view} do
      Process.flag(:trap_exit, true)
      Sandbox.mode(Repo, :manual)

      log =
        capture_log(fn ->
          view |> element("#mobile-id-cancel") |> render_click()
        end)

      assert log =~ "an attempt could not be cancelled (DBConnection.OwnershipError)"
      assert has_element?(view, "#mobile-id-connect-form")
      assert has_element?(view, "#smart-id-message.alert-error")
    end
  end

  # ── every page and method, while waiting and while starting ────────────────

  # {the page's form or button, what it shows when idle}
  @idle %{
    {:sign_in, :smart_id} => "#smart-id-show-qr",
    {:sign_in, :mobile_id} => "#mobile-id-form",
    {:profile, :smart_id} => "#smart-id-connect",
    {:profile, :mobile_id} => "#mobile-id-connect-form"
  }

  defp stub(:smart_id), do: StubClient
  defp stub(:mobile_id), do: StubMobileIdClient
  defp slug(:smart_id), do: "smart-id"
  defp slug(:mobile_id), do: "mobile-id"

  defp browser(:profile, _method, user), do: build_conn() |> log_in(user) |> with_peer()

  defp browser(:sign_in, method, _user) do
    build_conn()
    |> get(smart_path("/users/#{slug(method)}/start"))
    |> recycle()
    |> with_peer()
  end

  defp open_page(browser, :profile, _method),
    do: live(browser, Routes.path("/profile/settings/smart-id"))

  defp open_page(browser, :sign_in, :smart_id),
    do: live(browser, smart_path("/users/smart-id/qr"))

  defp open_page(browser, :sign_in, :mobile_id),
    do: live(browser, smart_path("/users/mobile-id/new"))

  defp tab(browser, page, method) do
    {:ok, view, _html} = open_page(browser, page, method)
    view
  end

  defp start(view, page, :smart_id),
    do: view |> element(@idle[{page, :smart_id}]) |> render_click()

  defp start(view, page, :mobile_id) do
    view
    |> form(@idle[{page, :mobile_id}], %{phone: phone_fixture(), code: personal_code_fixture()})
    |> render_submit()
  end

  defp started(view, page, method) do
    start(view, page, method)
    settled(view)
    assert has_element?(view, "##{slug(method)}-waiting")
    Repo.one!(Attempt)
  end

  # What the page shows of a Cancel that could not be carried out.
  @alerts %{
    {:sign_in, :smart_id} => "#smart-id-error",
    {:sign_in, :mobile_id} => "#mobile-id-error",
    {:profile, :smart_id} => "#smart-id-message.alert-error",
    {:profile, :mobile_id} => "#smart-id-message.alert-error"
  }

  # The next deletion of an attempt by `pid` fails, once.
  defp lose_the_delete(pid, fun),
    do: with_log(fn -> FailingRead.lose({:delete_all, Attempt}, fun, :raise, pid) end)

  # The start, held at SK: the page says that it is starting.
  defp held_start(view, page, method) do
    stub(method).hold(:start, self())
    start(view, page, method)
    assert_receive {:stub_waiting, :start, task}, 2_000
    assert has_element?(view, "##{slug(method)}-starting")
    task
  end

  defp cancel(view, method), do: view |> element("##{slug(method)}-cancel") |> render_click()

  defp assert_idle(view, page, method) do
    assert has_element?(view, @idle[{page, method}])

    for id <- ~w(smart-id-error mobile-id-error mobile-id-unavailable smart-id-message
                 smart-id-waiting mobile-id-waiting smart-id-starting mobile-id-starting),
        do: refute(has_element?(view, "#" <> id), id)
  end

  defp poller_of(uuid) do
    case Registry.lookup(PhoenixKitAuthSmartID.PollerRegistry, uuid) do
      [{pid, _}] -> pid
      [] -> nil
    end
  end

  for {page, method} <- Map.keys(@idle) do
    describe "#{page}, #{method}:" do
      @describetag page: page, method: method

      test "Cancel deletes the attempt and stops its poller", %{
        page: page,
        method: method,
        user: user
      } do
        browser = browser(page, method, user)
        view = tab(browser, page, method)
        %{uuid: uuid} = started(view, page, method)
        ref = Process.monitor(poller_of(uuid))

        cancel(view, method)

        assert_receive {:DOWN, ^ref, :process, _pid, :normal}, 2_000
        assert_idle(view, page, method)
        assert Repo.all(Attempt) == []

        # the next page has nothing to take up, and the next request is one of its own
        browser |> tab(page, method) |> assert_idle(page, method)
        refute started(view, page, method).uuid == uuid
        assert stub(method).start_count() == 2
      end

      test "another tab that shows the same request goes back to its start too", %{
        page: page,
        method: method,
        user: user
      } do
        browser = browser(page, method, user)
        first = tab(browser, page, method)
        started(first, page, method)
        second = tab(browser, page, method)
        assert has_element?(second, "##{slug(method)}-waiting")

        cancel(second, method)

        eventually(fn -> not has_element?(first, "##{slug(method)}-waiting") end)
        for view <- [first, second], do: assert_idle(view, page, method)
      end

      test "Cancel while SK is asked: the attempt that is made is discarded", %{
        page: page,
        method: method,
        user: user
      } do
        browser = browser(page, method, user)
        view = tab(browser, page, method)
        task = held_start(view, page, method)
        ref = Process.monitor(task)

        cancel(view, method)
        assert_idle(view, page, method)

        stub(method).unhold(:start)
        send(task, :release)
        assert_receive {:DOWN, ^ref, :process, _pid, _reason}, 2_000
        assert stub(method).start_count() == 1
        eventually(fn -> Repo.all(Attempt) == [] end)

        eventually(fn ->
          DynamicSupervisor.which_children(PhoenixKitAuthSmartID.PollerSupervisor) == []
        end)

        assert_idle(view, page, method)
        browser |> tab(page, method) |> assert_idle(page, method)
      end

      test "a start right after it waits for the cancelled one and has its own attempt", %{
        page: page,
        method: method,
        user: user
      } do
        view = user |> then(&browser(page, method, &1)) |> tab(page, method)
        task = held_start(view, page, method)
        cancel(view, method)

        start(view, page, method)
        assert has_element?(view, "##{slug(method)}-starting")
        refute_receive {:stub_waiting, :start, _}, 100

        stub(method).unhold(:start)
        send(task, :release)
        eventually(fn -> has_element?(view, "##{slug(method)}-waiting") end)

        assert stub(method).start_count() == 2
        assert [%{status: :pending, uuid: uuid, sid_session_id: session}] = Repo.all(Attempt)
        assert poller_of(uuid)
        # that of the second session, not the first one's resumed
        assert session == newest_session(method)
      end

      # The answer was recorded before the poller could hear of the cancel, so nobody
      # else would delete the row.
      test "a Cancel that cannot delete the row does not look like one", %{
        page: page,
        method: method,
        user: user
      } do
        view = page |> browser(method, user) |> tab(page, method)
        started(view, page, method)
        poller_ref = Process.monitor(poller_with_unread_answer(stub(method)))
        :sys.suspend(view.pid)

        {_html, log} =
          lose_the_delete(view.pid, fn ->
            click = Task.async(fn -> cancel(view, method) end)

            eventually(fn ->
              {:messages, messages} = Process.info(view.pid, :messages)
              messages != []
            end)

            :sys.resume(view.pid)
            Task.await(click)
          end)

        assert log =~ "an attempt could not be cancelled (DBConnection.ConnectionError)"
        assert has_element?(view, @alerts[{page, method}])

        # the poller goes on with the answer it has; this page completes nothing any more
        [{poller, _}] =
          Registry.lookup(PhoenixKitAuthSmartID.PollerRegistry, Repo.one!(Attempt).uuid)

        :sys.resume(poller)
        assert_receive {:DOWN, ^poller_ref, :process, _pid, _reason}, 3_000
        assert render(view)
        assert has_element?(view, @alerts[{page, method}])
        assert Repo.all(LinkedIdentity) == []
      end

      test "a cancelled start whose attempt cannot be deleted: said, tried again, never resumed",
           %{page: page, method: method, user: user} do
        view = page |> browser(method, user) |> tab(page, method)
        task = held_start(view, page, method)
        cancel(view, method)
        stub(method).unhold(:start)

        {_, log} =
          lose_the_delete(view.pid, fn ->
            send(task, :release)
            eventually(fn -> has_element?(view, @alerts[{page, method}]) end)
          end)

        assert log =~ "an attempt could not be cancelled (DBConnection.ConnectionError)"
        old = Repo.one!(Attempt)

        # what is started now waits until the old one is gone
        if has_element?(view, "#smart-id-retry"),
          do: view |> element("#smart-id-retry") |> render_click(),
          else: start(view, page, method)

        eventually(fn -> has_element?(view, "##{slug(method)}-waiting") end, 6_000)
        assert [%{uuid: uuid}] = Repo.all(Attempt)
        refute uuid == old.uuid
        assert stub(method).start_count() == 2
      end

      test "a start that is cancelled before its turn never asks SK", %{
        page: page,
        method: method,
        user: user
      } do
        view = user |> then(&browser(page, method, &1)) |> tab(page, method)
        task = held_start(view, page, method)
        cancel(view, method)
        start(view, page, method)
        eventually(fn -> has_element?(view, "##{slug(method)}-cancel") end)
        cancel(view, method)

        stub(method).unhold(:start)
        send(task, :release)
        start(view, page, method)
        eventually(fn -> has_element?(view, "##{slug(method)}-waiting") end)

        # the first and the last
        assert stub(method).start_count() == 2
        assert [_one] = Repo.all(Attempt)
      end
    end
  end

  defp newest_session(:smart_id), do: List.last(StubClient.sessions()).session_id

  defp newest_session(:mobile_id) do
    Agent.get(StubMobileIdClient, fn state -> hd(state.order) end)
  end

  describe "the Smart-ID poller that has SK's answer when the person cancels" do
    test "signs nobody in and connects nothing", %{user: user} do
      for page <- [:sign_in, :profile] do
        view = page |> browser(:smart_id, user) |> tab(page, :smart_id)
        started(view, page, :smart_id)
        poller = poller_with_unread_answer(StubClient)
        ref = Process.monitor(poller)

        cancel(view, :smart_id)
        resume(poller, ref)

        assert_idle(view, page, :smart_id)
        assert Repo.all(Attempt) == []
        assert Repo.all(LinkedIdentity) == []
        StubClient.approve_nobody()
      end
    end
  end

  describe "the other tab, when Cancel is pressed while the answer is verified," do
    for {page, method} <- Map.keys(@idle) do
      @tag page: page, method: method
      test "goes back to its start: #{page}, #{method}", %{page: page, method: method, user: user} do
        browser = browser(page, method, user)
        first = tab(browser, page, method)
        started(first, page, method)
        second = tab(browser, page, method)
        poller = poller_with_unread_answer(stub(method))
        ref = Process.monitor(poller)

        {_, log} =
          with_log(fn ->
            cancel(first, method)
            :sys.resume(poller)
            assert_receive {:DOWN, ^ref, :process, _pid, :normal}, 3_000
            render(second)
          end)

        refute log =~ "refused"
        for view <- [first, second], do: assert_idle(view, page, method)
        assert Repo.all(LinkedIdentity) == []
      end
    end
  end

  # Most likely a cancel, but the row can be gone for another reason: the log has what is known.
  test "an answer that finds no row ends in peace, with a line in the log", %{user: user} do
    previous = Logger.level()
    Logger.configure(level: :info)
    on_exit(fn -> Logger.configure(level: previous) end)

    for {page, intent} <- [sign_in: "login", profile: "link"] do
      view = page |> browser(:smart_id, user) |> tab(page, :smart_id)
      started(view, page, :smart_id)
      poller = poller_with_unread_answer(StubClient)
      ref = Process.monitor(poller)
      Repo.delete_all(Attempt)

      {_, log} =
        with_log(fn ->
          :sys.resume(poller)
          assert_receive {:DOWN, ^ref, :process, _pid, :normal}, 3_000
        end)

      assert log =~ "PhoenixKitAuthSmartID: #{intent} attempt answered, its row is gone"
      eventually(fn -> has_element?(view, @idle[{page, :smart_id}]) end)
    end
  end

  test "an answer that finds no row, where the row cannot be looked for either, is a failure",
       %{user: user} do
    view = :sign_in |> browser(:smart_id, user) |> tab(:sign_in, :smart_id)
    started(view, :sign_in, :smart_id)
    poller = poller_with_unread_answer(StubClient)
    ref = Process.monitor(poller)
    Repo.delete_all(Attempt)

    {_, log} =
      with_log(fn ->
        FailingRead.lose(
          {:exists?, Attempt},
          fn ->
            :sys.resume(poller)
            assert_receive {:DOWN, ^ref, :process, _pid, _reason}, 3_000
          end,
          :raise,
          poller
        )
      end)

    assert log =~ "attempt refused (not_pending)"
    # no crash report, which would carry the state
    refute log =~ "GenServer"
    assert has_element?(view, "#smart-id-error")
  end

  # A verified answer that the database does not take, or takes without saying so. `how` runs
  # in the place of the UPDATE.
  defp answered_without_a_database(method, how) do
    poller = poller_with_unread_answer(stub(method))
    ref = Process.monitor(poller)

    {_, log} =
      with_log(fn ->
        FailingRead.lose(
          {:update_all, Attempt},
          fn ->
            :sys.resume(poller)
            assert_receive {:DOWN, ^ref, :process, _pid, _reason}, 5_000
          end,
          how,
          poller
        )
      end)

    # no crash report, which would carry the state
    refute log =~ "GenServer"
    assert log =~ "attempt refused (result_not_stored)"
    log
  end

  # The database went away after it had stored the answer.
  defp stored_and_lost do
    attempt = Repo.one!(Attempt)
    identity = identity_fixture(method: attempt.method)

    case attempt.intent do
      :link -> :ok = Attempts.record_link_verified(attempt, identity)
      :login -> {:ok, _token} = Attempts.record_verified(attempt, identity)
    end

    raise DBConnection.ConnectionError, "the answer was lost"
  end

  describe "an answer that cannot be stored" do
    for {page, method} <- Map.keys(@idle), how <- [:raise, :exit] do
      @tag page: page, method: method, how: how
      test "did not work, and is said so: #{page}, #{method}, #{how}",
           %{page: page, method: method, how: how, user: user} do
        view = page |> browser(method, user) |> tab(page, method)
        started(view, page, method)
        log = answered_without_a_database(method, how)

        kind = if how == :raise, do: "DBConnection.ConnectionError", else: "exit"
        assert log =~ "a verified answer could not be recorded (#{kind})"
        eventually(fn -> has_element?(view, @alerts[{page, method}]) end)
        quiet = Reason.of(method, :result_not_stored)
        place = if page == :sign_in, do: :sign_in, else: :elsewhere
        assert has_element?(view, @alerts[{page, method}], Reason.text(quiet, method, place))
        assert Repo.all(Attempt) == []
        assert Repo.all(LinkedIdentity) == []
      end
    end

    defp neither_stored_nor_deleted do
      log =
        answered_without_a_database(:smart_id, fn ->
          :ets.insert(FailingRead, {:plan, {:delete_all, Attempt}, :raise})
          raise DBConnection.ConnectionError, "gone"
        end)

      assert log =~ "a failed attempt could not be deleted (DBConnection.ConnectionError)"
    end

    test "nor can the attempt be deleted: the same on the sign-in page", %{user: user} do
      view = :sign_in |> browser(:smart_id, user) |> tab(:sign_in, :smart_id)
      started(view, :sign_in, :smart_id)
      neither_stored_nor_deleted()
      eventually(fn -> has_element?(view, @alerts[{:sign_in, :smart_id}]) end)
      assert [%{status: :pending}] = Repo.all(Attempt)
    end

    test "nor can the attempt be deleted: the profile goes on with it, and SK is asked again",
         %{user: user} do
      view = :profile |> browser(:smart_id, user) |> tab(:profile, :smart_id)
      started(view, :profile, :smart_id)
      neither_stored_nor_deleted()
      eventually(fn -> has_element?(view, "#smart-id-message.alert-success") end)
      assert [_one] = Repo.all(LinkedIdentity)
      assert Repo.all(Attempt) == []
    end

    test "but was stored all the same: every tab of the profile shows the connection",
         %{user: user} do
      browser = browser(:profile, :smart_id, user)
      first = tab(browser, :profile, :smart_id)
      started(first, :profile, :smart_id)
      second = tab(browser, :profile, :smart_id)
      answered_without_a_database(:smart_id, &stored_and_lost/0)

      for view <- [first, second] do
        eventually(fn -> has_element?(view, "#smart-id-message.alert-success") end)
        assert has_element?(view, "#smart-id-links li[id^='smart-id-link-']")
      end

      assert [_one] = Repo.all(LinkedIdentity)
    end

    test "but was stored all the same: the sign-in goes on", %{user: user} do
      view = :sign_in |> browser(:smart_id, user) |> tab(:sign_in, :smart_id)
      started(view, :sign_in, :smart_id)
      answered_without_a_database(:smart_id, &stored_and_lost/0)

      {path, _flash} = assert_redirect(view, 3_000)
      assert path =~ "/users/smart-id/finish?token="
    end

    test "and the list cannot be read either: the profile says that it is not known",
         %{user: user} do
      view = :profile |> browser(:smart_id, user) |> tab(:profile, :smart_id)
      started(view, :profile, :smart_id)
      answered_without_a_database(:smart_id, :raise)
      eventually(fn -> :sys.get_state(view.pid).socket.assigns.second_look end)
      {ref, :smart_id} = :sys.get_state(view.pid).socket.assigns.second_look
      Sandbox.mode(Repo, :manual)

      with_log(fn ->
        send(view.pid, {:smart_id, :second_look, ref})
        assert has_element?(view, "#smart-id-message.alert-error", "could not be checked")
      end)
    end
  end

  test "a cancel just after another tab has connected shows the connection", %{user: user} do
    browser = browser(:profile, :smart_id, user)
    first = tab(browser, :profile, :smart_id)
    started(first, :profile, :smart_id)
    second = tab(browser, :profile, :smart_id)
    Process.unlink(second.pid)
    :sys.suspend(second.pid)

    # What the browser sends at a click, in the mailbox of the page before the poller's word:
    # the test client would wait for the page first.
    send(second.pid, %Phoenix.Socket.Message{
      topic: "lv:" <> second.id,
      event: "event",
      ref: "999",
      payload: %{"type" => "click", "event" => "cancel", "value" => %{}}
    })

    StubClient.approve()
    eventually(fn -> has_element?(first, "#smart-id-links li[id^='smart-id-link-']") end)
    :sys.resume(second.pid)

    assert %{status: :idle, link_ids: [_one]} = :sys.get_state(second.pid).socket.assigns
  end

  describe "a message of another attempt changes nothing on the page that waits" do
    setup %{user: user} do
      {:ok, other: Ecto.UUID.generate(), user: user}
    end

    for {page, method} <- Map.keys(@idle) do
      @tag page: page, method: method
      test "#{page}, #{method}", %{page: page, method: method, other: other, user: user} do
        view = page |> browser(method, user) |> tab(page, method)
        attempt = started(view, page, method)
        # The code is drawn anew every second: without its poller the page stands still.
        poller = poller_of(attempt.uuid)
        :sys.suspend(poller)
        before = render(view)

        for message <- [
              {:smart_id, :qr, other, "<svg id=\"stranger\"></svg>"},
              {:smart_id, :web2app, other, %AppLink{url: "https://stranger.example"}},
              {:smart_id, :code, other, "0000"},
              {:smart_id, :done, other, "another-token"},
              {:smart_id, :link_verified, other},
              {:smart_id, :failed, other, :timed_out},
              {:smart_id, :returned, other},
              {:smart_id, :cancelled, other}
            ] do
          send(view.pid, message)
          assert render(view) == before, inspect(message)
        end

        :sys.resume(poller)
        assert Repo.reload(attempt)
      end
    end
  end

  describe "a completion through the app link" do
    test "is not the page's to cancel: the attempt stays for the callback", %{user: user} do
      view = :sign_in |> browser(:smart_id, user) |> tab(:sign_in, :smart_id)
      attempt = started(view, :sign_in, :smart_id)

      StubClient.approve(flow_type: "Web2App", user_challenge: "x")
      eventually(fn -> has_element?(view, "#smart-id-returned") end)

      refute has_element?(view, "#smart-id-cancel")
      render_hook(view, "cancel", %{})
      assert %{status: :pending} = Repo.reload(attempt)
    end

    test "goes as soon as the callback has the attempt, before SK has answered it", %{user: user} do
      {browser, _binding, _to} = start_browser(build_conn())
      {:ok, view, _html} = live(browser, smart_path("/users/smart-id/qr"))
      attempt = started(view, :sign_in, :smart_id)
      ref = Process.monitor(poller_of(attempt.uuid))
      StubClient.hold(:poll, self())
      assert user

      query =
        URI.encode_query(%{
          "value" => callback_value(attempt),
          "sessionSecretDigest" => session_digest(attempt),
          "userChallengeVerifier" => "x"
        })

      path = smart_path("/users/smart-id/callback") <> "?" <> query
      callback = Task.async(fn -> get(browser, path) end)

      eventually(fn -> has_element?(view, "#smart-id-returned") end)
      refute has_element?(view, "#smart-id-cancel")
      assert_receive {:DOWN, ^ref, :process, _pid, :normal}, 1_000
      # the callback is still waiting for SK
      refute Task.yield(callback, 0)
      Task.shutdown(callback, :brutal_kill)
    end

    defp session_digest(%{session_secret: secret}) do
      :sha256 |> :crypto.hash(Base.decode64!(secret)) |> Base.url_encode64(padding: false)
    end
  end
end
