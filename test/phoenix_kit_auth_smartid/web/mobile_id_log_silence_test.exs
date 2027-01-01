defmodule PhoenixKitAuthSmartID.Web.MobileIdLogSilenceTest do
  # What the log may hold of a Mobile-ID sign-in, at the level a host may run its Logger at: DEBUG.
  # A Mobile-ID start handles a phone number and a personal code, the two things
  # that name a person to SK, and the flow ends with a certificate that holds
  # the person's names. None of them, nor the session id, the hash the phone
  # signed, a binding or a token, may be in any log line, in any spelling
  # (`PhoenixKitAuthSmartID.DebugLog.forms/1`), and no statement of the module's own
  # tables may be logged at all.
  use PhoenixKitAuthSmartID.WebCase

  import PhoenixKitAuthSmartID.DebugLog

  alias PhoenixKitAuthSmartID.Schemas.Attempt
  alias PhoenixKitAuthSmartID.Schemas.Registration
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Test.FailingRead
  alias PhoenixKitAuthSmartID.Web.Poller

  @page "/users/mobile-id/new"
  @given "Zephyrinelle"
  @surname "Quillfeatherton"

  setup do
    :ok = Settings.set_method_enabled(:mobile_id, true)
    {:ok, _} = start_supervised(PhoenixKit.ModuleRegistry)
    :ok
  end

  defp open(conn) do
    start = get(conn, smart_path("/users/mobile-id/start"))
    binding = Plug.Conn.get_session(start, "smart_id_binding")
    browser = start |> recycle() |> with_peer()
    {:ok, view, _html} = live(browser, smart_path(@page))
    {browser, binding, view}
  end

  defp submit(view, phone, code) do
    view |> form("#mobile-id-form", %{phone: phone, code: code}) |> render_submit()
    settled(view)
  end

  defp token_of(path),
    do: path |> URI.parse() |> Map.fetch!(:query) |> URI.decode_query() |> Map.fetch!("token")

  defp person_opts, do: [subject: [given_name: @given, surname: @surname]]

  # what every flow handled that must stay out of the log
  defp secrets(phone, code, binding) do
    sent = StubMobileIdClient.start_params() |> Enum.map(& &1.hash)
    sessions = Agent.get(StubMobileIdClient, fn state -> Map.keys(state.sessions) end)

    [phone, String.trim_leading(phone, "+"), code, "PNOEE-" <> code, @given, @surname] ++
      sent ++ sessions ++ [binding, Attempts.binding_hash(binding)]
  end

  defp assert_silent(log, values) do
    foreign = log |> sql() |> Enum.reject(&(&1 in module_sql(log)))
    assert foreign != [], "no debug-level statement of a core table was captured"

    assert module_sql(log) == [],
           "statements of the module's tables are logged:\n" <> Enum.join(module_sql(log), "\n")

    for value <- values do
      assert carriers(log, value) == [],
             "#{inspect(value)} is carried by #{inspect(carriers(log, value))}"

      refute in_other_lines?(log, value), "#{inspect(value)} is in a log line that is no query"
    end

    refute log =~ ~r/MOUNT PhoenixKitAuthSmartID/
    refute log =~ ~r/HANDLE (PARAMS|EVENT)[^\n]* in PhoenixKitAuthSmartID/
  end

  test "a sign-in of a linked account, to the end, logs nothing of the person", %{conn: conn} do
    phone = phone_fixture()
    code = personal_code_fixture()
    user = user_fixture()

    {:ok, _} =
      Identities.link(
        user,
        identity_fixture(canonical: "PNOEE-" <> code, method: :mobile_id),
        :demo
      )

    {{binding, tokens, signed_in}, log} =
      capture(fn ->
        {browser, binding, view} = open(conn)
        submit(view, phone, code)
        eventually(fn -> has_element?(view, "#mobile-id-waiting") end)
        StubMobileIdClient.approve(person_opts())
        {lost, _flash} = assert_redirect(view, 3_000)
        # the page was gone; the one that comes back is given a token of its own
        {:error, {:redirect, %{to: path}}} = live(browser, smart_path(@page))
        finished = get(browser, path)
        {binding, Enum.map([lost, path], &token_of/1), get_session(finished, :user_token)}
      end)

    assert signed_in
    assert log =~ "Parameters:", "the router's lines were not captured"

    assert_silent(log, secrets(phone, code, binding) ++ tokens ++ Enum.map(tokens, &hashed/1))
    refute log =~ "Processing with PhoenixKitAuthSmartID.Web.FinishController"
    for token <- tokens, do: refute(log =~ token)
  end

  test "an identity of nobody while registration by Mobile-ID is off logs nothing of the person",
       %{conn: conn} do
    owner_fixture()
    :ok = Settings.set_registration_enabled(:mobile_id, false)
    phone = phone_fixture()
    code = personal_code_fixture()

    {{binding, token, page}, log} =
      capture(fn ->
        {browser, binding, view} = open(conn)
        submit(view, phone, code)
        eventually(fn -> has_element?(view, "#mobile-id-waiting") end)
        StubMobileIdClient.approve(person_opts())
        {path, _flash} = assert_redirect(view, 3_000)
        {binding, token_of(path), html_response(get(browser, path), 200)}
      end)

    assert page =~ "smart-id-unknown-identity"
    assert_silent(log, secrets(phone, code, binding) ++ [token, hashed(token)])
    refute log =~ token
  end

  test "the e-mail step, its page drawn and submitted, logs nothing of the person",
       %{conn: conn} do
    owner_fixture()
    phone = phone_fixture()
    code = personal_code_fixture()
    address = "silent-#{System.unique_integer([:positive])}@example.com"

    {{binding, token, form, sent}, log} =
      capture(fn ->
        {browser, binding, view} = open(conn)
        submit(view, phone, code)
        eventually(fn -> has_element?(view, "#mobile-id-waiting") end)
        StubMobileIdClient.approve(person_opts())
        {path, _flash} = assert_redirect(view, 3_000)
        form = browser |> get(path) |> shown_page()

        sent =
          form
          |> recycle()
          |> with_peer()
          |> post(smart_path("/users/smart-id/register"), %{"email" => address})

        mails_sent()
        {binding, token_of(path), html_response(form, 200), html_response(sent, 200)}
      end)

    assert form =~ "smart-id-register-form"
    assert sent =~ "smart-id-check-mailbox"
    assert_silent(log, secrets(phone, code, binding) ++ [token, hashed(token)])
    refute log =~ token
  end

  test "a request that is cancelled while it is being sent, and the next one, log nothing",
       %{conn: conn} do
    {phone, code} = {phone_fixture(), personal_code_fixture()}
    {next_phone, next_code} = {phone_fixture(), personal_code_fixture()}

    {binding, log} =
      capture(fn ->
        {_browser, binding, view} = open(conn)
        StubMobileIdClient.hold(:start, self())
        view |> form("#mobile-id-form", %{phone: phone, code: code}) |> render_submit()
        assert_receive {:stub_waiting, :start, task}, 2_000
        view |> element("#mobile-id-cancel") |> render_click()

        # the typed values of this one wait in its task until the first is out of the way
        view |> form("#mobile-id-form", %{phone: next_phone, code: next_code}) |> render_submit()
        StubMobileIdClient.unhold(:start)
        send(task, :release)
        eventually(fn -> has_element?(view, "#mobile-id-waiting") end)
        view |> element("#mobile-id-cancel") |> render_click()
        binding
      end)

    assert Repo.all(Attempt) == []
    assert_silent(log, secrets(phone, code, binding) ++ secrets(next_phone, next_code, binding))
  end

  test "every kind of failure logs a category only", %{conn: conn} do
    phone = phone_fixture()
    code = personal_code_fixture()

    {{binding, started}, log} =
      capture(fn ->
        {_browser, binding, view} = open(conn)

        # not a phone number, and a start SK refuses
        submit(view, "+372 not a number", code)
        StubMobileIdClient.fail_next_start(:bad_request)
        submit(view, phone, code)

        # SK ends the session, and a certificate of somebody else
        for next <- [
              fn -> StubMobileIdClient.end_with("NOT_MID_CLIENT") end,
              fn -> StubMobileIdClient.end_with("A_NEW_RESULT") end,
              fn -> StubMobileIdClient.approve(serial: "PNOEE-#{personal_code_fixture()}") end
            ] do
          # the answer of the round before would settle this attempt at once
          StubMobileIdClient.approve_nobody()
          submit(view, phone_fixture(), code)
          eventually(fn -> has_element?(view, "#mobile-id-waiting") end)
          next.()
          eventually(fn -> has_element?(view, "#mobile-id-error") end)
        end

        # a cancel that the poller hears of after the answer
        StubMobileIdClient.approve_nobody()
        submit(view, phone_fixture(), code)
        poller = poller_with_unread_answer(StubMobileIdClient)
        ref = Process.monitor(poller)
        view |> element("#mobile-id-cancel") |> render_click()
        :sys.resume(poller)
        assert_receive {:DOWN, ^ref, _, _, _}, 3_000

        {binding, StubMobileIdClient.start_count()}
      end)

    assert started == 4
    assert_silent(log, secrets(phone, code, binding))

    # what the log does say
    assert log =~ "attempt refused (not_mid_client)"
    assert log =~ "attempt refused (end_result_not_ok)"
    # what SK sent is not repeated, only what the module calls it
    refute log =~ "A_NEW_RESULT"
    assert log =~ "attempt refused (identity_mismatch)"
    # nor is a cancel called a refusal
    refute log =~ "not_pending"
    assert log =~ "sign-in start refused (invalid_input)"
  end

  test "what cannot be deleted at a cancel is logged by kind only", %{conn: conn} do
    phone = phone_fixture()
    code = personal_code_fixture()

    {binding, log} =
      capture(fn ->
        {browser, binding, view} = open(conn)

        # the page's own deletion, then the poller's
        for whose <- [:page, :poller] do
          StubMobileIdClient.approve_nobody()
          submit(view, phone, code)
          eventually(fn -> has_element?(view, "#mobile-id-waiting") end)
          [%{uuid: uuid}] = PhoenixKitAuthSmartID.Store.all(Attempt)
          # a cancel is obeyed from a subscriber
          {:ok, poller} = Poller.subscribe(uuid)
          ref = Process.monitor(poller)

          {pid, cancel} =
            case whose do
              :page ->
                {view.pid, fn -> view |> element("#mobile-id-cancel") |> render_click() end}

              :poller ->
                {poller, fn -> Poller.cancel(uuid) end}
            end

          lose({:delete_all, Attempt}, pid, fn ->
            cancel.()
            assert_receive {:DOWN, ^ref, _, _, _}, 3_000
          end)
        end

        lose({:delete_all, Registration}, self(), fn ->
          post(browser, smart_path("/users/smart-id/register/have-account"), %{})
        end)

        binding
      end)

    assert_silent(log, secrets(phone, code, binding))

    for what <- [
          "an attempt could not be cancelled",
          "a cancel could not be carried out",
          "a pending registration could not be deleted"
        ],
        do: assert(log =~ "#{what} (DBConnection.ConnectionError)")
  end

  test "an answer that cannot be stored is logged by kind only", %{conn: conn} do
    phone = phone_fixture()
    code = personal_code_fixture()

    {binding, log} =
      capture(fn ->
        {_browser, binding, view} = open(conn)
        StubMobileIdClient.approve_nobody()
        submit(view, phone, code)
        answer = fn -> StubMobileIdClient.approve([serial: "PNOEE-" <> code] ++ person_opts()) end
        poller = poller_with_unread_answer(StubMobileIdClient, answer)
        ref = Process.monitor(poller)

        lose({:update_all, Attempt}, poller, fn ->
          :sys.resume(poller)
          assert_receive {:DOWN, ^ref, _, _, _}, 5_000
        end)

        eventually(fn -> has_element?(view, "#mobile-id-error") end)
        binding
      end)

    assert_silent(log, secrets(phone, code, binding))
    assert log =~ "a verified answer could not be recorded (DBConnection.ConnectionError)"
    assert log =~ "attempt refused (result_not_stored)"
  end

  defp lose(call, pid, fun), do: FailingRead.lose(call, fun, :raise, pid)

  test "a client that crashes while holding the typed values does not print them",
       %{conn: conn} do
    phone = phone_fixture()
    code = personal_code_fixture()

    {{binding, survived}, log} =
      capture(fn ->
        {_browser, binding, view} = open(conn)
        StubMobileIdClient.crash_next_start("boom for #{phone} and #{code}")
        html = submit(view, phone, code)
        {binding, html =~ "mobile-id-error" and Process.alive?(view.pid)}
      end)

    assert survived
    # the exception's message carried the values; what is logged is its kind
    refute log =~ phone
    refute log =~ code
    assert log =~ "sign-in start failed (RuntimeError)"

    assert_silent(
      log,
      secrets(phone, code, binding) -- [phone, String.trim_leading(phone, "+"), code]
    )
  end

  test "the limits' buckets never hold the phone number or the code", %{conn: conn} do
    phone = phone_fixture()
    code = personal_code_fixture()

    {_browser, _binding, view} = open(conn)
    submit(view, phone, code)
    eventually(fn -> has_element?(view, "#mobile-id-waiting") end)

    # the limiter keeps its keys in memory: look at every key of the table the Hammer
    # backend of core runs on
    keys = ets_keys()
    assert keys != []

    for key <- keys, value <- [phone, String.trim_leading(phone, "+"), code] do
      refute inspect(key) =~ value
    end
  end

  defp ets_keys do
    for table <- :ets.all(),
        info = :ets.info(table),
        is_list(info),
        info[:type] in [:set, :ordered_set, :bag],
        info[:size] > 0,
        match?({:ok, _}, safe_first(table)),
        key <- safe_keys(table),
        is_binary(key) or is_tuple(key),
        String.contains?(inspect(key), "mobile_id"),
        do: key
  end

  defp safe_first(table) do
    {:ok, :ets.first(table)}
  rescue
    _ -> :error
  end

  defp safe_keys(table) do
    :ets.select(table, [{:"$1", [], [:"$1"]}]) |> Enum.map(&elem(&1, 0))
  rescue
    _ -> []
  end
end
