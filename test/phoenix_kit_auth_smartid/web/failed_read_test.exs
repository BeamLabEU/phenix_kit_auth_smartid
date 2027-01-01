defmodule PhoenixKitAuthSmartID.Web.FailedReadTest do
  # ONE read of a setting fails, and the next one works: the database was busy for a moment.
  # The site has decided nothing then, so nothing of the person may be thrown away: the same
  # step works when it is done again. Every read of every step is made to fail in its turn.
  use PhoenixKitAuthSmartID.WebCase

  import ExUnit.CaptureLog
  import PhoenixKitAuthSmartID.AdminFixtures

  alias Ecto.Adapters.SQL.Sandbox
  alias PhoenixKit.Settings, as: CoreSettings
  alias PhoenixKit.Users.Auth
  alias PhoenixKit.Users.Auth.User
  alias PhoenixKit.Users.Auth.UserToken
  alias PhoenixKitAuthSmartID.Schemas.LinkedIdentity
  alias PhoenixKitAuthSmartID.Schemas.Registration
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Test.FailingRead
  alias PhoenixKitAuthSmartID.Web.Flow

  @uuid "6f0c1c52-8a31-4d0b-9f0e-5d3b0a2e7c11"
  # the identity of the stub's certificate
  @code "40404040009"
  @verifier "XtPfaGa8JnGtYrJjboooUf0KfY9sMEHrWFpSQrsUv9c"
  @alert "#smart-id-settings-unreadable"

  setup do
    {:ok, _} = start_supervised(PhoenixKit.ModuleRegistry)
    level = Logger.level()
    Logger.configure(level: :info)
    on_exit(fn -> Logger.configure(level: level) end)
    {:ok, owner: confirmed(owner_fixture())}
  end

  # The cache is as empty as on a node that has just started: every setting is read.
  defp cold(fun) do
    fn ->
      PhoenixKit.Cache.clear(:settings)
      fun.()
    end
  end

  defp new_identity do
    code = System.unique_integer([:positive]) |> to_string() |> String.pad_leading(10, "0")
    identity_fixture(canonical: "PNOEE-3" <> code)
  end

  # A browser at the end of a sign-in, and the request that ends it.
  defp finishing(identity) do
    {browser, binding, _to} = start_browser(build_conn())
    path = smart_path("/users/smart-id/finish") <> "?token=" <> verified_token(binding, identity)
    %{binding: binding, request: fn -> get(browser, path) end}
  end

  defp reach_form do
    {browser, state} = browser_and_form()
    address = "failed-read-#{System.unique_integer([:positive])}@example.com"
    request = fn -> post(browser, smart_path("/users/smart-id/register"), %{email: address}) end
    Map.merge(state, %{address: address, request: request})
  end

  defp browser_and_form do
    ip = unique_ip()
    {browser, binding, _to} = start_browser(build_conn(), "", ip)
    token = verified_token(binding, new_identity())
    ended = get(browser, smart_path("/users/smart-id/finish") <> "?token=" <> token)
    page = shown_page(ended)
    assert html_response(page, 200) =~ "smart-id-register-form"
    {page |> recycle() |> with_peer(ip), %{binding: binding}}
  end

  defp form_again?(reply, state, log) do
    page = html_response(reply, 503)
    assert page =~ "smart-id-register-form"
    assert page =~ "Smart-ID is not available right now. Try again later."
    assert page =~ state.address
    assert log =~ "register refused (settings_unreadable)"
    refute log =~ state.address
    true
  end

  defp registration(%{binding: binding}),
    do: Repo.get_by(Registration, binding_hash: Attempts.binding_hash(binding))

  defp binding_kept?(response, state),
    do: response.status == 404 or get_session(response, "smart_id_binding") == state.binding

  describe "the submit of the e-mail form" do
    # `last` is the last thing that is asked before the reply is decided.
    for {cache, last} <- [cold: "enable_organization_accounts", warm: "auth_smartid_environment"] do
      test "keeps the verified identity, whichever read fails, and works again (#{cache} cache)" do
        prepare = if unquote(cache) == :cold, do: &cold/1, else: & &1
        {reply, keys} = FailingRead.reads(prepare.(reach_form().request))
        assert reply.status == 200

        if unquote(cache) == :cold,
          do: assert("auth_smartid_method_smart_id_registration_enabled" in keys)

        keys = Enum.with_index(keys, 1)
        {_key, last} = List.keyfind!(keys, unquote(last), 0)

        statuses =
          for {key, nth} <- keys do
            state = reach_form()
            {reply, log} = with_log(fn -> FailingRead.fail(nth, prepare.(state.request)) end)

            assert registration(state), key
            assert binding_kept?(reply, state), key
            refute reply.resp_body =~ "smart-id-unknown-identity", key
            assert html_response(state.request.(), 200) =~ "smart-id-check-mailbox", key

            if nth <= last and FailingRead.decisive?(key) do
              assert log =~ "the setting #{key} cannot be read"
              # the gate of the route, or the form again: never a refusal by rule
              assert reply.status == 404 or form_again?(reply, state, log), key
              reply.status
            end
          end

        assert 503 in statuses
      end
    end

    test "says so for an address that is none as well" do
      for address <- [nil, "", "no address", %{"a" => "b"}, ["a"]] do
        {browser, state} = browser_and_form()
        PhoenixKit.Cache.invalidate(:settings, "allow_registration")

        request = fn ->
          post(browser, smart_path("/users/smart-id/register"), %{email: address})
        end

        {_reply, keys} = FailingRead.reads(cold(request))
        nth = Enum.find_index(keys, &(&1 == "allow_registration")) + 1
        reply = FailingRead.fail(nth, cold(request))

        assert html_response(reply, 503) =~ "smart-id-register-form"
        assert registration(state)
      end
    end

    test "keeps it when it cannot be read whether the site has an Owner" do
      state = reach_form()
      roles = "phoenix_kit_user_role_assignments"
      Repo.query!("ALTER TABLE #{table(roles)} RENAME TO #{roles}_away")
      {reply, log} = with_log(state.request)
      Repo.query!("ALTER TABLE #{table(roles <> "_away")} RENAME TO #{roles}")

      assert html_response(reply, 503) =~ "smart-id-register-form"
      assert log =~ "whether the site has an Owner cannot be read (Postgrex.Error)"
      assert registration(state)
      assert html_response(state.request.(), 200) =~ "smart-id-check-mailbox"
    end

    test "keeps it when the question whether the site has an Owner ends in an exit" do
      state = reach_form()
      {reply, log} = with_log(fn -> FailingRead.lose({:one, User}, state.request, :exit) end)

      assert html_response(reply, 503) =~ "smart-id-register-form"
      assert log =~ "whether the site has an Owner cannot be read (exit)"
      assert registration(state)
      assert html_response(state.request.(), 200) =~ "smart-id-check-mailbox"
    end

    test "a site that has closed it keeps nothing of the person, as before" do
      state = reach_form()
      {:ok, _} = CoreSettings.update_setting("allow_registration", "false")

      assert html_response(state.request.(), 200) =~ "smart-id-unknown-identity"
      refute registration(state)
    end
  end

  describe "the end of a sign-in" do
    test "spends no token, whichever read fails, for a known and an unknown identity" do
      identity = identity_fixture()
      user = confirmed_user_fixture()
      {:ok, _} = Identities.link(user, identity, :demo)

      for {who, done?} <- [
            {fn -> identity end, &(get_session(&1, :user_token) != nil)},
            {&new_identity/0,
             &(&1.status == 302 and redirected_to(&1) == smart_path("/users/smart-id/register"))}
          ] do
        {_reply, keys} = FailingRead.reads(cold(finishing(who.()).request))
        assert "allow_registration" in keys
        assert "auth_smartid_method_smart_id_registration_enabled" in keys

        for nth <- 1..length(keys) do
          state = finishing(who.())
          reply = FailingRead.fail(nth, cold(state.request))
          key = Enum.at(keys, nth - 1)

          # what core reads after the sign-in was decided is core's
          unless done?.(reply) do
            assert reply.status in [400, 404], key
            refute reply.resp_body =~ "smart-id-unknown-identity", key
            assert done?.(state.request.()), key
          end
        end
      end
    end

    test "the callback of the app keeps its value until the site has been read" do
      user = confirmed_user_fixture()
      {:ok, _} = Identities.link(user, identity_fixture(canonical: "PNOEE-#{@code}"), :demo)
      state = web2app_return()

      {_reply, keys} = FailingRead.reads(cold(web2app_return().request))
      keys = Enum.with_index(keys, 1)
      assert [_before, after_the_answer] = for({"auth_smartid_environment", n} <- keys, do: n)
      # the last thing that is asked before the value is spent
      {_key, last} = List.keyfind!(keys, "enable_organization_accounts", 0)
      Repo.delete_all(from(a in Attempt, where: a.uuid != ^state.attempt_uuid))

      decisive = for {key, n} <- keys, n <= last, FailingRead.decisive?(key), do: n
      assert length(decisive) > 5

      assert {_key, switch} =
               List.keyfind(keys, "auth_smartid_method_smart_id_registration_enabled", 0)

      assert switch in decisive

      for nth <- decisive do
        reply = FailingRead.fail(nth, cold(state.request))
        assert reply.status in [400, 404]
        assert %{status: :pending} = Repo.one!(Attempt)
      end

      signed_in = state.request.()
      assert Auth.get_user_by_session_token(get_session(signed_in, :user_token)).uuid == user.uuid

      # SK has answered and the value is spent: "did not work", and never "not connected"
      Repo.delete_all(LinkedIdentity)
      state = web2app_return()

      {reply, log} =
        with_log(fn -> FailingRead.fail(after_the_answer, cold(state.request)) end)

      assert html_response(reply, 400) =~ "Smart-ID is not available right now."
      assert log =~ "callback refused (environment_unavailable)"
    end

    # A connected person needs nothing of what decides about a new account, and the value
    # that would have to be used again is spent.
    test "after SK has answered the callback asks for the environment only" do
      user = confirmed_user_fixture()
      {:ok, _} = Identities.link(user, identity_fixture(canonical: "PNOEE-#{@code}"), :demo)

      # the clock is read when the answer is verified; the cache holds nothing after it
      clock = fn ->
        PhoenixKit.Cache.clear(:settings)
        CoreSettings.get_setting("sk_has_answered")
        StubClient.verify_clock()
      end

      flow = Application.fetch_env!(:phoenix_kit_auth_smartid, :test_flow)
      on_exit(fn -> Application.put_env(:phoenix_kit_auth_smartid, :test_flow, flow) end)
      state = web2app_return()

      Application.put_env(
        :phoenix_kit_auth_smartid,
        :test_flow,
        Keyword.put(flow, :clock, clock)
      )

      {signed_in, keys} = FailingRead.reads(state.request)
      assert Auth.get_user_by_session_token(get_session(signed_in, :user_token)).uuid == user.uuid

      after_it = keys |> Enum.drop_while(&(&1 != "sk_has_answered")) |> Enum.uniq()
      assert "sk_has_answered" in after_it
      assert Enum.filter(after_it, &FailingRead.decisive?/1) == ["auth_smartid_environment"]
    end
  end

  # The app has sent the browser back, and SK has the answer.
  defp web2app_return do
    binding = "failed-read-#{System.unique_integer([:positive])}"
    value = Attempts.new_callback_value()
    {:ok, config} = Settings.client_config(:demo)

    {:ok, session} =
      StubClient.start_anonymous_device_link_auth(config,
        display_text: "Sign in to www.example.com",
        initial_callback_url: Flow.callback_url("www.example.com", value)
      )

    {:ok, attempt} =
      Attempts.create(session, %{binding: binding, environment: :demo, callback_value: value})

    digest = fn data -> :crypto.hash(:sha256, data) |> Base.url_encode64(padding: false) end

    StubClient.approve(
      flow_type: "Web2App",
      document_number: "PNOEE-#{@code}-TEST",
      user_challenge: digest.(@verifier)
    )

    query =
      URI.encode_query(%{
        "value" => value,
        "sessionSecretDigest" => digest.(Base.decode64!(session.session_secret)),
        "userChallengeVerifier" => @verifier
      })

    browser = with_session(build_conn(), %{"smart_id_binding" => binding})
    path = smart_path("/users/smart-id/callback") <> "?" <> query
    %{attempt_uuid: attempt.uuid, request: fn -> get(browser, path) end}
  end

  describe "the settings page, with no database at all" do
    setup do
      :ok = Settings.set_method_enabled(:mobile_id, true)
      Process.flag(:trap_exit, true)
      :ok
    end

    for {event, params} <- [
          {"toggle_module", %{}},
          {"toggle_method", %{}},
          {"toggle_mobile_id", %{}},
          {"toggle_registration", %{"method" => "mobile_id"}},
          {"save_settings",
           %{
             "settings" => %{
               "hosts" => "typed.example",
               "countries" => "EE",
               "daily_cap" => "3",
               "rp_name" => "Typed name"
             }
           }},
          {"save_rp_uuid", %{"rp_uuid" => %{"value" => @uuid}}},
          {"save_mobile_id_rp_uuid", %{"rp_uuid" => %{"value" => @uuid}}},
          {"save_prod_rp_name", %{"rp_name" => %{"value" => "Typed name"}}},
          {"save_mobile_id_rp_name", %{"rp_name" => %{"value" => "Typed name"}}},
          {"save_ocsp_mode", %{"ocsp" => %{"mode" => "off"}}},
          {"search", %{"search" => %{"query" => "typed@"}}},
          {"confirm_unlink", %{}}
        ] do
      test "#{event}: the page stays and says that it did not work", %{owner: owner} do
        {:ok, link} = Identities.link(confirmed_user_fixture(), identity_fixture(), :demo)
        {:ok, view, _html} = settings_page(owner)
        ask_unlink(view, link)
        Sandbox.mode(Repo, :manual)

        log =
          capture_log([level: :debug], fn ->
            hook_typed(view, unquote(event), unquote(Macro.escape(params)))
          end)

        assert has_element?(view, "#smart-id-admin-message.alert-error")
        assert has_element?(view, @alert)
        assert log =~ "(DBConnection.OwnershipError)"
        for typed <- [@uuid, "typed", "Typed"], do: refute(log =~ typed)
      end
    end

    test "an identity that is removed is not said to be there when the search fails after it", %{
      owner: owner
    } do
      {:ok, link} = Identities.link(confirmed_user_fixture(), identity_fixture(), :demo)
      {:ok, view, _html} = settings_page(owner)
      ask_unlink(view, link)

      Repo.query!(
        "CREATE FUNCTION #{prefix()}.lose_search() RETURNS trigger LANGUAGE plpgsql AS " <>
          "$$ BEGIN ALTER TABLE #{table("phoenix_kit_user_roles")} RENAME TO roles_away; " <>
          "RETURN NULL; END $$"
      )

      Repo.query!(
        "CREATE CONSTRAINT TRIGGER lose_search AFTER DELETE ON " <>
          "#{table("phoenix_kit_auth_smartid_identities")} DEFERRABLE INITIALLY IMMEDIATE " <>
          "FOR EACH ROW EXECUTE FUNCTION #{prefix()}.lose_search()"
      )

      log = capture_log(fn -> render_hook(view, "confirm_unlink", %{}) end)

      assert Repo.all(LinkedIdentity) == []
      assert log =~ "the search could not be repeated"

      assert has_element?(
               view,
               "#smart-id-admin-message.alert-info, #smart-id-admin-message.alert-success"
             )
    end
  end

  describe "an action of the settings page that fails once" do
    @message "#smart-id-admin-message.alert-error"

    defp save(view, params) do
      fn -> render_hook(view, "save_settings", %{"settings" => params}) end
    end

    test "says that not everything was saved, and shows what is", %{owner: owner} do
      {:ok, view, _html} = settings_page(owner)

      typed = %{
        "hosts" => "typed.example",
        "countries" => "EE",
        "daily_cap" => "77",
        "rp_name" => "Typed name"
      }

      {_html, keys} = FailingRead.reads(save(view, typed), view.pid)
      nth = Enum.find_index(keys, &(&1 == "auth_smartid_daily_cap")) + 1
      save(view, %{typed | "hosts" => "", "daily_cap" => "200", "rp_name" => "DEMO"}).()

      # what was typed is kept in the form by a refusal, and must not be after this
      save(view, %{typed | "daily_cap" => "none"}).()
      assert has_element?(view, "#smart-id-daily-cap[value=none]")

      log =
        capture_log(fn ->
          FailingRead.fail(nth, save(view, typed), :raise, view.pid)
        end)

      assert Settings.allowed_hosts() == {:ok, ["typed.example"]}
      assert Settings.daily_cap() == 200

      assert has_element?(
               view,
               @message,
               "Not everything could be saved. The page shows what is stored now."
             )

      assert has_element?(view, "#smart-id-hosts[value='typed.example']")
      assert has_element?(view, "#smart-id-daily-cap[value='200']")
      assert has_element?(view, "#smart-id-rp-name[value=DEMO]")
      assert log =~ "failed (DBConnection.ConnectionError)"
      refute log =~ "Typed"
    end

    # The browser still has what was typed in the fields, and the server does not know.
    test "sends the fields again though what is stored has not changed", %{owner: owner} do
      {:ok, view, _html} = settings_page(owner)
      typed = %{"hosts" => "a.example", "countries" => "EE", "daily_cap" => "1", "rp_name" => "T"}
      {_ref, _topic, browser} = view.proxy
      stored = Settings.rp_name()

      :erlang.trace(browser, true, [:receive])
      FailingRead.fail(1, save(view, typed), :raise, view.pid)
      :erlang.trace(browser, false, [:receive])

      assert Settings.rp_name() == stored
      sent = inspect(diffs(browser), limit: :infinity, printable_limit: :infinity)
      assert String.contains?(sent, ~s(value=\\"#{stored}\\")), "the fields were not sent"
    end

    defp diffs(browser) do
      receive do
        {:trace, ^browser, :receive, message} -> [message | diffs(browser)]
      after
        0 -> []
      end
    end

    test "a search says that it did not work, not that something was not saved", %{
      owner: owner
    } do
      {:ok, view, _html} = settings_page(owner)
      search = fn -> hook_typed(view, "search", %{"search" => %{"query" => "typed@"}}) end

      log = capture_log(fn -> FailingRead.lose({:all, User}, search, :raise, view.pid) end)

      assert has_element?(view, @message, "The search did not work. Please try again.")
      refute has_element?(view, @alert)
      refute log =~ "typed@"
      search.()
      refute has_element?(view, @message)
    end

    for how <- [:raise, :exit] do
      test "a removal that fails (#{how}) keeps the identity and closes its question", %{
        owner: owner
      } do
        {:ok, link} = Identities.link(confirmed_user_fixture(), identity_fixture(), :demo)
        {:ok, view, _html} = settings_page(owner)
        ask_unlink(view, link)
        assert :sys.get_state(view.pid).socket.assigns.removing
        confirm = fn -> render_hook(view, "confirm_unlink", %{}) end

        log =
          capture_log(fn ->
            FailingRead.lose({:one, UserToken}, confirm, unquote(how), view.pid)
          end)

        assert log =~ "an action of the settings page failed ("
        assert has_element?(view, @message, "The change could not be saved.")
        refute has_element?(view, @alert)
        refute :sys.get_state(view.pid).socket.assigns.removing
        assert [_still_there] = Repo.all(LinkedIdentity)
      end
    end

    test "an identity that is removed is not said to be there when the search after it exits", %{
      owner: owner
    } do
      {:ok, link} = Identities.link(confirmed_user_fixture(), identity_fixture(), :demo)
      {:ok, view, _html} = settings_page(owner)
      ask_unlink(view, link)
      confirm = fn -> render_hook(view, "confirm_unlink", %{}) end

      log = capture_log(fn -> FailingRead.lose({:all, User}, confirm, :exit, view.pid) end)

      assert Repo.all(LinkedIdentity) == []
      assert log =~ "the search could not be repeated (exit)"
      assert has_element?(view, "#smart-id-admin-message", "Identity removed.")
    end

    test "the log names the place of the error, and not what the function was given", %{
      owner: owner
    } do
      {:ok, view, _html} = settings_page(owner)

      store = fn ->
        submit_typed(view, form(view, "#smart-id-rp-uuid-form", rp_uuid: %{value: @uuid}))
      end

      {_html, keys} = FailingRead.reads(store, view.pid)
      nth = Enum.find_index(keys, &(&1 == "auth_smartid_prod_rp_uuid")) + 1
      no_clause = fn -> apply(__MODULE__, :only_an_atom, [@uuid]) end

      # the arguments are in the frame
      frames =
        try do
          no_clause.()
        rescue
          FunctionClauseError -> __STACKTRACE__
        end

      assert [{__MODULE__, :only_an_atom, [@uuid], _location} | _rest] = frames

      log =
        capture_log([level: :debug], fn ->
          FailingRead.fail(nth, store, no_clause, view.pid)
        end)

      assert has_element?(view, @message, "The change could not be saved.")

      assert log =~
               ~r/failed \(FunctionClauseError\) in #{inspect(__MODULE__)}\.only_an_atom\/1, line \d+/

      refute log =~ @uuid
      refute render(view) =~ @uuid
    end

    test "the log names a function that does not exist, which has no line", %{owner: owner} do
      {:ok, view, _html} = settings_page(owner)

      store = fn ->
        submit_typed(view, form(view, "#smart-id-rp-uuid-form", rp_uuid: %{value: @uuid}))
      end

      {_html, keys} = FailingRead.reads(store, view.pid)
      nth = Enum.find_index(keys, &(&1 == "auth_smartid_prod_rp_uuid")) + 1
      nowhere = Module.concat(PhoenixKitAuthSmartID, Nowhere)
      missing = fn -> nowhere.missing(@uuid) end

      log = capture_log(fn -> FailingRead.fail(nth, store, missing, view.pid) end)

      assert log =~
               ~r/failed \(UndefinedFunctionError\) in PhoenixKitAuthSmartID\.Nowhere\.missing\/1\n/

      refute log =~ @uuid
    end
  end

  def only_an_atom(value) when is_atom(value), do: value

  defp settings_page(owner) do
    build_conn()
    |> log_in(owner)
    |> with_peer()
    |> live(Routes.path("/admin/settings/smart-id"))
  end

  defp ask_unlink(view, link) do
    render_hook(view, "search", %{"search" => %{"query" => "example.com"}})
    render_hook(view, "ask_unlink", %{"user" => link.user_uuid, "id" => link.uuid})
  end
end
