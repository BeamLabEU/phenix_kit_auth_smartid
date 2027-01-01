defmodule PhoenixKitAuthSmartID.Web.SettingsLiveTest do
  # The settings page, through core's real admin live_session: who gets in, what
  # it shows, that the production UUID is write-only, and that every action
  # decides again.
  use PhoenixKitAuthSmartID.WebCase

  import ExUnit.CaptureLog
  import PhoenixKitAuthSmartID.AdminFixtures

  alias Ecto.Adapters.SQL.Sandbox
  alias Phoenix.HTML.Safe
  alias PhoenixKit.Activity.Entry
  alias PhoenixKit.Users.Auth
  alias PhoenixKit.Users.Auth.UserToken
  alias PhoenixKit.Users.Permissions
  alias PhoenixKit.Users.Roles
  alias PhoenixKitAuthSmartID.Identities
  alias PhoenixKitAuthSmartID.Schemas.LinkedIdentity
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Test.FailingRead
  alias PhoenixKitAuthSmartID.Web.SettingsLive

  @uuid "6f0c1c52-8a31-4d0b-9f0e-5d3b0a2e7c11"

  defp page, do: Routes.path("/admin/settings/smart-id")

  setup do
    {:ok, _} = start_supervised(PhoenixKit.ModuleRegistry)
    :ok
  end

  defp open(conn, user) do
    conn = conn |> log_in(user) |> with_peer()
    {:ok, view, html} = live(conn, page())
    %{view: view, html: html, conn: conn}
  end

  defp confirmed_owner, do: confirmed(owner_fixture())

  defp links(user), do: Repo.all(from(l in LinkedIdentity, where: l.user_uuid == ^user.uuid))

  defp linked_user do
    user = confirmed_user_fixture()
    {:ok, _} = Identities.link(user, identity_fixture(), :demo)
    user
  end

  defp search(view, query),
    do: submit_typed(view, form(view, "#smart-id-search-form", search: %{query: query}))

  describe "what the operator is warned of" do
    test "a socket that does not carry the visitors' addresses", %{conn: conn} do
      owner = confirmed_owner()
      %{view: view} = open(conn, owner)
      refute has_element?(view, "#smart-id-address-missing")

      bare =
        build_conn()
        |> log_in(owner)
        |> Plug.Conn.put_private(:live_view_connect_info, %{})

      {:ok, view, _html} = live(bare, page())
      assert has_element?(view, "#smart-id-address-missing", "connect_info")
    end

    test "extra TLS pins that are not usable", %{conn: conn} do
      on_exit(fn -> Application.delete_env(:phoenix_kit_auth_smartid, :extra_tls_pins) end)
      owner = confirmed_owner()

      %{view: view} = open(conn, owner)
      refute render(view) =~ "extra_tls_pins) are not usable"
      assert has_element?(view, "#smart-id-pin-list-demo")

      Application.put_env(:phoenix_kit_auth_smartid, :extra_tls_pins,
        smart_id: [demo: ["nonsense"]]
      )

      %{view: view} = open(build_conn(), owner)
      assert has_element?(view, "#smart-id-pin-warning-demo", "extra_tls_pins")
      refute has_element?(view, "#mobile-id-pin-warning-demo", "extra_tls_pins")
    end
  end

  describe "who gets in (positive controls first)" do
    test "an Owner does", %{conn: conn} do
      %{view: view} = open(conn, confirmed_owner())
      assert has_element?(view, "#smart-id-admin")
    end

    test "an Admin holding the permission does", %{conn: conn} do
      %{view: view} = open(conn, admin_with_permission())
      assert has_element?(view, "#smart-id-admin")
    end

    test "a custom role that holds only auth_smartid does", %{conn: conn} do
      %{view: view} = open(conn, user_with_role_holding(["auth_smartid"]))
      assert has_element?(view, "#smart-id-admin")
    end

    test "an Admin whose role lacks the permission does not", %{conn: conn} do
      admin = admin_without_permission()
      conn = conn |> log_in(admin) |> with_peer()
      assert {:error, {:redirect, %{to: to}}} = live(conn, page())
      refute to =~ "/confirm"
      refute to =~ "log-in"
    end

    test "a role that holds another permission does not", %{conn: conn} do
      conn = conn |> log_in(user_with_role_holding(["users"])) |> with_peer()
      assert {:error, {:redirect, %{to: to}}} = live(conn, page())
      refute to =~ "/confirm"
      refute to =~ "log-in"
    end

    test "an ordinary user and a signed-out visitor do not", %{conn: conn} do
      conn_user = conn |> log_in(confirmed_user_fixture()) |> with_peer()
      assert {:error, {:redirect, %{to: to}}} = live(conn_user, page())
      refute to =~ "/confirm"

      assert {:error, {:redirect, %{to: to}}} = live(build_conn() |> with_peer(), page())
      assert to =~ "/users/log-in"
    end

    test "the page is linked from the settings tabs of the module" do
      assert [%{path: "smart-id", parent: :admin_settings}] =
               PhoenixKitAuthSmartID.settings_tabs()
    end
  end

  describe "the module switched off" do
    test "closes the page to everyone, an Owner too (core's rule), until it is switched on again",
         %{
           conn: conn
         } do
      owner = confirmed_owner()
      {:ok, _} = PhoenixKitAuthSmartID.disable_system()

      conn = conn |> log_in(owner) |> with_peer()
      assert {:error, {:redirect, _}} = live(conn, page())

      {:ok, _} = PhoenixKitAuthSmartID.enable_system()
      assert {:ok, _view, _html} = live(conn, page())
    end

    test "the switch on the page turns the module off, and the page is closed on the next load",
         %{
           conn: conn
         } do
      %{view: view, conn: conn} = open(conn, admin_with_permission())
      assert has_element?(view, "#smart-id-switch-module[checked]")

      view |> element("#smart-id-switch-module") |> render_click()
      refute PhoenixKitAuthSmartID.enabled?()

      assert {:error, {:redirect, _}} = live(conn, page())
    end
  end

  describe "a permission taken away while the page is open" do
    # Core sends the page away when it hears of the change, and the handlers
    # decide again as well (`PhoenixKitAuthSmartID.AdminTest` pins that part
    # directly). Which of the two comes first is a matter of timing; the end
    # result is what is asserted here: nothing is written or removed.
    test "ends every action: nothing is written, nothing is removed", %{conn: conn} do
      admin = admin_with_permission()
      target = linked_user()
      %{view: view} = open(conn, admin)

      search(view, target.email)
      cap = Settings.daily_cap()
      [link] = links(target)
      render_click(view, "ask_unlink", %{"user" => target.uuid, "id" => link.uuid})

      role = Roles.get_role_by_name("Admin")
      :ok = Permissions.revoke_permission(role.uuid, "auth_smartid")

      # core may have sent the page away already, or the handler refuses
      Process.flag(:trap_exit, true)

      try do
        render_click(view, "confirm_unlink", %{})
      catch
        :exit, _ -> :sent_away
      end

      try do
        view
        |> form("#smart-id-settings-form",
          settings: %{hosts: "", countries: "", daily_cap: "#{cap + 1}", rp_name: "Shop"}
        )
        |> render_submit()
      catch
        :exit, _ -> :sent_away
      end

      assert length(links(target)) == 1
      assert Settings.daily_cap() == cap
    end

    test "a session that was ended acts no more, though the page is still open", %{conn: conn} do
      # the token row is removed behind core's back (no disconnect is sent), as
      # when a session ends on another node a moment before the click
      admin = admin_with_permission()
      %{view: view, conn: conn} = open(conn, admin)
      assert Settings.method_enabled?(:smart_id)

      token = Plug.Conn.get_session(conn, :user_token)
      Repo.delete_all(from(t in UserToken, where: t.token == ^token))

      render_click(view, "toggle_method", %{})

      assert Settings.method_enabled?(:smart_id)
    end
  end

  describe "the switches and the form" do
    test "the switches write the setting and say who did", %{conn: conn} do
      admin = admin_with_permission()
      %{view: view} = open(conn, admin)

      view |> element("#smart-id-switch-method") |> render_click()
      refute Settings.method_switch_on?(:smart_id)

      view |> element("#smart-id-switch-method") |> render_click()
      assert Settings.method_switch_on?(:smart_id)

      assert Repo.exists?(
               from(e in Entry,
                 where: e.action == "setting.changed" and e.actor_uuid == ^admin.uuid
               )
             )
    end

    test "the form saves valid values and shows them back", %{conn: conn} do
      %{view: view} = open(conn, admin_with_permission())

      html =
        view
        |> form("#smart-id-settings-form",
          settings: %{
            hosts: "shop.example",
            countries: "EE, LV",
            daily_cap: "42",
            rp_name: "Shop"
          }
        )
        |> render_submit()

      assert html =~ "Saved."
      assert Settings.daily_cap() == 42
      assert Settings.allowed_hosts() == {:ok, ["shop.example"]}
      assert has_element?(view, "#smart-id-daily-cap[value=\"42\"]")
    end

    test "an invalid form writes nothing and keeps what was typed", %{conn: conn} do
      %{view: view} = open(conn, admin_with_permission())
      cap = Settings.daily_cap()

      html =
        view
        |> form("#smart-id-settings-form",
          settings: %{hosts: "shop.example", countries: "EE", daily_cap: "lots", rp_name: "Shop"}
        )
        |> render_submit()

      assert html =~ "Nothing was saved"
      assert Settings.daily_cap() == cap
      assert Settings.allowed_hosts() == {:ok, []}
      assert has_element?(view, "#smart-id-daily-cap[value=\"lots\"]")
    end

    test "the environment is shown as DEMO, with no free choice of a value", %{conn: conn} do
      %{view: view} = open(conn, confirmed_owner())

      assert has_element?(view, "#smart-id-environment", "DEMO")
      assert has_element?(view, "#smart-id-environment-note")
      refute has_element?(view, "#smart-id-environment select")
    end

    test "today's use of the cap comes from the counters", %{conn: conn} do
      {:ok, _} = PhoenixKitAuthSmartID.Limits.claim_session(:demo, :smart_id, cap: 100)
      %{view: view} = open(conn, confirmed_owner())
      assert has_element?(view, "#smart-id-usage", "1 of")
    end
  end

  describe "the switches of registration" do
    @switches [
      smart_id: {"#smart-id-switch-method", "Register with Smart-ID"},
      mobile_id: {"#smart-id-switch-mobile-id", "Register with Mobile-ID"}
    ]

    setup do
      :ok = Settings.set_method_enabled(:mobile_id, true)
    end

    for {method, {sign_in, label}} <- @switches do
      test "#{method}: its own toggle, with a label, writes its own setting", %{conn: conn} do
        %{view: view} = open(conn, admin_with_permission())
        toggle = unquote(sign_in) <> "-registration"
        assert has_element?(view, ~s|#{toggle}[checked][aria-label="#{unquote(label)}"]|)
        refute has_element?(view, "#{toggle}[disabled]")

        view |> element(toggle) |> render_click()
        refute has_element?(view, "#{toggle}[checked]")

        for each <- [:smart_id, :mobile_id] do
          assert Settings.registration_switch(each) == {:ok, each != unquote(method)}
          assert Settings.method_switch_on?(each)
        end

        view |> element(toggle) |> render_click()
        assert has_element?(view, "#{toggle}[checked]")
        assert Settings.registration_switch(unquote(method)) == {:ok, true}
      end

      test "#{method}: cannot be used while sign-in is off, says why and keeps its value", %{
        conn: conn
      } do
        toggle = unquote(sign_in) <> "-registration"
        reason = toggle <> "-reason"
        :ok = Settings.set_registration_enabled(unquote(method), false)
        %{view: view} = open(conn, admin_with_permission())
        refute has_element?(view, reason)
        view |> element(toggle) |> render_click()

        view |> element(unquote(sign_in)) |> render_click()
        assert has_element?(view, "#{toggle}[checked][disabled]")
        assert has_element?(view, reason, "only while sign-in by this method is on")
        "#" <> id = reason
        assert has_element?(view, ~s|#{toggle}[aria-describedby~="#{id}"]|)

        # the browser sends nothing for it, somebody else may
        html = render_hook(view, "toggle_registration", %{"method" => "#{unquote(method)}"})
        assert html =~ "alert-error"

        assert has_element?(
                 view,
                 "#smart-id-admin-message.alert-error",
                 "only while sign-in by this method is on"
               )

        assert Settings.registration_switch(unquote(method), :table) == {:ok, true}
      end
    end

    test "every toggle is tied to its explanation", %{conn: conn} do
      %{view: view} = open(conn, admin_with_permission())

      for toggle <- ["smart-id-switch-method", "smart-id-switch-mobile-id"],
          {input, note} <- [
            {toggle, toggle <> "-note"},
            {toggle <> "-registration", "smart-id-registration-note"}
          ] do
        assert has_element?(view, ~s|##{input}[aria-describedby="#{note}"]|)
        assert has_element?(view, "##{note}")
      end
    end

    test "while production is selected, who is not an Owner reads who may switch on", %{
      conn: conn
    } do
      note = "#smart-id-switches-owner-note"
      admin = admin_with_permission()
      %{view: view} = open(conn, admin)
      refute has_element?(view, note)

      {:ok, _} = PhoenixKit.Settings.update_setting("auth_smartid_environment", "prod")
      %{view: view} = open(build_conn(), admin)
      assert has_element?(view, note, "only the Owner can switch a method or its registration on")

      %{view: view} = open(build_conn(), confirmed_owner())
      refute has_element?(view, note)
    end

    test "an event that names no method does nothing", %{conn: conn} do
      %{view: view} = open(conn, admin_with_permission())

      for params <- [%{}, %{"method" => "module"}, %{"method" => ["smart_id"]}],
          do: render_hook(view, "toggle_registration", params)

      for method <- [:smart_id, :mobile_id],
          do: assert(Settings.registration_switch(method) == {:ok, true})
    end

    test "a session that has ended cannot flip one with an event", %{conn: conn} do
      %{view: view, conn: conn} = open(conn, admin_with_permission())
      token = Plug.Conn.get_session(conn, :user_token)
      Repo.delete_all(from(t in UserToken, where: t.token == ^token))

      render_hook(view, "toggle_registration", %{"method" => "smart_id"})
      assert Settings.registration_switch(:smart_id) == {:ok, true}
    end
  end

  # A row none of whose values changed is skipped by the browser, which then goes on showing
  # what was clicked: every answer of a switch has to change something in each row.
  describe "an answered click redraws the rows of the switches" do
    @rows ["#smart-id-switch-method", "#smart-id-switch-mobile-id"]

    defp revs(view) do
      document = view |> render() |> LazyHTML.from_fragment()

      for toggle <- @rows do
        [rev] =
          document
          |> LazyHTML.query("#smart-id-switches tr")
          |> Enum.filter(&(&1 |> LazyHTML.query(toggle) |> Enum.count() == 1))
          |> Enum.flat_map(&LazyHTML.attribute(&1, "data-rev"))

        rev
      end
    end

    defp assert_redrawn(view, click) do
      before = revs(view)
      click.()

      for {old, new} <- Enum.zip(before, revs(view)), do: assert(old != new)
    end

    test "after a refusal, and after the same refusal again", %{conn: conn} do
      :ok = Settings.set_registration_enabled(:smart_id, false)
      {:ok, _} = PhoenixKit.Settings.update_setting("auth_smartid_environment", "prod")
      %{view: view} = open(conn, admin_with_permission())
      toggle = "#smart-id-switch-method-registration"

      for _twice <- 1..2 do
        assert_redrawn(view, fn -> view |> element(toggle) |> render_click() end)
        assert has_element?(view, "#smart-id-admin-message", "do not have permission")
      end

      assert Settings.registration_switch(:smart_id) == {:ok, false}
    end

    # The module's switch is no row of the table: it is redrawn because something else on the
    # page has changed, which the second identical refusal would not do by itself.
    test "after a refused click of the module's switch", %{conn: conn} do
      root = confirmed_user_fixture()
      root_token = Auth.generate_user_session_token(root)
      conn = conn |> log_in(admin_with_permission()) |> with_peer()
      active = Plug.Conn.get_session(conn, :user_token)
      conn = Plug.Test.init_test_session(conn, %{pk_session_accounts: [root_token, active]})
      {:ok, view, _html} = live(Plug.Conn.put_session(conn, :user_token, active), page())

      for _twice <- 1..2 do
        assert_redrawn(view, fn ->
          view |> element("#smart-id-switch-module") |> render_click()
        end)
      end

      assert PhoenixKitAuthSmartID.enabled?()
    end

    test "after a click that is ignored while production is being asked", %{conn: conn} do
      previous = Application.get_env(:phoenix_kit_auth_smartid, :readiness_probe)

      on_exit(fn ->
        Application.put_env(:phoenix_kit_auth_smartid, :readiness_probe, previous)
      end)

      :ok = Settings.set_method_enabled(:mobile_id, false)
      :ok = Settings.set_mobile_id_prod_rp_uuid("66666666-7777-4888-8999-000000000000")
      :ok = Settings.set_mobile_id_prod_rp_name("Shop Mobile")
      {:ok, _} = PhoenixKit.Settings.update_setting("auth_smartid_environment", "prod")
      test = self()

      Application.put_env(:phoenix_kit_auth_smartid, :readiness_probe, fn _method ->
        send(test, {:probing, self()})
        receive do: (:answer -> {:ok, :unknown})
      end)

      %{view: view} = open(conn, confirmed_owner())
      view |> element("#smart-id-switch-mobile-id") |> render_click()
      assert_receive {:probing, probe}, 5_000

      toggle = "#smart-id-switch-mobile-id"
      assert has_element?(view, toggle <> "[checked][disabled][aria-busy=true]")
      assert has_element?(view, "#smart-id-switching")
      refute has_element?(view, "#smart-id-switch-method[disabled]")

      # a click that was on its way before the toggle was drawn anew
      assert_redrawn(view, fn -> render_hook(view, "toggle_mobile_id", %{}) end)
      assert has_element?(view, toggle <> "[checked][disabled]")
      refute Settings.method_switch_on?(:mobile_id)

      send(probe, :answer)
      render_async(view)
      assert Settings.method_switch_on?(:mobile_id)
      assert has_element?(view, toggle <> "[checked]")
      refute has_element?(view, toggle <> "[disabled]")
      refute has_element?(view, "#smart-id-switching")
      refute_received {:probing, _}
    end

    test "after a switch to production that is refused the toggle is off again", %{conn: conn} do
      previous = Application.get_env(:phoenix_kit_auth_smartid, :readiness_probe)

      on_exit(fn ->
        Application.put_env(:phoenix_kit_auth_smartid, :readiness_probe, previous)
      end)

      refused = fn _method -> {:error, :ocsp_unreachable} end
      Application.put_env(:phoenix_kit_auth_smartid, :readiness_probe, refused)
      {:ok, _} = PhoenixKit.Settings.update_setting("auth_smartid_environment", "prod")

      %{view: view} = open(conn, confirmed_owner())
      view |> element("#smart-id-switch-mobile-id") |> render_click()
      render_async(view)

      assert has_element?(view, "#smart-id-switch-mobile-id")
      refute has_element?(view, "#smart-id-switch-mobile-id[checked]")
      refute has_element?(view, "#smart-id-switch-mobile-id[disabled]")
    end
  end

  # The browser keeps what is typed in a field as long as the field is not sent again. What
  # the page draws itself is written anew at every answer, a component only when something it
  # is given has changed.
  describe "text that is typed and not saved yet" do
    @contract_fields ~w(smart-id-prod-rp-name smart-id-rp-uuid smart-id-mobile-id-rp-name
      smart-id-mobile-id-rp-uuid)
    @fields @contract_fields ++
              ~w(smart-id-hosts smart-id-countries smart-id-daily-cap smart-id-rp-name
                smart-id-search smart-id-ocsp-mode)

    defp page_assigns(view), do: :sys.get_state(view.pid).socket.assigns

    # The fields LiveView sends again for `action`: the parts of the page that are drawn anew
    # when what the action has changed is marked as changed, as `assign/3` does it.
    defp sent_again(view, action) do
      before = page_assigns(view)
      action.()
      now = page_assigns(view)

      changed =
        for {key, value} <- now, key != :__changed__, before[key] !== value, into: %{} do
          {key, if(is_map(before[key]), do: before[key], else: true)}
        end

      assert changed != %{}
      drawn = SettingsLive.render(%{now | __changed__: changed})

      html =
        for part <- drawn.dynamic.(true), part != nil, into: "" do
          part |> Safe.to_iodata() |> IO.iodata_to_binary()
        end

      for field <- @fields, html =~ ~r/id="#{field}(-\d+)?"/, do: field
    end

    test "no field to type in is drawn by the page itself", %{conn: conn} do
      %{view: view} = open(conn, confirmed_owner())

      for field <- @fields,
          do: assert(has_element?(view, "##{field}, ##{field}-form input"), field)

      own = SettingsLive.render(page_assigns(view))
      refute Enum.join(own.static) =~ ~r/type="text"|<select|<textarea/
    end

    test "a click on a switch does not send the fields again", %{conn: conn} do
      %{view: view} = open(conn, confirmed_owner())

      for toggle <- ~w(#smart-id-switch-method-registration #smart-id-switch-mobile-id
            #smart-id-switch-method #smart-id-switch-module) do
        click = fn -> view |> element(toggle) |> render_click() end
        assert {toggle, []} == {toggle, sent_again(view, click)}
      end
    end

    test "a field is sent again after its own save and after its own refusal, the others not", %{
      conn: conn
    } do
      %{view: view} = open(conn, confirmed_owner())

      for {field, name, value} <- [
            {"smart-id-rp-uuid", :rp_uuid, @uuid},
            {"smart-id-rp-uuid", :rp_uuid, "no uuid"},
            {"smart-id-rp-uuid", :rp_uuid, "no uuid"},
            {"smart-id-mobile-id-rp-uuid", :rp_uuid, "no uuid"},
            {"smart-id-prod-rp-name", :rp_name, " "},
            {"smart-id-prod-rp-name", :rp_name, "Shop"},
            {"smart-id-mobile-id-rp-name", :rp_name, " "}
          ] do
        submit = fn ->
          submit_typed(view, form(view, "##{field}-form", %{name => %{value: value}}))
        end

        assert {field, value, [field]} == {field, value, sent_again(view, submit)}
      end
    end
  end

  describe "the production UUID is write-only" do
    # The browser does not touch what stands in a field with the focus, as after Enter: only
    # a field with another id is a new one, without the UUID that was typed.
    test "the field is a new one after every answer", %{conn: conn} do
      %{view: view} = open(conn, confirmed_owner())

      ids =
        for value <- [@uuid, "no uuid", @uuid] do
          submit_typed(view, form(view, "#smart-id-rp-uuid-form", rp_uuid: %{value: value}))

          view
          |> element("#smart-id-rp-uuid-form input")
          |> render()
          |> LazyHTML.from_fragment()
          |> LazyHTML.attribute("id")
        end

      assert ids == Enum.uniq(ids)
    end

    test "it is never rendered: only set or not set", %{conn: conn} do
      %{view: view, html: html} = open(conn, admin_with_permission())
      assert has_element?(view, "#smart-id-rp-uuid-status", "not set")
      refute html =~ @uuid

      html = submit_typed(view, form(view, "#smart-id-rp-uuid-form", rp_uuid: %{value: @uuid}))

      assert has_element?(view, "#smart-id-rp-uuid-status", "set")
      refute has_element?(view, "#smart-id-rp-uuid-status", "not set")
      refute html =~ @uuid
      refute render(view) =~ @uuid
      assert has_element?(view, ~s|#smart-id-rp-uuid-form input[value=""]|)

      # a fresh page shows the same
      %{html: again} = open(build_conn(), admin_with_permission())
      refute again =~ @uuid
    end

    test "a refused value is not put back in the field or kept in the assigns", %{conn: conn} do
      %{view: view} = open(conn, admin_with_permission())
      secret = "not-a-uuid-but-secret-looking-0123456789"

      html = submit_typed(view, form(view, "#smart-id-rp-uuid-form", rp_uuid: %{value: secret}))

      refute html =~ secret
      assert has_element?(view, ~s|#smart-id-rp-uuid-form input[value=""]|)
      refute inspect(:sys.get_state(view.pid)) =~ secret
      refute inspect(:sys.get_state(view.pid)) =~ @uuid
    end

    test "after a save the assigns of the page hold no trace of it", %{conn: conn} do
      %{view: view} = open(conn, admin_with_permission())
      submit_typed(view, form(view, "#smart-id-rp-uuid-form", rp_uuid: %{value: @uuid}))

      refute inspect(:sys.get_state(view.pid)) =~ @uuid
    end

    test "the field has no change event, so it is not sent while typing", %{conn: conn} do
      %{view: view} = open(conn, admin_with_permission())

      refute has_element?(view, "#smart-id-rp-uuid-form[phx-change]")
      refute has_element?(view, "#smart-id-rp-uuid-form input[phx-change]")
    end

    test "the value does not reach the log, even at debug level", %{conn: conn} do
      previous = Logger.level()
      Logger.configure(level: :debug)
      on_exit(fn -> Logger.configure(level: previous) end)

      log =
        capture_log([level: :debug], fn ->
          %{view: view} = open(conn, admin_with_permission())
          submit_typed(view, form(view, "#smart-id-rp-uuid-form", rp_uuid: %{value: @uuid}))
        end)

      refute log =~ @uuid
    end

    test "a database that is gone is reported without the value, and the page stays up", %{
      conn: conn
    } do
      %{view: view} = open(conn, admin_with_permission())

      # every query of the page's process raises (no sandbox owner) from here on;
      # the next test's setup puts the sandbox in shared mode again
      Sandbox.checkin(Repo)
      Sandbox.mode(Repo, :manual)

      log =
        capture_log([level: :debug], fn ->
          html =
            submit_typed(view, form(view, "#smart-id-rp-uuid-form", rp_uuid: %{value: @uuid}))

          assert html =~ "The settings could not be read, so nothing was changed."
          refute html =~ @uuid
          refute inspect(:sys.get_state(view.pid)) =~ @uuid
        end)

      refute log =~ @uuid
    end

    test "a storing that raises is reported without the value too", %{conn: conn} do
      %{view: view} = open(conn, admin_with_permission())

      # everything can be read, only this row cannot be written
      Repo.query!(
        "ALTER TABLE #{table("phoenix_kit_settings")} ADD CONSTRAINT no_uuid " <>
          "CHECK (key <> 'auth_smartid_prod_rp_uuid')"
      )

      log =
        capture_log([level: :debug], fn ->
          html =
            submit_typed(view, form(view, "#smart-id-rp-uuid-form", rp_uuid: %{value: @uuid}))

          assert html =~ "The change could not be saved."
          refute html =~ @uuid
          refute inspect(:sys.get_state(view.pid)) =~ @uuid
        end)

      assert log =~ "an action of the settings page failed (Ecto.ConstraintError)"
      refute log =~ @uuid
      refute has_element?(view, "#smart-id-settings-unreadable")
    end

    test "a blank submit keeps the stored value", %{conn: conn} do
      admin = admin_with_permission()
      :ok = Settings.set_prod_rp_uuid(@uuid)
      %{view: view} = open(conn, admin)

      submit_typed(view, form(view, "#smart-id-rp-uuid-form", rp_uuid: %{value: ""}))

      assert Settings.prod_rp_uuid_set?()
      assert {:ok, @uuid} = Settings.rp_uuid(:prod)
    end
  end

  describe "Mobile-ID on the page" do
    @mid_uuid "7a1d2e63-9b42-4e1c-8a1f-6e4c1b3d8f22"

    test "its switch writes its own setting and not Smart-ID's", %{conn: conn} do
      %{view: view} = open(conn, admin_with_permission())
      before = Settings.method_switch_on?(:smart_id)
      refute Settings.method_switch_on?(:mobile_id)

      view |> element("#smart-id-switch-mobile-id") |> render_click()
      assert Settings.method_switch_on?(:mobile_id)
      assert Settings.method_switch_on?(:smart_id) == before

      view |> element("#smart-id-switch-mobile-id") |> render_click()
      refute Settings.method_switch_on?(:mobile_id)
    end

    test "a session that has ended cannot flip it with an event", %{conn: conn} do
      %{view: view, conn: conn} = open(conn, admin_with_permission())

      token = Plug.Conn.get_session(conn, :user_token)
      Repo.delete_all(from(t in UserToken, where: t.token == ^token))

      render_click(view, "toggle_mobile_id", %{})
      refute Settings.method_switch_on?(:mobile_id)
    end

    test "shows its own usage line", %{conn: conn} do
      %{view: view} = open(conn, admin_with_permission())
      assert has_element?(view, "#smart-id-usage-mobile-id", "0 of")
    end

    test "its production UUID is write-only, like Smart-ID's", %{conn: conn} do
      %{view: view, html: html} = open(conn, admin_with_permission())
      assert has_element?(view, "#smart-id-mobile-id-rp-uuid-status", "not set")
      refute html =~ @mid_uuid

      html =
        submit_typed(
          view,
          form(view, "#smart-id-mobile-id-rp-uuid-form", rp_uuid: %{value: @mid_uuid})
        )

      assert has_element?(view, "#smart-id-mobile-id-rp-uuid-status", "set")
      refute has_element?(view, "#smart-id-mobile-id-rp-uuid-status", "not set")
      refute html =~ @mid_uuid
      refute render(view) =~ @mid_uuid
      refute inspect(:sys.get_state(view.pid)) =~ @mid_uuid
      assert has_element?(view, ~s|#smart-id-mobile-id-rp-uuid-form input[value=""]|)

      # Smart-ID's own status is untouched
      assert has_element?(view, "#smart-id-rp-uuid-status", "not set")
      refute has_element?(view, "#smart-id-mobile-id-rp-uuid-form[phx-change]")
    end

    test "a refused value is not put back or kept", %{conn: conn} do
      %{view: view} = open(conn, admin_with_permission())
      secret = "not-a-uuid-but-secret-looking-0123456789"

      html =
        submit_typed(
          view,
          form(view, "#smart-id-mobile-id-rp-uuid-form", rp_uuid: %{value: secret})
        )

      refute html =~ secret
      refute inspect(:sys.get_state(view.pid)) =~ secret
    end

    test "the value does not reach the log, even at debug level", %{conn: conn} do
      previous = Logger.level()
      Logger.configure(level: :debug)
      on_exit(fn -> Logger.configure(level: previous) end)

      log =
        capture_log([level: :debug], fn ->
          %{view: view} = open(conn, admin_with_permission())

          submit_typed(
            view,
            form(view, "#smart-id-mobile-id-rp-uuid-form", rp_uuid: %{value: @mid_uuid})
          )
        end)

      refute log =~ @mid_uuid
    end

    test "its production name is saved and shown back", %{conn: conn} do
      %{view: view} = open(conn, admin_with_permission())

      submit_typed(
        view,
        form(view, "#smart-id-mobile-id-rp-name-form", rp_name: %{value: "Shop Mobile"})
      )

      assert Settings.mobile_id_prod_rp_name() == "Shop Mobile"
      assert has_element?(view, "#smart-id-mobile-id-rp-name-form input[value=\"Shop Mobile\"]")
    end

    test "the Smart-ID production name is saved apart from the demo name and shown back", %{
      conn: conn
    } do
      %{view: view} = open(conn, admin_with_permission())
      demo_name = Settings.rp_name()

      submit_typed(
        view,
        form(view, "#smart-id-prod-rp-name-form", rp_name: %{value: "Shop Smart"})
      )

      assert Settings.prod_rp_name() == "Shop Smart"
      assert Settings.rp_name() == demo_name
      assert has_element?(view, "#smart-id-prod-rp-name-form input[value=\"Shop Smart\"]")
    end

    test "the TLS pins of Mobile-ID are listed apart from Smart-ID's", %{conn: conn} do
      %{view: view} = open(conn, admin_with_permission())

      assert has_element?(view, "#smart-id-pins-demo")
      assert has_element?(view, "#mobile-id-pins-demo", "tsp_demo_sk_ee_2026.pem")
      assert has_element?(view, "#mobile-id-pins-prod", "mid_sk_ee_2026.pem")
      refute has_element?(view, "#smart-id-pins-demo", "tsp_demo_sk_ee_2026.pem")
    end
  end

  describe "the TLS pins" do
    test "are listed with their expiry", %{conn: conn} do
      %{view: view} = open(conn, confirmed_owner())
      assert has_element?(view, "#smart-id-pins-demo", "sid_demo_sk_ee_2026.pem")
      assert has_element?(view, "#smart-id-pins-demo", "2027-03-21")
      assert has_element?(view, "#smart-id-pins-prod", "rp_api_smart_id_com_2026.pem")
    end

    test "the warning shows within 30 days of the newest pin lapsing and not before", %{
      conn: conn
    } do
      put_clock(~U[2027-01-01 00:00:00Z])
      %{view: view} = open(conn, confirmed_owner())
      refute has_element?(view, "#smart-id-pin-warning-demo")

      put_clock(~U[2027-03-01 00:00:00Z])
      %{view: view} = open(build_conn(), confirmed_owner())
      assert has_element?(view, "#smart-id-pin-warning-demo", "20 days")
      assert has_element?(view, "#smart-id-pin-warning-prod")

      put_clock(~U[2027-04-01 00:00:00Z])
      %{view: view} = open(build_conn(), confirmed_owner())
      assert has_element?(view, "#smart-id-pin-warning-demo", "expired")
    end

    test "the trust anchors and the issuing CAs are listed with their dates too", %{conn: conn} do
      %{view: view} = open(conn, confirmed_owner())

      assert has_element?(view, "#smart-id-anchor-list-demo", "test_root_g1e.pem")
      assert has_element?(view, "#smart-id-anchor-list-demo", "2041-07-09")
      assert has_element?(view, "#smart-id-issuer-list-prod", "eid_q_2024e.pem")
      assert has_element?(view, "#smart-id-issuer-list-prod", "2039-06-29")
      assert has_element?(view, "#mobile-id-anchor-list-prod", "ee_root.pem")
      assert has_element?(view, "#mobile-id-issuer-list-demo", "2030-12-17")
    end

    test "a certificate within the warning days is marked due, the others are not", %{
      conn: conn
    } do
      put_clock(~U[2030-12-01 00:00:00Z])
      %{view: view} = open(conn, confirmed_owner())

      # the Estonian root and the 2015 and 2016 issuing CAs under it end on 2030-12-17, for
      # both methods; the 2021 and 2024 ones do not
      for {list, due, others} <- [
            {"#mobile-id-anchor-list-prod", ["ee_root.pem"], ["root_g1e.pem"]},
            {"#mobile-id-issuer-list-prod", ["esteid_sk_2015.pem", "eid_sk_2016.pem"],
             ["eid_q_2021e.pem"]},
            {"#smart-id-anchor-list-prod", ["ee_root.pem"], ["root_g1e.pem", "root_g1r.pem"]},
            {"#smart-id-issuer-list-prod", ["eid_sk_2016.pem"],
             ["eid_q_2024e.pem", "eid_q_2024r.pem"]}
          ] do
        for file <- due, do: assert(has_element?(view, list <> " tr:has(.badge)", file))
        for file <- others, do: assert(has_element?(view, list <> " tr:not(:has(.badge))", file))
      end

      assert has_element?(view, "#smart-id-expiry-note", "30 days")
    end

    test "nothing about adding a pin is offered: there is no such setting", %{conn: conn} do
      %{html: html} = open(conn, confirmed_owner())
      refute html =~ "extra_pins"
      refute html =~ "Add pin"
    end
  end

  describe "linked identities" do
    test "an Admin finds an account by e-mail and removes its Smart-ID after confirming", %{
      conn: conn
    } do
      admin = admin_with_permission()
      target = linked_user()
      [link] = links(target)
      %{view: view} = open(conn, admin)

      search(view, target.email)
      assert has_element?(view, "#smart-id-admin-link-#{link.uuid}")

      view |> element("#smart-id-admin-unlink-#{link.uuid}") |> render_click()
      # nothing is removed before the confirmation
      assert length(links(target)) == 1

      render_click(view, "confirm_unlink", %{})
      assert links(target) == []
      refute has_element?(view, "#smart-id-admin-link-#{link.uuid}")
      assert has_element?(view, "#smart-id-admin-message", "removed")
    end

    test "the confirmation can be cancelled", %{conn: conn} do
      target = linked_user()
      [link] = links(target)
      %{view: view} = open(conn, admin_with_permission())

      search(view, target.email)
      view |> element("#smart-id-admin-unlink-#{link.uuid}") |> render_click()
      render_click(view, "cancel_unlink", %{})
      render_click(view, "confirm_unlink", %{})

      assert length(links(target)) == 1
    end

    test "a link that was not shown cannot be asked about", %{conn: conn} do
      target = linked_user()
      stranger = linked_user()
      [stranger_link] = links(stranger)
      %{view: view} = open(conn, admin_with_permission())

      search(view, target.email)
      render_click(view, "ask_unlink", %{"user" => stranger.uuid, "id" => stranger_link.uuid})
      render_click(view, "confirm_unlink", %{})

      assert length(links(stranger)) == 1
    end

    test "an Admin does not see an Owner's Smart-ID at all", %{conn: conn} do
      owner = linked_user()
      {:ok, _} = Roles.grant_owner(owner)
      [link] = links(owner)
      %{view: view} = open(conn, admin_with_permission())

      search(view, owner.email)
      refute has_element?(view, "#smart-id-admin-link-#{link.uuid}")
      refute has_element?(view, "#smart-id-admin-unlink-#{link.uuid}")
      assert has_element?(view, "#smart-id-no-results")
    end

    test "an Owner sees an Owner's Smart-ID with the button to remove it", %{conn: conn} do
      other = linked_user()
      {:ok, _} = Roles.grant_owner(other)
      [link] = links(other)
      %{view: view} = open(conn, confirmed_owner())

      search(view, other.email)
      assert has_element?(view, "#smart-id-admin-link-#{link.uuid}")
      assert has_element?(view, "#smart-id-admin-unlink-#{link.uuid}")
    end

    test "a query that is too short is answered next to the field, not as \"nothing matches\"",
         %{conn: conn} do
      target = linked_user()
      %{view: view} = open(conn, admin_with_permission())

      search(view, "ab")

      assert has_element?(view, "#smart-id-search-error", "at least 3")
      assert has_element?(view, "#smart-id-search[aria-describedby=smart-id-search-error]")
      refute has_element?(view, "#smart-id-no-results")
      refute has_element?(view, "#smart-id-admin-message")

      search(view, target.email)
      refute has_element?(view, "#smart-id-search-error")
      assert has_element?(view, "[id^=smart-id-found-]")

      # a short query after a long one takes the old list away
      search(view, "ab")
      refute has_element?(view, "[id^=smart-id-found-]")
      refute has_element?(view, "#smart-id-no-results")
    end
  end

  describe "the answer of an action stays in view" do
    test "the one message is a toast that can be closed", %{conn: conn} do
      %{view: view} = open(conn, admin_with_permission())

      view |> element("#smart-id-switch-method") |> render_click()

      assert has_element?(
               view,
               ".toast.toast-top.toast-center.whitespace-normal #smart-id-admin-message[role=alert]",
               "Saved."
             )

      view |> element("#smart-id-admin-message-close[aria-label]") |> render_click()
      refute has_element?(view, "#smart-id-admin-message")
    end

    test "also on the page that cannot read the settings", %{conn: conn} do
      %{view: view} = open(conn, admin_with_permission())
      view |> element("#smart-id-switch-method") |> render_click()
      settings_unreadable()
      view |> element("#smart-id-switch-mobile-id") |> render_click()

      assert has_element?(view, "#smart-id-settings-unreadable")
      assert has_element?(view, "#smart-id-admin-message")

      view |> element("#smart-id-admin-message-close") |> render_click()
      refute has_element?(view, "#smart-id-admin-message")
      assert has_element?(view, "#smart-id-settings-unreadable")
    end
  end

  describe "what the page says about telling the person" do
    test "promises a notice and a mail only where the site and the account allow them",
         %{conn: conn} do
      target = linked_user()
      [link] = links(target)
      %{view: view} = open(conn, admin_with_permission())
      allow = "where the site and their account allow them"

      assert has_element?(view, "#smart-id-search-note", allow)
      assert has_element?(view, "#smart-id-switch-mobile-id-note", "their account allow them")

      search(view, target.email)
      view |> element("#smart-id-admin-unlink-#{link.uuid}") |> render_click()
      assert has_element?(view, "#smart-id-admin-unlink-modal", allow)
      refute render(view) =~ "will be told"
    end
  end

  describe "a module whose migration has not been run" do
    defp away(tables) do
      for name <- tables,
          do:
            Repo.query!(
              "ALTER TABLE #{table("phoenix_kit_auth_smartid_" <> name)} RENAME TO " <>
                "#{name}_away"
            )
    end

    # the module's own box: core's layout has words of its own
    defp own_text(conn) do
      conn
      |> get(page())
      |> html_response(200)
      |> LazyHTML.from_document()
      |> LazyHTML.query("#smart-id-admin")
      |> LazyHTML.text()
    end

    test "is named, with what to run", %{conn: conn} do
      %{view: view, conn: conn} = open(conn, admin_with_permission())
      refute has_element?(view, "#smart-id-settings-migration")
      away(~w(identities attempts registrations counters))

      {view, log} =
        with_log(fn ->
          {:ok, view, _html} = live(conn, page())
          view
        end)

      assert has_element?(view, "#smart-id-settings-migration", "mix phoenix_kit.update")
      refute has_element?(view, "#smart-id-settings-unreadable")
      assert log =~ "the settings page could not be read"
    end

    test "settings that cannot be read for another reason do not blame it", %{conn: conn} do
      %{conn: conn} = open(conn, admin_with_permission())
      settings_unreadable()
      text = own_text(conn)

      assert text =~ "cannot be read right now"
      refute text =~ "mix phoenix_kit.update"
    end

    # With the identities away the version is 0, and it is asked for only after a missing
    # table or column.
    test "nor does a database that does not answer, or answers with another error", %{conn: conn} do
      %{conn: conn} = open(conn, admin_with_permission())
      away(~w(identities))
      shut_down = %Postgrex.Error{postgres: %{code: :admin_shutdown, message: "going down"}}

      for how <- [:raise, fn -> raise shut_down end] do
        text =
          FailingRead.lose(
            {:one, PhoenixKitAuthSmartID.Schemas.Counter},
            fn -> own_text(conn) end,
            how
          )

        assert text =~ "cannot be read right now"
        refute text =~ "mix phoenix_kit.update"
      end
    end
  end

  describe "revocation checking in production" do
    test "the form is off and says why; an event sent all the same is refused", %{conn: conn} do
      {:ok, _} = PhoenixKit.Settings.update_setting("auth_smartid_environment", "prod")
      %{view: view} = open(conn, admin_with_permission())

      assert has_element?(view, "#smart-id-ocsp-mode[disabled]")
      assert has_element?(view, "#smart-id-ocsp-save[disabled]")
      assert has_element?(view, "#smart-id-ocsp-demo-only", "for the demo")

      render_hook(view, "save_ocsp_mode", %{"ocsp" => %{"mode" => "off"}})

      assert has_element?(view, "#smart-id-admin-message.alert-error", "only in the demo")
      assert Settings.ocsp_mode() == :enforce
    end

    test "what was chosen in the demo is not shown as in force", %{conn: conn} do
      :ok = Settings.set_ocsp_mode(:off, [])
      %{view: view} = open(conn, admin_with_permission())
      assert has_element?(view, "#smart-id-ocsp-mode option[value=off][selected]")

      {:ok, _} = PhoenixKit.Settings.update_setting("auth_smartid_environment", "prod")
      %{view: view} = open(conn, admin_with_permission())
      assert has_element?(view, "#smart-id-ocsp-mode option[value=enforce][selected]")
      refute has_element?(view, "#smart-id-ocsp-mode option[value=off][selected]")
    end

    test "in the demo the form works", %{conn: conn} do
      %{view: view} = open(conn, admin_with_permission())

      refute has_element?(view, "#smart-id-ocsp-mode[disabled]")
      refute has_element?(view, "#smart-id-ocsp-save[disabled]")
      refute has_element?(view, "#smart-id-ocsp-demo-only")
    end
  end

  describe "identities of the other environment" do
    test "both places say what to do about them", %{conn: conn} do
      {:ok, _} = PhoenixKit.Settings.update_setting("auth_smartid_environment", "prod")
      identity = identity_fixture(environment: :prod)
      {:ok, _} = Identities.link(confirmed_user_fixture(), identity, :prod)
      %{view: view} = open(conn, confirmed_owner())
      where = "under \"Connected identities\" below"

      assert has_element?(view, "#smart-id-environment-unusable", where)
      assert has_element?(view, "h2", "Connected identities")

      render_hook(view, "select_environment", %{"environment" => "demo"})
      render_async(view)

      assert has_element?(view, "#smart-id-admin-message", "Remove them first " <> where)
    end
  end

  describe "the module's switch" do
    test "is drawn again after every answer, so a refused click does not stay flipped", %{
      conn: conn
    } do
      root = confirmed_user_fixture()
      root_token = Auth.generate_user_session_token(root)
      conn = conn |> log_in(admin_with_permission()) |> with_peer()
      active = Plug.Conn.get_session(conn, :user_token)
      conn = Plug.Test.init_test_session(conn, %{pk_session_accounts: [root_token, active]})
      {:ok, view, _html} = live(Plug.Conn.put_session(conn, :user_token, active), page())

      rev = fn ->
        view
        |> render()
        |> LazyHTML.from_fragment()
        |> LazyHTML.query("#smart-id-switch-module")
        |> LazyHTML.attribute("data-rev")
      end

      assert [first] = rev.()
      view |> element("#smart-id-switch-module") |> render_click()
      assert [second] = rev.()
      assert second != first
    end
  end

  describe "a borrowed session" do
    test "changes nothing, finds nobody and removes nothing, though a link was known", %{
      conn: conn
    } do
      admin = admin_with_permission()
      target = linked_user()
      [link] = links(target)

      root = confirmed_user_fixture()
      root_token = Auth.generate_user_session_token(root)
      conn = conn |> log_in(admin) |> with_peer()
      active = Plug.Conn.get_session(conn, :user_token)
      conn = Plug.Test.init_test_session(conn, %{pk_session_accounts: [root_token, active]})
      conn = Plug.Conn.put_session(conn, :user_token, active)

      {:ok, view, _html} = live(conn, page())

      cap = Settings.daily_cap()

      view
      |> form("#smart-id-settings-form",
        settings: %{hosts: "", countries: "EE", daily_cap: "9", rp_name: "Shop"}
      )
      |> render_submit()

      assert Settings.daily_cap() == cap

      # the search is refused in a borrowed session, so no link is ever shown
      search(view, target.email)
      refute has_element?(view, "[id^=smart-id-found-]")

      # reach the removal itself: as if the page had been shown the link before
      :sys.replace_state(view.pid, fn state ->
        known = MapSet.new([{target.uuid, link.uuid}])
        put_in(state.socket.assigns.known_links, known)
      end)

      render_click(view, "ask_unlink", %{"user" => target.uuid, "id" => link.uuid})
      render_click(view, "confirm_unlink", %{})

      assert length(links(target)) == 1
    end
  end

  defp put_clock(now) do
    previous = Application.get_env(:phoenix_kit_auth_smartid, :test_flow, [])
    flow = Keyword.put(previous, :clock, fn -> now end)
    Application.put_env(:phoenix_kit_auth_smartid, :test_flow, flow)
    on_exit(fn -> Application.put_env(:phoenix_kit_auth_smartid, :test_flow, previous) end)
  end

  describe "the environment and the production checklist" do
    @prod_uuid "11111111-2222-4333-8444-555555555555"

    setup do
      previous = Application.get_env(:phoenix_kit_auth_smartid, :readiness_probe)

      on_exit(fn ->
        Application.put_env(:phoenix_kit_auth_smartid, :readiness_probe, previous)
      end)

      :ok
    end

    defp probe_with(function),
      do: Application.put_env(:phoenix_kit_auth_smartid, :readiness_probe, function)

    defp prod_ready do
      probe_with(fn _method -> {:ok, :unknown} end)
      :ok = Settings.set_method_enabled(:smart_id, true)
      :ok = Settings.set_prod_rp_uuid(@prod_uuid)
      :ok = Settings.set_prod_rp_name("Shop Smart-ID")
    end

    test "lists every item of the checklist, the OCSP one as not checked until asked", %{
      conn: conn
    } do
      prod_ready()
      %{view: view} = open(conn, confirmed_owner())

      for id <-
            ~w(method_switch-all encryption_key-all identity_key-all rp_uuid-smart_id rp_name-smart_id certificates-smart_id) do
        assert has_element?(view, "#smart-id-readiness-#{id} [data-status=ok]"), id
      end

      assert has_element?(view, "#smart-id-readiness-ocsp-smart_id [data-status=unchecked]")
    end

    test "says that the OCSP test asks one issuing CA per method", %{conn: conn} do
      %{view: view} = open(conn, confirmed_owner())
      assert has_element?(view, "#smart-id-readiness-ocsp-gap", "one issuing CA per method")
      assert has_element?(view, "#smart-id-readiness-ocsp-gap", "EID-Q 2024R")
    end

    test "shows what is missing", %{conn: conn} do
      :ok = Settings.set_method_enabled(:smart_id, false)
      %{view: view} = open(conn, confirmed_owner())
      assert has_element?(view, "#smart-id-readiness-method_switch-all [data-status=failed]")
    end

    test "the Owner has the buttons, an Admin has none and is told who may", %{conn: conn} do
      %{view: view} = open(conn, confirmed_owner())
      assert has_element?(view, "#smart-id-check-readiness")
      assert has_element?(view, "#smart-id-select-prod")
      refute has_element?(view, "#smart-id-select-demo")
      refute has_element?(view, "#smart-id-environment-owner-note")

      %{view: view} = open(build_conn(), admin_with_permission())
      refute has_element?(view, "#smart-id-environment-actions")
      refute has_element?(view, "#smart-id-check-readiness")
      refute has_element?(view, "#smart-id-select-prod")
      assert has_element?(view, "#smart-id-environment-owner-note")
    end

    test "the check button asks the responder and shows the answer", %{conn: conn} do
      prod_ready()
      test = self()

      probe_with(fn method ->
        send(test, {:probed, method})
        {:error, :ocsp_unreachable}
      end)

      %{view: view} = open(conn, confirmed_owner())
      view |> element("#smart-id-check-readiness") |> render_click()
      render_async(view)

      assert_received {:probed, :smart_id}
      assert has_element?(view, "#smart-id-readiness-ocsp-smart_id [data-status=failed]")
      assert Settings.selected_environment() == {:ok, :demo}
    end

    test "the answer of the check button is dropped when anything changes, not kept as a snapshot",
         %{conn: conn} do
      prod_ready()
      probe_with(fn _ -> {:ok, :unknown} end)
      %{view: view} = open(conn, confirmed_owner())

      view |> element("#smart-id-check-readiness") |> render_click()
      render_async(view)
      assert has_element?(view, "#smart-id-readiness-ocsp-smart_id [data-status=ok]")
      assert has_element?(view, "#smart-id-readiness-rp_name-smart_id [data-status=ok]")

      # the name is set back to the demo default behind the page, then a toggle reloads it
      {:ok, _} = PhoenixKit.Settings.update_setting("auth_smartid_prod_rp_name", "DEMO")
      PhoenixKit.Cache.clear(:settings)
      view |> element("#smart-id-switch-method") |> render_click()
      view |> element("#smart-id-switch-method") |> render_click()

      assert has_element?(view, "#smart-id-readiness-rp_name-smart_id [data-status=failed]")
      assert has_element?(view, "#smart-id-readiness-ocsp-smart_id [data-status=unchecked]")
    end

    test "opening the page never asks the responder", %{conn: conn} do
      prod_ready()
      probe_with(fn _ -> raise "the page must not probe on its own" end)
      %{view: view} = open(conn, confirmed_owner())
      render(view)
      assert has_element?(view, "#smart-id-readiness")
    end

    test "switching to production when it is not ready says what is missing, and changes nothing",
         %{conn: conn} do
      :ok = Settings.set_method_enabled(:smart_id, false)
      %{view: view} = open(conn, confirmed_owner())
      view |> element("#smart-id-select-prod") |> render_click()
      html = render_async(view)

      assert html =~ "Production is not ready"
      assert html =~ "no sign-in method is switched on"
      assert Settings.selected_environment() == {:ok, :demo}
      assert has_element?(view, "#smart-id-environment", "DEMO")
    end

    test "switching to production when it is ready, and back", %{conn: conn} do
      prod_ready()
      %{view: view} = open(conn, confirmed_owner())

      view |> element("#smart-id-select-prod") |> render_click()
      render_async(view)

      assert {:ok, :prod} = Settings.environment()
      assert has_element?(view, "#smart-id-environment", "Production")
      refute has_element?(view, "#smart-id-environment-unusable")
      assert has_element?(view, "#smart-id-select-demo")

      view |> element("#smart-id-select-demo") |> render_click()
      render_async(view)
      assert {:ok, :demo} = Settings.environment()
      assert has_element?(view, "#smart-id-environment", "DEMO")
    end

    test "a probe that fails at the moment of the switch refuses it, though the page showed it ready",
         %{conn: conn} do
      prod_ready()
      %{view: view} = open(conn, confirmed_owner())
      probe_with(fn _ -> {:error, :ocsp_unreachable} end)

      view |> element("#smart-id-select-prod") |> render_click()
      html = render_async(view)

      assert html =~ "OCSP responder did not answer"
      assert Settings.selected_environment() == {:ok, :demo}
    end

    test "an Admin who sends the event anyway is refused", %{conn: conn} do
      prod_ready()
      %{view: view} = open(conn, admin_with_permission())
      render_hook(view, "select_environment", %{"environment" => "prod"})
      html = render_async(view)

      assert html =~ "do not have permission"
      assert Settings.selected_environment() == {:ok, :demo}
    end

    test "any other value of the event does nothing", %{conn: conn} do
      prod_ready()
      %{view: view} = open(conn, confirmed_owner())
      render_hook(view, "select_environment", %{"environment" => "staging"})
      assert Settings.selected_environment() == {:ok, :demo}
    end

    test "an Admin who sends the readiness check anyway is refused, and the responder is not asked",
         %{conn: conn} do
      prod_ready()
      test = self()

      probe_with(fn method ->
        send(test, {:probed, method})
        {:ok, :unknown}
      end)

      %{view: view} = open(conn, admin_with_permission())
      refute has_element?(view, "#smart-id-check-readiness")
      render_hook(view, "check_readiness", %{})
      html = render_async(view)

      assert html =~ "do not have permission"
      refute_received {:probed, _}
      refute has_element?(view, "#smart-id-readiness-ocsp-smart_id [data-status=ok]")
    end

    test "while production is selected, an Admin cannot bring Mobile-ID live, by the switch or by the event",
         %{conn: conn} do
      prod_ready()
      :ok = Settings.set_mobile_id_prod_rp_uuid("66666666-7777-4888-8999-000000000000")
      :ok = Settings.set_mobile_id_prod_rp_name("Shop Mobile")
      :ok = Settings.set_environment(:prod)
      test = self()

      probe_with(fn method ->
        send(test, {:probed, method})
        {:ok, :unknown}
      end)

      %{view: view} = open(conn, admin_with_permission())
      view |> element("#smart-id-switch-mobile-id") |> render_click()
      assert render_async(view) =~ "do not have permission"
      render_hook(view, "toggle_mobile_id", %{})
      assert render_async(view) =~ "do not have permission"

      refute Settings.method_switch_on?(:mobile_id)
      refute_received {:probed, _}
    end

    test "while production is selected, the Owner brings Mobile-ID live through the probe of its responder",
         %{conn: conn} do
      prod_ready()
      :ok = Settings.set_mobile_id_prod_rp_uuid("66666666-7777-4888-8999-000000000000")
      :ok = Settings.set_mobile_id_prod_rp_name("Shop Mobile")
      :ok = Settings.set_environment(:prod)
      test = self()

      probe_with(fn method ->
        send(test, {:probed, method})
        {:error, :ocsp_unreachable}
      end)

      %{view: view} = open(conn, confirmed_owner())
      view |> element("#smart-id-switch-mobile-id") |> render_click()
      html = render_async(view)

      assert_received {:probed, :mobile_id}
      assert html =~ "OCSP responder did not answer"
      refute Settings.method_switch_on?(:mobile_id)

      probe_with(fn _ -> {:ok, :unknown} end)
      view |> element("#smart-id-switch-mobile-id") |> render_click()
      render_async(view)
      assert Settings.method_switch_on?(:mobile_id)
      assert has_element?(view, "#smart-id-switch-mobile-id[checked]")
    end

    test "a selected production that is not usable is shown as production, with the reason",
         %{conn: conn} do
      prod_ready()
      {:ok, _} = PhoenixKit.Settings.update_setting("auth_smartid_environment", "prod")
      {:ok, _} = PhoenixKit.Settings.update_setting("auth_smartid_prod_rp_name", "DEMO")
      PhoenixKit.Cache.clear(:settings)

      %{view: view} = open(conn, confirmed_owner())
      assert has_element?(view, "#smart-id-environment", "Production")
      assert has_element?(view, "#smart-id-environment-unusable")
      assert has_element?(view, "#smart-id-status li[data-method=mobile_id]", "Not shown")

      assert has_element?(
               view,
               "#smart-id-status li[data-method=smart_id]",
               "every attempt fails"
             )

      assert has_element?(view, "#smart-id-readiness-rp_name-smart_id [data-status=failed]")
    end

    test "a stored environment that is no known value is shown as an error, not as demo, and can be set back",
         %{conn: conn} do
      {:ok, _} = PhoenixKit.Settings.update_setting("auth_smartid_environment", "staging")
      PhoenixKit.Cache.clear(:settings)
      refute Settings.ready?()

      %{view: view} = open(conn, confirmed_owner())
      assert has_element?(view, "#smart-id-environment-invalid", "not a known value")

      assert has_element?(
               view,
               "#smart-id-status li[data-method=smart_id]",
               "every attempt fails"
             )

      refute has_element?(view, "#smart-id-environment-unusable")

      view |> element("#smart-id-select-demo") |> render_click()
      render_async(view)

      assert {:ok, :demo} = Settings.environment()
      refute has_element?(view, "#smart-id-environment-invalid")
    end

    test "a known environment shows no such error", %{conn: conn} do
      %{view: view} = open(conn, confirmed_owner())
      refute has_element?(view, "#smart-id-environment-invalid")
    end
  end

  describe "revocation checking in the demo" do
    test "shows the mode and lets an Admin with the permission change it", %{conn: conn} do
      %{view: view} = open(conn, admin_with_permission())
      assert has_element?(view, "#smart-id-ocsp-mode option[value=enforce][selected]")

      view |> form("#smart-id-ocsp-form", ocsp: %{mode: "best_effort"}) |> render_submit()
      assert Settings.ocsp_mode() == :best_effort
      assert has_element?(view, "#smart-id-ocsp-mode option[value=best_effort][selected]")
    end

    test "a value that is not a mode does nothing", %{conn: conn} do
      %{view: view} = open(conn, admin_with_permission())
      render_hook(view, "save_ocsp_mode", %{"ocsp" => %{"mode" => "whatever"}})
      assert Settings.ocsp_mode() == :enforce
    end
  end
end
