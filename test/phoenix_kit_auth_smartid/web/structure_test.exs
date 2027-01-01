defmodule PhoenixKitAuthSmartID.Web.StructureTest do
  # Source-level and router-level backstops. They
  # prove nothing alone; each is paired with a behaviour test elsewhere, and
  # each checks that its own pattern still catches the thing it guards against.
  use PhoenixKitAuthSmartID.WebCase

  alias PhoenixKit.Utils.Routes
  alias PhoenixKitAuthSmartID.Web.Routes, as: ModuleRoutes

  @lib Path.expand("../../../lib", __DIR__)

  defp sources do
    for path <- Path.wildcard(Path.join(@lib, "**/*.ex")),
        do: {Path.relative_to(path, @lib), File.read!(path)}
  end

  defp offenders(pattern),
    do: for({path, source} <- sources(), Regex.match?(pattern, source), do: path)

  describe "a session is only ever made by log_in_user" do
    @mint ~r/generate_user_session_token|put_token_in_session|renew_session|:user_token|"user_token"|live_socket_id/

    @reader "phoenix_kit_auth_smartid/web/active_session.ex"

    test "the module neither mints a session token nor writes the session's user token" do
      # one file reads the token, for the callback of a link, and does nothing else with it
      assert offenders(@mint) == [@reader]
      source = File.read!(Path.join(@lib, @reader))
      assert [[_]] = Regex.scan(@mint, source)
      assert source =~ "get_session(conn, :user_token)"
      assert source =~ "import Plug.Conn, only: [get_session: 2]"
    end

    test "the only sign-in call is log_in_user, in the end shared by finish and the callback" do
      assert offenders(~r/\.log_in_user\(/) == ["phoenix_kit_auth_smartid/web/sign_in.ex"]

      assert File.read!(Path.join(@lib, "phoenix_kit_auth_smartid/web/sign_in.ex")) =~
               ~r/UserAuth\.log_in_user\(user, params\)/

      # both ways in end there: neither calls anything of the session itself
      for file <- ~w(web/finish_controller.ex web/callback_controller.ex) do
        source = File.read!(Path.join(@lib, "phoenix_kit_auth_smartid/" <> file))
        assert source =~ "SignIn.conclude("
        refute source =~ ~r/\.log_in_user\(/
      end
    end

    test "the session is written in one place: the binding" do
      assert offenders(~r/put_session\(/) == ["phoenix_kit_auth_smartid/web/binding.ex"]
    end

    test "the sign-in call takes core's remember-me params and the return_to it is given" do
      source = File.read!(Path.join(@lib, "phoenix_kit_auth_smartid/web/sign_in.ex"))
      assert source =~ "UserAuth.remember_me_params()"
      assert source =~ ~s("return_to", return_to)

      # the three ends of a sign-in come to the one function that makes the session
      assert source =~
               ~r/start_session\(conn, user, attempt\.result\["identity_hash"\], attempt\.return_to,\s+method: attempt\.method\s*\)/

      register =
        File.read!(Path.join(@lib, "phoenix_kit_auth_smartid/web/register_controller.ex"))

      assert register =~
               ~r/SignIn\.start_session\(conn, user, registration\.identity_hash, registration\.return_to,\s+method: registration\.method\s*\)/

      refute register =~ ~r/\.log_in_user\(/
    end

    test "the pattern does catch what it is for" do
      for bad <- [
            "Auth.generate_user_session_token(user)",
            "put_session(conn, :user_token, t)",
            ~s|put_session(conn, "user_token", t)|,
            "put_token_in_session(conn, t)"
          ] do
        assert Regex.match?(@mint, bad), "not caught: #{bad}"
      end
    end
  end

  describe "the host's debug log" do
    # Ecto logs every query with its parameters at debug level and `redact: true`
    # does not reach that log, so the module's data access is `log: false`
    # (PhoenixKitAuthSmartID.Store). The behaviour test is log_silence_test.exs; these
    # are the source-level backstops that name where a new call would slip in.
    test "no file but the store opens a repo for the module's tables" do
      assert offenders(~r/RepoHelper\.repo\(\)/) ==
               ~w(
                 phoenix_kit_auth_smartid/migrations.ex
                 phoenix_kit_auth_smartid/registrations.ex
                 phoenix_kit_auth_smartid/store.ex
               )

      assert offenders(~r/\bRepo\b(?!Helper)/) == []
    end

    # Core's readers answer the default for a row that is not there and for a read that
    # failed (`unreadable_settings_test.exs` has what the module does instead). The one
    # that is left asks for the switch of the module, whose default is off.
    test "no setting is read with a reader that takes a failed read for the default" do
      reader = ~r/\bget_(boolean_|integer_|json_)?settings?(_cached)?\(/
      assert "CoreSettings.get_setting(key)" =~ reader
      assert "Settings.get_boolean_setting(key, true)" =~ reader
      assert offenders(reader) == ["phoenix_kit_auth_smartid.ex"]
    end

    test "every call of the store is log: false, and the only call that is not a query is rollback" do
      lines =
        @lib
        |> Path.join("phoenix_kit_auth_smartid/store.ex")
        |> File.read!()
        |> String.split("\n")
        |> Enum.filter(&String.contains?(&1, "RepoHelper.repo()."))

      assert length(lines) >= 10

      for line <- lines, not String.contains?(line, ".rollback(") do
        assert line =~ ~r/@opts|opts\(extra\)/, "no log: false on: #{line}"
      end
    end

    test "the one call that gets a repo from outside is log: false too" do
      source = File.read!(Path.join(@lib, "phoenix_kit_auth_smartid/registrations.ex"))
      assert source =~ "|> repo.insert(Store.opts())"
    end

    test "every LiveView of the module is log: false (it logs the parameters of each event)" do
      views =
        for {path, source} <- sources(), source =~ "use Phoenix.LiveView", do: {path, source}

      assert length(views) == 4

      for {path, source} <- views do
        assert source =~ ~r/use Phoenix\.LiveView[^\n]*log: false/, "#{path} logs its events"
      end
    end
  end

  describe "the seams" do
    test "the test flow configuration is read in one place, behind the compile-time gate" do
      assert offenders(~r/:test_flow/) == ["phoenix_kit_auth_smartid/overrides.ex"]

      assert File.read!(Path.join(@lib, "phoenix_kit_auth_smartid/overrides.ex")) =~
               ~r/if allowed\?\(flag\)/

      # the callers go through the gate
      for file <- ~w(web/poller.ex web/flow.ex) do
        source = File.read!(Path.join(@lib, "phoenix_kit_auth_smartid/" <> file))
        assert source =~ "Overrides.flow_option("
        refute source =~ "Application.get_env(:phoenix_kit_auth_smartid"
      end
    end

    test "the flow options are ignored when the compile-time flag is off" do
      Application.put_env(:phoenix_kit_auth_smartid, :test_flow, client: :evil)
      assert PhoenixKitAuthSmartID.Overrides.flow_option(:client, :real, true) == :evil
      assert PhoenixKitAuthSmartID.Overrides.flow_option(:client, :real, false) == :real
      assert PhoenixKitAuthSmartID.Overrides.flow_option(:client, :real, nil) == :real
      assert PhoenixKitAuthSmartID.Overrides.flow_option(:client, :real, "true") == :real
    end
  end

  describe "the routes" do
    defp routes, do: Phoenix.Router.routes(PhoenixKitAuthSmartID.Test.Router)
    defp smart_routes, do: Enum.filter(routes(), &String.contains?(&1.path, "/users/smart-id/"))

    # every route is there for the primary language and for the others
    defp in_both_shapes(paths) do
      prefix = Routes.url_prefix()
      Enum.sort(Enum.map(paths, &(prefix <> &1)) ++ Enum.map(paths, &"#{prefix}/:locale#{&1}"))
    end

    test "exactly these routes, under the prefix, with and without a locale segment" do
      assert smart_routes() |> Enum.map(& &1.path) |> Enum.uniq() |> Enum.sort() ==
               in_both_shapes([
                 "/users/smart-id/callback",
                 "/users/smart-id/finish",
                 "/users/smart-id/qr",
                 "/users/smart-id/register",
                 "/users/smart-id/register/cancel",
                 "/users/smart-id/register/confirm",
                 "/users/smart-id/register/have-account",
                 "/users/smart-id/start"
               ])
    end

    test "the token is not in the path (the endpoint logs paths), and the params line is off" do
      # `log: false` only silences the router's "Parameters:" line; the line the
      # endpoint's Plug.Telemetry writes is the path, which the log test of
      # FinishController proves carries no token.
      finishes = Enum.filter(smart_routes(), &String.ends_with?(&1.path, "/finish"))
      assert length(finishes) == 2

      for finish <- finishes do
        refute finish.path =~ ":token"
        assert finish.metadata[:log] == false
      end
    end

    test "the callback carries its credentials in the query, not the path, and its params line is off" do
      callbacks = Enum.filter(smart_routes(), &String.ends_with?(&1.path, "/callback"))
      assert length(callbacks) == 2

      for callback <- callbacks do
        refute String.replace(callback.path, "/:locale", "") =~ ":"
        assert callback.metadata[:log] == false
        assert callback.plug == PhoenixKitAuthSmartID.Web.CallbackController
      end
    end
  end

  describe "the e-mail step's routes" do
    test "the form and the link are GETs, the address is posted; none of them is logged" do
      {forms, submits} =
        smart_routes()
        |> Enum.filter(&String.ends_with?(&1.path, "/register"))
        |> Enum.split_with(&(&1.verb == :get))

      confirms = Enum.filter(smart_routes(), &String.ends_with?(&1.path, "/register/confirm"))
      assert {length(forms), length(submits), length(confirms)} == {2, 2, 2}

      for form <- forms do
        assert form.plug == PhoenixKitAuthSmartID.Web.RegisterController
        assert form.metadata[:log] == false
        refute String.replace(form.path, "/:locale", "") =~ ":"
      end

      for submit <- submits do
        assert submit.verb == :post
        assert submit.plug == PhoenixKitAuthSmartID.Web.RegisterController
        assert submit.metadata[:log] == false
      end

      for confirm <- confirms do
        assert confirm.verb == :get
        assert confirm.plug == PhoenixKitAuthSmartID.Web.RegisterController
        refute String.replace(confirm.path, "/:locale", "") =~ ":"
        assert confirm.metadata[:log] == false
      end
    end

    test "both are declared in a scope that pipes through :browser (forgery protection) and the module's gate" do
      scopes = scopes_of(ModuleRoutes.generate("/prefix"))

      # the e-mail step is shared by both methods: open while either is on, and
      # the controller checks the method of the registration itself
      for path <- [
            "/users/smart-id/register",
            "/users/smart-id/register/cancel",
            "/users/smart-id/register/confirm"
          ] do
        # once per route of the path, and per shape: the form's path has two routes
        found = for({pipes, paths} <- scopes, ^path <- paths, do: pipes)
        assert length(found) == if(path == "/users/smart-id/register", do: 4, else: 2)
        assert [pipelines] = Enum.uniq(found)
        assert :browser in pipelines
        assert :phoenix_kit_sign_in_gate in pipelines
        refute :phoenix_kit_auth_smartid_gate in pipelines
        refute :phoenix_kit_mobile_id_gate in pipelines
      end
    end

    test "every route of each method is behind the gate of THAT method" do
      scopes = scopes_of(ModuleRoutes.generate("/prefix"))

      expected = %{
        "/users/smart-id/start" => :phoenix_kit_auth_smartid_gate,
        "/users/smart-id/qr" => :phoenix_kit_auth_smartid_gate,
        "/users/smart-id/finish" => :phoenix_kit_auth_smartid_gate,
        "/users/smart-id/callback" => :phoenix_kit_auth_smartid_gate,
        "/users/mobile-id/start" => :phoenix_kit_mobile_id_gate,
        "/users/mobile-id/new" => :phoenix_kit_mobile_id_gate,
        "/users/mobile-id/finish" => :phoenix_kit_mobile_id_gate
      }

      for {path, gate} <- expected do
        assert [pipelines, pipelines] = for({pipes, paths} <- scopes, path in paths, do: pipes)
        assert gate in pipelines, "#{path} is not behind #{gate}"
        assert :browser in pipelines

        assert length(
                 Enum.filter(
                   pipelines,
                   &(&1 in Map.values(expected) or &1 == :phoenix_kit_sign_in_gate)
                 )
               ) == 1
      end
    end

    test "the Mobile-ID routes: in both shapes, the credentials of finish stay out of logs" do
      mobile = Enum.filter(routes(), &String.contains?(&1.path, "/users/mobile-id/"))

      assert mobile |> Enum.map(& &1.path) |> Enum.sort() ==
               in_both_shapes([
                 "/users/mobile-id/finish",
                 "/users/mobile-id/new",
                 "/users/mobile-id/start"
               ])

      for finish <- Enum.filter(mobile, &String.ends_with?(&1.path, "/finish")) do
        assert finish.plug == PhoenixKitAuthSmartID.Web.FinishController
        assert finish.metadata[:log] == false
        refute String.replace(finish.path, "/:locale", "") =~ ":"
      end

      # the method of a route reaches the controller through `private`
      assert Macro.to_string(ModuleRoutes.generate("/prefix")) =~
               "phoenix_kit_auth_smartid_method: :mobile_id"
    end

    # {the pipelines, the paths of its routes} of every `scope` in the quoted routes
    defp scopes_of(quoted) do
      {_, scopes} =
        Macro.prewalk(quoted, [], fn
          {:scope, _, [_prefix, [do: body]]} = node, acc ->
            {node, [{pipelines_of(body), paths_of(body)} | acc]}

          node, acc ->
            {node, acc}
        end)

      scopes
    end

    defp pipelines_of(body) do
      {_, found} =
        Macro.prewalk(body, [], fn
          {:pipe_through, _, [list]} = node, acc when is_list(list) -> {node, acc ++ list}
          node, acc -> {node, acc}
        end)

      found
    end

    defp paths_of(body) do
      {_, found} =
        Macro.prewalk(body, [], fn
          {verb, _, [path | _]} = node, acc
          when verb in [:get, :post, :live] and is_binary(path) ->
            {node, [path | acc]}

          node, acc ->
            {node, acc}
        end)

      found
    end
  end

  describe "the callback" do
    # The behaviour is in callback_link_test.exs.
    test "each intent has a way of its own, and the sign-in's knows nothing of linking" do
      source = File.read!(Path.join(@lib, "phoenix_kit_auth_smartid/web/callback_controller.ex"))
      assert source =~ "defp go_on(conn, %{intent: :login} = attempt"
      assert source =~ "defp go_on(conn, %{intent: :link} = attempt"
      refute source =~ ~r/\bLinks\.|link_verified|\bIdentities\./

      shared = File.read!(Path.join(@lib, "phoenix_kit_auth_smartid/web/callback_answer.ex"))
      refute shared =~ "intent"
    end
  end

  describe "the profile tab" do
    defp tab_routes,
      do: Enum.filter(routes(), &String.ends_with?(&1.path, "/profile/settings/smart-id"))

    test "core routes it, in both URL shapes, inside its authenticated live_session" do
      routes = tab_routes()

      assert routes |> Enum.map(& &1.path) |> Enum.sort() ==
               Enum.sort([
                 Routes.path("/profile/settings/smart-id", locale: :none),
                 Routes.path("/:locale/profile/settings/smart-id", locale: :none)
               ])

      for route <- routes do
        assert {PhoenixKitAuthSmartID.Web.ProfileLive, _action, _opts, session} =
                 route.metadata.phoenix_live_view

        hooks = Enum.map(session.extra.on_mount, & &1.id)

        assert {PhoenixKitWeb.Users.Auth, :phoenix_kit_ensure_authenticated_scope} in hooks
      end
    end

    test "the module declares the tab without a path of its own" do
      assert [%{id: "smart-id", live_view: PhoenixKitAuthSmartID.Web.ProfileLive}] =
               PhoenixKitAuthSmartID.profile_settings_tabs()

      # the page is the only route the module adds for it: none of its own
      refute Enum.any?(smart_routes(), &String.contains?(&1.path, "/profile/"))
    end

    test "linking never signs anyone in: its code has no sign-in or session call" do
      for file <- ~w(links.ex link_notices.ex web/profile_live.ex web/callback_link.ex) do
        source = File.read!(Path.join(@lib, "phoenix_kit_auth_smartid/" <> file))
        refute source =~ "log_in_user"
        refute source =~ ~r/\bSignIn\.|start_session/
        refute source =~ "record_verified("
        refute source =~ "consume_finish_token"
      end
    end
  end
end
