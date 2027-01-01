defmodule PhoenixKitAuthSmartIDTest do
  use ExUnit.Case, async: true

  test "implements the PhoenixKit.Module behaviour" do
    behaviours =
      PhoenixKitAuthSmartID.module_info(:attributes)
      |> Keyword.get_values(:behaviour)
      |> List.flatten()

    assert PhoenixKit.Module in behaviours
  end

  test "module key and name" do
    assert PhoenixKitAuthSmartID.module_key() == "auth_smartid"
    assert PhoenixKitAuthSmartID.module_name() == "Smart-ID"
  end

  test "the module is off when the settings cannot be read (no sandbox owner here)" do
    refute PhoenixKitAuthSmartID.enabled?()
  end

  test "the module declares its routes, its processes, its migrations, its sweep and its expiry check" do
    assert PhoenixKitAuthSmartID.admin_tabs() == []
    assert [%{id: :admin_settings_auth_smartid}] = PhoenixKitAuthSmartID.settings_tabs()
    assert PhoenixKitAuthSmartID.user_dashboard_tabs() == []
    assert length(PhoenixKitAuthSmartID.email_templates()) == 10
    assert PhoenixKitAuthSmartID.route_module() == PhoenixKitAuthSmartID.Web.Routes
    assert length(PhoenixKitAuthSmartID.children()) == 3
    assert PhoenixKitAuthSmartID.migration_module() == PhoenixKitAuthSmartID.Migrations

    assert PhoenixKitAuthSmartID.oban_crons() == [
             {"*/10 * * * *", PhoenixKitAuthSmartID.Workers.SweepAttempts},
             {"17 5 * * *", PhoenixKitAuthSmartID.Workers.CheckExpiry}
           ]
  end

  test "the settings overview finds the page by its headings, all of them translated" do
    [%{label: label, gettext_backend: backend, gettext_domain: domain, metadata: metadata}] =
      PhoenixKitAuthSmartID.settings_tabs()

    groups = Enum.map(metadata.search, & &1.label)
    items = Enum.flat_map(metadata.search, &Map.get(&1, :items, []))

    # Each label is on the page: `dgettext("admin", "<label>")` in its source.
    page =
      Enum.map_join(~w(settings_live status_card), fn file ->
        File.read!("lib/phoenix_kit_auth_smartid/web/#{file}.ex")
      end)

    for text <- groups ++ items, do: assert(page =~ inspect(text), text)

    # this list is the same in production, where that card is not
    refute "Try it" in groups

    # ("Status" is the same word in German)
    for text <- [metadata.description | groups ++ items] do
      assert Gettext.with_locale(backend, "ru", fn -> Gettext.dgettext(backend, domain, text) end) !=
               text,
             text
    end

    assert label == "Smart-ID / Mobile-ID"

    for word <- ~w(authorization authentication sign-in login),
        do: assert(metadata.keywords =~ word)
  end

  test "one sign-in method, a plain map so that it builds against a core without the struct" do
    assert [method] = PhoenixKitAuthSmartID.sign_in_methods()
    assert method.id == "smart-id"
    assert method.path == "/users/smart-id/start"
    assert method.pages == [:login, :register]
    assert method.icon == "hero-identification"
    assert method.label.() == "Smart-ID"
    assert is_function(method.visible, 1)
  end

  test "the version is the mix project version, and the changelog starts with it" do
    changelog = File.read!(Path.join(File.cwd!(), "CHANGELOG.md"))
    assert [_, released] = Regex.run(~r/^## (\d+\.\d+\.\d+) - /m, changelog)
    assert PhoenixKitAuthSmartID.version() == released
    assert PhoenixKitAuthSmartID.version() == Mix.Project.config()[:version]
  end

  test "its templates are read for the host's stylesheet" do
    assert PhoenixKitAuthSmartID.css_sources() == [:phoenix_kit_auth_smartid]
    assert Application.app_dir(:phoenix_kit_auth_smartid) |> File.dir?()
  end
end
