defmodule PhoenixKitAuthSmartID.MixProject do
  use Mix.Project

  @version "0.1.0"
  @source_url "https://github.com/BeamLabEU/phoenix_kit_auth_smartid"

  def project do
    [
      app: :phoenix_kit_auth_smartid,
      version: @version,
      elixir: "~> 1.18",
      elixirc_paths: elixirc_paths(Mix.env()),
      start_permanent: Mix.env() == :prod,
      deps: deps(),
      aliases: aliases(),

      # Hex
      description:
        "Sign-in with Smart-ID and Mobile-ID (SK ID Solutions) for PhoenixKit: QR code, app link, " <>
          "phone request, account linking and an admin page",
      package: package(),

      # Dialyzer
      dialyzer: [
        plt_add_apps: [:phoenix_kit, :mix, :public_key],
        ignore_warnings: ".dialyzer_ignore.exs",
        # An entry of .dialyzer_ignore.exs that no longer matches a warning is
        # reported, so the list cannot outlive what it excuses.
        list_unused_filters: true
      ],

      # Docs
      name: "PhoenixKitAuthSmartID",
      source_url: @source_url,
      docs: docs(),
      test_coverage: [
        ignore_modules: [
          ~r/^PhoenixKitAuthSmartID\.Test\./,
          PhoenixKitAuthSmartID.DataCase,
          PhoenixKitAuthSmartID.WebCase
        ]
      ]
    ]
  end

  def application do
    [extra_applications: [:logger, :crypto, :public_key, :ssl, :gettext, :phoenix_kit]]
  end

  # The test repo is compiled only in :test (test/support), so the aliases that
  # name it run there. Without this `mix test.setup` runs in :dev and stops on
  # "Could not load PhoenixKitAuthSmartID.Test.Repo".
  def cli do
    [preferred_envs: ["test.setup": :test, "test.reset": :test]]
  end

  # test/support/ is compiled only in :test so the case templates, the stubs and
  # the test repo don't leak into the published package.
  defp elixirc_paths(:test), do: ["lib", "test/support"]
  defp elixirc_paths(_), do: ["lib"]

  defp aliases do
    [
      quality: ["format", "credo --strict", "dialyzer"],
      "quality.ci": ["format --check-formatted", "credo --strict", "dialyzer"],
      precommit: [
        "format",
        "compile --force --warnings-as-errors",
        # Extraction forces a second compile; a fresh VM keeps the protocols of
        # this one out of it.
        "cmd mix gettext.extract --check-up-to-date",
        "deps.unlock --check-unused",
        # Scan for retired Hex deps. Run via `cmd` so Hex bootstraps in a fresh
        # process: the hex.* archive tasks aren't resolvable via Mix.Task.run
        # inside an alias.
        "cmd mix hex.audit",
        "quality.ci",
        # `mix hex.publish` builds the docs: a broken reference fails here,
        # not in the middle of a release.
        "docs --warnings-as-errors"
      ],
      # The test database; test_helper.exs builds the schema on every run.
      "test.setup": ["ecto.create --quiet -r PhoenixKitAuthSmartID.Test.Repo"],
      "test.reset": ["ecto.drop --quiet -r PhoenixKitAuthSmartID.Test.Repo", "test.setup"]
    ]
  end

  # phoenix_kit deps resolve from Hex by default. For cross-repo work against a
  # local checkout, export <APP>_PATH, e.g. PHOENIX_KIT_PATH=../phoenix_kit.
  # Unset => the published pin, so mix hex.publish is unaffected.
  #
  # <APP>_FLOOR=1 resolves exactly the requirement's floor (`>= 3.15.0 and …`
  # becomes `== 3.15.0`). mix.lock pins core at the floor so the suite proves
  # the code against the oldest core it admits; a plain `mix deps.update --all`
  # moves it off. Update with `PHOENIX_KIT_FLOOR=1 mix deps.update --all`
  # instead (core_pin_conformance_test.exs fails on a lock off the floor).
  defp pk_dep(app, requirement, opts \\ []) do
    prefix = String.upcase(Atom.to_string(app))

    requirement =
      if System.get_env(prefix <> "_FLOOR"), do: floor_of(requirement), else: requirement

    case System.get_env(prefix <> "_PATH") do
      nil when opts == [] -> {app, requirement}
      nil -> {app, requirement, opts}
      path -> {app, [path: path, override: true] ++ opts}
    end
  end

  defp floor_of(requirement) do
    case Regex.run(~r/>=\s*(\d+\.\d+\.\d+)/, requirement) do
      [_match, floor] -> "== " <> floor
      nil -> requirement
    end
  end

  defp deps do
    [
      # PhoenixKit provides the Module behaviour, Settings, users, the auth
      # pages and mail. Floor 3.15.0: the first core with
      # `PhoenixKit.Migrations.ModuleChain`, which reads the version of the tables.
      pk_dep(:phoenix_kit, ">= 3.15.0 and < 4.0.0"),

      # The migration chain, the schemas and the Oban workers use these
      # directly; core brings both, these only say so.
      {:ecto_sql, "~> 3.10"},
      {:oban, "~> 2.20"},

      # The sign-in pages, the profile tab and the admin page.
      {:phoenix, "~> 1.7"},
      {:phoenix_live_view, "~> 1.1"},

      # The module's own gettext backend.
      {:gettext, "~> 1.0"},

      # The matrix of the QR code (the SVG is drawn here).
      {:eqrcode, "~> 0.2"},

      # HTTP client of the RP API. The TLS pin relies on Req passing
      # connect_options[:transport_opts] to Mint; the suite runs on 0.7, so older
      # releases are not admitted.
      {:req, "~> 0.7"},

      # Documentation
      {:ex_doc, "~> 0.34", only: :dev, runtime: false},

      # LiveView tests (Phoenix.LiveViewTest parses the rendered HTML with it).
      {:lazy_html, ">= 0.1.0", only: :test},

      # Code quality
      {:credo, "~> 1.7", only: [:dev, :test], runtime: false},
      {:dialyxir, "~> 1.4", only: [:dev, :test], runtime: false}
    ]
  end

  defp package do
    [
      licenses: ["MIT"],
      links: %{"GitHub" => @source_url},
      files: ~w(lib priv guides .formatter.exs mix.exs README.md CHANGELOG.md LICENSE)
    ]
  end

  defp docs do
    [
      main: "readme",
      # Tags are bare version numbers (`0.1.0`), as in the other modules; a
      # "v#{@version}" ref would 404 every "Source" link on HexDocs.
      source_ref: @version,
      source_url: @source_url,
      extras: [
        "README.md",
        "guides/operations.md",
        "guides/how-it-works.md",
        "guides/privacy-notice.md",
        "CHANGELOG.md",
        "LICENSE"
      ],
      groups_for_extras: [Guides: ~r/^guides\//],
      groups_for_modules: [
        Verification:
          ~r/^PhoenixKitAuthSmartID\.(Verifier|Trust|Revocation|Ocsp|Crl|DeviceLink|Identity)/,
        "RP API client": ~r/^PhoenixKitAuthSmartID\.Client/,
        Web: ~r/^PhoenixKitAuthSmartID\.Web\./,
        Schemas: ~r/^PhoenixKitAuthSmartID\.Schemas\./,
        Workers: ~r/^PhoenixKitAuthSmartID\.Workers\./
      ]
    ]
  end
end
