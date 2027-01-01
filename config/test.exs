import Config

# The suite migrates the database it is pointed at, so PGDATABASE (which a shell
# may export for another project) is not read: the name comes from
# SMART_ID_TEST_DATABASE or is the default, and test_helper.exs refuses one that
# does not name this suite. Host, user and password come from the usual PG*
# variables. `mix test.setup` creates the database.
database =
  System.get_env("SMART_ID_TEST_DATABASE") ||
    "phoenix_kit_auth_smartid_test#{System.get_env("MIX_TEST_PARTITION")}"

config :phoenix_kit_auth_smartid, ecto_repos: [PhoenixKitAuthSmartID.Test.Repo]

config :phoenix_kit_auth_smartid, PhoenixKitAuthSmartID.Test.Repo,
  username: System.get_env("PGUSER", "postgres"),
  password: System.get_env("PGPASSWORD", "postgres"),
  hostname: System.get_env("PGHOST", "localhost"),
  database: database,
  # Named here: the one Ecto makes of the module name is `:phoenix_kit_auth_smart_id`.
  telemetry_prefix: [:phoenix_kit_auth_smartid, :test, :repo],
  pool: Ecto.Adapters.SQL.Sandbox,
  pool_size: String.to_integer(System.get_env("PGPOOL", "20"))

config :phoenix_kit, repo: PhoenixKitAuthSmartID.Test.Repo

# The suite in a named Postgres schema, as on a host installed with `--prefix`:
#
#     export SMART_ID_TEST_PREFIX=pksid SMART_ID_TEST_DATABASE=smartid_test_prefix MIX_BUILD_PATH=_build/prefix
#     mix test.setup && mix test
#
# The prefix is compile-time configuration of core, hence the build of its own.
# The search path does not name that schema: a query without the prefix finds
# nothing here, as on such a host. Core has raw SQL without a prefix (its user
# statistics), so the path names a schema of views of core's tables, which
# test_helper.exs makes; the tables of this module are not in it.
if prefix = System.get_env("SMART_ID_TEST_PREFIX") do
  config :phoenix_kit, prefix: prefix

  config :phoenix_kit_auth_smartid, PhoenixKitAuthSmartID.Test.Repo,
    parameters: [search_path: prefix <> "_core,public"]
end

# Cheap password hashing for the user fixtures; no DNS lookups for sign-ups.
config :bcrypt_elixir, log_rounds: 4
config :phoenix_kit, :email_domain_check, false

# Core's hourly sign-up cap counts in a table that lives as long as the test
# VM, so a count left by one test would decide another: off here, and a test
# that is about the cap sets its own limit and window.
config :phoenix_kit, PhoenixKit.Users.RateLimiter, registration_global_limit: nil

# A host lists its PhoenixKit modules through beam discovery of its deps; this
# package is the root project here, so the router of the suite names it.
config :phoenix_kit, modules: [PhoenixKitAuthSmartID]

# The web part is exercised through a test endpoint and router
# (test/support/endpoint.ex, router.ex) that mount the module's real routes
# with core's `phoenix_kit_routes()`.
config :phoenix_kit_auth_smartid, PhoenixKitAuthSmartID.Test.Endpoint,
  secret_key_base: "smart-id-test-only-secret-key-base-at-least-64-bytes-long-0123456789ab",
  server: false,
  url: [host: "localhost"],
  pubsub_server: :phoenix_kit_internal_pubsub,
  live_view: [signing_salt: "smart-id-test-live-view-salt"],
  render_errors: [formats: [html: PhoenixKitWeb.ErrorHTML], layout: false]

# A dedicated key (at least 20 characters), so that attempts may be created.
# Tests that need "no key" unset it for their own duration.
config :phoenix_kit,
  integrations_encryption_key: "smart-id-test-only-encryption-key-0123456789"

# The HMAC key of the identity hash. Never a real value.
config :phoenix_kit_auth_smartid,
  identity_key: "smart-id-test-only-identity-hmac-key-0123456789abcdef"

# The production readiness probe must never leave the machine from a test: this
# probe refuses, and a test that is about the probe puts its own in the
# application environment for its own duration.
config :phoenix_kit_auth_smartid,
  readiness_probe: &PhoenixKitAuthSmartID.Test.RefusingProbe.probe/1

# Mail goes to the test process (Swoosh.TestAssertions), never to a relay.
config :phoenix_kit, PhoenixKit.Mailer, adapter: Swoosh.Adapters.Test
config :swoosh, :api_client, false

config :phoenix, :json_library, Jason

config :logger, level: :warning
