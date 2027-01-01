# The suite owns one database and refuses to touch any other: the lines below
# migrate whatever the repo points at. config/test.exs names it (PGDATABASE is
# not read), and `mix test.setup` creates it.
alias PhoenixKit.TestSupport.PostgresPreflight
alias PhoenixKitAuthSmartID.Migrations
alias PhoenixKitAuthSmartID.Test.Repo
alias PhoenixKitAuthSmartID.Test.SchemaMigration

db_config = Application.get_env(:phoenix_kit_auth_smartid, Repo, [])
database = db_config[:database]

if not String.contains?(database || "", "smartid_test") do
  raise "refusing to run: the test repo points at #{inspect(database)}; the name of its " <>
          "database must contain \"smartid_test\""
end

# A database that cannot be reached is a failed run, never a quiet exclusion of
# the tests that need it.
with {:error, _reason, message} <- PostgresPreflight.check(db_config) do
  IO.puts(:stderr, "\n" <> message)
  raise "cannot reach the test database #{inspect(database)}: create it with `mix test.setup`"
end

{:ok, _} = Repo.start_link()

# `config :phoenix_kit, prefix:` (SMART_ID_TEST_PREFIX, see config/test.exs)
# builds everything in a named schema, as a host installed with `--prefix` has it.
prefix = Application.get_env(:phoenix_kit, :prefix) || "public"

if prefix != "public" do
  # The search path ends in "public", where the extensions are: tables of this module there
  # would answer a query that lacks the prefix, and hide it.
  %{rows: [[in_public]]} =
    Ecto.Adapters.SQL.query!(
      Repo,
      "SELECT to_regclass('public.#{Migrations.version_table()}')::text",
      [],
      log: false
    )

  if in_public do
    raise "the test database #{inspect(database)} holds a plain run's tables: a run with " <>
            "SMART_ID_TEST_PREFIX needs one of its own (SMART_ID_TEST_DATABASE)"
  end

  Ecto.Adapters.SQL.query!(Repo, ~s(CREATE SCHEMA IF NOT EXISTS "#{prefix}"), [], log: false)

  Ecto.Adapters.SQL.query!(Repo, ~s(DROP SCHEMA IF EXISTS "#{prefix}_core" CASCADE), [],
    log: false
  )
end

PhoenixKit.Migration.ensure_current(Repo, log: false, prefix: prefix)

Ecto.Migrator.run(Repo, [{Migrations.current_version(), SchemaMigration}], :up,
  all: true,
  log: false
)

# A statement added to version 1 after a test database was built would be missing
# from it: every statement of the chain guards itself, so it is replayed.
for statement <- Migrations.up_statements(prefix) do
  Ecto.Adapters.SQL.query!(Repo, statement, [], log: false)
end

# The search path of a prefixed run (config/test.exs) leads to views of core's tables and
# not to the tables of this module: a query of the module that does not name the schema
# fails here with "relation does not exist", as it would on a host. Made anew each time,
# because a view keeps the columns it was made with and stands in the way of core's
# migrations.
if prefix != "public" do
  Ecto.Adapters.SQL.query!(
    Repo,
    """
    DO $$
    DECLARE core_table text;
    BEGIN
      CREATE SCHEMA "#{prefix}_core";
      FOR core_table IN
        SELECT table_name FROM information_schema.tables
        WHERE table_schema = '#{prefix}' AND table_type = 'BASE TABLE'
          AND table_name NOT LIKE 'phoenix\\_kit\\_auth\\_smartid\\_%'
      LOOP
        EXECUTE format('CREATE VIEW "#{prefix}_core".%I AS SELECT * FROM "#{prefix}".%I', core_table, core_table);
      END LOOP;
    END $$
    """,
    [],
    log: false
  )
end

Ecto.Adapters.SQL.Sandbox.mode(Repo, :manual)

# What PhoenixKit.Supervisor starts in a host, as far as this suite needs it.
{:ok, _} = PhoenixKit.PubSub.Manager.start_link([])
{:ok, _} = PhoenixKit.Cache.Registry.start_link()
{:ok, _} = PhoenixKit.Cache.start_link(name: :settings)
{:ok, _} = PhoenixKit.Users.RateLimiter.Backend.start_link([])

# The registry and supervisors of the per-attempt pollers, as a host's
# PhoenixKit.Supervisor starts them (`PhoenixKitAuthSmartID.children/0`).
{:ok, _} =
  Supervisor.start_link(PhoenixKitAuthSmartID.children(),
    strategy: :one_for_one,
    name: PhoenixKitAuthSmartID.Test.Supervisor
  )

{:ok, _} = PhoenixKitAuthSmartID.Test.Endpoint.start_link()

# Offline by default: tests that talk to SK's demo environment carry the
# :demo tag and run only with `mix test --include demo`.
ExUnit.start(exclude: [:demo])
