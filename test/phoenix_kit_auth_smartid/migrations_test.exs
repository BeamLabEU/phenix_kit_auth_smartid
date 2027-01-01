defmodule PhoenixKitAuthSmartID.MigrationsTest do
  use PhoenixKitAuthSmartID.DataCase, async: true

  alias Ecto.Adapters.SQL
  alias PhoenixKit.Migrations.Postgres.Helpers
  alias PhoenixKitAuthSmartID.Migrations

  # Where the suite's tables live (`public`, or the schema of a prefixed run).
  @installed Application.compile_env(:phoenix_kit, :prefix) || "public"

  @tables ~w(phoenix_kit_auth_smartid_identities phoenix_kit_auth_smartid_attempts phoenix_kit_auth_smartid_counters phoenix_kit_auth_smartid_registrations)

  defp sql(query, params \\ []), do: SQL.query!(Repo, query, params)

  defp columns(schema \\ @installed, table) do
    sql(
      "SELECT column_name FROM information_schema.columns WHERE table_schema = $1 AND table_name = $2",
      [schema, table]
    ).rows
    |> List.flatten()
  end

  test "the suite's database is at the module's current version, as core would read it" do
    assert Migrations.current_version() == 1
    assert Migrations.migrated_version_runtime(prefix: @installed) == 1
  end

  test "a prefix without the tables reads as version 0" do
    assert Migrations.migrated_version_runtime(prefix: "no_such_schema") == 0
  end

  test "the four tables exist with uuid primary keys" do
    for table <- @tables do
      assert "uuid" in columns(table)

      %{rows: [[pk]]} =
        sql(
          """
          SELECT a.attname FROM pg_index i
          JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
          WHERE i.indrelid = $1::text::regclass AND i.indisprimary
          """,
          ["#{@installed}.#{table}"]
        )

      assert pk == "uuid"
    end
  end

  test "the identities table keeps no personal code and no document number" do
    cols = columns("phoenix_kit_auth_smartid_identities")

    for forbidden <- ~w(canonical personal_code code document_number pno serial_number) do
      refute forbidden in cols
    end

    assert "identity_hash" in cols
  end

  test "the registrations table keeps no personal code and no document number" do
    cols = columns("phoenix_kit_auth_smartid_registrations")

    for forbidden <- ~w(canonical personal_code code document_number pno serial_number) do
      refute forbidden in cols
    end

    assert "identity_hash" in cols
  end

  test "the unique indexes that carry the rules exist" do
    %{rows: rows} =
      sql(
        "SELECT indexname FROM pg_indexes WHERE schemaname = '#{@installed}' AND tablename LIKE 'phoenix_kit_auth_smartid_%' AND indexdef LIKE 'CREATE UNIQUE%'"
      )

    names = List.flatten(rows)
    assert "phoenix_kit_auth_smartid_identities_identity_hash_index" in names
    assert "phoenix_kit_auth_smartid_attempts_finish_token_hash_index" in names
    assert "phoenix_kit_auth_smartid_attempts_callback_value_hash_index" in names
    assert "phoenix_kit_auth_smartid_counters_day_environment_method_index" in names
    assert "phoenix_kit_auth_smartid_registrations_binding_hash_index" in names
    assert "phoenix_kit_auth_smartid_registrations_token_hash_index" in names
  end

  test "deleting a user deletes their links and attempts" do
    user = user_fixture()
    {:ok, _} = PhoenixKitAuthSmartID.Identities.link(user, identity_fixture(), :demo)

    {:ok, _} =
      PhoenixKitAuthSmartID.Attempts.create(session_fixture(), %{
        binding: "b-cascade",
        environment: :demo,
        intent: :link,
        user: user
      })

    Repo.delete!(user)

    assert Repo.aggregate(PhoenixKitAuthSmartID.Schemas.LinkedIdentity, :count) == 0
    assert Repo.aggregate(PhoenixKitAuthSmartID.Schemas.Attempt, :count) == 0
  end

  describe "check constraints" do
    defp insert_counter(env, method) do
      sql(
        """
        INSERT INTO #{table("phoenix_kit_auth_smartid_counters")} (day, environment, method, count, inserted_at, updated_at)
        VALUES (current_date, $1, $2, 1, now(), now())
        """,
        [env, method]
      )
    end

    test "counters refuse an environment, a method or a count outside their set" do
      assert_raise Postgrex.Error, ~r/environment_check/, fn ->
        insert_counter("staging", "smart_id")
      end

      assert_raise Postgrex.Error, ~r/method_check/, fn ->
        insert_counter("demo", "carrier_pigeon")
      end

      assert_raise Postgrex.Error, ~r/count_check/, fn ->
        sql("""
        INSERT INTO #{table("phoenix_kit_auth_smartid_counters")} (day, environment, method, count, inserted_at, updated_at)
        VALUES (current_date, 'demo', 'smart_id', -1, now(), now())
        """)
      end
    end

    test "attempts refuse a method, a flow or an intent outside their set" do
      for {check, method, flow, intent} <- [
            {~r/attempts_method_check/, "carrier_pigeon", "qr", "login"},
            {~r/attempts_flow_check/, "smart_id", "bogus", "login"},
            {~r/attempts_intent_check/, "smart_id", "qr", "bogus"}
          ] do
        # a failed statement ends a transaction, hence a savepoint for each
        assert_raise Postgrex.Error, check, fn ->
          Repo.transaction(
            fn ->
              sql(
                """
                INSERT INTO #{table("phoenix_kit_auth_smartid_attempts")}
                  (method, flow, intent, environment, binding_hash, expires_at, inserted_at, updated_at)
                VALUES ($1, $2, $3, 'demo', 'x', now(), now(), now())
                """,
                [method, flow, intent]
              )
            end,
            mode: :savepoint
          )
        end
      end
    end

    test "attempts refuse a status outside their set, identities an environment" do
      assert_raise Postgrex.Error, ~r/attempts_status_check/, fn ->
        sql("""
        INSERT INTO #{table("phoenix_kit_auth_smartid_attempts")}
          (method, flow, intent, environment, binding_hash, status, expires_at, inserted_at, updated_at)
        VALUES ('smart_id', 'qr', 'login', 'demo', 'x', 'bogus', now(), now(), now())
        """)
      end

      user = user_fixture()

      assert_raise Postgrex.Error, ~r/identities_environment_check/, fn ->
        sql(
          """
          INSERT INTO #{table("phoenix_kit_auth_smartid_identities")} (user_uuid, identity_hash, environment, inserted_at, updated_at)
          VALUES ($1, 'v1:x', 'staging', now(), now())
          """,
          [Ecto.UUID.dump!(user.uuid)]
        )
      end
    end
  end

  describe "the chain applied to a schema of its own (inside the test transaction)" do
    @prefix "pk_sid_chain"

    setup do
      sql(~s|CREATE SCHEMA "#{@prefix}"|)
      sql(~s|CREATE TABLE "#{@prefix}".phoenix_kit_users (uuid uuid PRIMARY KEY)|)
      Helpers.ensure_uuid_v7_function(Repo, @prefix)
      :ok
    end

    test "up creates the tables and the marker, running it again changes nothing, down removes them" do
      assert Migrations.migrated_version_runtime(prefix: @prefix) == 0

      for _ <- 1..2 do
        @prefix |> Migrations.up_statements() |> Enum.each(&sql/1)
      end

      assert Migrations.migrated_version_runtime(prefix: @prefix) == 1

      %{rows: [[count]]} =
        sql("SELECT count(*) FROM information_schema.tables WHERE table_schema = $1", [@prefix])

      # four module tables plus the users stub
      assert count == 5

      @prefix |> Migrations.down_statements(0) |> Enum.each(&sql/1)
      assert Migrations.migrated_version_runtime(prefix: @prefix) == 0

      %{rows: [[after_down]]} =
        sql("SELECT count(*) FROM information_schema.tables WHERE table_schema = $1", [@prefix])

      assert after_down == 1
    end

    test "a pending registration is a Smart-ID one by default, and refuses an unknown method" do
      @prefix |> Migrations.up_statements() |> Enum.each(&sql/1)

      sql(
        ~s|INSERT INTO "#{@prefix}".phoenix_kit_auth_smartid_registrations (environment, binding_hash, identity_hash, expires_at, inserted_at, updated_at) VALUES ('demo', '\\x01', 'v1:x', now(), now(), now())|
      )

      assert %{rows: [["smart_id"]]} =
               sql(~s|SELECT method FROM "#{@prefix}".phoenix_kit_auth_smartid_registrations|)

      assert_raise Postgrex.Error, ~r/registrations_method_check/, fn ->
        sql(
          ~s|UPDATE "#{@prefix}".phoenix_kit_auth_smartid_registrations SET method = 'telepathy'|
        )
      end
    end

    test "down to the current version does nothing" do
      assert Migrations.down_statements(@prefix, Migrations.current_version()) == []
    end

    # A host that undoes a later version of this module goes back to version 1, and
    # must keep every connected identity: only 0 removes the tables. The number is
    # written out: with `current_version/0` this would say nothing once there is a version 2.
    test "down to version 1 drops no table, whatever the current version is" do
      refute Enum.any?(Migrations.down_statements(@prefix, 1), &(&1 =~ "DROP TABLE"))
      assert Enum.count(Migrations.down_statements(@prefix, 0), &(&1 =~ "DROP TABLE")) == 4
    end
  end

  test "a prefix that is not a plain schema name is refused" do
    assert_raise ArgumentError, fn -> Migrations.up_statements("public; DROP TABLE x") end
  end
end
