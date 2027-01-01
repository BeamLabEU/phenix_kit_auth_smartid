defmodule PhoenixKitAuthSmartID.MigrationVersionTest do
  # Not async: the repo of the whole node is another one for a moment.
  use PhoenixKitAuthSmartID.DataCase, async: false

  alias PhoenixKit.Migrations.ModuleChain.UnreadableError
  alias PhoenixKit.Migrations.Modules
  alias PhoenixKitAuthSmartID.Migrations
  alias PhoenixKitAuthSmartID.Workers.SweepAttempts

  # Where the suite's tables live (`public`, or the schema of a prefixed run).
  @installed Application.compile_env(:phoenix_kit, :prefix) || "public"

  defmodule Silent do
    @moduledoc false
    def query(_sql, _params \\ [], _opts \\ []),
      do: {:error, %DBConnection.ConnectionError{message: "no answer", severity: :error}}
  end

  defmodule Raising do
    @moduledoc false
    def query(_sql, _params \\ [], _opts \\ []),
      do: raise(DBConnection.ConnectionError, "the pool is gone")
  end

  defp with_repo(repo) do
    previous = Application.fetch_env!(:phoenix_kit, :repo)
    on_exit(fn -> Application.put_env(:phoenix_kit, :repo, previous) end)
    Application.put_env(:phoenix_kit, :repo, repo)
  end

  defp entry,
    do: Enum.find(Modules.list(prefix: @installed), &(&1.module == PhoenixKitAuthSmartID))

  # `mix phoenix_kit.update` answers a 0 with a migration from the first version, and the
  # rollback of that one drops every connected identity.
  for repo <- [Silent, Raising] do
    test "is never 0 where it cannot be read (#{inspect(repo)})" do
      with_repo(unquote(repo))

      assert_raise UnreadableError, ~r/phoenix_kit_auth_smartid_identities/, fn ->
        Migrations.migrated_version_runtime(prefix: "public")
      end

      refute Migrations.due?(prefix: "public")
    end

    # Core's update migrates what is `:not_installed` and leaves an `:error` alone.
    test "core's update takes it for an error, not for a missing installation (#{inspect(repo)})" do
      with_repo(unquote(repo))
      assert %{status: :error, error: error} = entry()
      assert error =~ "phoenix_kit_auth_smartid_identities"
    end

    test "the sweep does not pass for done where it cannot be read (#{inspect(repo)})" do
      with_repo(unquote(repo))
      assert_raise UnreadableError, fn -> SweepAttempts.perform(%Oban.Job{}) end
    end
  end

  test "core's update sees the installed version" do
    assert %{status: :up_to_date, installed: 1, target: 1} = entry()
  end

  test "the tables are due where there are none, and not at the version of this code" do
    assert Migrations.due?(prefix: "no_such_schema")
    refute Migrations.due?(prefix: @installed)
  end

  test "a table without the marker, or with a foreign comment, reads as 0" do
    table = "#{@installed}.#{Migrations.version_table()}"

    for comment <- ["NULL", "'1'", "'crm_schema:1'", "'auth_smartid_schema:one'"] do
      Repo.query!("COMMENT ON TABLE #{table} IS #{comment}")
      assert Migrations.migrated_version_runtime(prefix: @installed) == 0
    end

    Repo.query!("COMMENT ON TABLE #{table} IS 'auth_smartid_schema:1'")
    assert Migrations.migrated_version_runtime(prefix: @installed) == 1
  end
end
