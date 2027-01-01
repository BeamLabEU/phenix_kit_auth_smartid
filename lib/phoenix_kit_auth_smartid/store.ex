defmodule PhoenixKitAuthSmartID.Store do
  @moduledoc """
  Every database call of this module goes through here, and every one of them
  is `log: false` and `telemetry_event: nil`.

  Ecto logs each query of a repo with its parameters at DEBUG level, and a schema's
  `redact: true` reaches `inspect/1` only, not that log. A host that runs at DEBUG (a
  development environment, or a production one that was left there) would print, for
  the module's tables, the SK session id and token, the verified result of a sign-in
  (identity hash, names, country), the hashes of the binding and of every one-time
  token, and the e-mail address of the pending registration. So the rule is one for
  all: a call of this module on its own tables, or built by the module around a value
  of a person (the account found by a typed address, the session token of a
  fresh-login check), passes `log: false`, written here once and not again at the
  call. A test pins that no other file opens the repo (`structure_test.exs`; the one
  other caller, `Registrations.insert/2`, takes its options from `opts/1`, and the
  migration-version query of `Migrations` has only the schema prefix to hide) and
  another runs every flow at DEBUG and searches the log for each value
  (`log_silence_test.exs`).

  `log: false` must be on EACH call: on a transaction it silences `begin` and
  `commit` only, not the statements inside.

  `log: false` stops Ecto's Logger handler and nothing else: the query still
  goes out as a telemetry event (`[:<repo>, :query]`) whose metadata has the
  statement, its parameters and the rows it returned, for a host's handler (an
  APM, an error tracker) to ship. `telemetry_event: nil` skips that event, so the
  module's queries do not show in a host's query metrics either; `store_test.exs`
  pins it.

  What this does not reach is core's own queries (the account lookup by a
  typed address, the insert of an account, the session token), which log with
  whatever core's functions are given; `guides/operations.md` lists them.
  """

  alias PhoenixKit.RepoHelper

  @opts [log: false, telemetry_event: nil]

  @doc "The options every repo call of the module carries (`log: false`, `telemetry_event: nil`), plus `extra`."
  @spec opts(keyword()) :: keyword()
  def opts(extra \\ []), do: Keyword.merge(extra, @opts)

  @doc "`repo.all/2`."
  @spec all(Ecto.Queryable.t()) :: [term()]
  def all(queryable), do: RepoHelper.repo().all(queryable, @opts)

  @doc "`repo.one/2`."
  @spec one(Ecto.Queryable.t()) :: term() | nil
  def one(queryable), do: RepoHelper.repo().one(queryable, @opts)

  @doc "`repo.exists?/2`."
  @spec exists?(Ecto.Queryable.t()) :: boolean()
  def exists?(queryable), do: RepoHelper.repo().exists?(queryable, @opts)

  @doc "`repo.get_by/3`."
  @spec get_by(Ecto.Queryable.t(), keyword() | map()) :: Ecto.Schema.t() | nil
  def get_by(queryable, clauses), do: RepoHelper.repo().get_by(queryable, clauses, @opts)

  @doc "`repo.delete_all/2`."
  @spec delete_all(Ecto.Queryable.t()) :: {non_neg_integer(), nil | [term()]}
  def delete_all(queryable), do: RepoHelper.repo().delete_all(queryable, @opts)

  @doc "`repo.update_all/3`."
  @spec update_all(Ecto.Queryable.t(), keyword()) :: {non_neg_integer(), nil | [term()]}
  def update_all(queryable, updates),
    do: RepoHelper.repo().update_all(queryable, updates, @opts)

  @doc "`repo.insert/2`; `extra` is merged into the options."
  @spec insert(Ecto.Changeset.t() | Ecto.Schema.t(), keyword()) ::
          {:ok, Ecto.Schema.t()} | {:error, Ecto.Changeset.t()}
  def insert(changeset, extra \\ []), do: RepoHelper.repo().insert(changeset, opts(extra))

  @doc "`repo.insert_all/3`; `extra` is merged into the options."
  @spec insert_all(module() | String.t(), [map() | keyword()], keyword()) ::
          {non_neg_integer(), nil | [term()]}
  def insert_all(schema, rows, extra),
    do: RepoHelper.repo().insert_all(schema, rows, opts(extra))

  @doc "`repo.preload/3`."
  @spec preload(term(), term()) :: term()
  def preload(struct, preloads), do: RepoHelper.repo().preload(struct, preloads, @opts)

  @doc "`repo.transaction/2`; the calls inside carry the options on their own."
  @spec transaction((-> term())) :: {:ok, term()} | {:error, term()}
  def transaction(fun), do: RepoHelper.repo().transaction(fun, @opts)

  @doc "`repo.rollback/1`; no query, so no options."
  @spec rollback(term()) :: no_return()
  def rollback(value), do: RepoHelper.repo().rollback(value)
end
