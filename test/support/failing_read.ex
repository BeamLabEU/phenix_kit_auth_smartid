defmodule PhoenixKitAuthSmartID.Test.FailingRead do
  @moduledoc """
  Makes exactly ONE read of the settings table fail, the others work: what a site meets
  when its pool is full for a moment. The repo of the test is wrapped while `fun` runs, so
  the reads of core count too (one that core's cache answers is no read).

  Only the reads of one process count, the caller's unless another is named (the page of a
  LiveView): a mail of an earlier request is still being sent by a task, which reads
  settings of its own. It is waited for as well, because it fills the cache.
  """

  import ExUnit.Callbacks, only: [on_exit: 1, start_supervised!: 1]

  alias PhoenixKit.Settings.Setting
  alias PhoenixKitAuthSmartID.DataCase
  alias PhoenixKitAuthSmartID.Test.Repo

  @table __MODULE__

  @doc "Runs `fun` and returns what it answered and the keys it read, in order."
  def reads(fun, pid \\ self()) do
    result = run(nil, :raise, fun, pid)
    keys = for {n, key} <- :ets.tab2list(@table), is_integer(n), do: {n, key}
    {result, keys |> Enum.sort() |> Enum.map(&elem(&1, 1))}
  end

  @doc """
  Runs `fun` with its `nth` read of a setting failing: by `:raise`, by `:exit` or by what a
  function does.
  """
  def fail(nth, fun, how \\ :raise, pid \\ self()), do: run(nth, how, fun, pid)

  @doc """
  Runs `fun` with the first call `name` of the repo that asks for `schema` failing, e.g.
  `{:one, User}`: what is read from another table than that of the settings.
  """
  def lose({_name, _schema} = call, fun, how, pid \\ self()), do: run(call, how, fun, pid)

  @doc """
  Whether a sign-in or a new account is decided by this setting. For any other one core
  takes a default when it cannot be read, and goes on.
  """
  def decisive?("auth_smartid_" <> _), do: true
  def decisive?(key), do: key in ["allow_registration", "enable_organization_accounts"]

  defp run(which, how, fun, pid) do
    if :ets.whereis(@table) == :undefined, do: start_supervised!(process())
    DataCase.mails_sent()
    :ets.delete_all_objects(@table)
    :ets.insert(@table, [{:count, 0}, {:pid, pid}, {:plan, which, how}])

    previous = Application.fetch_env!(:phoenix_kit, :repo)
    on_exit(fn -> Application.put_env(:phoenix_kit, :repo, previous) end)
    Application.put_env(:phoenix_kit, :repo, __MODULE__)

    try do
      fun.()
    after
      Application.put_env(:phoenix_kit, :repo, previous)
    end
  end

  # Core reads nothing from a repo that no process has the name of.
  defp process do
    start = fn -> :ets.new(@table, [:named_table, :public]) end
    %{id: __MODULE__, start: {Agent, :start_link, [start, [name: __MODULE__]]}}
  end

  defp read(key) do
    if counted?() do
      n = :ets.update_counter(@table, :count, 1)
      :ets.insert(@table, {n, key})
      fail_if_planned(n, key)
    end
  end

  # Once: the plan is taken out as it is carried out.
  defp call(name, queryable) do
    with schema when schema != nil <- schema(queryable), true <- counted?() do
      fail_if_planned({name, schema}, inspect(schema))
    end
  end

  defp counted?, do: :ets.lookup(@table, :pid) == [{:pid, self()}]

  defp fail_if_planned(which, what) do
    with [{:plan, ^which, how}] <- :ets.lookup(@table, :plan) do
      :ets.delete(@table, :plan)
      fail_now(how, what)
    end
  end

  defp fail_now(:raise, what),
    do: raise(DBConnection.ConnectionError, "no connection for #{what}")

  defp fail_now(:exit, what), do: exit({:timeout, what})
  defp fail_now(how, _what) when is_function(how, 0), do: how.()

  defp schema(%Ecto.Query{from: %{source: {_table, schema}}}), do: schema
  defp schema(schema) when is_atom(schema), do: schema
  defp schema(_other), do: nil

  # ── the repo ─────────────────────────────────────────────────────────────

  @wrapped [one: 1, one: 2, get_by: 2, get_by: 3]

  for {name, arity} <- Repo.__info__(:functions), {name, arity} not in @wrapped do
    args = Macro.generate_arguments(arity, __MODULE__)
    @doc false
    def unquote(name)(unquote_splicing(args)) do
      unquote(if args != [], do: quote(do: call(unquote(name), unquote(hd(args)))))
      Repo.unquote(name)(unquote_splicing(args))
    end
  end

  @doc false
  def one(query, opts \\ []) do
    with %Ecto.Query{from: %{source: {_, Setting}}, wheres: [%{params: [{key, _}]}]} <- query,
         do: read(key)

    call(:one, query)
    Repo.one(query, opts)
  end

  @doc false
  def get_by(query, clauses, opts \\ []) do
    if query == Setting and clauses[:key], do: read(clauses[:key])
    Repo.get_by(query, clauses, opts)
  end
end
