defmodule PhoenixKitAuthSmartID.DebugLog do
  @moduledoc false
  # What a host that runs its Logger at :debug sees. The suite's own config
  # keeps the level at :warning, so a query that Ecto logs with its parameters
  # would never show up in a test; `capture/1` raises the level for the length
  # of a function and gives back the log, `entries/1` cuts it into log entries,
  # and `sql/1` keeps the ones that are Ecto's query lines.

  import ExUnit.CaptureLog

  @module_tables ~r/phoenix_kit_auth_smartid_(attempts|registrations|identities|counters)/

  @doc """
  Runs `fun` with the Logger at :debug (the level is restored afterwards, also
  when `fun` raises) and returns `{result, log}`.
  """
  @spec capture((-> result)) :: {result, String.t()} when result: var
  def capture(fun) do
    previous = Logger.level()
    ref = make_ref()
    parent = self()
    Logger.configure(level: :debug)

    try do
      log = capture_log([level: :debug], fn -> send(parent, {ref, fun.()}) end)

      receive do
        {^ref, result} -> {result, log}
      end
    after
      Logger.configure(level: previous)
    end
  end

  @doc "The log entries: every entry starts with the time of its line."
  @spec entries(String.t()) :: [String.t()]
  def entries(log) do
    ~r/\n(?=\d{2}:\d{2}:\d{2}\.\d{3} )/
    |> Regex.split(log)
    |> Enum.reject(&(String.trim(&1) == ""))
  end

  @doc "The entries that Ecto wrote for a query."
  @spec sql(String.t()) :: [String.t()]
  def sql(log), do: log |> entries() |> Enum.filter(&(&1 =~ "QUERY"))

  @doc "The entries that are not a query line."
  @spec other(String.t()) :: [String.t()]
  def other(log), do: log |> entries() |> Enum.reject(&(&1 =~ "QUERY"))

  @doc "The query lines of this module's own tables."
  @spec module_sql(String.t()) :: [String.t()]
  def module_sql(log), do: log |> sql() |> Enum.filter(&(&1 =~ @module_tables))

  @doc """
  What a statement is, as `\"VERB table\"` (`\"INSERT phoenix_kit_users\"`), for
  pinning exactly which statements carry a value.
  """
  @spec label(String.t()) :: String.t()
  def label(entry) do
    verb =
      case Regex.run(~r/\b(SELECT|INSERT INTO|UPDATE|DELETE FROM)\b/, entry) do
        [_, "INSERT INTO"] -> "INSERT"
        [_, "DELETE FROM"] -> "DELETE"
        [_, verb] -> verb
        nil -> "OTHER"
      end

    table =
      case Regex.run(~r/\b(?:FROM|INTO|UPDATE) (?:"[a-z_]+"\.)?"([a-z_]+)"/, entry) do
        [_, table] -> table
        nil -> "?"
      end

    "#{verb} #{table}"
  end

  @doc """
  Every spelling a value can have in a log line: as it is, inspected (strings
  and byte strings), as bytes, and as hex or base 64. Names and addresses are
  compared without regard to case by the caller.
  """
  @spec forms(String.t()) :: [String.t()]
  def forms(value) when is_binary(value) do
    [
      value,
      inspect(value, limit: :infinity),
      inspect(value, binaries: :as_binaries, limit: :infinity),
      Base.encode16(value, case: :lower),
      Base.encode16(value, case: :upper),
      Base.encode64(value),
      Base.url_encode64(value, padding: false)
    ]
    |> Enum.uniq()
  end

  @doc "The SHA-256 of a random value given in the URL-safe text form (what the rows keep)."
  @spec hashed(String.t()) :: String.t()
  def hashed(text), do: :crypto.hash(:sha256, Base.url_decode64!(text, padding: false))

  @doc """
  The labels of the statements (in `log`) whose text carries `value` in any
  spelling, without regard to case, sorted and without repeats.
  """
  @spec carriers(String.t(), String.t()) :: [String.t()]
  def carriers(log, value), do: log |> carrier_labels(value) |> Enum.uniq()

  @doc """
  Like `carriers/2`, but one label for each statement that carries `value`
  (sorted, with repeats): a new statement that carries it changes the list even
  when its kind and table are already in it.
  """
  @spec carrier_labels(String.t(), String.t()) :: [String.t()]
  def carrier_labels(log, value) do
    forms = value |> forms() |> Enum.map(&String.downcase/1)

    log
    |> sql()
    |> Enum.filter(fn entry ->
      lower = String.downcase(entry)
      Enum.any?(forms, &String.contains?(lower, &1))
    end)
    |> Enum.map(&label/1)
    |> Enum.sort()
  end

  @doc "The entries that are not query lines and carry `value` in any spelling."
  @spec other_lines_with(String.t(), String.t()) :: [String.t()]
  def other_lines_with(log, value) do
    forms = value |> forms() |> Enum.map(&String.downcase/1)

    log
    |> other()
    |> Enum.filter(fn entry ->
      lower = String.downcase(entry)
      Enum.any?(forms, &String.contains?(lower, &1))
    end)
  end

  @doc "Whether any entry that is not a query line carries `value`."
  @spec in_other_lines?(String.t(), String.t()) :: boolean()
  def in_other_lines?(log, value), do: other_lines_with(log, value) != []
end
