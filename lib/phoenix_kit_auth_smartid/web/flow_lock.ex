defmodule PhoenixKitAuthSmartID.Web.FlowLock do
  @moduledoc """
  One click at a time per sign-in binding (or per session, for linking): the guard
  that keeps two concurrent clicks from paying for two SK sessions.

  `run/2` takes a lock named by `key`, runs the function and releases it. A
  caller that finds the lock taken waits for it (polling every 25 ms, up to a
  minute) and then runs its function: the function looks for the attempt the
  first caller made and resumes it, so the second click is neither charged nor
  sent to SK.

  The lock is an entry of the poller registry (`PhoenixKitAuthSmartID.PollerRegistry`),
  so it lives in memory, costs no database connection while a call to SK is in
  flight, and is dropped by the registry itself when its holder dies, however it
  dies. A database lock was not used for that reason: it would hold one pooled
  connection per waiting click for as long as SK takes to answer (tens of
  seconds when SK is unreachable), and the site's own pool is not this module's
  to starve.

  The guard is per node. Two requests of one browser reaching two nodes in the
  same instant can still create two sessions; the per-address limit and the daily
  cap bound that, as they bound everything else, and a second attempt of one
  binding replaces the first (`PhoenixKitAuthSmartID.Attempts.create/2`).
  """

  @registry PhoenixKitAuthSmartID.PollerRegistry
  @poll_ms 25
  @wait_ms 60_000

  @doc """
  Runs `fun` while holding the lock `key`; `{:error, :busy}` when the lock could
  not be had within a minute (its holder is stuck, which a call that is bounded
  by the client's timeouts never is).
  """
  @spec run(term(), (-> result)) :: result | {:error, :busy} when result: term()
  def run(key, fun) when is_function(fun, 0) do
    name = {:flow_lock, key}
    deadline = now() + @wait_ms

    if acquire(name, deadline) do
      try do
        fun.()
      after
        Registry.unregister(@registry, name)
      end
    else
      {:error, :busy}
    end
  end

  defp acquire(name, deadline) do
    case Registry.register(@registry, name, nil) do
      {:ok, _owner} ->
        true

      {:error, {:already_registered, _holder}} ->
        if now() < deadline do
          Process.sleep(@poll_ms)
          acquire(name, deadline)
        else
          false
        end
    end
  end

  defp now, do: System.monotonic_time(:millisecond)
end
