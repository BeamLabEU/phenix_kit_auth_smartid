defmodule PhoenixKitAuthSmartID.Test.Mailer do
  @moduledoc """
  A mail adapter for the tests of what happens around a delivery. `use_mailer/1` installs
  it for one test:

    * `:block` - says `{:delivering, task, email}` to the test, then waits for
      `release/1` (which has it answer `:ok`, or do what one of the modes below does);
    * `:raise`, `:throw` - fails with the whole e-mail in the message, as a mailer may;
    * `:error` - answers as a relay does, with an error that names the address.
  """

  use Swoosh.Adapter

  @doc "Installs the adapter in `mode` for the running test."
  def use_mailer(mode) do
    previous = Application.get_env(:phoenix_kit, PhoenixKit.Mailer)

    Application.put_env(:phoenix_kit, PhoenixKit.Mailer,
      adapter: __MODULE__,
      mode: mode,
      test: self()
    )

    ExUnit.Callbacks.on_exit(fn ->
      Application.put_env(:phoenix_kit, PhoenixKit.Mailer, previous)
    end)
  end

  @doc "Lets a blocked delivery go on, and end as `outcome`."
  def release(task, outcome \\ :ok), do: send(task, {:release, outcome})

  @impl Swoosh.Adapter
  def deliver(email, config), do: act(config[:mode], email, config[:test])

  # The wait ends by itself, so that code that delivers in the caller fails its test and
  # does not hang it.
  defp act(:block, email, test) do
    send(test, {:delivering, self(), email})

    receive do
      {:release, outcome} -> act(outcome, email, test)
    after
      3_000 -> {:error, :never_released}
    end
  end

  defp act(:ok, _email, _test), do: {:ok, %{}}
  defp act(:raise, email, _test), do: raise("cannot deliver #{inspect(email)}")
  defp act(:throw, email, _test), do: throw({:cannot_deliver, email})
  defp act(:error, email, _test), do: {:error, {550, inspect(email.to)}}
end
