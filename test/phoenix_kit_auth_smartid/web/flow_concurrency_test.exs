defmodule PhoenixKitAuthSmartID.Web.FlowConcurrencyTest do
  # Two clicks for one binding (two tabs, two nodes' worth of requests) must not
  # pay for two SK sessions: the second waits for the first and resumes it.
  use PhoenixKitAuthSmartID.WebCase

  alias PhoenixKitAuthSmartID.Limits
  alias PhoenixKitAuthSmartID.Web.Flow

  defp login_input(n),
    do: %{
      binding_hash: Attempts.binding_hash("concurrent-#{n}"),
      host: "www.example.com",
      ip: "198.51.100.#{n}",
      return_to: nil
    }

  defp call(fun), do: Task.async(fun)

  # a call that has got as far as the SK call and is parked there
  defp parked do
    assert_receive {:stub_waiting, :start, pid}, 2_000
    pid
  end

  defp release(pid), do: send(pid, :release)

  defp used, do: Limits.used_today(:demo, :smart_id)

  test "two concurrent clicks of one binding make ONE SK session, and both get that attempt" do
    StubClient.hold(:start, self())
    input = login_input(1)

    first = call(fn -> Flow.start(input) end)
    holder = parked()

    second = call(fn -> Flow.start(input) end)
    # the second does not get as far as SK while the first is there
    refute_receive {:stub_waiting, :start, _}, 300

    StubClient.unhold(:start)
    release(holder)

    assert {:ok, uuid} = Task.await(first, 5_000)
    assert {:ok, ^uuid} = Task.await(second, 5_000)

    assert StubClient.start_count() == 1
    assert Repo.aggregate(Attempt, :count) == 1
    # and the second click was not charged against the cap
    assert used() == 1
  end

  test "the same for the link of one session" do
    user = confirmed_user_fixture()
    StubClient.hold(:start, self())

    input = %{
      user: user,
      binding_hash: Attempts.binding_hash("the session"),
      host: "www.example.com",
      ip: "198.51.100.2"
    }

    first = call(fn -> Flow.start_link(input) end)
    holder = parked()
    second = call(fn -> Flow.start_link(input) end)
    refute_receive {:stub_waiting, :start, _}, 300

    StubClient.unhold(:start)
    release(holder)

    assert {:ok, uuid} = Task.await(first, 5_000)
    assert {:ok, ^uuid} = Task.await(second, 5_000)
    assert StubClient.start_count() == 1
    assert used() == 1
  end

  test "links of one user in two sessions do not wait for each other" do
    user = confirmed_user_fixture()
    StubClient.hold(:start, self())

    calls =
      for session <- ["one session", "another"] do
        call(fn ->
          Flow.start_link(%{
            user: user,
            binding_hash: Attempts.binding_hash(session),
            host: "www.example.com",
            ip: "198.51.100.6"
          })
        end)
      end

    holders = [parked(), parked()]
    StubClient.unhold(:start)
    Enum.each(holders, &release/1)

    assert [{:ok, a}, {:ok, b}] = Task.await_many(calls, 5_000)
    assert a != b
    assert StubClient.start_count() == 2
  end

  test "clicks of different bindings do not wait for each other" do
    StubClient.hold(:start, self())

    one = call(fn -> Flow.start(login_input(3)) end)
    two = call(fn -> Flow.start(login_input(4)) end)

    first = parked()
    second = parked()
    assert first != second

    StubClient.unhold(:start)
    release(first)
    release(second)

    assert {:ok, a} = Task.await(one, 5_000)
    assert {:ok, b} = Task.await(two, 5_000)
    assert a != b
    assert StubClient.start_count() == 2
  end

  test "a click whose process dies at SK does not leave the next one waiting" do
    StubClient.hold(:start, self())
    input = login_input(5)

    {:ok, dying} = Task.start(fn -> Flow.start(input) end)
    _holder = parked()
    ref = Process.monitor(dying)

    second = call(fn -> Flow.start(input) end)
    refute_receive {:stub_waiting, :start, _}, 200

    # the gate is opened for whoever comes next, then the first dies at SK
    StubClient.unhold(:start)
    Process.exit(dying, :kill)
    assert_receive {:DOWN, ^ref, :process, ^dying, :killed}

    assert {:ok, _uuid} = Task.await(second, 5_000)
    # the dead click never finished its session; the second made the only one
    assert StubClient.start_count() == 1
  end
end
