defmodule PhoenixKitAuthSmartID.Web.PollerTest do
  # What happens to the poll task of a poller that stops.
  use PhoenixKitAuthSmartID.WebCase

  import ExUnit.CaptureLog

  alias PhoenixKitAuthSmartID.Test.FailingRead
  alias PhoenixKitAuthSmartID.Web.Flow
  alias PhoenixKitAuthSmartID.Web.Poller

  defp attempt_with_poll_in_flight(flow_extra \\ []) do
    Application.put_env(
      :phoenix_kit_auth_smartid,
      :test_flow,
      StubClient.flow_config(flow_extra)
    )

    {:ok, attempt} =
      Attempts.create(session_fixture(), %{
        binding: Attempts.new_binding(),
        environment: :demo
      })

    StubClient.hold(:poll, self())
    {:ok, poller} = Poller.ensure_started(attempt.uuid)
    assert_receive {:stub_waiting, :poll, task}, 2_000

    {attempt, poller, task}
  end

  test "a poller that gives up takes its in-flight poll with it (no one watching)" do
    {_attempt, poller, task} = attempt_with_poll_in_flight(idle_ms: 100)

    poller_ref = Process.monitor(poller)
    task_ref = Process.monitor(task)

    assert_receive {:DOWN, ^poller_ref, :process, ^poller, {:shutdown, :refused}}, 3_000
    assert_receive {:DOWN, ^task_ref, :process, ^task, _reason}, 1_000
  end

  # The registry is one node's. A poller started past it stands for the one on another node.
  defp poller_of_another_node(uuid) do
    {:ok, pid} = GenServer.start(Poller, uuid)
    pid
  end

  test "of two pollers of one attempt the first finishes it, and the other does not delete it" do
    Application.put_env(
      :phoenix_kit_auth_smartid,
      :test_flow,
      StubClient.flow_config(poll_ms: 20)
    )

    {:ok, uuid} =
      Flow.start_link(%{
        user: user_fixture(),
        binding_hash: Attempts.binding_hash("the session"),
        host: "www.example.com",
        ip: "198.51.100.21"
      })

    [{here, _}] = Registry.lookup(PhoenixKitAuthSmartID.PollerRegistry, uuid)
    there = poller_of_another_node(uuid)
    refs = for pid <- [here, there], do: Process.monitor(pid)

    StubClient.approve()
    for pid <- [here, there], do: eventually(fn -> :sys.get_state(pid).verified != nil end)
    for pid <- [here, there], do: GenServer.cast(pid, {:subscribe, self(), nil})

    assert_receive {:smart_id, :link_verified, ^uuid}, 2_000
    assert_receive {:smart_id, :failed, ^uuid, :failed}, 2_000

    # how each ended tells a page it had not heard of which of the two it was
    reasons = for ref <- refs, do: assert_receive({:DOWN, ^ref, _, _, reason}, 2_000) && reason
    assert Enum.sort(reasons) == [:normal, {:shutdown, :refused}]

    assert %{status: :verified} = Repo.get(Attempt, uuid)
  end

  test "a poller left without a page does not delete the attempt another node goes on with" do
    Application.put_env(
      :phoenix_kit_auth_smartid,
      :test_flow,
      StubClient.flow_config(idle_ms: 150, poll_ms: 20)
    )

    {:ok, attempt} =
      Attempts.create(session_fixture(), %{
        binding_hash: Attempts.binding_hash("the session"),
        environment: :demo,
        intent: :link,
        user: user_fixture()
      })

    left = poller_of_another_node(attempt.uuid)
    ref = Process.monitor(left)
    watched = poller_of_another_node(attempt.uuid)
    GenServer.cast(watched, {:subscribe, self(), nil})

    assert_receive {:DOWN, ^ref, _, _, {:shutdown, :refused}}, 2_000
    assert %{status: :pending} = Repo.get(Attempt, attempt.uuid)
    assert Process.alive?(watched)
    GenServer.stop(watched)
  end

  test "a cancel of a page that is not subscribed is obeyed only when the row is gone" do
    {attempt, poller, task} = attempt_with_poll_in_flight()
    Poller.subscribe(attempt.uuid)
    task_ref = Process.monitor(task)
    poller_ref = Process.monitor(poller)
    stranger = fn -> Task.await(Task.async(fn -> Poller.cancel(attempt.uuid) end)) end

    stranger.()
    _ = :sys.get_state(poller)
    refute_received {:smart_id, :cancelled, _uuid}
    assert %{status: :pending} = Repo.reload(attempt)

    Repo.delete!(attempt)
    stranger.()
    uuid = attempt.uuid
    assert_receive {:smart_id, :cancelled, ^uuid}, 2_000
    assert_receive {:DOWN, ^poller_ref, :process, _pid, :normal}, 1_000
    assert_receive {:DOWN, ^task_ref, :process, _pid, _reason}, 1_000
  end

  test "a cancel that the database refuses stops the poller, and does not call it a cancel" do
    Application.put_env(:phoenix_kit_auth_smartid, :test_flow, StubClient.flow_config())
    binding = Attempts.new_binding()
    {:ok, attempt} = Attempts.create(session_fixture(), %{binding: binding, environment: :demo})
    {:ok, poller} = Poller.subscribe(attempt.uuid)
    ref = Process.monitor(poller)

    log =
      capture_log(fn ->
        FailingRead.lose(
          {:delete_all, Attempt},
          fn ->
            Poller.cancel(attempt.uuid)
            assert_receive {:DOWN, ^ref, :process, _pid, {:shutdown, _}}, 2_000
          end,
          :raise,
          poller
        )
      end)

    assert log =~ "a cancel could not be carried out (DBConnection.ConnectionError)"
    # no crash report, which would carry the state
    refute log =~ "GenServer"
    refute_received {:smart_id, :cancelled, _uuid}
    assert %{status: :pending} = Repo.reload(attempt)
  end

  test "a poller whose attempt has expired takes its in-flight poll with it" do
    Application.put_env(:phoenix_kit_auth_smartid, :test_flow, StubClient.flow_config())

    {:ok, attempt} =
      Attempts.create(session_fixture(), %{
        binding: Attempts.new_binding(),
        environment: :demo
      })

    # one second of life left: the poller's tick finds it expired
    Repo.update_all(from(a in Attempt, where: a.uuid == ^attempt.uuid),
      set: [expires_at: DateTime.add(DateTime.utc_now(), 1, :second)]
    )

    StubClient.hold(:poll, self())
    {:ok, poller} = Poller.ensure_started(attempt.uuid)
    assert_receive {:stub_waiting, :poll, task}, 2_000

    poller_ref = Process.monitor(poller)
    task_ref = Process.monitor(task)

    assert_receive {:DOWN, ^poller_ref, :process, ^poller, {:shutdown, :refused}}, 4_000
    assert_receive {:DOWN, ^task_ref, :process, ^task, _reason}, 1_000
  end

  test "a poller shut down by its supervisor takes its in-flight poll with it" do
    {_attempt, poller, task} = attempt_with_poll_in_flight()

    task_ref = Process.monitor(task)
    :ok = DynamicSupervisor.terminate_child(PhoenixKitAuthSmartID.PollerSupervisor, poller)

    assert_receive {:DOWN, ^task_ref, :process, ^task, _reason}, 1_000
  end
end
