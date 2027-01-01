defmodule PhoenixKitAuthSmartID.MailTaskTest do
  # What a page sees of a mail that cannot even be started. The rest is held by the flows:
  # `web/slow_relay_test.exs`, `web/register_committed_test.exs`, `web/log_silence_test.exs`.
  use ExUnit.Case, async: false

  import ExUnit.CaptureLog

  alias PhoenixKitAuthSmartID.MailTask
  alias PhoenixKitAuthSmartID.TaskSupervisor
  alias PhoenixKitAuthSmartID.Test.Supervisor, as: TestSupervisor

  @mail {"smart_id_linked", "someone@example.com", %{}, []}

  test "no supervisor to run it under: the caller goes on, and the claim is given back" do
    :ok = Supervisor.terminate_child(TestSupervisor, TaskSupervisor)
    on_exit(fn -> Supervisor.restart_child(TestSupervisor, TaskSupervisor) end)

    log =
      capture_log(fn ->
        assert :ok = MailTask.start("a mail", @mail, fn -> send(self(), :given_back) end)
      end)

    assert_received :given_back
    assert log =~ "a mail not sent (not_started)"
    refute log =~ "someone"
  end

  test "a clean-up that fails is logged by its kind" do
    :ok = Supervisor.terminate_child(TestSupervisor, TaskSupervisor)
    on_exit(fn -> Supervisor.restart_child(TestSupervisor, TaskSupervisor) end)

    log =
      capture_log(fn ->
        assert :ok = MailTask.start("a mail", @mail, fn -> raise "someone@example.com" end)
      end)

    assert log =~ "clean-up failed (RuntimeError)"
    refute log =~ "someone"
  end
end
