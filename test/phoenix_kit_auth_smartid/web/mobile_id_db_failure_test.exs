defmodule PhoenixKitAuthSmartID.Web.MobileIdDbFailureTest do
  # What the log may hold when the database goes away in the middle of a submit. The submit
  # event carries the phone number and the personal code; if the page crashes while
  # that event is the last message the LiveView channel received, OTP's crash report
  # prints the message ("Last message: ... code=...&phone=..."), and `log: false`
  # does not reach it. The failure path of both pages must therefore never raise:
  # the first error is reported by its kind, the page shows the one message, and the
  # channel survives.
  #
  # The submit runs in a task of its own (`PhoenixKitAuthSmartID.Web.MobileIdSubmit`),
  # so the event is not the last message when anything can go wrong; these tests
  # hold that the page also survives.
  #
  # The database is made unavailable after the stub has been asked and before it
  # answers (`StubMobileIdClient.hold/2`): the sandbox goes to manual mode, in which
  # no process but an owner has a connection. Nothing in these tests may use the
  # database after that point.
  use PhoenixKitAuthSmartID.WebCase

  import ExUnit.CaptureLog

  alias Ecto.Adapters.SQL.Sandbox
  alias PhoenixKitAuthSmartID.Settings

  setup do
    {:ok, _} = start_supervised(PhoenixKit.ModuleRegistry)
    :ok = Settings.set_method_enabled(:mobile_id, true)
    Process.flag(:trap_exit, true)

    {:ok, phone: phone_fixture(), code: personal_code_fixture()}
  end

  # Submits with the database failing once the SK call has been made. Returns
  # `{log, alive?}`.
  defp submit_without_database(view, form, phone, code) do
    ref = Process.monitor(view.pid)
    StubMobileIdClient.hold(:start, self())

    log =
      capture_log([level: :debug], fn ->
        task =
          Task.async(fn ->
            try do
              view |> form(form, %{phone: phone, code: code}) |> render_submit()
            catch
              kind, _value -> {:caught, kind}
            end
          end)

        assert_receive {:stub_waiting, :start, stub}, 5_000
        Sandbox.mode(Repo, :manual)
        send(stub, :release)
        assert {:ok, _} = Task.yield(task, 10_000) || Task.shutdown(task)
        settled(view)

        # a crash is reported after the exit; let the report be written
        receive do
          {:DOWN, ^ref, :process, _pid, _reason} -> :ok
        after
          500 -> :ok
        end
      end)

    alive? =
      receive do
        {:DOWN, ^ref, :process, _pid, _reason} -> false
      after
        0 -> true
      end

    {log, alive?}
  end

  defp assert_neither_value(log, phone, code) do
    refute log =~ code
    refute log =~ phone
    refute log =~ URI.encode_www_form(phone)
    refute log =~ String.trim_leading(phone, "+")
    refute log =~ "Last message"
  end

  test "the sign-in page survives the loss of the database and prints neither value",
       %{conn: conn, phone: phone, code: code} do
    start = get(conn, smart_path("/users/mobile-id/start"))
    browser = start |> recycle() |> with_peer()
    {:ok, view, _html} = live(browser, smart_path("/users/mobile-id/new"))

    {log, alive?} = submit_without_database(view, "#mobile-id-form", phone, code)

    # the failure reached the first handler (a database error, by its kind only)
    assert log =~ "sign-in start failed (DBConnection.OwnershipError)"
    assert_neither_value(log, phone, code)
    assert alive?, "the LiveView went down"
    assert has_element?(view, "#mobile-id-error")
  end

  test "the profile page survives the loss of the database and prints neither value",
       %{conn: conn, phone: phone, code: code} do
    user = confirmed_user_fixture()
    browser = conn |> log_in(user) |> with_peer()
    {:ok, view, _html} = live(browser, Routes.path("/profile/settings/smart-id"))

    {log, alive?} = submit_without_database(view, "#mobile-id-connect-form", phone, code)

    assert log =~ "link start failed (DBConnection.OwnershipError)"
    assert_neither_value(log, phone, code)
    assert alive?, "the LiveView went down"
    assert has_element?(view, "#smart-id-message.alert-error")
  end
end
