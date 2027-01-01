defmodule PhoenixKitAuthSmartID.ExpiryTest do
  # The expiry signal: which bundled certificates are due, when the Owner is told,
  # and that the same news is not told every day. Dates are injected; the bundled
  # certificates are the real ones (their dates are read from the files).
  use PhoenixKitAuthSmartID.DataCase, async: false

  import ExUnit.CaptureLog

  alias PhoenixKit.Notifications.Notification
  alias PhoenixKitAuthSmartID.Expiry
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Workers.CheckExpiry

  # the demo Smart-ID TLS pin ends 2027-03-21, the demo Mobile-ID one 2027-02-06
  @today ~U[2026-12-20 05:17:00Z]
  @smart_id_pin_near ~U[2027-03-01 05:17:00Z]
  @mobile_id_pin_near ~U[2027-01-20 05:17:00Z]

  defp pin(file, date), do: %{file: file, fingerprint: "00", not_after: date}

  defp actions do
    Repo.all(
      from(e in PhoenixKit.Activity.Entry,
        where: e.action == "auth_smartid.certificates_expiring",
        order_by: e.inserted_at
      )
    )
  end

  defp notices(user),
    do: Repo.all(from(n in Notification, where: n.recipient_uuid == ^user.uuid))

  defp qualified(table),
    do: ~s("#{Application.get_env(:phoenix_kit, :prefix) || "public"}".#{table})

  defp switched_on(methods \\ [:smart_id]) do
    {:ok, _} = PhoenixKitAuthSmartID.enable_system()
    for method <- methods, do: :ok = Settings.set_method_enabled(method, true)
  end

  describe "due/4, on synthetic certificates" do
    @now ~U[2026-12-20 00:00:00Z]

    test "the newest pin decides: an old pin that is about to lapse is no finding while a newer one is bundled" do
      status = %{
        tls_pins: [
          pin("old.pem", ~U[2027-01-05 00:00:00Z]),
          pin("new.pem", ~U[2027-06-05 00:00:00Z])
        ],
        anchors: [],
        issuers: []
      }

      assert Expiry.due(status, :smart_id, @now, 30) == []
    end

    test "when even the newest pin is near the end it is ONE finding, the newest one" do
      status = %{
        tls_pins: [
          pin("old.pem", ~U[2026-12-25 00:00:00Z]),
          pin("new.pem", ~U[2027-01-05 00:00:00Z])
        ],
        anchors: [],
        issuers: []
      }

      assert [%{kind: :tls_pin, file: "new.pem", days_left: 16, expired?: false}] =
               Expiry.due(status, :smart_id, @now, 30)
    end

    test "every anchor and every issuing CA counts on its own, and the edge of the window is in" do
      status = %{
        tls_pins: [pin("pin.pem", ~U[2030-01-01 00:00:00Z])],
        anchors: [
          pin("a1.pem", ~U[2027-01-19 00:00:00Z]),
          pin("a2.pem", ~U[2027-01-20 00:00:00Z])
        ],
        issuers: [
          pin("i1.pem", ~U[2026-12-01 00:00:00Z]),
          pin("i2.pem", ~U[2035-01-01 00:00:00Z])
        ]
      }

      due = Expiry.due(status, :mobile_id, @now, 30)

      assert Enum.map(due, &{&1.kind, &1.file, &1.expired?}) ==
               [{:anchor, "a1.pem", false}, {:issuer, "i1.pem", true}]

      assert Enum.all?(due, &(&1.method == :mobile_id))
      assert Enum.find(due, &(&1.file == "i1.pem")).days_left == 0
    end

    test "no pin at all is nothing to tell (the loader refuses a bundle without one)" do
      assert Expiry.due(%{tls_pins: [], anchors: [], issuers: []}, :smart_id, @now, 30) == []
    end
  end

  describe "findings/5 on the bundled certificates" do
    test "nothing is due today, in any environment or for any method" do
      for env <- [:demo, :prod], method <- [:smart_id, :mobile_id] do
        assert {:ok, []} = Expiry.findings(env, method, @today, 30)
      end
    end

    test "the Smart-ID pin of the demo is due within its last 30 days and not before" do
      assert {:ok, [finding]} = Expiry.findings(:demo, :smart_id, @smart_id_pin_near, 30)
      assert finding.kind == :tls_pin
      assert finding.method == :smart_id
      assert finding.file == "sid_demo_sk_ee_2026.pem"
      assert finding.days_left == 20
      refute finding.expired?

      assert {:ok, []} =
               Expiry.findings(:demo, :smart_id, DateTime.add(@smart_id_pin_near, -11, :day), 30)
    end

    test "the pin of the other environment and method is not mixed in" do
      assert {:ok, []} = Expiry.findings(:prod, :mobile_id, ~U[2027-01-20 00:00:00Z], 10)

      assert {:ok, [%{file: "tsp_demo_sk_ee_2026.pem"}]} =
               Expiry.findings(:demo, :mobile_id, @mobile_id_pin_near, 30)
    end

    test "after the end date the finding says expired" do
      assert {:ok, [%{expired?: true, days_left: 0}]} =
               Expiry.findings(:demo, :smart_id, ~U[2027-04-01 00:00:00Z], 30)
    end

    test "an unreadable bundle is an error, not an empty list" do
      assert {:error, {:trust_file, _file, :enoent}} =
               Expiry.findings(:demo, :smart_id, @today, 30, priv_dir: "/nonexistent")
    end
  end

  describe "check/1" do
    test "does nothing while the module is switched off, whatever is due" do
      owner = owner_fixture()
      :ok = Settings.set_method_enabled(:smart_id, true)

      assert :off = Expiry.check(now: @smart_id_pin_near)
      assert actions() == []
      assert notices(owner) == []
    end

    test "does nothing while every method is switched off" do
      owner = owner_fixture()
      {:ok, _} = PhoenixKitAuthSmartID.enable_system()

      assert :off = Expiry.check(now: @smart_id_pin_near)
      assert notices(owner) == []
    end

    test "is quiet while nothing is due" do
      owner = owner_fixture()
      switched_on()

      assert :quiet = Expiry.check(now: @today)
      assert actions() == []
      assert notices(owner) == []
    end

    test "tells the Owner in the activity log and in the app when a pin is due" do
      owner = owner_fixture()
      _admin = admin_fixture()
      switched_on()

      assert {:signalled, [%{file: "sid_demo_sk_ee_2026.pem"}]} =
               Expiry.check(now: @smart_id_pin_near)

      assert [entry] = actions()
      assert entry.module == "auth_smartid"
      assert entry.metadata["environment"] == "demo"
      assert entry.metadata["warning_days"] == 30

      assert [
               %{
                 "file" => "sid_demo_sk_ee_2026.pem",
                 "kind" => "tls_pin",
                 "method" => "smart_id",
                 "expires" => "2027-03-21",
                 "expired" => false
               }
             ] =
               entry.metadata["certificates"]

      assert [notice] = notices(owner)
      assert notice.metadata["notification_text"] =~ "demo"
      assert notice.metadata["notification_text"] =~ "2027-03-21 (demo)"
    end

    test "looks only at the methods that are switched on" do
      owner = owner_fixture()
      switched_on([:smart_id])

      # the Mobile-ID pin is due on this date, Smart-ID's is not
      assert :quiet = Expiry.check(now: @mobile_id_pin_near)
      assert notices(owner) == []

      :ok = Settings.set_method_enabled(:mobile_id, true)
      assert {:signalled, [%{method: :mobile_id}]} = Expiry.check(now: @mobile_id_pin_near)
    end

    test "a method whose pins are not usable is named in the log and does not keep the other quiet" do
      owner = owner_fixture()
      switched_on([:smart_id, :mobile_id])

      Application.put_env(:phoenix_kit_auth_smartid, :extra_tls_pins,
        smart_id: [demo: ["nonsense"]]
      )

      on_exit(fn -> Application.delete_env(:phoenix_kit_auth_smartid, :extra_tls_pins) end)

      log =
        capture_log(fn ->
          assert {:signalled, [%{method: :mobile_id}]} = Expiry.check(now: @mobile_id_pin_near)
        end)

      assert log =~ "the certificates of smart_id cannot be checked (invalid_extra_pins)"
      assert length(notices(owner)) == 1

      # with nothing else due, the failure is the answer
      assert {:error, :invalid_extra_pins} = Expiry.check(now: @today)
    end

    test "tells once, not every day, and again after a week, and at once when the set changes" do
      owner = owner_fixture()
      switched_on()

      assert {:signalled, _} = Expiry.check(now: @smart_id_pin_near)
      assert :quiet = Expiry.check(now: DateTime.add(@smart_id_pin_near, 1, :day))
      assert :quiet = Expiry.check(now: DateTime.add(@smart_id_pin_near, 6, :day))
      assert length(actions()) == 1

      assert {:signalled, _} = Expiry.check(now: DateTime.add(@smart_id_pin_near, 7, :day))
      assert length(actions()) == 2

      # a second method's pin becomes due: a different set, told at once
      :ok = Settings.set_method_enabled(:mobile_id, true)
      assert {:signalled, found} = Expiry.check(now: DateTime.add(@smart_id_pin_near, 8, :day))
      assert Enum.map(found, & &1.method) |> Enum.sort() == [:mobile_id, :smart_id]
      assert length(actions()) == 3
      assert length(notices(owner)) == 3
    end

    test "the same set is told again at once when a certificate in it has expired since" do
      owner_fixture()
      switched_on()
      # the demo Smart-ID pin ends 2027-03-21
      due = ~U[2027-03-19 05:17:00Z]
      expired = ~U[2027-03-22 05:17:00Z]

      assert {:signalled, [%{expired?: false}]} = Expiry.check(now: due)
      assert :quiet = Expiry.check(now: DateTime.add(due, 1, :day))

      assert {:signalled, [%{expired?: true}]} = Expiry.check(now: expired)
      assert length(actions()) == 2
      assert :quiet = Expiry.check(now: DateTime.add(expired, 1, :day))
    end

    test "a state that cannot be written is logged as a category and the Owner is still told" do
      owner = owner_fixture()
      switched_on()
      previous = Application.get_env(:phoenix_kit_auth_smartid, :test_flow, [])

      Application.put_env(
        :phoenix_kit_auth_smartid,
        :test_flow,
        Keyword.put(previous, :expiry_signal_store, fn value ->
          {:error, %{secret: value, note: "never in a log"}}
        end)
      )

      on_exit(fn -> Application.put_env(:phoenix_kit_auth_smartid, :test_flow, previous) end)

      {result, log} =
        PhoenixKitAuthSmartID.DebugLog.capture(fn -> Expiry.check(now: @smart_id_pin_near) end)

      assert {:signalled, _} = result
      assert length(notices(owner)) == 1
      assert log =~ "the expiry signal state could not be stored"
      refute log =~ "never in a log"
      refute log =~ "smart_id|"
    end

    test "a signal that nobody got is not remembered: the next day tells it" do
      owner = owner_fixture()
      switched_on()

      # neither the entry nor the notice can be written, everything else can
      hide = fn table ->
        Repo.query!("ALTER TABLE #{qualified(table)} RENAME TO #{table}_gone")
      end

      show = fn table ->
        Repo.query!("ALTER TABLE #{qualified(table <> "_gone")} RENAME TO #{table}")
      end

      tables = ["phoenix_kit_activities", "phoenix_kit_notifications"]
      Enum.each(tables, hide)

      capture_log(fn -> assert {:error, :not_told} = Expiry.check(now: @smart_id_pin_near) end)
      assert {:ok, nil} = Settings.expiry_last_signal()

      Enum.each(tables, show)
      next_day = DateTime.add(@smart_id_pin_near, 1, :day)
      assert {:signalled, _} = Expiry.check(now: next_day)
      assert length(notices(owner)) == 1
    end

    # one of the two is enough: the entry stands in the log for whoever becomes the Owner
    test "an entry without a notice is told: the next day is silent" do
      switched_on()

      assert {:signalled, _} = Expiry.check(now: @smart_id_pin_near)
      assert Repo.aggregate(Notification, :count) == 0
      assert :quiet = Expiry.check(now: DateTime.add(@smart_id_pin_near, 1, :day))
    end

    test "a damaged state setting tells again instead of failing" do
      owner_fixture()
      switched_on()
      {:ok, _} = PhoenixKit.Settings.update_setting("auth_smartid_expiry_last_signal", "garbage")

      assert {:signalled, _} = Expiry.check(now: @smart_id_pin_near)
    end

    test "the window is the setting, 30 days by default" do
      owner_fixture()
      switched_on()
      assert Settings.expiry_warning_days() == 30

      # 20 days left: outside a 10-day window, inside a 30-day one
      :ok = Settings.set_expiry_warning_days(10)
      assert :quiet = Expiry.check(now: @smart_id_pin_near)

      :ok = Settings.set_expiry_warning_days(30)
      assert {:signalled, _} = Expiry.check(now: @smart_id_pin_near)
    end

    test "a bundle that cannot be read is an error and tells nothing" do
      owner = owner_fixture()
      switched_on()

      assert {:error, {:trust_file, _, :enoent}} =
               Expiry.check(now: @smart_id_pin_near, priv_dir: "/nonexistent")

      assert notices(owner) == []
    end

    test "follows the selected environment: the demo one by default" do
      owner_fixture()
      switched_on()
      assert {:signalled, _} = Expiry.check(now: @smart_id_pin_near)
      [entry] = actions()
      assert entry.metadata["environment"] == "demo"
    end
  end

  describe "the days setting" do
    test "takes whole days from 1 to 365 and nothing else" do
      assert :ok = Settings.set_expiry_warning_days(45)
      assert Settings.expiry_warning_days() == 45

      for bad <- [0, -1, 366] do
        assert {:error, :invalid_days} = Settings.set_expiry_warning_days(bad)
      end

      assert Settings.expiry_warning_days() == 45
    end

    test "an unreadable stored value is the default" do
      for junk <- ["abc", "0", "9999", "10.5", ""] do
        {:ok, _} = PhoenixKit.Settings.update_setting("auth_smartid_expiry_warning_days", junk)
        PhoenixKit.Cache.clear(:settings)
        assert Settings.expiry_warning_days() == 30, junk
      end
    end
  end

  describe "the worker" do
    test "is scheduled once a day" do
      assert {"17 5 * * *", CheckExpiry} in PhoenixKitAuthSmartID.oban_crons()
    end

    test "runs the check and always succeeds" do
      owner_fixture()
      assert :ok = CheckExpiry.perform(%Oban.Job{})
    end
  end
end
