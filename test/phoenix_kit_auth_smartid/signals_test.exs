defmodule PhoenixKitAuthSmartID.SignalsTest do
  # What the owners are told when the daily cap is used up.
  use PhoenixKitAuthSmartID.DataCase, async: false

  import ExUnit.CaptureLog

  alias PhoenixKit.Notifications.Notification
  alias PhoenixKitAuthSmartID.Limits
  alias PhoenixKitAuthSmartID.Signals

  @now ~U[2026-03-04 10:00:00.000000Z]

  defp texts(user) do
    Repo.all(from(n in Notification, where: n.recipient_uuid == ^user.uuid))
    |> Enum.map(& &1.metadata["notification_text"])
  end

  defp site_default_locale(locale) do
    previous = Application.get_env(:phoenix_kit, :default_locale)
    Application.put_env(:phoenix_kit, :default_locale, locale)

    on_exit(fn ->
      if previous,
        do: Application.put_env(:phoenix_kit, :default_locale, previous),
        else: Application.delete_env(:phoenix_kit, :default_locale)
    end)
  end

  defp visitor_locale(locale) do
    previous = Gettext.get_locale()
    previous_backend = Gettext.get_locale(PhoenixKitAuthSmartID.Gettext)
    Gettext.put_locale(locale)
    Gettext.put_locale(PhoenixKitAuthSmartID.Gettext, locale)

    on_exit(fn ->
      Gettext.put_locale(previous)
      Gettext.put_locale(PhoenixKitAuthSmartID.Gettext, previous_backend)
    end)
  end

  describe "the notice to the owners" do
    test "is in the language of the site, not of the visitor whose click used the cap up" do
      owner = owner_fixture()
      site_default_locale("de-DE")
      visitor_locale("ru")

      assert :ok = Signals.daily_cap_reached(:demo, :smart_id, 7)

      assert [text] = texts(owner)
      assert text =~ "Tageslimit von 7 Sitzungen"
      refute text =~ ~r/\p{Cyrillic}/u
    end

    test "is in English on an English site, whatever the visitor reads" do
      owner = owner_fixture()
      site_default_locale("en-US")
      visitor_locale("de")

      Signals.daily_cap_reached(:demo, :smart_id, 7)

      assert [text] = texts(owner)
      assert text =~ "daily limit of 7 sessions"
    end

    test "names the method and the environment in words" do
      owner = owner_fixture()
      site_default_locale("en-US")

      Signals.daily_cap_reached(:prod, :mobile_id, 7)
      Signals.daily_cap_reached(:demo, :smart_id, 7)

      assert [mobile_id] = Enum.filter(texts(owner), &(&1 =~ "Mobile-ID"))
      assert [smart_id] = Enum.filter(texts(owner), &(&1 =~ "Smart-ID"))
      assert mobile_id =~ "(production)"
      assert smart_id =~ "(demo)"
      refute mobile_id =~ "mobile_id"
    end

    test "does not leave the visitor's own locale changed" do
      owner_fixture()
      site_default_locale("de-DE")
      visitor_locale("ru")

      Signals.daily_cap_reached(:demo, :smart_id, 7)

      assert Gettext.get_locale(PhoenixKitAuthSmartID.Gettext) == "ru"
    end
  end

  describe "the notice about certificates" do
    defp finding(method, date),
      do: %{
        method: method,
        kind: :tls_pin,
        file: "pin.pem",
        not_after: date,
        days_left: 1,
        expired?: false
      }

    test "names each method that has one and the first date, whatever their order" do
      owner = owner_fixture()
      site_default_locale("en-US")

      Signals.certificates_expiring(:prod, 30, [
        finding(:mobile_id, ~U[2027-02-06 23:59:59Z]),
        finding(:smart_id, ~U[2027-03-01 23:59:59Z])
      ])

      assert [text] = texts(owner)
      assert text =~ "Smart-ID, Mobile-ID: "
      assert text =~ "2027-02-06 (production)"
    end

    test "is about Mobile-ID alone when only its certificate is due" do
      owner = owner_fixture()
      site_default_locale("en-US")

      Signals.certificates_expiring(:demo, 30, [finding(:mobile_id, ~U[2027-02-06 23:59:59Z])])

      assert [text] = texts(owner)
      assert text =~ "Mobile-ID: "
      refute text =~ "Smart-ID"
    end
  end

  test "a signal that cannot be recorded is named in the log" do
    owner_fixture()
    finding = %{method: :smart_id, kind: :tls_pin, file: "a.pem", not_after: nil, expired?: false}

    expiry = capture_log(fn -> Signals.certificates_expiring(:demo, 30, [finding]) end)
    assert expiry =~ "could not record the certificate expiry signal (activity: "
    assert expiry =~ "could not record the certificate expiry signal (notification: "

    cap = capture_log(fn -> Signals.daily_cap_reached("demo", :smart_id, 7) end)
    assert cap =~ "could not record the daily cap signal (activity: "
  end

  describe "when the cap signals (one rule: the session that makes the count equal the cap)" do
    test "lowering the cap below today's count refuses every later click and signals nobody" do
      assert {:ok, :open} = Limits.claim_session(:demo, :smart_id, cap: 10, now: @now)
      assert {:ok, :open} = Limits.claim_session(:demo, :smart_id, cap: 10, now: @now)
      assert {:ok, :open} = Limits.claim_session(:demo, :smart_id, cap: 10, now: @now)

      # the cap is lowered under the count of 3: nothing can ever make the count
      # equal it again today, so there is no session to tell the owner
      for _ <- 1..3 do
        assert {:error, :daily_cap_reached} =
                 Limits.claim_session(:demo, :smart_id, cap: 2, now: @now)
      end

      assert Limits.used_today(:demo, :smart_id, @now) == 3
    end

    test "lowering the cap to exactly today's count signals on no click either (the count is already there)" do
      for _ <- 1..3, do: Limits.claim_session(:demo, :smart_id, cap: 10, now: @now)

      assert {:error, :daily_cap_reached} =
               Limits.claim_session(:demo, :smart_id, cap: 3, now: @now)
    end

    test "raising the cap after it was reached signals again when the new cap is reached" do
      assert {:ok, :open} = Limits.claim_session(:demo, :smart_id, cap: 2, now: @now)
      assert {:ok, :cap_reached} = Limits.claim_session(:demo, :smart_id, cap: 2, now: @now)

      assert {:error, :daily_cap_reached} =
               Limits.claim_session(:demo, :smart_id, cap: 2, now: @now)

      # raised to 4: two more sessions, the second of which uses the new cap up
      assert {:ok, :open} = Limits.claim_session(:demo, :smart_id, cap: 4, now: @now)
      assert {:ok, :cap_reached} = Limits.claim_session(:demo, :smart_id, cap: 4, now: @now)

      assert {:error, :daily_cap_reached} =
               Limits.claim_session(:demo, :smart_id, cap: 4, now: @now)
    end

    test "a cap of zero is a refusal that signals nothing" do
      assert {:error, :daily_cap_reached} =
               Limits.claim_session(:demo, :smart_id, cap: 0, now: @now)
    end

    test "each day, environment and method has its own signal" do
      tomorrow = DateTime.add(@now, 86_400, :second)

      assert {:ok, :cap_reached} = Limits.claim_session(:demo, :smart_id, cap: 1, now: @now)
      assert {:ok, :cap_reached} = Limits.claim_session(:demo, :smart_id, cap: 1, now: tomorrow)
      assert {:ok, :cap_reached} = Limits.claim_session(:prod, :smart_id, cap: 1, now: @now)
      assert {:ok, :cap_reached} = Limits.claim_session(:demo, :mobile_id, cap: 1, now: @now)
    end
  end
end
