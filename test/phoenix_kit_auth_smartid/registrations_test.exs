defmodule PhoenixKitAuthSmartID.RegistrationsTest do
  # Pending registrations: one pending registration per browser, its submits, its
  # mails and the link that takes it out once, in the browser that holds the binding.
  use PhoenixKitAuthSmartID.DataCase, async: true

  alias Ecto.Adapters.SQL
  alias PhoenixKitAuthSmartID.Attempts
  alias PhoenixKitAuthSmartID.Registrations
  alias PhoenixKitAuthSmartID.Schemas.Registration
  alias PhoenixKitAuthSmartID.Workers.SweepAttempts

  @now ~U[2026-12-20 10:00:00.000000Z]

  defp result(overrides) do
    Map.merge(
      %{
        "identity_hash" => "v1:" <> String.duplicate("a", 64),
        "country" => "EE",
        "given_name" => "TESTA",
        "surname" => "SMART",
        "certificate_level" => "QUALIFIED",
        "environment" => "demo"
      },
      overrides
    )
  end

  defp begin_for(binding, overrides \\ %{}, opts \\ [now: @now]) do
    {:ok, registration} =
      Registrations.begin(result(overrides), Attempts.binding_hash(binding), "/back", opts)

    registration
  end

  # a registration that a mail was claimed for, and the token of that mail
  defp with_link(binding) do
    registration = begin_for(binding)

    {:ok, %{token: token}} =
      Registrations.claim_mail(registration, "a@example.com", :confirmation, now: @now)

    {registration, token}
  end

  describe "begin/4 and the method" do
    test "a result without a method is a Smart-ID registration (rows of an older version)" do
      assert begin_for("b-m0").method == :smart_id
      assert Repo.get!(Registration, begin_for("b-m1").uuid).method == :smart_id
    end

    test "the method of the result is kept: Mobile-ID, Smart-ID, and nothing else" do
      assert begin_for("b-m2", %{"method" => "mobile_id"}).method == :mobile_id
      assert begin_for("b-m3", %{"method" => "smart_id"}).method == :smart_id
      assert begin_for("b-m4", %{"method" => "telepathy"}).method == :smart_id

      assert Repo.get!(Registration, begin_for("b-m5", %{"method" => "mobile_id"}).uuid).method ==
               :mobile_id
    end

    test "the database refuses a method outside its set" do
      row = begin_for("b-m6")

      assert_raise Postgrex.Error, ~r/check/, fn ->
        SQL.query!(
          Repo,
          "UPDATE #{table("phoenix_kit_auth_smartid_registrations")} SET method = 'x'",
          []
        )
      end

      assert row.method == :smart_id
    end
  end

  describe "begin/4" do
    test "keeps the identity hash and the verified fields, tied to the binding, for one period" do
      row = begin_for("b-1")

      assert row.identity_hash == "v1:" <> String.duplicate("a", 64)
      assert row.binding_hash == Attempts.binding_hash("b-1")
      assert row.environment == :demo
      assert row.return_to == "/back"
      assert row.submit_count == 0
      assert row.email == nil
      assert row.token_hash == nil
      assert row.mail_sent_at == nil
      assert DateTime.diff(row.expires_at, @now) == Registrations.lifetime_seconds()
      assert Registrations.lifetime_seconds() == 1800
    end

    test "a browser has one: a new one replaces the old" do
      first = begin_for("b-2")
      second = begin_for("b-2", %{"given_name" => "OTHER"})

      refute first.uuid == second.uuid
      assert Repo.aggregate(Registration, :count) == 1
      assert Repo.one(Registration).given_name == "OTHER"
    end

    test "another browser's is not touched" do
      begin_for("b-3")
      begin_for("b-4")

      assert Repo.aggregate(Registration, :count) == 2
    end

    test "two that begin for one binding at once do not raise: the second gets an error" do
      begin_for("b-5a")
      row = Repo.one(Registration)

      # what the insert of the loser of a race sees: the other row is there
      assert {:error, %Ecto.Changeset{errors: errors}} =
               Registrations.insert(Repo, %Registration{
                 environment: :demo,
                 binding_hash: row.binding_hash,
                 identity_hash: "v1:" <> String.duplicate("b", 64),
                 submit_count: 0,
                 expires_at: @now
               })

      assert Keyword.has_key?(errors, :binding_hash)
      assert Repo.aggregate(Registration, :count) == 1
    end

    test "does not show the identity in inspect" do
      text = inspect(begin_for("b-5"), limit: :infinity)

      refute text =~ "TESTA"
      refute text =~ "aaaaaaaa"
    end
  end

  describe "discard/1" do
    test "deletes the registration of the binding, and nothing of another browser" do
      begin_for("b-6")
      begin_for("b-6b")

      assert :ok = Registrations.discard("other")
      assert :ok = Registrations.discard(nil)
      assert Repo.aggregate(Registration, :count) == 2

      assert :ok = Registrations.discard("b-6")
      assert [%Registration{binding_hash: hash}] = Repo.all(Registration)
      assert hash == Attempts.binding_hash("b-6b")
    end
  end

  describe "count_submit/2" do
    test "counts each submit, up to the maximum, then refuses" do
      begin_for("b-7")
      max = Registrations.max_submits()

      for n <- 1..max do
        assert {:ok, %Registration{submit_count: ^n}} = Registrations.count_submit("b-7", @now)
      end

      assert {:error, :unavailable} = Registrations.count_submit("b-7", @now)
      assert Repo.one(Registration).submit_count == max
    end

    test "refuses where there is none, for another binding, and after the end" do
      begin_for("b-8")

      assert {:error, :unavailable} = Registrations.count_submit("other", @now)
      assert {:error, :unavailable} = Registrations.count_submit(nil, @now)

      assert {:error, :unavailable} =
               Registrations.count_submit("b-8", DateTime.add(@now, 1801, :second))
    end
  end

  describe "claim_mail/4" do
    test "a confirmation stores the hash of a fresh token and the address, and moves the end" do
      registration = begin_for("b-9")
      later = DateTime.add(@now, 100, :second)

      assert {:ok, %{token: token, sent_at: ^later}} =
               Registrations.claim_mail(registration, "a@example.com", :confirmation, now: later)

      row = Repo.one(Registration)
      assert row.email == "a@example.com"
      assert row.mail_sent_at == later
      assert DateTime.diff(row.expires_at, later) == Registrations.lifetime_seconds()
      assert row.token_hash == :crypto.hash(:sha256, Base.url_decode64!(token, padding: false))
      refute inspect(Map.from_struct(row), limit: :infinity) =~ token
      assert byte_size(Base.url_decode64!(token, padding: false)) == 32
    end

    test "a registration that is asked for again just before it ends lives at most one more period per submit" do
      registration = begin_for("b-9b")
      max = Registrations.max_submits()

      last =
        Enum.reduce(1..max, @now, fn _n, previous ->
          # just before the end the previous mail gave it
          at = DateTime.add(previous, Registrations.lifetime_seconds() - 1, :second)
          assert {:ok, _} = Registrations.count_submit("b-9b", at)

          assert {:ok, _} =
                   Registrations.claim_mail(registration, "a@example.com", :notice, now: at)

          at
        end)

      row = Repo.one(Registration)
      assert {:error, :unavailable} = Registrations.count_submit("b-9b", last)

      # the bound that the README states: the first period and one more per submit
      assert DateTime.diff(row.expires_at, @now) <= (max + 1) * Registrations.lifetime_seconds()
      assert DateTime.diff(row.expires_at, @now) > max * Registrations.lifetime_seconds()
    end

    test "a notice stores no token, and drops an earlier one" do
      registration = begin_for("b-10")
      {:ok, _} = Registrations.claim_mail(registration, "a@example.com", :confirmation, now: @now)
      later = DateTime.add(@now, Registrations.mail_interval_seconds() + 1, :second)

      assert {:ok, %{token: nil}} =
               Registrations.claim_mail(registration, "taken@example.com", :notice, now: later)

      row = Repo.one(Registration)
      assert row.email == "taken@example.com"
      assert row.token_hash == nil
    end

    test "gives one mail per interval, of either kind, and the next after it" do
      registration = begin_for("b-11")
      interval = Registrations.mail_interval_seconds()

      assert {:ok, _} =
               Registrations.claim_mail(registration, "a@example.com", :confirmation, now: @now)

      for kind <- [:confirmation, :notice] do
        assert {:error, :throttled} =
                 Registrations.claim_mail(registration, "b@example.com", kind,
                   now: DateTime.add(@now, interval - 1, :second)
                 )
      end

      assert {:ok, _} =
               Registrations.claim_mail(registration, "b@example.com", :notice,
                 now: DateTime.add(@now, interval, :second)
               )
    end

    test "two claims at once give the right to one" do
      registration = begin_for("b-12", %{}, now: DateTime.utc_now())

      results =
        1..4
        |> Task.async_stream(
          fn n -> Registrations.claim_mail(registration, "a#{n}@example.com", :confirmation) end,
          timeout: :infinity
        )
        |> Enum.map(fn {:ok, result} -> result end)

      assert Enum.count(results, &match?({:ok, _}, &1)) == 1
      assert Enum.count(results, &(&1 == {:error, :throttled})) == 3
    end

    test "gives nothing for a registration that is over" do
      registration = begin_for("b-13")

      assert {:error, :throttled} =
               Registrations.claim_mail(registration, "a@example.com", :confirmation,
                 now: DateTime.add(@now, 1801, :second)
               )
    end

    test "release_mail/1 gives the claim back and drops the token" do
      registration = begin_for("b-14")

      {:ok, claim} =
        Registrations.claim_mail(registration, "a@example.com", :confirmation, now: @now)

      assert :ok = Registrations.release_mail(claim)

      row = Repo.one(Registration)
      assert row.mail_sent_at == nil
      assert row.token_hash == nil

      assert {:ok, _} =
               Registrations.claim_mail(registration, "a@example.com", :confirmation, now: @now)
    end

    test "release_mail/1 of an old claim, of either kind, leaves a newer one alone" do
      later = DateTime.add(@now, Registrations.mail_interval_seconds(), :second)

      for {kind, n} <- Enum.with_index([:confirmation, :notice]) do
        binding = "b-14-#{n}"
        registration = begin_for(binding)
        {:ok, old} = Registrations.claim_mail(registration, "a@example.com", kind, now: @now)

        {:ok, %{token: token}} =
          Registrations.claim_mail(registration, "a@example.com", :confirmation, now: later)

        assert :ok = Registrations.release_mail(old)
        assert Repo.get!(Registration, registration.uuid).mail_sent_at == later
        assert {:ok, _} = Registrations.take(token, binding, later)
      end
    end
  end

  describe "take/3" do
    test "takes the registration out once, for the browser that holds the binding" do
      {registration, token} = with_link("b-15")

      assert {:ok, %Registration{uuid: uuid, email: "a@example.com"}} =
               Registrations.take(token, "b-15", @now)

      assert uuid == registration.uuid
      assert Repo.aggregate(Registration, :count) == 0
      assert {:error, :unknown_registration} = Registrations.take(token, "b-15", @now)
    end

    test "gives nothing to another browser or to none, and spends nothing" do
      {_registration, token} = with_link("b-16")

      assert {:error, :unknown_registration} = Registrations.take(token, "other", @now)
      assert {:error, :unknown_registration} = Registrations.take(token, nil, @now)
      assert Repo.aggregate(Registration, :count) == 1
      assert {:ok, _} = Registrations.take(token, "b-16", @now)
    end

    test "gives nothing for another token, a malformed one, a late one" do
      {_registration, token} = with_link("b-17")
      other = 32 |> :crypto.strong_rand_bytes() |> Base.url_encode64(padding: false)

      for bad <- [other, "short", "", nil, 42, "!!!"] do
        assert {:error, :unknown_registration} = Registrations.take(bad, "b-17", @now)
      end

      assert {:error, :unknown_registration} =
               Registrations.take(token, "b-17", DateTime.add(@now, 1801 + 100, :second))

      assert Repo.aggregate(Registration, :count) == 1
    end

    test "a registration that no mail was claimed for has no link" do
      registration = begin_for("b-18")
      assert registration.token_hash == nil

      assert {:error, :unknown_registration} =
               Registrations.take(
                 32 |> :crypto.strong_rand_bytes() |> Base.url_encode64(padding: false),
                 "b-18",
                 @now
               )
    end
  end

  # The transactions themselves are in `web/register_committed_test.exs`.
  describe "redeem/4" do
    defp redeemable(binding) do
      {:ok, %{token: token}} =
        binding
        |> begin_for(%{}, now: DateTime.utc_now())
        |> Registrations.claim_mail("a@example.com", :confirmation)

      token
    end

    test "gives the registration and what was made of it, once" do
      token = redeemable("b-r1")
      make = fn registration -> {:ok, registration.email} end

      assert {:ok, %Registration{}, "a@example.com"} =
               Registrations.redeem(token, "b-r1", fn _ -> :ok end, make)

      assert {:error, :unknown_registration} =
               Registrations.redeem(token, "b-r1", fn _ -> :ok end, make)
    end

    test "a refusal of either step spends it; a transaction that failed is no refusal" do
      no = fn category -> fn _registration -> {:error, category} end end
      yes = fn _registration -> :ok end

      for {check, create, answer, left} <- [
            {no.(:closed), &flunk/1, :closed, 0},
            {no.(:settings_unreadable), &flunk/1, :rolled_back, 1},
            {yes, no.(:taken), :taken, 0},
            {yes, no.(:rollback), :rolled_back, 1}
          ] do
        token = redeemable("b-r2")
        assert {:error, ^answer} = Registrations.redeem(token, "b-r2", check, create)
        assert Repo.aggregate(Registration, :count) == left
      end
    end
  end

  describe "sweeping" do
    test "sweep_expired/1 removes the registrations whose time is up and only them" do
      begin_for("b-19")
      begin_for("b-20", %{}, now: DateTime.add(@now, 3_600, :second))

      assert Registrations.sweep_expired(DateTime.add(@now, 1_801, :second)) == 1
      assert [%Registration{} = left] = Repo.all(Registration)
      assert left.binding_hash == Attempts.binding_hash("b-20")
    end

    test "the worker sweeps them with the attempts" do
      begin_for("b-21", %{}, now: ~U[2020-01-01 00:00:00.000000Z])

      assert :ok = SweepAttempts.perform(%Oban.Job{})
      assert Repo.aggregate(Registration, :count) == 0
    end
  end
end
