defmodule PhoenixKitAuthSmartID.LinkAttemptsTest do
  # The attempts of the profile's linking (intent :link): no finish token, taken
  # once and only by their user in the session that started them, invisible to the
  # lookups of the sign-in.
  use PhoenixKitAuthSmartID.DataCase, async: true

  alias PhoenixKitAuthSmartID.Attempts
  alias PhoenixKitAuthSmartID.Schemas.Attempt

  @session Attempts.binding_hash("the token of the session")
  @other_session Attempts.binding_hash("the token of another session")

  defp create!(user, attrs \\ %{}) do
    {:ok, attempt} =
      Attempts.create(
        session_fixture(),
        Map.merge(
          %{
            binding_hash: @session,
            environment: :demo,
            intent: :link,
            user: user
          },
          attrs
        )
      )

    attempt
  end

  describe "record_link_verified/3" do
    test "stores the result and mints no finish token" do
      user = user_fixture()
      attempt = create!(user)
      now = DateTime.utc_now()

      assert :ok = Attempts.record_link_verified(attempt, identity_fixture(), now: now)

      row = Repo.get!(Attempt, attempt.uuid)
      assert row.status == :verified
      assert is_nil(row.finish_token_hash)
      assert row.result["environment"] == "demo"
      assert row.result["given_name"] == "TESTA"
      assert_in_delta DateTime.diff(row.expires_at, now), Attempts.finish_token_seconds(), 1
      assert row.user_uuid == user.uuid
    end

    test "keeps the personal code out of the row" do
      attempt = create!(user_fixture())
      identity = identity_fixture()
      "PNOEE-" <> code = identity.canonical

      :ok = Attempts.record_link_verified(attempt, identity)

      refute inspect(Repo.get!(Attempt, attempt.uuid).result) =~ code
    end

    test "refuses a sign-in attempt" do
      {:ok, login} =
        Attempts.create(session_fixture(), %{binding: "b", environment: :demo})

      assert {:error, :not_a_link} = Attempts.record_link_verified(login, identity_fixture())
      assert Repo.get!(Attempt, login.uuid).status == :pending
    end

    test "refuses an identity of another environment" do
      attempt = create!(user_fixture())

      assert {:error, :environment_mismatch} =
               Attempts.record_link_verified(attempt, identity_fixture(environment: :prod))
    end

    test "records once: a second result is refused" do
      attempt = create!(user_fixture())

      assert :ok = Attempts.record_link_verified(attempt, identity_fixture())

      assert {:error, :not_pending} =
               Attempts.record_link_verified(attempt, identity_fixture(given_name: "OTHER"))
    end

    test "an expired attempt is not recorded" do
      attempt = create!(user_fixture())
      later = DateTime.add(attempt.expires_at, 1, :second)

      assert {:error, :not_pending} =
               Attempts.record_link_verified(attempt, identity_fixture(), now: later)
    end
  end

  describe "consume_link/4" do
    setup do
      user = user_fixture()
      attempt = create!(user)
      :ok = Attempts.record_link_verified(attempt, identity_fixture())
      {:ok, user: user, attempt: attempt}
    end

    test "gives the attempt to its user, once", %{user: user, attempt: attempt} do
      assert {:ok, %Attempt{uuid: uuid, intent: :link} = taken} =
               Attempts.consume_link(attempt.uuid, user.uuid, @session)

      assert uuid == attempt.uuid
      assert taken.result["identity_hash"]
      assert {:error, :unknown_attempt} = Attempts.consume_link(attempt.uuid, user.uuid, @session)
      assert Repo.get(Attempt, attempt.uuid) == nil
    end

    test "never gives it to another user, and leaves it for its own", %{
      user: user,
      attempt: attempt
    } do
      other = user_fixture()

      assert {:error, :unknown_attempt} =
               Attempts.consume_link(attempt.uuid, other.uuid, @session)

      assert %Attempt{} = Repo.get(Attempt, attempt.uuid)
      assert {:ok, _} = Attempts.consume_link(attempt.uuid, user.uuid, @session)
    end

    test "never gives it to another session of its user, and leaves it for its own", %{
      user: user,
      attempt: attempt
    } do
      for session <- [@other_session, nil] do
        assert {:error, :unknown_attempt} =
                 Attempts.consume_link(attempt.uuid, user.uuid, session)
      end

      assert {:ok, _} = Attempts.consume_link(attempt.uuid, user.uuid, @session)
    end

    test "is late after the time of the result", %{user: user, attempt: attempt} do
      later = DateTime.add(DateTime.utc_now(), Attempts.finish_token_seconds() + 1, :second)

      assert {:error, :confirmation_expired} =
               Attempts.consume_link(attempt.uuid, user.uuid, @session, later)

      assert Repo.get(Attempt, attempt.uuid) == nil
    end

    test "does not take a pending attempt, a sign-in attempt or rubbish", %{user: user} do
      pending = create!(user)
      {:ok, login} = Attempts.create(session_fixture(), %{binding: "b2", environment: :demo})
      {:ok, _token} = Attempts.record_verified(login, identity_fixture())

      assert {:error, :unknown_attempt} = Attempts.consume_link(pending.uuid, user.uuid, @session)
      assert {:error, :unknown_attempt} = Attempts.consume_link(login.uuid, user.uuid, @session)
      assert {:error, :unknown_attempt} = Attempts.consume_link("not-a-uuid", user.uuid, @session)
      assert {:error, :unknown_attempt} = Attempts.consume_link(pending.uuid, nil, @session)
      assert %Attempt{} = Repo.get(Attempt, pending.uuid)
    end
  end

  describe "cancel_link/3" do
    test "deletes the attempt whatever its status, of its user and session only" do
      user = user_fixture()

      for status <- [:pending, :verified] do
        attempt = create!(user)
        if status == :verified, do: Attempts.record_link_verified(attempt, identity_fixture())

        :ok = Attempts.cancel_link(attempt.uuid, user_fixture().uuid, @session)
        :ok = Attempts.cancel_link(attempt.uuid, user.uuid, @other_session)
        :ok = Attempts.cancel_login(attempt.uuid, @session)
        assert %{status: ^status} = Repo.get(Attempt, attempt.uuid)

        :ok = Attempts.cancel_link(attempt.uuid, user.uuid, @session)
        refute Repo.get(Attempt, attempt.uuid)
        assert {:error, :not_pending} = Attempts.record_link_verified(attempt, identity_fixture())
      end
    end

    test "leaves the other attempts of the session" do
      user = user_fixture()
      confirmed = create!(user)
      :ok = Attempts.record_link_verified(confirmed, identity_fixture())
      next = create!(user)

      :ok = Attempts.cancel_link(next.uuid, user.uuid, @session)
      assert Repo.get(Attempt, confirmed.uuid)
    end
  end

  describe "the lookups" do
    test "a link attempt is found by its user in its session, a login attempt is not" do
      user = user_fixture()
      link = create!(user)

      assert Attempts.get_pending_link(user.uuid, @session).uuid == link.uuid
      refute Attempts.get_pending_link(user.uuid, @other_session)
      refute Attempts.get_pending_link(user.uuid, nil)
      refute Attempts.get_pending_link(user_fixture().uuid, @session)
      assert Attempts.get_pending_link(nil, @session) == nil
      assert Attempts.get_pending_link("not-a-uuid", @session) == nil

      Repo.delete_all(Attempt)

      {:ok, _login} =
        Attempts.create(session_fixture(), %{binding_hash: @session, environment: :demo})

      refute Attempts.get_pending_link(user.uuid, @session)
    end

    test "a verified one is found by its user in its session, while it lives" do
      user = user_fixture()
      link = create!(user)
      refute Attempts.get_verified_link(user.uuid, @session)
      :ok = Attempts.record_link_verified(link, identity_fixture())

      assert Attempts.get_verified_link(user.uuid, @session).uuid == link.uuid
      refute Attempts.get_verified_link(user.uuid, @other_session)
      refute Attempts.get_verified_link(user.uuid, nil)
      refute Attempts.get_verified_link(user_fixture().uuid, @session)

      late = DateTime.add(DateTime.utc_now(), Attempts.finish_token_seconds() + 1)
      refute Attempts.get_verified_link(user.uuid, @session, late)
    end

    test "two sessions of one user have an attempt each; one session has one" do
      user = user_fixture()
      first = create!(user)
      other = create!(user, %{binding_hash: @other_session})
      second = create!(user)

      assert Attempts.get_pending_link(user.uuid, @session).uuid == second.uuid
      assert Attempts.get_pending_link(user.uuid, @other_session).uuid == other.uuid
      assert Repo.get(Attempt, first.uuid) == nil
    end

    test "the sign-in's lookup by binding never returns a link attempt" do
      user = user_fixture()
      link = create!(user)

      assert Attempts.get_pending_by_binding_hash(link.binding_hash) == nil
      assert Attempts.get_pending_by_binding_hash(Attempts.binding_hash("b4")) == nil
      {:ok, login} = Attempts.create(session_fixture(), %{binding: "b4", environment: :demo})
      assert Attempts.get_pending_by_binding("b4").uuid == login.uuid
    end

    test "a verified or expired link attempt is not pending" do
      user = user_fixture()
      link = create!(user)
      later = DateTime.add(link.expires_at, 1, :second)

      assert Attempts.get_pending_link(user.uuid, @session, later) == nil
      :ok = Attempts.record_link_verified(link, identity_fixture())
      assert Attempts.get_pending_link(user.uuid, @session) == nil
    end
  end
end
