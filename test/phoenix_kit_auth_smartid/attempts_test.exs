defmodule PhoenixKitAuthSmartID.AttemptsTest do
  use PhoenixKitAuthSmartID.DataCase, async: true

  alias Ecto.Adapters.SQL
  alias PhoenixKitAuthSmartID.Attempts
  alias PhoenixKitAuthSmartID.Schemas.Attempt
  alias PhoenixKitAuthSmartID.Verifier.Expectation
  alias PhoenixKitAuthSmartID.Workers.SweepAttempts

  @binding "browser-binding-value"

  defp create!(attrs \\ %{}, session \\ session_fixture()) do
    {:ok, attempt} =
      Attempts.create(session, Map.merge(%{binding: @binding, environment: :demo}, attrs))

    attempt
  end

  defp verified!(attrs \\ %{}, opts \\ []) do
    attempt = create!(attrs)
    identity = identity_fixture()
    {:ok, token} = Attempts.record_verified(attempt, identity, opts)
    {attempt, identity, token}
  end

  defp raw_row(attempt) do
    %{rows: [[json]]} =
      SQL.query!(
        Repo,
        "SELECT row_to_json(t)::text FROM #{table("phoenix_kit_auth_smartid_attempts")} t WHERE uuid = $1",
        [Ecto.UUID.dump!(attempt.uuid)]
      )

    json
  end

  describe "create/2" do
    test "stores the session; secrets are ciphertext in the column and plain after loading" do
      session = session_fixture()
      attempt = create!(%{}, session)

      json = raw_row(attempt)
      assert json =~ ~s("session_secret":"enc:v1:)
      assert json =~ ~s("rp_challenge":"enc:v1:)
      refute json =~ session.session_secret
      refute json =~ session.rp_challenge

      loaded = Repo.get!(Attempt, attempt.uuid)
      assert loaded.session_secret == session.session_secret
      assert loaded.rp_challenge == session.rp_challenge
      assert loaded.sid_session_id == session.session_id
      assert loaded.session_token == session.session_token
      assert loaded.interactions == session.interactions
      assert loaded.rp_name == "DEMO"
      assert loaded.hash_algorithm == "SHA-512"
      assert loaded.status == :pending
      assert loaded.flow == :qr
      assert loaded.intent == :login
      assert loaded.environment == :demo
      assert loaded.method == :smart_id
    end

    test "the struct handed back carries the plain values, as a loaded one does" do
      session = session_fixture()
      attempt = create!(%{}, session)
      assert attempt.session_secret == session.session_secret
      assert attempt.rp_challenge == session.rp_challenge
    end

    test "a link attempt of a user that no longer exists is a tagged error, not an exception" do
      user = user_fixture()
      Repo.delete!(user)

      assert {:error, %Ecto.Changeset{errors: errors}} =
               Attempts.create(session_fixture(), %{
                 binding: "b-gone-user",
                 environment: :demo,
                 intent: :link,
                 user: user
               })

      assert Keyword.has_key?(errors, :user_uuid)
    end

    test "the binding is kept only as its hash" do
      attempt = create!()
      assert attempt.binding_hash == Attempts.binding_hash(@binding)
      refute raw_row(attempt) =~ @binding
    end

    test "lives for the attempt lifetime" do
      now = ~U[2026-01-01 10:00:00.000000Z]
      attempt = create!(%{now: now})
      assert DateTime.diff(attempt.expires_at, now) == Attempts.lifetime_seconds()
    end

    test "an earlier attempt of the same browser binding is replaced" do
      first = create!()
      second = create!()

      assert Repo.get(Attempt, first.uuid) == nil
      assert Repo.get(Attempt, second.uuid)
      assert Repo.aggregate(Attempt, :count) == 1
    end

    test "a verified attempt, whose finish token is on its way, is not replaced by a new click" do
      first = create!()

      {:ok, token} =
        Attempts.record_verified(first, %PhoenixKitAuthSmartID.Identity{
          canonical: "PNOEE-39999999999",
          country: "EE",
          certificate_level: "QUALIFIED",
          environment: :demo
        })

      second = create!()

      assert Repo.get(Attempt, first.uuid)
      assert Repo.get(Attempt, second.uuid)
      assert {:ok, %Attempt{}} = Attempts.consume_finish_token(token, @binding)
    end

    test "a link attempt needs a user and keeps it" do
      assert {:error, :user_required} =
               Attempts.create(session_fixture(), %{
                 binding: "b-link",
                 environment: :demo,
                 intent: :link
               })

      user = user_fixture()
      attempt = create!(%{intent: :link, user: user})
      assert attempt.user_uuid == user.uuid
      assert attempt.intent == :link
    end

    test "return_to is kept as given, within a bound" do
      attempt = create!(%{return_to: "/orders?x=1"})
      assert attempt.return_to == "/orders?x=1"

      assert {:error, :return_to_too_long} =
               Attempts.create(session_fixture(), %{
                 binding: "b-long",
                 environment: :demo,
                 return_to: String.duplicate("a", 2001)
               })
    end

    test "every attempt gets its own RP challenge from the session it was given" do
      a = create!(%{binding: "b-1"}, session_fixture())
      b = create!(%{binding: "b-2"}, session_fixture())
      refute Repo.get!(Attempt, a.uuid).rp_challenge == Repo.get!(Attempt, b.uuid).rp_challenge
    end
  end

  describe "get_pending_by_binding/2" do
    test "finds the pending attempt of the binding" do
      attempt = create!()
      assert %Attempt{uuid: uuid} = Attempts.get_pending_by_binding(@binding)
      assert uuid == attempt.uuid
    end

    test "nothing for another, empty or missing binding" do
      create!()
      assert Attempts.get_pending_by_binding("another") == nil
      assert Attempts.get_pending_by_binding("") == nil
      assert Attempts.get_pending_by_binding(nil) == nil
    end

    test "nothing once expired or verified" do
      attempt = create!()
      later = DateTime.add(DateTime.utc_now(), Attempts.lifetime_seconds() + 1, :second)
      assert Attempts.get_pending_by_binding(@binding, later) == nil

      {:ok, _token} = Attempts.record_verified(attempt, identity_fixture())
      assert Attempts.get_pending_by_binding(@binding) == nil
    end
  end

  describe "record_verified/3" do
    test "returns a token that is stored only as a SHA-256 hash" do
      {attempt, _identity, token} = verified!()

      assert {:ok, bytes} = Base.url_decode64(token, padding: false)
      assert byte_size(bytes) == 32

      loaded = Repo.get!(Attempt, attempt.uuid)
      assert loaded.status == :verified
      assert loaded.finish_token_hash == :crypto.hash(:sha256, bytes)
      refute raw_row(attempt) =~ token
    end

    test "the result holds the identity hash and names, never the personal code" do
      {attempt, identity, _token} = verified!()
      loaded = Repo.get!(Attempt, attempt.uuid)

      assert {:ok, hash} = PhoenixKitAuthSmartID.Identities.hash(identity)

      assert loaded.result == %{
               "identity_hash" => hash,
               "country" => "EE",
               "given_name" => "TESTA",
               "surname" => "SMART",
               "certificate_level" => "QUALIFIED",
               "environment" => "demo",
               "method" => "smart_id"
             }

      "PNOEE-" <> code = identity.canonical
      refute raw_row(attempt) =~ code
    end

    test "after it the attempt lives only as long as the token" do
      now = ~U[2026-01-01 10:00:00.000000Z]
      attempt = create!(%{now: now})

      {:ok, _} =
        Attempts.record_verified(attempt, identity_fixture(), now: DateTime.add(now, 5, :second))

      assert DateTime.diff(Repo.get!(Attempt, attempt.uuid).expires_at, now) ==
               5 + Attempts.finish_token_seconds()
    end

    test "is refused for another environment, a second time, and after expiry" do
      attempt = create!()

      assert {:error, :environment_mismatch} =
               Attempts.record_verified(attempt, identity_fixture(environment: :prod))

      assert {:ok, _} = Attempts.record_verified(attempt, identity_fixture())
      assert {:error, :not_pending} = Attempts.record_verified(attempt, identity_fixture())

      late = create!(%{binding: "b-late"})
      after_expiry = DateTime.add(DateTime.utc_now(), 400, :second)

      assert {:error, :not_pending} =
               Attempts.record_verified(late, identity_fixture(), now: after_expiry)
    end
  end

  describe "renew_finish_token/2" do
    defp hash, do: Attempts.binding_hash(@binding)

    test "replaces the token once per row read, and moves nothing else" do
      {attempt, _identity, old} = verified!()
      before = Repo.get!(Attempt, attempt.uuid)
      row = Attempts.get_verified_login(hash(), :smart_id)
      assert row.uuid == attempt.uuid

      assert {:ok, new} = Attempts.renew_finish_token(row)
      assert {:error, :not_verified} = Attempts.renew_finish_token(row)

      now = Repo.get!(Attempt, attempt.uuid)
      changed = for k <- Attempt.__schema__(:fields), Map.get(now, k) != Map.get(before, k), do: k
      assert Enum.sort(changed) == [:finish_token_hash, :updated_at]

      assert {:error, :unknown_token} = Attempts.consume_finish_token(old, @binding)
      assert {:ok, _} = Attempts.consume_finish_token(new, @binding)
    end

    test "nothing after the old token was presented" do
      {_attempt, _identity, old} = verified!()
      row = Attempts.get_verified_login(hash(), :smart_id)
      assert {:ok, _} = Attempts.consume_finish_token(old, @binding)

      assert {:error, :not_verified} = Attempts.renew_finish_token(row)
      refute Attempts.get_verified_login(hash(), :smart_id)
    end

    test "neither found nor renewed once its time is up" do
      {_attempt, _identity, _token} = verified!()
      row = Attempts.get_verified_login(hash(), :smart_id)
      late = DateTime.add(DateTime.utc_now(), Attempts.finish_token_seconds() + 1)

      refute Attempts.get_verified_login(hash(), :smart_id, late)
      assert {:error, :not_verified} = Attempts.renew_finish_token(row, late)
    end

    test "only the browser's own sign-in by that method is found, and only when verified" do
      create!()
      refute Attempts.get_verified_login(hash(), :smart_id)
      verified!()

      refute Attempts.get_verified_login(hash(), :mobile_id)
      refute Attempts.get_verified_login(Attempts.binding_hash("another"), :smart_id)
      refute Attempts.get_verified_login(nil, :smart_id)

      Repo.update_all(Attempt, set: [intent: :link, user_uuid: user_fixture().uuid])
      refute Attempts.get_verified_login(hash(), :smart_id)
    end

    test "a row without a token is refused, not renewed" do
      assert {:error, :not_verified} = Attempts.renew_finish_token(create!())
    end
  end

  describe "consume_finish_token/3" do
    test "gives the attempt back and deletes it" do
      {attempt, _identity, token} = verified!(%{return_to: "/after"})

      assert {:ok, %Attempt{} = taken} = Attempts.consume_finish_token(token, @binding)
      assert taken.uuid == attempt.uuid
      assert taken.result["country"] == "EE"
      assert taken.return_to == "/after"
      assert Repo.get(Attempt, attempt.uuid) == nil
    end

    test "a link attempt hands the user back" do
      user = user_fixture()
      {_attempt, _identity, token} = verified!(%{intent: :link, user: user})

      assert {:ok, %Attempt{intent: :link, user_uuid: uuid}} =
               Attempts.consume_finish_token(token, @binding)

      assert uuid == user.uuid
    end

    test "the second use of a token fails" do
      {_attempt, _identity, token} = verified!()
      assert {:ok, _} = Attempts.consume_finish_token(token, @binding)
      assert {:error, :unknown_token} = Attempts.consume_finish_token(token, @binding)
    end

    test "an expired token fails, and is spent by trying" do
      {attempt, _identity, token} = verified!()
      late = DateTime.add(DateTime.utc_now(), Attempts.finish_token_seconds() + 1, :second)

      assert {:error, :confirmation_expired} =
               Attempts.consume_finish_token(token, @binding, late)

      assert Repo.get(Attempt, attempt.uuid) == nil
      assert {:error, :unknown_token} = Attempts.consume_finish_token(token, @binding)
    end

    test "a token is valid right up to its time" do
      {_attempt, _identity, token} = verified!()
      almost = DateTime.add(DateTime.utc_now(), Attempts.finish_token_seconds() - 5, :second)
      assert {:ok, _} = Attempts.consume_finish_token(token, @binding, almost)
    end

    test "the wrong binding fails and the token is gone for the right one as well" do
      {_attempt, _identity, token} = verified!()

      assert {:error, :binding_mismatch} =
               Attempts.consume_finish_token(token, "someone-elses-binding")

      assert {:error, :unknown_token} = Attempts.consume_finish_token(token, @binding)
    end

    test "no binding at all fails" do
      {_attempt, _identity, token} = verified!()
      assert {:error, :binding_mismatch} = Attempts.consume_finish_token(token, nil)
    end

    test "a token of one attempt does not open another" do
      {_a, _i, token_a} = verified!(%{binding: "binding-a"})
      {_b, _i, token_b} = verified!(%{binding: "binding-b"})

      assert {:error, :binding_mismatch} = Attempts.consume_finish_token(token_a, "binding-b")
      assert {:ok, attempt} = Attempts.consume_finish_token(token_b, "binding-b")
      assert attempt.binding_hash == Attempts.binding_hash("binding-b")
    end

    test "garbage is an unknown token and changes nothing" do
      {attempt, _identity, token} = verified!()

      for garbage <- [
            "",
            "abc",
            "!!!",
            String.duplicate("A", 43),
            String.duplicate("A", 100),
            nil,
            42,
            :token
          ] do
        assert {:error, :unknown_token} = Attempts.consume_finish_token(garbage, @binding)
      end

      assert Repo.get(Attempt, attempt.uuid)
      assert {:ok, _} = Attempts.consume_finish_token(token, @binding)
    end

    test "a pending attempt has no token to consume" do
      create!()

      assert {:error, :unknown_token} =
               Attempts.consume_finish_token(Attempts.new_binding(), @binding)
    end
  end

  describe "the finish token column" do
    test "two attempts cannot hold the same token hash (unique index)" do
      {first, _i, _t} = verified!(%{binding: "b-u1"})
      second = create!(%{binding: "b-u2"})
      hash = Repo.get!(Attempt, first.uuid).finish_token_hash

      assert_raise Postgrex.Error, ~r/unique_violation/, fn ->
        Repo.update_all(from(a in Attempt, where: a.uuid == ^second.uuid),
          set: [finish_token_hash: hash]
        )
      end
    end
  end

  describe "the Web2App callback" do
    @callback_base "https://www.example.com/phoenix_kit/users/smart-id/callback?value="

    defp callback_attempt!(attrs \\ %{}) do
      value = Attempts.new_callback_value()
      url = @callback_base <> value
      session = session_fixture(initial_callback_url: url)

      attempt =
        create!(Map.merge(%{callback_value: value, binding: @binding}, attrs), session)

      {attempt, value, url}
    end

    test "a callback value is 256 random bits, URL-safe and unpadded, new every time" do
      values = for _ <- 1..20, do: Attempts.new_callback_value()

      assert length(Enum.uniq(values)) == 20

      for value <- values do
        assert value =~ ~r/\A[A-Za-z0-9_-]{43}\z/
        assert byte_size(Base.url_decode64!(value, padding: false)) == 32
      end
    end

    test "create/2 keeps the URL encrypted and only the hash of the value; the attempt is a web2app one" do
      {attempt, value, url} = callback_attempt!()
      raw = raw_row(attempt)

      assert attempt.flow == :web2app
      assert attempt.initial_callback_url == url
      refute raw =~ value
      refute raw =~ "example.com"
      {:ok, bytes} = Base.url_decode64(value, padding: false)

      assert Repo.get!(Attempt, attempt.uuid).callback_value_hash == :crypto.hash(:sha256, bytes)
      assert Repo.get!(Attempt, attempt.uuid).initial_callback_url == url
      refute inspect(Repo.get!(Attempt, attempt.uuid)) =~ value
    end

    test "an attempt without a callback is a qr one and has no hash" do
      attempt = create!()

      assert attempt.flow == :qr
      assert Repo.get!(Attempt, attempt.uuid).callback_value_hash == nil
      assert Repo.get!(Attempt, attempt.uuid).initial_callback_url == nil
    end

    test "a callback that does not fit the session is refused, and nothing is stored" do
      value = Attempts.new_callback_value()
      other = Attempts.new_callback_value()
      url = @callback_base <> value

      for {attrs, session} <- [
            # a value for a session that has no callback
            {%{callback_value: value}, session_fixture()},
            # a callback URL and no value
            {%{}, session_fixture(initial_callback_url: url)},
            # the value is not the one in the URL
            {%{callback_value: other}, session_fixture(initial_callback_url: url)},
            # not a value at all
            {%{callback_value: "short"},
             session_fixture(initial_callback_url: @callback_base <> "short")},
            # a link attempt is asked the same
            {%{callback_value: other, intent: :link, user: user_fixture()},
             session_fixture(initial_callback_url: url)}
          ] do
        assert {:error, :callback_mismatch} =
                 Attempts.create(
                   session,
                   Map.merge(%{binding: "b-mismatch", environment: :demo}, attrs)
                 )
      end

      assert Repo.aggregate(Attempt, :count) == 0
    end

    test "take_callback/2 takes the attempt out once, of either intent" do
      for attrs <- [%{}, %{intent: :link, user: user_fixture()}] do
        {attempt, value, _url} = callback_attempt!(attrs)

        assert {:ok, taken} = Attempts.take_callback(value)
        assert taken.uuid == attempt.uuid
        assert {taken.intent, taken.user_uuid} == {attempt.intent, attempt.user_uuid}
        assert taken.session_secret == attempt.session_secret
        assert taken.initial_callback_url == attempt.initial_callback_url
        assert Repo.aggregate(Attempt, :count) == 0

        assert {:error, :unknown_callback} = Attempts.take_callback(value)
      end
    end

    test "bound_to?/2 is for the binding of the attempt only" do
      {_attempt, value, _url} = callback_attempt!()
      {:ok, taken} = Attempts.take_callback(value)

      assert Attempts.bound_to?(taken, @binding)
      for other <- ["another-binding", nil, ""], do: refute(Attempts.bound_to?(taken, other))
    end

    test "a value that is not one, or is unknown, consumes nothing" do
      {_attempt, value, _url} = callback_attempt!()

      for presented <- [Attempts.new_callback_value(), "short", nil, ["a"], value <> "A"] do
        assert {:error, :unknown_callback} = Attempts.take_callback(presented)
      end

      assert Repo.aggregate(Attempt, :count) == 1
      assert {:ok, _} = Attempts.take_callback(value)
    end

    test "an attempt that is late or already verified is not the callback's" do
      {_late, late_value, _} = callback_attempt!(%{binding: "b-late"})
      Repo.update_all(Attempt, set: [expires_at: DateTime.add(DateTime.utc_now(), -1, :second)])
      assert {:error, :unknown_callback} = Attempts.take_callback(late_value)

      {done, done_value, _} = callback_attempt!(%{binding: "b-done"})
      {:ok, _token} = Attempts.record_verified(done, identity_fixture())
      assert {:error, :unknown_callback} = Attempts.take_callback(done_value)
      assert Repo.get!(Attempt, done.uuid).status == :verified
    end

    test "of the callback and record_verified exactly one gets the attempt" do
      {attempt, value, _url} = callback_attempt!()

      assert {:ok, _} = Attempts.take_callback(value)
      assert {:error, :not_pending} = Attempts.record_verified(attempt, identity_fixture())

      {second, value, _url} = callback_attempt!(%{binding: "b-second"})
      assert {:ok, _token} = Attempts.record_verified(second, identity_fixture())
      assert {:error, :unknown_callback} = Attempts.take_callback(value)
    end

    test "of two concurrent callbacks exactly one gets the attempt" do
      {_attempt, value, _url} = callback_attempt!()
      parent = self()

      results =
        1..8
        |> Enum.map(fn _ ->
          Task.async(fn ->
            SQL.Sandbox.allow(Repo, parent, self())
            Attempts.take_callback(value)
          end)
        end)
        |> Task.await_many()

      assert Enum.count(results, &match?({:ok, _}, &1)) == 1
      assert Enum.count(results, &(&1 == {:error, :unknown_callback})) == 7
    end

    test "the expectation of a callback attempt offers the flow type of the completer, with the URL" do
      {attempt, _value, url} = callback_attempt!()
      attempt = Repo.get!(Attempt, attempt.uuid)

      assert {:ok, %{flow_types: ["QR"], callback_url: ^url}} = Attempts.expectation(attempt)

      assert {:ok, %{flow_types: ["Web2App"], callback_url: ^url}} =
               Attempts.expectation(attempt, flow_types: ["Web2App"])
    end

    test "verified_result/2 is what record_verified/3 stores, without the personal code" do
      attempt = create!()
      identity = identity_fixture()

      assert {:ok, result} = Attempts.verified_result(attempt, identity)
      {:ok, _token} = Attempts.record_verified(attempt, identity)
      assert Repo.get!(Attempt, attempt.uuid).result == result
      refute inspect(result) =~ "40404040009"

      assert {:error, :environment_mismatch} =
               Attempts.verified_result(attempt, %{identity | environment: :prod})
    end
  end

  describe "expectation/2" do
    test "is built from what was stored for the attempt" do
      session = session_fixture()
      attempt = Repo.get!(Attempt, create!(%{}, session).uuid)

      assert {:ok, %Expectation{} = expected} = Attempts.expectation(attempt)
      assert expected.environment == :demo
      assert expected.rp_challenge == session.rp_challenge
      assert expected.interactions == session.interactions
      assert expected.rp_name == "DEMO"
      assert expected.flow_types == ["QR"]
      assert expected.hash_algorithm == "SHA-512"
      assert expected.allowed_countries == ["EE", "LV", "LT"]
    end

    test "countries can be given" do
      attempt = create!()

      assert {:ok, %{allowed_countries: ["EE"]}} =
               Attempts.expectation(attempt, allowed_countries: ["EE"])
    end

    test "an attempt whose secrets cannot be read gives an error, not an empty challenge" do
      attempt = create!()
      assert {:error, :attempt_unreadable} = Attempts.expectation(%{attempt | rp_challenge: nil})
    end
  end

  describe "expiry" do
    test "sweep_expired deletes the attempts whose time is up and only them" do
      old = create!(%{binding: "b-old", now: DateTime.add(DateTime.utc_now(), -1000, :second)})
      fresh = create!(%{binding: "b-fresh"})

      assert Attempts.sweep_expired() == 1
      assert Repo.get(Attempt, old.uuid) == nil
      assert Repo.get(Attempt, fresh.uuid)
    end

    test "the Oban worker runs the sweep" do
      old = create!(%{binding: "b-old", now: DateTime.add(DateTime.utc_now(), -1000, :second)})
      assert :ok = SweepAttempts.perform(%Oban.Job{})
      assert Repo.get(Attempt, old.uuid) == nil
    end

    test "the module schedules the worker" do
      assert {"*/10 * * * *", SweepAttempts} in PhoenixKitAuthSmartID.oban_crons()
    end

    test "discard leaves a row that has been verified: the person has confirmed" do
      attempt = create!()
      {:ok, _token} = Attempts.record_verified(attempt, identity_fixture())

      assert :ok = Attempts.discard(attempt)
      assert :ok = Attempts.discard_abandoned(attempt)
      assert Repo.get(Attempt, attempt.uuid).status == :verified
    end

    test "an abandoned attempt is deleted, unless another process claimed it since" do
      attempt = create!()
      now = DateTime.utc_now()
      first = Attempts.claim_pending(attempt.uuid, now)
      second = Attempts.claim_pending(attempt.uuid, DateTime.add(now, 1, :second))

      assert first.uuid == attempt.uuid
      assert first.session_secret == attempt.session_secret

      assert :ok = Attempts.discard_abandoned(first)
      assert Repo.get(Attempt, attempt.uuid)

      assert :ok = Attempts.discard_abandoned(second)
      assert Repo.get(Attempt, attempt.uuid) == nil
    end

    test "only a pending, unexpired attempt can be claimed" do
      attempt = create!()
      late = DateTime.add(DateTime.utc_now(), 3600, :second)

      assert Attempts.claim_pending(attempt.uuid, late) == nil
      {:ok, _token} = Attempts.record_verified(attempt, identity_fixture())
      assert Attempts.claim_pending(attempt.uuid) == nil
      assert Attempts.claim_pending("not a uuid") == nil
      assert Attempts.claim_pending(nil) == nil
    end

    test "what the person cancels goes whatever its status, from its own browser only" do
      for status <- [:pending, :verified] do
        attempt = create!()
        if status == :verified, do: Attempts.record_verified(attempt, identity_fixture())

        assert :ok = Attempts.cancel_login(attempt.uuid, Attempts.binding_hash("another"))
        assert %{status: ^status} = Repo.get(Attempt, attempt.uuid)

        assert :ok = Attempts.cancel_login(attempt.uuid, attempt.binding_hash)
        refute Repo.get(Attempt, attempt.uuid)
        assert {:error, :not_pending} = Attempts.record_verified(attempt, identity_fixture())
      end
    end

    test "discard deletes one attempt" do
      attempt = create!()
      assert :ok = Attempts.discard(attempt)
      assert Repo.get(Attempt, attempt.uuid) == nil
      assert :ok = Attempts.discard(attempt)
    end
  end

  test "bindings are random and distinct" do
    refute Attempts.new_binding() == Attempts.new_binding()
    assert byte_size(Attempts.new_binding()) >= 43
  end
end
