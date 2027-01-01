defmodule PhoenixKitAuthSmartID.AttemptsMobileIdTest do
  # Mobile-ID attempts: what is stored (and what is not), the expectation built
  # from the row, the lookups that must not mix the two methods, and the result
  # that carries the method.
  use PhoenixKitAuthSmartID.DataCase, async: false

  alias Ecto.Adapters.SQL
  alias PhoenixKitAuthSmartID.Attempts
  alias PhoenixKitAuthSmartID.Identities
  alias PhoenixKitAuthSmartID.Schemas.Attempt
  alias PhoenixKitAuthSmartID.Test.FailingRead
  alias PhoenixKitAuthSmartID.Verifier.Expectation
  alias PhoenixKitAuthSmartID.Verifier.MobileIdExpectation

  defp create(session \\ mobile_id_session_fixture(), attrs \\ %{}) do
    binding = Attempts.new_binding()

    {:ok, attempt} =
      Attempts.create_mobile_id(
        session,
        Map.merge(%{binding: binding, environment: :demo}, attrs)
      )

    {attempt, binding, session}
  end

  defp raw_row(uuid) do
    {:ok, uuid} = Ecto.UUID.dump(uuid)

    %{columns: columns, rows: [row]} =
      SQL.query!(
        Repo,
        "SELECT * FROM #{table("phoenix_kit_auth_smartid_attempts")} WHERE uuid = $1",
        [uuid]
      )

    columns |> Enum.zip(row) |> Map.new()
  end

  describe "create_mobile_id/2" do
    test "stores a Mobile-ID attempt of the phone flow with the session and the expected identity" do
      {attempt, _binding, session} = create()
      row = Repo.get!(Attempt, attempt.uuid)

      assert row.method == :mobile_id
      assert row.flow == :phone
      assert row.intent == :login
      assert row.status == :pending
      assert row.environment == :demo
      assert row.sid_session_id == session.session_id
      assert row.hash_algorithm == "sha256"
      assert row.expected_identity_hash == session.expected_identity_hash
      assert row.rp_name == "DEMO"
      assert row.rp_challenge == Base.encode64(session.hash)
      assert is_nil(row.session_secret) and is_nil(row.session_token)
      assert is_nil(row.device_link_base) and is_nil(row.interactions)
      assert is_nil(row.initial_callback_url) and is_nil(row.callback_value_hash)
      assert DateTime.diff(row.expires_at, DateTime.utc_now()) in 290..300
    end

    test "the hash that is signed is encrypted in the column, and the row has no phone or code" do
      session = mobile_id_session_fixture(canonical: "PNOEE-60001019906")
      {attempt, _binding, _} = create(session)
      row = raw_row(attempt.uuid)

      assert String.starts_with?(row["rp_challenge"], "enc:v1:")
      refute row["rp_challenge"] =~ Base.encode64(session.hash)

      # no column can hold a phone number or a personal code
      assert Enum.sort(Map.keys(row)) ==
               Enum.sort(
                 ~w(binding_hash callback_value_hash device_link_base environment expected_identity_hash
                    expires_at finish_token_hash flow hash_algorithm initial_callback_url inserted_at
                    interactions intent method result return_to rp_challenge rp_name session_secret
                    session_token sid_session_id status updated_at user_uuid uuid)
               )

      everything = row |> Map.values() |> Enum.map_join(" ", &inspect/1)
      refute everything =~ "60001019906"
    end

    test "the expected identity hash is the keyed one, never the canonical identity" do
      session = mobile_id_session_fixture(canonical: "PNOEE-60001019906")
      {attempt, _, _} = create(session)
      row = raw_row(attempt.uuid)

      assert String.starts_with?(row["expected_identity_hash"], "v1:")
      refute inspect(row) =~ "PNOEE-60001019906"
    end

    test "refuses what a Smart-ID attempt refuses: no binding, a link without a user, a long return_to" do
      session = mobile_id_session_fixture()

      assert {:error, :binding_required} =
               Attempts.create_mobile_id(session, %{environment: :demo})

      assert {:error, :user_required} =
               Attempts.create_mobile_id(session, %{
                 binding: "b",
                 environment: :demo,
                 intent: :link
               })

      assert {:error, :return_to_too_long} =
               Attempts.create_mobile_id(session, %{
                 binding: "b",
                 environment: :demo,
                 return_to: String.duplicate("a", 2001)
               })
    end

    test "a link attempt belongs to the user and the session" do
      user = user_fixture()
      session = mobile_id_session_fixture()

      assert {:ok, link} =
               Attempts.create_mobile_id(session, %{
                 binding_hash: Attempts.binding_hash("the session"),
                 environment: :demo,
                 intent: :link,
                 user: user
               })

      assert link.intent == :link and link.user_uuid == user.uuid
      assert Attempts.get_pending_link(user.uuid, link.binding_hash).uuid == link.uuid
    end

    test "starting a Mobile-ID sign-in replaces the pending attempt of the same browser, of either method" do
      binding = Attempts.new_binding()
      {:ok, smart} = Attempts.create(session_fixture(), %{binding: binding, environment: :demo})

      {:ok, mobile} =
        Attempts.create_mobile_id(mobile_id_session_fixture(), %{
          binding: binding,
          environment: :demo
        })

      refute Repo.get(Attempt, smart.uuid)
      assert Repo.get(Attempt, mobile.uuid)

      {:ok, smart2} = Attempts.create(session_fixture(), %{binding: binding, environment: :demo})
      refute Repo.get(Attempt, mobile.uuid)
      assert Repo.get(Attempt, smart2.uuid)
    end

    test "fails without the identity key, before anything is stored" do
      session = mobile_id_session_fixture()
      previous = Application.get_env(:phoenix_kit_auth_smartid, :identity_key)
      Application.delete_env(:phoenix_kit_auth_smartid, :identity_key)
      on_exit(fn -> Application.put_env(:phoenix_kit_auth_smartid, :identity_key, previous) end)

      assert {:error, :identity_key_missing} =
               Attempts.create_mobile_id(session, %{binding: "b", environment: :demo})

      assert Repo.aggregate(Attempt, :count) == 0
    end
  end

  describe "lookups" do
    test "the QR page finds a Smart-ID attempt and the phone page a Mobile-ID one, never the other's" do
      {mobile, binding, _} = create()
      hash = Attempts.binding_hash(binding)

      assert Attempts.get_pending_by_binding_hash(hash, DateTime.utc_now(), :mobile_id).uuid ==
               mobile.uuid

      assert is_nil(Attempts.get_pending_by_binding_hash(hash))
      assert is_nil(Attempts.get_pending_by_binding_hash(hash, DateTime.utc_now(), :smart_id))

      smart_binding = Attempts.new_binding()

      {:ok, smart} =
        Attempts.create(session_fixture(), %{binding: smart_binding, environment: :demo})

      smart_hash = Attempts.binding_hash(smart_binding)

      assert Attempts.get_pending_by_binding_hash(smart_hash).uuid == smart.uuid

      assert is_nil(
               Attempts.get_pending_by_binding_hash(smart_hash, DateTime.utc_now(), :mobile_id)
             )

      assert Attempts.get_pending_by_binding(smart_binding).uuid == smart.uuid
      assert is_nil(Attempts.get_pending_by_binding(binding))
    end

    test "an unknown method finds nothing" do
      {_, binding, _} = create()

      assert is_nil(
               Attempts.get_pending_by_binding_hash(
                 Attempts.binding_hash(binding),
                 DateTime.utc_now(),
                 :telepathy
               )
             )
    end
  end

  describe "expectation/2" do
    test "gives the verifier the hash that was sent, its type, the expected identity and the key" do
      {attempt, _, session} = create()
      loaded = Repo.get!(Attempt, attempt.uuid)

      assert {:ok, %MobileIdExpectation{} = expectation} = Attempts.expectation(loaded)
      assert expectation.environment == :demo
      assert expectation.hash == session.hash
      assert expectation.hash_type == :sha256
      assert expectation.expected_identity_hash == session.expected_identity_hash
      assert expectation.allowed_countries == PhoenixKitAuthSmartID.Settings.allowed_countries()
      {:ok, key} = PhoenixKitAuthSmartID.Settings.identity_key()
      assert expectation.identity_key == key
    end

    test "the allowed countries can be given" do
      {attempt, _, _} = create()

      assert {:ok, %{allowed_countries: ["LT"]}} =
               Attempts.expectation(attempt, allowed_countries: ["LT"])
    end

    test "countries that cannot be read are said to be that, and not to be none" do
      {mobile_id, _, _} = create()

      {:ok, smart_id} =
        Attempts.create(session_fixture(), %{
          binding: Attempts.new_binding(),
          environment: :demo
        })

      for attempt <- [mobile_id, smart_id] do
        ask = fn ->
          PhoenixKit.Cache.clear(:settings)
          Attempts.expectation(attempt)
        end

        {{:ok, _expectation}, keys} = FailingRead.reads(ask)
        nth = Enum.find_index(keys, &(&1 == "auth_smartid_allowed_countries")) + 1

        for how <- [:raise, :exit],
            do: assert(FailingRead.fail(nth, ask, how) == {:error, :settings_unreadable})
      end
    end

    test "every hash type comes back as its atom" do
      for type <- [:sha256, :sha384, :sha512] do
        {attempt, _, _} = create(mobile_id_session_fixture(hash_type: type))
        assert {:ok, %{hash_type: ^type}} = Attempts.expectation(attempt)
      end
    end

    test "a row that cannot be read is :attempt_unreadable, not a crash" do
      {attempt, _, _} = create()

      for broken <- [
            %{attempt | rp_challenge: nil},
            %{attempt | rp_challenge: "!!not base64!!"},
            %{attempt | expected_identity_hash: nil},
            %{attempt | hash_algorithm: "md5"},
            %{attempt | hash_algorithm: nil}
          ] do
        assert {:error, :attempt_unreadable} = Attempts.expectation(broken)
      end
    end

    test "a Smart-ID attempt still gives the Smart-ID expectation" do
      {:ok, attempt} =
        Attempts.create(session_fixture(), %{binding: Attempts.new_binding(), environment: :demo})

      assert {:ok, %Expectation{}} = Attempts.expectation(attempt)
    end
  end

  describe "the result carries the method" do
    test "a Mobile-ID identity is recorded on a Mobile-ID attempt, with its method" do
      {attempt, binding, _} = create()
      identity = identity_fixture(method: :mobile_id, certificate_level: "MOBILE_ID")

      assert {:ok, token} = Attempts.record_verified(attempt, identity)
      assert {:ok, consumed} = Attempts.consume_finish_token(token, binding)
      assert consumed.method == :mobile_id
      assert consumed.result["method"] == "mobile_id"
      assert consumed.result["certificate_level"] == "MOBILE_ID"
      assert String.starts_with?(consumed.result["identity_hash"], "v1:")
    end

    test "a Smart-ID attempt's result says smart_id" do
      binding = Attempts.new_binding()
      {:ok, attempt} = Attempts.create(session_fixture(), %{binding: binding, environment: :demo})
      {:ok, token} = Attempts.record_verified(attempt, identity_fixture())
      {:ok, consumed} = Attempts.consume_finish_token(token, binding)
      assert consumed.result["method"] == "smart_id"
    end

    test "an identity of the other method is never recorded on an attempt" do
      {mobile, _, _} = create()

      assert {:error, :method_mismatch} = Attempts.record_verified(mobile, identity_fixture())

      {:ok, smart} =
        Attempts.create(session_fixture(), %{binding: Attempts.new_binding(), environment: :demo})

      assert {:error, :method_mismatch} =
               Attempts.record_verified(smart, identity_fixture(method: :mobile_id))

      assert {:error, :method_mismatch} =
               Attempts.verified_result(smart, identity_fixture(method: :mobile_id))

      assert Repo.get!(Attempt, mobile.uuid).status == :pending
      assert Repo.get!(Attempt, smart.uuid).status == :pending
    end

    test "a link attempt takes the result once, for its user" do
      user = user_fixture()

      {:ok, link} =
        Attempts.create_mobile_id(mobile_id_session_fixture(), %{
          binding_hash: Attempts.binding_hash("the session"),
          environment: :demo,
          intent: :link,
          user: user
        })

      identity = identity_fixture(method: :mobile_id, certificate_level: "MOBILE_ID")
      assert :ok = Attempts.record_link_verified(link, identity)
      session = link.binding_hash

      assert {:error, :unknown_attempt} =
               Attempts.consume_link(link.uuid, user_fixture().uuid, session)

      assert {:ok, taken} = Attempts.consume_link(link.uuid, user.uuid, session)
      assert taken.result["method"] == "mobile_id"
      assert {:error, :unknown_attempt} = Attempts.consume_link(link.uuid, user.uuid, session)

      assert {:error, :method_mismatch} =
               Attempts.record_link_verified(link, identity_fixture())
    end

    test "the linked identity records the method of the result" do
      user = user_fixture()
      {attempt, _, _} = create()

      {:ok, result} =
        Attempts.verified_result(
          attempt,
          identity_fixture(method: :mobile_id, certificate_level: "MOBILE_ID")
        )

      assert {:ok, :linked, link} = Identities.link_verified(user, result, :demo)
      assert link.method == :mobile_id
      assert link.certificate_level == "MOBILE_ID"
    end
  end

  describe "secrets" do
    test "nothing of the session shows in inspect output" do
      session = mobile_id_session_fixture(canonical: "PNOEE-60001019906")
      {attempt, binding, _} = create(session)
      loaded = Repo.get!(Attempt, attempt.uuid)
      {:ok, expectation} = Attempts.expectation(loaded)

      secrets = [
        session.session_id,
        Base.encode64(session.hash),
        Base.url_encode64(session.hash, padding: false),
        Base.encode16(session.hash, case: :lower),
        Base.encode16(session.hash),
        session.expected_identity_hash,
        binding,
        "60001019906"
      ]

      for value <- [session, attempt, loaded, expectation] do
        printed = inspect(value, limit: :infinity, structs: true)

        for secret <- secrets do
          refute printed =~ secret,
                 "leaked #{String.slice(secret, 0, 12)} in #{String.slice(printed, 0, 120)}"
        end
      end
    end
  end
end
