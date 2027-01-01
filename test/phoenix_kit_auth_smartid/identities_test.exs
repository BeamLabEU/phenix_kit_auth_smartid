defmodule PhoenixKitAuthSmartID.IdentitiesTest do
  use PhoenixKitAuthSmartID.DataCase, async: true

  alias Ecto.Adapters.SQL
  alias PhoenixKitAuthSmartID.Identities
  alias PhoenixKitAuthSmartID.IdentityHash
  alias PhoenixKitAuthSmartID.Schemas.LinkedIdentity

  @key "smart-id-test-only-identity-hmac-key-0123456789abcdef"

  describe "hash/1" do
    test "is the IdentityHash of the identity with the configured key" do
      identity = identity_fixture()
      assert {:ok, hash} = Identities.hash(identity)
      assert {:ok, ^hash} = IdentityHash.compute(identity, @key)
    end

    test "the environment is inside the hash: the same person in demo and prod differ" do
      demo = identity_fixture(environment: :demo)
      prod = struct!(demo, environment: :prod)

      assert {:ok, a} = Identities.hash(demo)
      assert {:ok, b} = Identities.hash(prod)
      refute a == b
    end
  end

  describe "link/3 and find_user/1" do
    test "links an identity to a user, who is then found by it" do
      user = user_fixture()
      identity = identity_fixture()

      assert {:ok, %LinkedIdentity{} = link} = Identities.link(user, identity, :demo)
      assert link.user_uuid == user.uuid
      assert link.environment == :demo
      assert link.country == "EE"
      assert link.given_name == "TESTA"
      assert link.certificate_level == "QUALIFIED"
      assert link.last_used_at

      assert {:ok, found} = Identities.find_user(identity)
      assert found.uuid == user.uuid
      assert [%{uuid: uuid}] = Identities.list_for_user(user)
      assert uuid == link.uuid
    end

    test "an identity nobody holds finds nobody" do
      assert {:ok, nil} = Identities.find_user(identity_fixture())
    end

    test "the personal code is stored nowhere in the row" do
      user = user_fixture()
      identity = identity_fixture()
      {:ok, link} = Identities.link(user, identity, :demo)

      %{rows: [[json]]} =
        SQL.query!(
          Repo,
          "SELECT row_to_json(t)::text FROM #{table("phoenix_kit_auth_smartid_identities")} t WHERE uuid = $1",
          [Ecto.UUID.dump!(link.uuid)]
        )

      "PNOEE-" <> code = identity.canonical
      refute json =~ code
      refute json =~ identity.canonical
    end

    test "one identity, one account: a second account cannot take it, and it is not moved" do
      first = user_fixture()
      second = user_fixture()
      identity = identity_fixture()

      assert {:ok, _} = Identities.link(first, identity, :demo)
      assert {:error, :linked_to_other_user} = Identities.link(second, identity, :demo)

      assert {:ok, holder} = Identities.find_user(identity)
      assert holder.uuid == first.uuid
      assert Identities.list_for_user(second) == []
      assert Repo.aggregate(LinkedIdentity, :count) == 1
    end

    test "linking the same identity twice to the same user is reported, not duplicated" do
      user = user_fixture()
      identity = identity_fixture()

      assert {:ok, _} = Identities.link(user, identity, :demo)
      assert {:error, :already_linked} = Identities.link(user, identity, :demo)
      assert length(Identities.list_for_user(user)) == 1
    end

    test "a second insert of one identity hash is refused by the database itself" do
      # The unique index is what decides; both inserts here go straight to the
      # table, so no check of this module is involved.
      first = user_fixture()
      second = user_fixture()
      {:ok, hash} = Identities.hash(identity_fixture())

      insert = fn user ->
        Repo.insert(
          Ecto.Changeset.unique_constraint(
            Ecto.Changeset.change(%LinkedIdentity{
              user_uuid: user.uuid,
              identity_hash: hash,
              environment: :demo,
              method: :smart_id
            }),
            :identity_hash,
            name: :phoenix_kit_auth_smartid_identities_identity_hash_index
          )
        )
      end

      assert {:ok, _} = insert.(first)
      assert {:error, %Ecto.Changeset{errors: errors}} = insert.(second)
      assert Keyword.has_key?(errors, :identity_hash)
    end

    test "an identity verified in another environment is not linked" do
      user = user_fixture()

      assert {:error, :environment_mismatch} =
               Identities.link(user, identity_fixture(environment: :prod), :demo)

      assert {:error, :environment_mismatch} =
               Identities.link(user, identity_fixture(environment: :demo), :prod)

      assert Identities.list_for_user(user) == []
    end

    test "an Owner or Admin is not linked in the demo environment" do
      for privileged <- [owner_fixture(), admin_fixture()] do
        assert {:error, :privileged_in_demo} =
                 Identities.link(privileged, identity_fixture(), :demo)

        assert Identities.list_for_user(privileged) == []
      end
    end

    test "demo and prod identities are separate keys of the same person" do
      user = user_fixture()
      demo = identity_fixture()
      prod = struct!(demo, environment: :prod)

      assert {:ok, _} = Identities.link(user, demo, :demo)
      assert {:ok, nil} = Identities.find_user(prod)
    end
  end

  describe "unlink/2 and touch/2" do
    test "a user removes their own link, and only theirs" do
      owner = user_fixture()
      other = user_fixture()
      {:ok, link} = Identities.link(owner, identity_fixture(), :demo)

      assert {:error, :not_found} = Identities.unlink(other, link.uuid)
      assert length(Identities.list_for_user(owner)) == 1

      assert :ok = Identities.unlink(owner, link.uuid)
      assert Identities.list_for_user(owner) == []
      assert {:error, :not_found} = Identities.unlink(owner, link.uuid)
      assert {:error, :not_found} = Identities.unlink(owner, "not-a-uuid")
    end

    test "an unlinked identity can be linked to another account" do
      first = user_fixture()
      second = user_fixture()
      identity = identity_fixture()
      {:ok, link} = Identities.link(first, identity, :demo)
      :ok = Identities.unlink(first, link.uuid)

      assert {:ok, _} = Identities.link(second, identity, :demo)
    end

    test "touch sets last_used_at" do
      user = user_fixture()
      identity = identity_fixture()
      {:ok, link} = Identities.link(user, identity, :demo)
      {:ok, hash} = Identities.hash(identity)

      later = DateTime.add(DateTime.utc_now(), 3600, :second)
      assert :ok = Identities.touch(hash, later)

      assert DateTime.compare(
               Repo.get!(LinkedIdentity, link.uuid).last_used_at,
               link.last_used_at
             ) == :gt
    end
  end

  describe "one identity, however it was proved (Smart-ID and Mobile-ID)" do
    # The decision, tested in every direction: the same person is ONE identity.
    defp pair(overrides \\ []) do
      smart = identity_fixture(overrides)
      mobile = %{smart | method: :mobile_id, certificate_level: "MOBILE_ID"}
      {smart, mobile}
    end

    defp result_of(identity) do
      {:ok, hash} = Identities.hash(identity)

      %{
        "identity_hash" => hash,
        "country" => identity.country,
        "given_name" => identity.given_name,
        "surname" => identity.surname,
        "certificate_level" => identity.certificate_level,
        "environment" => Atom.to_string(identity.environment),
        "method" => Atom.to_string(identity.method)
      }
    end

    test "both methods hash to the same identity" do
      {smart, mobile} = pair()
      assert Identities.hash(smart) == Identities.hash(mobile)
    end

    test "a link made by Smart-ID is found by the Mobile-ID identity, and the other way round" do
      {smart, mobile} = pair()
      user = user_fixture()
      assert {:ok, _} = Identities.link(user, smart, :demo)
      assert {:ok, %{uuid: uuid}} = Identities.find_user(mobile)
      assert uuid == user.uuid

      {smart2, mobile2} = pair()
      user2 = user_fixture()
      assert {:ok, link} = Identities.link(user2, mobile2, :demo)
      assert link.method == :mobile_id
      assert {:ok, %{uuid: uuid2}} = Identities.find_user(smart2)
      assert uuid2 == user2.uuid
    end

    test "linking again by the other method for the same account refreshes, keeping the method and level of the first" do
      {smart, mobile} = pair()
      user = user_fixture()

      {:ok, first} =
        Identities.link_verified(user, result_of(smart), :demo)
        |> then(fn {:ok, :linked, l} -> {:ok, l} end)

      assert first.method == :smart_id and first.certificate_level == "QUALIFIED"

      renamed = %{mobile | given_name: "RENAMED"}
      assert {:ok, :refreshed, link} = Identities.link_verified(user, result_of(renamed), :demo)

      assert link.uuid == first.uuid
      assert link.method == :smart_id
      assert link.certificate_level == "QUALIFIED"
      assert link.given_name == "RENAMED"
      assert length(Identities.list_for_user(user)) == 1
    end

    test "and the same in the other order: Mobile-ID first, Smart-ID refreshes" do
      {smart, mobile} = pair()
      user = user_fixture()
      {:ok, :linked, first} = Identities.link_verified(user, result_of(mobile), :demo)
      assert first.method == :mobile_id and first.certificate_level == "MOBILE_ID"

      assert {:ok, :refreshed, link} = Identities.link_verified(user, result_of(smart), :demo)
      assert link.method == :mobile_id
      assert link.certificate_level == "MOBILE_ID"
    end

    test "linking again by the SAME method refreshes the level too" do
      {smart, _} = pair()
      user = user_fixture()

      {:ok, :linked, _} =
        Identities.link_verified(user, result_of(%{smart | certificate_level: "OLD"}), :demo)

      assert {:ok, :refreshed, link} = Identities.link_verified(user, result_of(smart), :demo)
      assert link.certificate_level == "QUALIFIED"
    end

    test "another account cannot take the identity by the other method" do
      {smart, mobile} = pair()
      owner = user_fixture()
      other = user_fixture()
      {:ok, :linked, _} = Identities.link_verified(owner, result_of(smart), :demo)

      assert {:error, :linked_to_other_user} =
               Identities.link_verified(other, result_of(mobile), :demo)

      assert {:error, :linked_to_other_user} = Identities.link(other, mobile, :demo)
      assert Identities.list_for_user(other) == []
      assert [%{method: :smart_id}] = Identities.list_for_user(owner)
    end

    test "removing the link removes both ways to sign in" do
      {smart, mobile} = pair()
      user = user_fixture()
      {:ok, :linked, link} = Identities.link_verified(user, result_of(smart), :demo)
      {:ok, :refreshed, _} = Identities.link_verified(user, result_of(mobile), :demo)

      assert :ok = Identities.unlink(user, link.uuid)
      assert {:ok, nil} = Identities.find_user(smart)
      assert {:ok, nil} = Identities.find_user(mobile)
    end

    test "a result stored before Mobile-ID existed (no method) is a Smart-ID one" do
      {smart, _} = pair()
      user = user_fixture()
      result = smart |> result_of() |> Map.delete("method")
      assert {:ok, :linked, link} = Identities.link_verified(user, result, :demo)
      assert link.method == :smart_id
    end

    test "the environment still separates identities of either method" do
      {smart, mobile} = pair(environment: :demo)
      user = user_fixture()
      {:ok, _} = Identities.link(user, smart, :demo)
      assert {:ok, nil} = Identities.find_user(%{mobile | environment: :prod})
    end
  end

  describe "record_use/3" do
    test "tells the first sign-in by the method the link was not made with, once" do
      user = user_fixture()
      {:ok, link} = Identities.link(user, identity_fixture(), :demo)
      assert link.method == :smart_id

      assert Identities.record_use(link.identity_hash, :smart_id) == :ok
      assert {:first_use, %{uuid: uuid}} = Identities.record_use(link.identity_hash, :mobile_id)
      assert uuid == link.uuid
      assert Identities.record_use(link.identity_hash, :mobile_id) == :ok
      assert Identities.record_use(link.identity_hash, :smart_id) == :ok

      assert [%{last_used_at: %DateTime{}}] = Identities.list_for_user(user)
    end
  end
end
