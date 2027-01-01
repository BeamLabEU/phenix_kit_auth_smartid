defmodule PhoenixKitAuthSmartID.IdentitiesNoKeyTest do
  # Not async: it removes the identity key from the application environment.
  use PhoenixKitAuthSmartID.DataCase, async: false

  alias PhoenixKitAuthSmartID.Attempts
  alias PhoenixKitAuthSmartID.Identities

  setup do
    previous = Application.get_env(:phoenix_kit_auth_smartid, :identity_key)
    previous_os = System.get_env("SMART_ID_IDENTITY_KEY")
    Application.delete_env(:phoenix_kit_auth_smartid, :identity_key)
    System.delete_env("SMART_ID_IDENTITY_KEY")

    on_exit(fn ->
      Application.put_env(:phoenix_kit_auth_smartid, :identity_key, previous)
      if previous_os, do: System.put_env("SMART_ID_IDENTITY_KEY", previous_os)
    end)
  end

  test "nothing can be hashed, linked or found, in demo or prod" do
    user = user_fixture()

    for env <- [:demo, :prod] do
      identity = identity_fixture(environment: env)
      assert {:error, :identity_key_missing} = Identities.hash(identity)
      assert {:error, :identity_key_missing} = Identities.find_user(identity)
      assert {:error, :identity_key_missing} = Identities.link(user, identity, env)
    end

    assert Identities.list_for_user(user) == []
  end

  test "an identity stored while there was a key is counted and removed without it" do
    user = user_fixture()
    Application.put_env(:phoenix_kit_auth_smartid, :identity_key, String.duplicate("k", 40))
    {:ok, _} = Identities.link(user, identity_fixture(), :demo)
    Application.delete_env(:phoenix_kit_auth_smartid, :identity_key)

    assert PhoenixKitAuthSmartID.sign_in_credentials(user.uuid, :count) == 1
    assert PhoenixKitAuthSmartID.sign_in_credentials(user.uuid, :end) == 1
    assert Identities.list_for_user(user) == []
  end

  test "in the prod environment the module refuses to work without the key: no attempt is created" do
    assert {:error, :identity_key_missing} = Attempts.ready?(:prod)

    assert {:error, :identity_key_missing} =
             Attempts.create(session_fixture(), %{binding: "b-prod-nokey", environment: :prod})

    assert Repo.aggregate(PhoenixKitAuthSmartID.Schemas.Attempt, :count) == 0
  end

  test "a verified result cannot be recorded without the key either" do
    key = String.duplicate("k", 40)
    Application.put_env(:phoenix_kit_auth_smartid, :identity_key, key)

    {:ok, attempt} =
      Attempts.create(session_fixture(), %{binding: "b-late-loss", environment: :demo})

    Application.delete_env(:phoenix_kit_auth_smartid, :identity_key)

    assert {:error, :identity_key_missing} = Attempts.record_verified(attempt, identity_fixture())
  end
end
