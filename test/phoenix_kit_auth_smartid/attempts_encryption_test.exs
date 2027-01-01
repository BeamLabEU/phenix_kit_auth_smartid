defmodule PhoenixKitAuthSmartID.AttemptsEncryptionTest do
  # Not async: it changes the encryption key configuration of the whole node.
  use PhoenixKitAuthSmartID.DataCase, async: false

  alias PhoenixKit.Integrations.Encryption
  alias PhoenixKitAuthSmartID.Attempts
  alias PhoenixKitAuthSmartID.EncryptedString
  alias PhoenixKitAuthSmartID.Schemas.Attempt
  alias PhoenixKitAuthSmartID.Settings

  @env_keys [
    :integrations_encryption_key,
    :secret_key_base,
    :integration_encryption_enabled,
    :parent_module
  ]

  setup do
    previous = Map.new(@env_keys, &{&1, Application.fetch_env(:phoenix_kit, &1)})

    on_exit(fn ->
      for {key, value} <- previous do
        case value do
          {:ok, v} -> Application.put_env(:phoenix_kit, key, v)
          :error -> Application.delete_env(:phoenix_kit, key)
        end
      end
    end)

    :ok
  end

  defp no_key! do
    Application.delete_env(:phoenix_kit, :integrations_encryption_key)
    Application.delete_env(:phoenix_kit, :secret_key_base)
    Application.delete_env(:phoenix_kit, :parent_module)
    assert Encryption.status() == :disabled_no_key
  end

  test "with a dedicated key an attempt is created" do
    assert Encryption.status() == :dedicated
    assert Attempts.encryption_ready?()
    assert {:ok, _} = Attempts.create(session_fixture(), %{binding: "b-ok", environment: :demo})
  end

  test "with no key at all no attempt is created, and nothing is written" do
    no_key!()

    refute Attempts.encryption_ready?()
    assert {:error, :encryption_unavailable} = Attempts.ready?(:demo)

    assert {:error, :encryption_unavailable} =
             Attempts.create(session_fixture(), %{binding: "b-nokey", environment: :demo})

    assert Repo.aggregate(Attempt, :count) == 0
  end

  test "with encryption switched off no attempt is created" do
    Application.put_env(:phoenix_kit, :integration_encryption_enabled, false)
    assert Encryption.status() == :disabled_explicit

    assert {:error, :encryption_unavailable} =
             Attempts.create(session_fixture(), %{binding: "b-off", environment: :demo})

    assert Repo.aggregate(Attempt, :count) == 0
  end

  test "the legacy secret_key_base fallback is accepted" do
    Application.delete_env(:phoenix_kit, :integrations_encryption_key)
    Application.put_env(:phoenix_kit, :secret_key_base, String.duplicate("s", 64))
    assert Encryption.status() == :legacy_secret_key_base

    assert {:ok, attempt} =
             Attempts.create(session_fixture(), %{binding: "b-legacy", environment: :demo})

    assert Repo.get!(Attempt, attempt.uuid).session_secret
  end

  test "the column type itself will not write plain text when the key is gone (backstop), and its error does not contain the secret" do
    no_key!()

    assert EncryptedString.encrypt("secret") == :error

    error =
      assert_raise ArgumentError, fn ->
        Repo.insert!(%Attempt{
          method: :smart_id,
          flow: :qr,
          intent: :login,
          environment: :demo,
          binding_hash: :crypto.hash(:sha256, "x"),
          session_secret: "plain-secret-in-message",
          status: :pending,
          expires_at: DateTime.add(DateTime.utc_now(), 60, :second)
        })
      end

    refute Exception.message(error) =~ "plain-secret-in-message"
    assert Repo.aggregate(Attempt, :count) == 0
  end

  test "ciphertext produced while the key worked is passed through by the type" do
    {:ok, ciphertext} = EncryptedString.encrypt("secret")
    assert String.starts_with?(ciphertext, "enc:v1:")
    assert {:ok, ^ciphertext} = EncryptedString.dump(ciphertext)
    assert {:ok, "secret"} = EncryptedString.load(ciphertext)
  end

  test "create/2 does not raise when the key disappears after the readiness check" do
    # `ready?/1` is only the early answer; create/2 encrypts for itself and
    # answers with a tuple (no exception, so no value in a crash report).
    no_key!()

    assert {:error, :encryption_unavailable} =
             Attempts.create(session_fixture(), %{binding: "b-gone", environment: :demo})
  end

  test "a stored secret that cannot be decrypted any more loads as nil, never as the ciphertext" do
    {:ok, attempt} = Attempts.create(session_fixture(), %{binding: "b-rot", environment: :demo})

    Application.put_env(
      :phoenix_kit,
      :integrations_encryption_key,
      "another-key-another-key-another-key"
    )

    loaded = Repo.get!(Attempt, attempt.uuid)

    assert loaded.session_secret == nil
    assert loaded.rp_challenge == nil
    assert {:error, :attempt_unreadable} = Attempts.expectation(loaded)
  end

  test "a value stored as plain text is not read back as a secret" do
    assert EncryptedString.load("plain") == {:ok, nil}
    assert EncryptedString.load(nil) == {:ok, nil}
  end

  test "the production RP UUID is not stored without a working key" do
    no_key!()

    assert {:error, :encryption_unavailable} =
             Settings.set_prod_rp_uuid("11111111-2222-4333-8444-555555555555")

    assert {:error, :rp_uuid_missing} = Settings.rp_uuid(:prod)
    assert PhoenixKit.Settings.get_setting("auth_smartid_prod_rp_uuid") == nil
  end

  test "a stored production UUID is unusable, not leaked, when the key later disappears" do
    :ok = Settings.set_prod_rp_uuid("11111111-2222-4333-8444-555555555555")
    no_key!()

    assert {:error, :encryption_unavailable} = Settings.rp_uuid(:prod)
    assert {:error, :encryption_unavailable} = Settings.client_config(:prod)
  end
end
