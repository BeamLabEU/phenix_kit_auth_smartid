defmodule PhoenixKitAuthSmartID.SecretsTest do
  # Nothing secret in inspect output, errors or the settings
  # history. Not async: the module settings go through the shared cache.
  use PhoenixKitAuthSmartID.DataCase, async: false

  alias PhoenixKit.Settings.Queries
  alias PhoenixKitAuthSmartID.Attempts
  alias PhoenixKitAuthSmartID.Identities
  alias PhoenixKitAuthSmartID.Schemas.Attempt
  alias PhoenixKitAuthSmartID.Schemas.Counter
  alias PhoenixKitAuthSmartID.Schemas.LinkedIdentity

  defp refute_leaks(inspected, secrets) do
    for secret <- secrets, is_binary(secret) do
      refute inspected =~ secret,
             "leaked #{String.slice(secret, 0, 12)}... in #{String.slice(inspected, 0, 200)}"
    end
  end

  test "an attempt, fresh from the database and as returned by every function, shows no secret" do
    session = session_fixture()
    binding = Attempts.new_binding()
    user = user_fixture()
    identity = identity_fixture()
    "PNOEE-" <> code = identity.canonical

    {:ok, created} =
      Attempts.create(session, %{
        binding: binding,
        environment: :demo,
        return_to: "/private/return/target"
      })

    loaded = Repo.get!(Attempt, created.uuid)
    {:ok, token} = Attempts.record_verified(created, identity)
    {:ok, consumed} = Attempts.consume_finish_token(token, binding)
    {:ok, expectation} = Attempts.expectation(loaded)

    secrets = [
      session.session_secret,
      session.rp_challenge,
      session.session_id,
      session.session_token,
      binding,
      token,
      code,
      identity.canonical,
      "/private/return/target",
      Base.encode64(Attempts.binding_hash(binding)),
      Base.url_encode64(Attempts.binding_hash(binding), padding: false)
    ]

    for value <- [created, loaded, consumed, expectation, user] do
      refute_leaks(inspect(value, limit: :infinity, structs: true), secrets)
    end

    # the verified result may not be printed, and it carries the identity hash
    assert consumed.result["identity_hash"]
    refute_leaks(inspect(consumed, limit: :infinity), [consumed.result["identity_hash"]])
  end

  test "a linked identity shows no identity hash, and no code ever existed in it" do
    user = user_fixture()
    identity = identity_fixture()
    {:ok, link} = Identities.link(user, identity, :demo)
    {:ok, hash} = Identities.hash(identity)

    for value <- [link, Repo.get!(LinkedIdentity, link.uuid), Identities.list_for_user(user)] do
      refute_leaks(inspect(value, limit: :infinity), [hash, identity.canonical])
    end
  end

  test "the verified identity struct hides the personal code" do
    identity = identity_fixture()
    refute_leaks(inspect(identity), [identity.canonical])
  end

  test "a changeset error from a failed link does not print the hash" do
    user = user_fixture()
    identity = identity_fixture()
    {:ok, hash} = Identities.hash(identity)
    Repo.delete!(user)

    assert {:error, %Ecto.Changeset{} = changeset} = Identities.link(user, identity, :demo)
    refute_leaks(inspect(changeset, limit: :infinity), [hash, identity.canonical])
  end

  test "a counter row has nothing secret to show" do
    :ok = PhoenixKitAuthSmartID.Limits.reserve_session(:demo, :smart_id, cap: 5)
    [counter] = Repo.all(Counter)
    assert inspect(counter) =~ "count"
  end

  test "the production RP UUID is neither in inspect output nor in the settings history in the clear" do
    uuid = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
    :ok = PhoenixKitAuthSmartID.Settings.set_prod_rp_uuid(uuid)
    :ok = PhoenixKitAuthSmartID.Settings.set_prod_rp_name("Shop")
    {:ok, config} = PhoenixKitAuthSmartID.Settings.client_config(:prod)

    refute_leaks(inspect(config, limit: :infinity), [uuid])

    setting = Queries.get_setting_by_key("auth_smartid_prod_rp_uuid")
    refute_leaks(inspect(setting), [uuid])
    assert String.starts_with?(setting.value, "enc:v1:")

    history = PhoenixKit.Settings.history("auth_smartid_prod_rp_uuid")
    refute_leaks(inspect(history, limit: :infinity), [uuid])
  end

  test "log lines of a refused start carry no secret" do
    import ExUnit.CaptureLog
    session = session_fixture()

    previous = Application.get_env(:phoenix_kit_auth_smartid, :identity_key)
    on_exit(fn -> Application.put_env(:phoenix_kit_auth_smartid, :identity_key, previous) end)
    Application.delete_env(:phoenix_kit_auth_smartid, :identity_key)

    # the settings log the missing key once per VM: forget that, or an earlier
    # test may have used the one line up and this log would be empty
    :persistent_term.erase({PhoenixKitAuthSmartID.Settings, :identity_key_logged})

    log =
      capture_log(fn ->
        assert {:error, :identity_key_missing} =
                 Attempts.create(session, %{binding: "b-log", environment: :prod})
      end)

    # the canary: the refusal did log something
    assert log =~ "no identity key"
    refute_leaks(log, [session.session_secret, session.rp_challenge, session.session_token])
  end
end
