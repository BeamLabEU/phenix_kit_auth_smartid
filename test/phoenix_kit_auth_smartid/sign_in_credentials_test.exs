defmodule PhoenixKitAuthSmartID.SignInCredentialsTest do
  # Not async: it moves a table away, which locks it for every other test.
  use PhoenixKitAuthSmartID.DataCase, async: false

  import ExUnit.CaptureLog

  alias PhoenixKitAuthSmartID.Attempts
  alias PhoenixKitAuthSmartID.Identities
  alias PhoenixKitAuthSmartID.Schemas.Attempt

  @identities "phoenix_kit_auth_smartid_identities"
  @attempts "phoenix_kit_auth_smartid_attempts"

  test "an account with no identity, and one that does not exist, hold nothing" do
    for uuid <- [user_fixture().uuid, UUIDv7.generate()], action <- [:count, :end] do
      assert PhoenixKitAuthSmartID.sign_in_credentials(uuid, action) == 0
    end
  end

  test "counts and changes nothing, whatever is switched off and whichever environment it is of" do
    user = user_fixture()
    {:ok, _} = Identities.link(user, identity_fixture(environment: :demo), :demo)
    {:ok, _} = Identities.link(user, identity_fixture(environment: :prod), :prod)
    {:ok, _} = Identities.link(user_fixture(), identity_fixture(), :demo)

    refute PhoenixKitAuthSmartID.enabled?()
    assert PhoenixKitAuthSmartID.sign_in_credentials(user.uuid, :count) == 2
    assert PhoenixKitAuthSmartID.sign_in_credentials(user.uuid, :count) == 2
    assert length(Identities.list_for_user(user)) == 2
  end

  test "ends every identity of the account and of no other" do
    user = user_fixture()
    other = user_fixture()
    identity = identity_fixture()
    {:ok, _} = Identities.link(user, identity, :demo)
    {:ok, _} = Identities.link(user, identity_fixture(environment: :prod), :prod)
    {:ok, _} = Identities.link(other, identity_fixture(), :demo)

    assert PhoenixKitAuthSmartID.sign_in_credentials(user.uuid, :end) == 2

    assert {:ok, nil} = Identities.find_user(identity)
    assert PhoenixKitAuthSmartID.sign_in_credentials(user.uuid, :count) == 0
    assert PhoenixKitAuthSmartID.sign_in_credentials(user.uuid, :end) == 0
    assert length(Identities.list_for_user(other)) == 1
  end

  test "ends what the account has begun to connect, so that it cannot be completed after" do
    user = user_fixture()
    other = user_fixture()
    pending = attempt(%{intent: :link, user: user})
    verified = attempt(%{intent: :link, user: user})
    :ok = Attempts.record_link_verified(verified, identity_fixture())
    others = attempt(%{intent: :link, user: other})
    login = attempt(%{})

    assert PhoenixKitAuthSmartID.sign_in_credentials(user.uuid, :count) == 0
    assert Attempts.exists?(pending.uuid)

    # a begun one signs nobody in, so it is not one of the ways in that were ended
    assert PhoenixKitAuthSmartID.sign_in_credentials(user.uuid, :end) == 0

    assert Enum.sort(Repo.all(from(a in Attempt, select: a.uuid))) ==
             Enum.sort([others.uuid, login.uuid])
  end

  for action <- [:count, :end] do
    test "#{action}: a module that was never set up holds nothing" do
      # in no schema: the database may hold a second installation, as one of the suite does
      # that has run with a prefix and without
      %{rows: schemas} =
        Repo.query!(
          "SELECT relnamespace::regnamespace::text FROM pg_class WHERE relname = $1 AND relkind = 'r'",
          [@identities]
        )

      for [schema] <- schemas,
          do: Repo.query!("ALTER TABLE #{schema}.#{@identities} RENAME TO #{@identities}_away")

      assert PhoenixKitAuthSmartID.sign_in_credentials(UUIDv7.generate(), unquote(action)) == 0
    end

    # Core reads a raise as "a way in may remain". An answer of 0 would call the account clean.
    # The table is found in no schema of the connection's `search_path`, and it is there.
    test "#{action}: identities that are out of sight are not identities that are not there" do
      Repo.query!("CREATE SCHEMA smart_id_elsewhere")
      Repo.query!("ALTER TABLE #{table(@identities)} SET SCHEMA smart_id_elsewhere")

      assert_raise Postgrex.Error, ~r/undefined_table/, fn ->
        PhoenixKitAuthSmartID.sign_in_credentials(UUIDv7.generate(), unquote(action))
      end
    end

    test "#{action}: any other failure of the database is no answer" do
      Repo.query!("ALTER TABLE #{table(@identities)} RENAME COLUMN user_uuid TO away")

      assert_raise Postgrex.Error, fn ->
        PhoenixKitAuthSmartID.sign_in_credentials(UUIDv7.generate(), unquote(action))
      end
    end
  end

  test "what cannot be ended whole is no answer: the attempts are gone, an identity is not" do
    user = user_fixture()
    {:ok, _} = Identities.link(user, identity_fixture(), :demo)
    Repo.query!("ALTER TABLE #{table(@attempts)} RENAME TO #{@attempts}_away")

    assert PhoenixKitAuthSmartID.sign_in_credentials(user.uuid, :count) == 1

    assert_raise Postgrex.Error, ~r/undefined_table/, fn ->
      PhoenixKitAuthSmartID.sign_in_credentials(user.uuid, :end)
    end
  end

  # Core writes its entry only once everything has succeeded, and the identities are gone by
  # then whatever comes of the rest.
  test "a removal leaves a line in the log, with no word on whose identity it was" do
    user = user_fixture()
    {:ok, _} = Identities.link(user, identity_fixture(), :demo)
    level = Logger.level()
    Logger.configure(level: :info)
    on_exit(fn -> Logger.configure(level: level) end)

    ended = fn ->
      capture_log(fn -> PhoenixKitAuthSmartID.sign_in_credentials(user.uuid, :end) end)
    end

    log = ended.()
    assert log =~ "1 identity removed from account #{user.uuid}"

    for name <- [identity_fixture().given_name, identity_fixture().surname],
        do: refute(log =~ name)

    refute ended.() =~ "removed from account"
  end

  defp attempt(attrs) do
    {:ok, attempt} =
      Attempts.create(
        session_fixture(),
        Map.merge(
          %{binding: "b-#{System.unique_integer([:positive])}", environment: :demo},
          attrs
        )
      )

    attempt
  end
end
