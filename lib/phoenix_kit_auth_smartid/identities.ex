defmodule PhoenixKitAuthSmartID.Identities do
  @moduledoc """
  Linked identities: which verified Smart-ID identity belongs to which user.

  Identities are stored and looked up by `PhoenixKitAuthSmartID.IdentityHash`
  only. The key comes from `PhoenixKitAuthSmartID.Settings.identity_key/0`; without
  it every function here answers `{:error, :identity_key_missing}`, in every
  environment.

  One identity belongs to one account: the unique index on `identity_hash`
  decides, and the loser of a race gets a tagged error, never an update of the
  existing row.

  ## One identity, however it was proved

  The hash is of `PNO<CC>-<code>` and nothing else, so the same person is ONE
  identity whether Smart-ID or Mobile-ID proved it: a link made by one method
  lets the account sign in by the other (when that method is on), linking by
  the other method for the same account refreshes the link, for another account
  it is `:linked_to_other_user`, and removing the link removes both ways. The
  `method` column records the method the link was FIRST made with, for
  information: an account linked by Smart-ID can also be reached by Mobile-ID, and
  the other way round. The first sign-in by the other method is told to the
  account's holder (`record_use/3`, `PhoenixKitAuthSmartID.LinkNotices`).
  """

  import Ecto.Query

  alias PhoenixKit.Users.Auth.User
  alias PhoenixKitAuthSmartID.Identity
  alias PhoenixKitAuthSmartID.IdentityHash
  alias PhoenixKitAuthSmartID.Policy
  alias PhoenixKitAuthSmartID.Schemas.LinkedIdentity
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Store

  @type link_error ::
          :identity_key_missing
          | :environment_mismatch
          | :privileged_in_demo
          | :already_linked
          | :linked_to_other_user
          | Ecto.Changeset.t()

  @doc "The keyed hash of a verified identity."
  @spec hash(Identity.t()) :: {:ok, String.t()} | {:error, :identity_key_missing}
  def hash(identity) when is_struct(identity, Identity) do
    with {:ok, key} <- Settings.identity_key(),
         {:ok, hash} <- IdentityHash.compute(identity, key) do
      {:ok, hash}
    else
      {:error, _} -> {:error, :identity_key_missing}
    end
  end

  @doc """
  The user an identity is linked to, or `nil`. Hashes with the environment of
  the identity, so a demo identity never finds a production link.
  """
  @spec find_user(Identity.t()) :: {:ok, User.t() | nil} | {:error, :identity_key_missing}
  def find_user(identity) when is_struct(identity, Identity) do
    with {:ok, hash} <- hash(identity) do
      {:ok, find_user_by_hash(hash)}
    end
  end

  @doc "The user holding `identity_hash`, or `nil`."
  @spec find_user_by_hash(String.t()) :: User.t() | nil
  def find_user_by_hash(identity_hash) when is_binary(identity_hash) do
    Store.one(
      from(l in LinkedIdentity,
        join: u in User,
        on: u.uuid == l.user_uuid,
        where: l.identity_hash == ^identity_hash,
        select: u
      )
    )
  end

  @doc "The links of a user."
  @spec list_for_user(User.t()) :: [LinkedIdentity.t()]
  def list_for_user(%User{uuid: user_uuid}) do
    Store.all(
      from(l in LinkedIdentity, where: l.user_uuid == ^user_uuid, order_by: [asc: l.inserted_at])
    )
  end

  @doc """
  Links `identity`, verified in `environment`, to `user`.

    * `{:error, :environment_mismatch}` when the identity was not verified in
      `environment`;
    * `{:error, :privileged_in_demo}` for an Owner or Admin in the demo
      environment (`PhoenixKitAuthSmartID.Policy`);
    * `{:error, :already_linked}` when this user already holds the identity;
    * `{:error, :linked_to_other_user}` when another account holds it (it is
      never moved).

  Name and country come from the verified identity; the personal code is not
  stored. The insert runs in a savepoint, so a refusal does not abort a
  transaction the caller has open; without one it opens its own.

  Neither this nor `find_user/1` applies `PhoenixKitAuthSmartID.Policy` at sign-in
  time; the caller of a sign-in must (`link/3` does it for linking).
  """
  @spec link(User.t(), Identity.t(), :demo | :prod) ::
          {:ok, LinkedIdentity.t()} | {:error, link_error()}
  def link(%User{} = user, identity, environment)
      when is_struct(identity, Identity) and environment in [:demo, :prod] do
    with :ok <- check_environment(identity.environment, environment),
         :ok <- Policy.check(user, environment),
         {:ok, hash} <- hash(identity) do
      insert_link(user, %{
        identity_hash: hash,
        environment: identity.environment,
        country: identity.country,
        given_name: identity.given_name,
        surname: identity.surname,
        certificate_level: identity.certificate_level,
        method: identity.method
      })
    end
  end

  @doc """
  Links the identity of a VERIFIED LINK ATTEMPT (`result`, the map
  `PhoenixKitAuthSmartID.Attempts.record_link_verified/3` stored: the hash and the
  names, never the personal code) to `user`. The rules of `link/3`, with one
  difference: an identity this user already holds is not an error but a
  refresh of its names, country and level, and a use now.

    * `{:ok, :linked, link}` / `{:ok, :refreshed, link}`;
    * `{:error, :environment_mismatch}` when the result is of another
      environment than `environment`;
    * `{:error, :privileged_in_demo}` (`PhoenixKitAuthSmartID.Policy`);
    * `{:error, :linked_to_other_user}`: another account holds it, and nothing
      is changed.
  """
  @spec link_verified(User.t(), map(), :demo | :prod) ::
          {:ok, :linked | :refreshed, LinkedIdentity.t()}
          | {:error, :environment_mismatch | :privileged_in_demo | :linked_to_other_user}
          | {:error, Ecto.Changeset.t()}
  def link_verified(%User{} = user, %{"identity_hash" => hash} = result, environment)
      when is_binary(hash) and environment in [:demo, :prod] do
    with :ok <- check_result_environment(result, environment),
         :ok <- Policy.check(user, environment) do
      fields = %{
        identity_hash: hash,
        environment: environment,
        country: result["country"],
        given_name: result["given_name"],
        surname: result["surname"],
        certificate_level: result["certificate_level"],
        method: result_method(result)
      }

      case insert_link(user, fields) do
        {:ok, link} -> {:ok, :linked, link}
        {:error, :already_linked} -> refresh(user, fields)
        {:error, _} = refused -> refused
      end
    end
  end

  @doc """
  Removes a user's link to the identity with this `link_uuid`. `:ok`, or
  `{:error, :not_found}` when the user holds no such link.
  """
  @spec unlink(User.t(), String.t()) :: :ok | {:error, :not_found}
  def unlink(%User{uuid: user_uuid}, link_uuid) when is_binary(link_uuid) do
    case Ecto.UUID.cast(link_uuid) do
      {:ok, link_uuid} ->
        {count, _} =
          Store.delete_all(
            from(l in LinkedIdentity, where: l.uuid == ^link_uuid and l.user_uuid == ^user_uuid)
          )

        if count == 1, do: :ok, else: {:error, :not_found}

      :error ->
        {:error, :not_found}
    end
  end

  @doc """
  Whether the database has the table of identities. It is asked of the catalogue and not by a
  query that fails: behind a pooler a connection can have a `search_path` that does not lead
  to a table which is there and full. In whichever schema: with a second installation in the
  same database, one where this module was never set up is told `true`, and the query that
  follows raises. That is the safe side, and setting the module up ends it.
  """
  @spec set_up?() :: boolean()
  def set_up? do
    table = LinkedIdentity.__schema__(:source)

    Store.exists?(
      from(c in "pg_class",
        prefix: "pg_catalog",
        where: c.relname == ^table and c.relkind in ["r", "p"]
      )
    )
  end

  @doc "How many identities the account with this uuid holds, of either environment."
  @spec count_for_user(String.t()) :: non_neg_integer()
  def count_for_user(user_uuid) when is_binary(user_uuid) do
    Store.one(from(l in LinkedIdentity, where: l.user_uuid == ^user_uuid, select: count(l.uuid)))
  end

  @doc """
  Removes every identity of the account with this uuid, and answers how many there were.
  For core, when it ends every way into an account
  (`PhoenixKitAuthSmartID.sign_in_credentials/2`): nobody is told from here.
  """
  @spec unlink_all(String.t()) :: non_neg_integer()
  def unlink_all(user_uuid) when is_binary(user_uuid) do
    {count, _} = Store.delete_all(from(l in LinkedIdentity, where: l.user_uuid == ^user_uuid))
    count
  end

  @doc "Records a sign-in: sets `last_used_at` of the link."
  @spec touch(String.t(), DateTime.t()) :: :ok
  def touch(identity_hash, now \\ DateTime.utc_now()) when is_binary(identity_hash) do
    Store.update_all(
      from(l in LinkedIdentity, where: l.identity_hash == ^identity_hash),
      set: [last_used_at: now]
    )

    :ok
  end

  @doc """
  Records a sign-in by `method`: `touch/2`, and the first time it is the method
  the link was NOT made with, `{:first_use, link}` (once in the life of a link),
  so that the holder can be told that the other way in was used.
  """
  @spec record_use(String.t(), :smart_id | :mobile_id, DateTime.t()) ::
          :ok | {:first_use, LinkedIdentity.t()}
  def record_use(identity_hash, method, now \\ DateTime.utc_now())
      when is_binary(identity_hash) and method in [:smart_id, :mobile_id] do
    :ok = touch(identity_hash, now)

    first_use =
      from(l in LinkedIdentity,
        where:
          l.identity_hash == ^identity_hash and l.method != ^method and
            is_nil(l.other_method_used_at),
        select: l
      )

    case Store.update_all(first_use, set: [other_method_used_at: now]) do
      {1, [link]} -> {:first_use, link}
      _ -> :ok
    end
  end

  defp check_environment(env, env), do: :ok
  defp check_environment(_identity_env, _environment), do: {:error, :environment_mismatch}

  defp check_result_environment(%{"environment" => name}, environment) when is_binary(name),
    do: if(name == Atom.to_string(environment), do: :ok, else: {:error, :environment_mismatch})

  defp check_result_environment(_result, _environment), do: {:error, :environment_mismatch}

  defp insert_link(user, fields) do
    changeset =
      %LinkedIdentity{
        user_uuid: user.uuid,
        identity_hash: fields.identity_hash,
        environment: fields.environment,
        method: fields.method,
        country: fields.country,
        given_name: fields.given_name,
        surname: fields.surname,
        certificate_level: fields.certificate_level,
        last_used_at: DateTime.utc_now()
      }
      |> Ecto.Changeset.change()
      |> Ecto.Changeset.unique_constraint(:identity_hash,
        name: :phoenix_kit_auth_smartid_identities_identity_hash_index
      )
      |> Ecto.Changeset.foreign_key_constraint(:user_uuid,
        name: :phoenix_kit_auth_smartid_identities_user_uuid_fkey
      )

    # The savepoint keeps a transaction of the caller alive after a refusal, and
    # Postgres has savepoints only inside a transaction: the one opened here is
    # for a caller that has none (the profile page), and joins one that is open.
    {:ok, inserted} = Store.transaction(fn -> Store.insert(changeset, mode: :savepoint) end)

    case inserted do
      {:ok, link} -> {:ok, link}
      {:error, %Ecto.Changeset{} = failed} -> link_error(failed, user, fields.identity_hash)
    end
  end

  # The method of a verified result; a result stored by a version that knew
  # only Smart-ID has none.
  defp result_method(%{"method" => "mobile_id"}), do: :mobile_id
  defp result_method(_result), do: :smart_id

  # The names come from the certificate each time: a refresh keeps them current.
  # The level is the one of the method the identity was linked by: the same
  # person who links again by the OTHER method (one identity, two ways to prove
  # it) does not change how the link describes itself.
  defp refresh(user, fields) do
    now = DateTime.utc_now()

    level =
      case Store.get_by(LinkedIdentity, identity_hash: fields.identity_hash, user_uuid: user.uuid) do
        %LinkedIdentity{method: method} when method != fields.method -> :keep
        _ -> fields.certificate_level
      end

    {count, _} =
      Store.update_all(
        from(l in LinkedIdentity,
          where: l.identity_hash == ^fields.identity_hash and l.user_uuid == ^user.uuid
        ),
        set:
          [
            country: fields.country,
            given_name: fields.given_name,
            surname: fields.surname,
            last_used_at: now,
            updated_at: now
          ] ++ if(level == :keep, do: [], else: [certificate_level: level])
      )

    case Store.get_by(LinkedIdentity,
           identity_hash: fields.identity_hash,
           user_uuid: user.uuid
         ) do
      %LinkedIdentity{} = link when count == 1 -> {:ok, :refreshed, link}
      _ -> {:error, :linked_to_other_user}
    end
  end

  defp link_error(%Ecto.Changeset{errors: errors} = changeset, user, hash) do
    if Keyword.has_key?(errors, :identity_hash) do
      case find_user_by_hash(hash) do
        %User{uuid: uuid} when uuid == user.uuid -> {:error, :already_linked}
        _ -> {:error, :linked_to_other_user}
      end
    else
      {:error, changeset}
    end
  end
end
