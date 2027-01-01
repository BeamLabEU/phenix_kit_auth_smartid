defmodule PhoenixKitAuthSmartID.Attempts do
  @moduledoc """
  Sign-in and link attempts: short-lived rows that carry one Smart-ID session
  from "QR shown" to "browser signed in".

  ## Life of an attempt

    1. `create/2` after SK has created the session. The session secret and the
       RP challenge are stored encrypted, and `create/2` refuses when there is no
       working encryption key. Call `ready?/1` first, before the
       paid SK call, so that an unusable setup costs nothing.
    2. `get_pending_by_binding/2` lets a reconnecting page resume the attempt
       instead of creating a new session.
    3. `record_verified/3` stores the verified result (the identity HASH, the
       names and the country, never the personal code) and mints the one-time
       finish token. Only its SHA-256 is stored. The row now lives for
       `finish_token_seconds/0` more.
    4. `consume_finish_token/3` exchanges the token for the attempt exactly once.
       A token whose page is gone is replaced: the page that comes back finds the
       verified attempt (`get_verified_login/3`) and `renew_finish_token/2` gives it a
       new one. The old token is dead from then on, and the attempt lives no longer
       for it.

  ## Link attempts

  An attempt with intent `:link` belongs to a signed-in user (`:user_uuid`) and
  never gets a finish token. `record_link_verified/3` stores the verified result of the
  QR and `consume_link/4` takes it out once, only for that user in the session that
  started it; the profile page does the rest (`PhoenixKitAuthSmartID.Links`). What the app
  link completes is the callback's, as at sign-in (below). Its
  binding is the token of that session (the row keeps the SHA-256, as for a
  browser), and the page finds it again by the user and the session
  (`get_pending_link/3`, `get_verified_link/3`): another session of the same user
  neither sees nor completes it. The lookups by browser binding, which belong to
  the sign-in page, never return a link attempt.

  ## The Web2App callback

  An attempt created with a callback (`:callback_value`, see `create/2`), to sign in or
  to link, serves the QR and the Web2App link of ONE SK session. The callback URL is kept
  encrypted (`:initial_callback_url`), its random value only as a hash.
  `take_callback/2` takes the attempt out by that hash, once, in one
  `DELETE ... RETURNING` that also requires the attempt to be pending: of the
  callback and the poller exactly one gets it. The value is spent by the
  first request that presents it, and judges nothing: whose it was is asked by the caller
  afterwards (`bound_to?/2`), which knows from the `:intent` of the attempt what its
  binding is, the browser's or the token of a session. An unknown, replayed, expired or
  malformed value is `{:error, :unknown_callback}`.

  ## The binding

  The browser holds a random `binding` (`new_binding/0`), kept in the cookie
  session; the row keeps its SHA-256. Whoever presents a finish token must
  present the same binding.

  ## Consuming a token

  One `DELETE ... RETURNING` takes the row out by token hash, so of two
  concurrent requests exactly one gets it. The token is spent by the first
  request that presents it, even when the presenter then fails: a request with
  the right token and the wrong binding gets `{:error, :binding_mismatch}` and
  the token is gone (it is spent first and the binding is compared after), as is a
  token that arrives late (`{:error, :confirmation_expired}`). A wrong or repeated token
  is `{:error, :unknown_token}`. What a page says of them is
  `PhoenixKitAuthSmartID.Web.Reason`'s; the atoms are for logs, as categories.
  """

  import Ecto.Query

  alias PhoenixKit.Users.Auth.User
  alias PhoenixKitAuthSmartID.Client.MobileIdSession
  alias PhoenixKitAuthSmartID.Client.Session
  alias PhoenixKitAuthSmartID.EncryptedString
  alias PhoenixKitAuthSmartID.Identities
  alias PhoenixKitAuthSmartID.Schemas.Attempt
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Store
  alias PhoenixKitAuthSmartID.Verifier.Expectation
  alias PhoenixKitAuthSmartID.Verifier.MobileIdExpectation

  @lifetime_seconds 300
  @finish_token_seconds 60
  @token_bytes 32
  @return_to_max 2000

  @type create_error ::
          :encryption_unavailable
          | :binding_required
          | :identity_key_missing
          | :user_required
          | :callback_mismatch
          | :return_to_too_long
          | Ecto.Changeset.t()

  @doc "How long an attempt lives, in seconds."
  @spec lifetime_seconds() :: pos_integer()
  def lifetime_seconds, do: @lifetime_seconds

  @doc "How long a finish token is valid, in seconds."
  @spec finish_token_seconds() :: pos_integer()
  def finish_token_seconds, do: @finish_token_seconds

  @doc """
  Whether session secrets can be stored encrypted here: the encryption key in
  use is a dedicated one or the legacy `secret_key_base` fallback (never "no
  key", which would store plain text, and never "encryption switched off").
  """
  @spec encryption_ready?() :: boolean()
  def encryption_ready?, do: EncryptedString.key_ready?()

  @doc """
  `:ok` when an attempt can be created and finished: encryption is available
  and the identity hash key is set. Cheap, so call it before asking SK for a
  session.
  """
  @spec ready?(:demo | :prod) :: :ok | {:error, :encryption_unavailable | :identity_key_missing}
  def ready?(environment) when environment in [:demo, :prod] do
    cond do
      not encryption_ready?() -> {:error, :encryption_unavailable}
      match?({:error, _}, Settings.identity_key()) -> {:error, :identity_key_missing}
      true -> :ok
    end
  end

  @doc "A fresh random binding value for the browser (URL-safe, unpadded)."
  @spec new_binding() :: String.t()
  def new_binding, do: random_token()

  @doc "The stored form of a binding: its SHA-256."
  @spec binding_hash(String.t()) :: binary()
  def binding_hash(binding) when is_binary(binding), do: :crypto.hash(:sha256, binding)

  @doc """
  Stores an attempt for a session SK has just created.

  `attrs`:

    * `:binding` (or `:binding_hash`) - the browser's binding value (for a link,
      the session's token), or its `binding_hash/1`; any earlier PENDING attempt with
      the same binding is replaced.
      A LiveView keeps only the hash, never the value
    * `:environment` (required) - `:demo` or `:prod`
    * `:intent` - `:login` (default) or `:link`; a link needs `:user`
    * `:user` - the `PhoenixKit.Users.Auth.User` linking an identity
    * `:callback_value` - the random value of the Web2App callback URL
      (`new_callback_value/0`), which `session.initial_callback_url` must carry:
      the attempt is then a `:web2app` one. Without it the attempt is `:qr` and
      the session must have no callback
    * `:return_to` - untrusted, kept as is for `log_in_user/4` to resolve
    * `:now` - the clock, for tests

  `session` is the `PhoenixKitAuthSmartID.Client.Session` SK answered with.

  The secrets are encrypted here, before any Ecto call, and a missing key gives
  `{:error, :encryption_unavailable}` even if it vanishes after `ready?/1`. The
  struct handed back carries the plain values, like one loaded from the
  database: keep it out of LiveView assigns and sessions (`redact` only hides
  the fields from `inspect/1`).
  """
  @spec create(Session.t(), map()) :: {:ok, Attempt.t()} | {:error, create_error()}
  def create(%Session{} = session, %{environment: environment} = attrs)
      when environment in [:demo, :prod] do
    with {:ok, hash} <- fetch_binding_hash(attrs) do
      do_create(session, environment, hash, attrs)
    end
  end

  defp do_create(session, environment, binding_hash, attrs) do
    intent = Map.get(attrs, :intent, :login)
    user = Map.get(attrs, :user)
    return_to = Map.get(attrs, :return_to)
    now = usec(Map.get(attrs, :now) || DateTime.utc_now())

    with :ok <- ready?(environment),
         :ok <- check_intent(intent, user),
         :ok <- check_return_to(return_to),
         {:ok, callback} <- check_callback(session, Map.get(attrs, :callback_value)),
         {:ok, secret} <- encrypt(session.session_secret),
         {:ok, challenge} <- encrypt(session.rp_challenge),
         {:ok, callback_url} <- encrypt_callback(callback) do
      attempt = %Attempt{
        method: :smart_id,
        flow: if(callback, do: :web2app, else: :qr),
        intent: intent,
        environment: environment,
        user_uuid: user && user.uuid,
        binding_hash: binding_hash,
        sid_session_id: session.session_id,
        device_link_base: session.device_link_base,
        session_token: session.session_token,
        session_secret: secret,
        rp_challenge: challenge,
        rp_name: session.rp_name,
        hash_algorithm: session.hash_algorithm,
        interactions: session.interactions,
        callback_value_hash: callback && callback.hash,
        initial_callback_url: callback_url,
        return_to: return_to,
        status: :pending,
        expires_at: DateTime.add(now, @lifetime_seconds, :second)
      }

      with {:ok, inserted} <- insert_replacing(attempt, binding_hash) do
        # the struct that goes back to the caller carries the plain values, like a loaded one
        {:ok,
         %{
           inserted
           | session_secret: session.session_secret,
             rp_challenge: session.rp_challenge,
             initial_callback_url: session.initial_callback_url
         }}
      end
    end
  end

  @doc """
  Stores a Mobile-ID attempt for a session SK has just created. `attrs` as for
  `create/2` (no callback; a link needs `:user`); `session` is the
  `PhoenixKitAuthSmartID.Client.MobileIdSession`. The hash that the phone signs is
  stored encrypted (like the RP challenge of Smart-ID); the typed phone number
  and personal code are stored nowhere, only the keyed identity hash that the
  certificate must match.
  """
  @spec create_mobile_id(MobileIdSession.t(), map()) ::
          {:ok, Attempt.t()} | {:error, create_error()}
  def create_mobile_id(%MobileIdSession{} = session, %{environment: environment} = attrs)
      when environment in [:demo, :prod] do
    with {:ok, binding_hash} <- fetch_binding_hash(attrs) do
      do_create_mobile_id(session, environment, binding_hash, attrs)
    end
  end

  defp do_create_mobile_id(session, environment, binding_hash, attrs) do
    intent = Map.get(attrs, :intent, :login)
    user = Map.get(attrs, :user)
    return_to = Map.get(attrs, :return_to)
    now = usec(Map.get(attrs, :now) || DateTime.utc_now())

    with :ok <- ready?(environment),
         :ok <- check_intent(intent, user),
         :ok <- check_return_to(return_to),
         {:ok, hash} <- encrypt(Base.encode64(session.hash)) do
      attempt = %Attempt{
        method: :mobile_id,
        flow: :phone,
        intent: intent,
        environment: environment,
        user_uuid: user && user.uuid,
        binding_hash: binding_hash,
        sid_session_id: session.session_id,
        rp_challenge: hash,
        rp_name: session.rp_name,
        hash_algorithm: Atom.to_string(session.hash_type),
        expected_identity_hash: session.expected_identity_hash,
        return_to: return_to,
        status: :pending,
        expires_at: DateTime.add(now, @lifetime_seconds, :second)
      }

      with {:ok, inserted} <- insert_replacing(attempt, binding_hash) do
        {:ok, %{inserted | rp_challenge: Base.encode64(session.hash)}}
      end
    end
  end

  @doc "The unexpired pending attempt with this `uuid`, or `nil`."
  @spec get_pending(String.t(), DateTime.t()) :: Attempt.t() | nil
  def get_pending(uuid, now \\ DateTime.utc_now())

  def get_pending(uuid, now) when is_binary(uuid) do
    case Ecto.UUID.cast(uuid) do
      {:ok, uuid} ->
        Store.one(
          from(a in Attempt,
            where: a.uuid == ^uuid and a.status == :pending and a.expires_at > ^now
          )
        )

      :error ->
        nil
    end
  end

  def get_pending(_uuid, _now), do: nil

  @doc "Whether the row of this attempt is there, whatever its status."
  @spec exists?(String.t()) :: boolean()
  def exists?(uuid) when is_binary(uuid),
    do: Store.exists?(from(a in Attempt, where: a.uuid == ^uuid))

  @doc """
  `get_pending/2` for the process that is going to poll the attempt: it also stamps the
  row (`updated_at`), so that of two pollers of one attempt, which only two nodes can
  have, the one that is left without a page does not delete the row the other still
  works on (`discard_abandoned/1`).
  """
  @spec claim_pending(String.t(), DateTime.t()) :: Attempt.t() | nil
  def claim_pending(uuid, now \\ DateTime.utc_now())

  def claim_pending(uuid, now) when is_binary(uuid) do
    with {:ok, uuid} <- Ecto.UUID.cast(uuid),
         {1, [attempt]} <-
           Store.update_all(
             from(a in Attempt,
               where: a.uuid == ^uuid and a.status == :pending and a.expires_at > ^now,
               select: a
             ),
             set: [updated_at: usec(now)]
           ) do
      attempt
    else
      _ -> nil
    end
  end

  def claim_pending(_uuid, _now), do: nil

  @doc "The unexpired pending sign-in attempt of this browser binding, or `nil`."
  @spec get_pending_by_binding(String.t() | nil, DateTime.t()) :: Attempt.t() | nil
  def get_pending_by_binding(binding, now \\ DateTime.utc_now())

  def get_pending_by_binding(binding, now) when is_binary(binding),
    do: get_pending_by_binding_hash(binding_hash(binding), now)

  def get_pending_by_binding(_binding, _now), do: nil

  @doc """
  Like `get_pending_by_binding/2`, for a binding already reduced to its hash,
  and for the attempt of one `method` (default `:smart_id`): the QR page never
  resumes a Mobile-ID attempt and the other way round.
  """
  @spec get_pending_by_binding_hash(binary(), DateTime.t(), :smart_id | :mobile_id) ::
          Attempt.t() | nil
  def get_pending_by_binding_hash(hash, now \\ DateTime.utc_now(), method \\ :smart_id)

  def get_pending_by_binding_hash(hash, now, method)
      when is_binary(hash) and method in [:smart_id, :mobile_id] do
    Store.one(
      from(a in Attempt,
        where:
          a.binding_hash == ^hash and a.intent == :login and a.status == :pending and
            a.method == ^method and a.expires_at > ^now,
        order_by: [desc: a.inserted_at],
        limit: 1
      )
    )
  end

  def get_pending_by_binding_hash(_hash, _now, _method), do: nil

  @doc """
  The unexpired sign-in attempt of this browser and `method` that is verified and not
  finished yet, or `nil`: its token went to a page that is gone. Only what
  `renew_finish_token/2` needs is loaded.
  """
  @spec get_verified_login(binary() | nil, :smart_id | :mobile_id, DateTime.t()) ::
          Attempt.t() | nil
  def get_verified_login(binding_hash, method, now \\ DateTime.utc_now())

  def get_verified_login(binding_hash, method, now)
      when is_binary(binding_hash) and method in [:smart_id, :mobile_id] do
    Store.one(
      from(a in Attempt,
        where:
          a.binding_hash == ^binding_hash and a.intent == :login and a.status == :verified and
            a.method == ^method and a.expires_at > ^now,
        order_by: [desc: a.inserted_at],
        limit: 1,
        select: struct(a, [:uuid, :finish_token_hash])
      )
    )
  end

  def get_verified_login(_binding_hash, _method, _now), do: nil

  @doc """
  Replaces the finish token of a verified sign-in attempt (`get_verified_login/3`) and
  returns the new one. The update names the token it replaces, so of two pages that read
  the same row exactly one gets a token, and none does once the old one was presented:
  `{:error, :not_verified}`. `expires_at` stays, or a page that reloads would keep a
  confirmed sign-in alive.
  """
  @spec renew_finish_token(Attempt.t(), DateTime.t()) ::
          {:ok, String.t()} | {:error, :not_verified}
  def renew_finish_token(attempt, now \\ DateTime.utc_now())

  def renew_finish_token(%Attempt{uuid: uuid, finish_token_hash: old}, now)
      when is_binary(old) do
    token = random_token()

    {count, _} =
      Store.update_all(
        from(a in Attempt,
          where:
            a.uuid == ^uuid and a.finish_token_hash == ^old and a.intent == :login and
              a.status == :verified and a.expires_at > ^now
        ),
        set: [finish_token_hash: token_hash(token), updated_at: usec(now)]
      )

    if count == 1, do: {:ok, token}, else: {:error, :not_verified}
  end

  def renew_finish_token(%Attempt{}, _now), do: {:error, :not_verified}

  @doc """
  The unexpired pending link attempt that this user started in the session with this
  `binding_hash/1` of its token, or `nil`.
  """
  @spec get_pending_link(String.t(), binary() | nil, DateTime.t()) :: Attempt.t() | nil
  def get_pending_link(user_uuid, binding_hash, now \\ DateTime.utc_now()),
    do: get_link(:pending, user_uuid, binding_hash, now)

  @doc """
  Like `get_pending_link/3`, for one that is verified and waits to be taken by
  `consume_link/4`: the page that was told of it is gone.
  """
  @spec get_verified_link(String.t(), binary() | nil, DateTime.t()) :: Attempt.t() | nil
  def get_verified_link(user_uuid, binding_hash, now \\ DateTime.utc_now()),
    do: get_link(:verified, user_uuid, binding_hash, now)

  defp get_link(status, user_uuid, binding_hash, now)
       when is_binary(user_uuid) and is_binary(binding_hash) do
    case Ecto.UUID.cast(user_uuid) do
      {:ok, user_uuid} ->
        Store.one(
          from(a in Attempt,
            where:
              a.user_uuid == ^user_uuid and a.binding_hash == ^binding_hash and
                a.intent == :link and a.status == ^status and a.expires_at > ^now,
            order_by: [desc: a.inserted_at],
            limit: 1
          )
        )

      :error ->
        nil
    end
  end

  defp get_link(_status, _user_uuid, _binding_hash, _now), do: nil

  @doc """
  What the verifier must find in the response of this attempt
  (`PhoenixKitAuthSmartID.Verifier.Expectation`, or
  `PhoenixKitAuthSmartID.Verifier.MobileIdExpectation` for a Mobile-ID attempt), from the
  data stored when the session was created. `{:error, :attempt_unreadable}` when the
  secrets cannot be decrypted any more (the encryption key changed under a live
  attempt), `{:error, :settings_unreadable}` when the countries cannot be read: that says
  nothing about the country of the person.

  `opts`: `:allowed_countries` (default: the setting) and `:flow_types` (default
  `["QR"]`, the only completion the poller of a page may accept: a Web2App
  completion is the callback's, which passes `["Web2App"]`).
  """
  @spec expectation(Attempt.t(), keyword()) ::
          {:ok, Expectation.t() | MobileIdExpectation.t()}
          | {:error, :attempt_unreadable | :settings_unreadable}
  def expectation(attempt, opts \\ [])

  def expectation(%Attempt{method: :mobile_id} = attempt, opts),
    do: mobile_id_expectation(attempt, opts)

  def expectation(%Attempt{rp_challenge: challenge} = attempt, opts) when is_binary(challenge) do
    with {:ok, countries} <- countries(opts) do
      {:ok,
       %Expectation{
         environment: attempt.environment,
         rp_challenge: challenge,
         interactions: attempt.interactions,
         rp_name: attempt.rp_name,
         flow_types: Keyword.get(opts, :flow_types, ["QR"]),
         callback_url: attempt.initial_callback_url,
         allowed_countries: countries,
         hash_algorithm: attempt.hash_algorithm
       }}
    end
  end

  def expectation(%Attempt{}, _opts), do: {:error, :attempt_unreadable}

  defp mobile_id_expectation(
         %Attempt{rp_challenge: stored, expected_identity_hash: expected} = attempt,
         opts
       )
       when is_binary(stored) and is_binary(expected) do
    with {:ok, hash} <- Base.decode64(stored),
         {:ok, hash_type} <- hash_type(attempt.hash_algorithm),
         {:ok, key} <- Settings.identity_key(),
         {:countries, {:ok, countries}} <- {:countries, countries(opts)} do
      {:ok,
       %MobileIdExpectation{
         environment: attempt.environment,
         hash: hash,
         hash_type: hash_type,
         expected_identity_hash: expected,
         identity_key: key,
         allowed_countries: countries
       }}
    else
      {:countries, unreadable} -> unreadable
      _ -> {:error, :attempt_unreadable}
    end
  end

  defp mobile_id_expectation(%Attempt{}, _opts), do: {:error, :attempt_unreadable}

  defp countries(opts) do
    case Keyword.fetch(opts, :allowed_countries) do
      {:ok, countries} -> {:ok, countries}
      :error -> Settings.fetch_countries()
    end
  end

  defp hash_type("sha256"), do: {:ok, :sha256}
  defp hash_type("sha384"), do: {:ok, :sha384}
  defp hash_type("sha512"), do: {:ok, :sha512}
  defp hash_type(_other), do: :error

  @doc """
  The result map of a verified identity for this attempt (what `record_verified/3`
  stores and `FinishController` reads): the identity HASH, the names, the country, the
  level, the environment and the method, never the personal code. For the callback,
  which signs in without a finish token.
  """
  @spec verified_result(Attempt.t(), PhoenixKitAuthSmartID.Identity.t()) ::
          {:ok, map()}
          | {:error, :identity_key_missing | :environment_mismatch | :method_mismatch}
  def verified_result(%Attempt{} = attempt, identity)
      when is_struct(identity, PhoenixKitAuthSmartID.Identity) do
    with :ok <- check_same_environment(attempt, identity),
         :ok <- check_same_method(attempt, identity),
         {:ok, hash} <- Identities.hash(identity) do
      {:ok, result_map(identity, hash)}
    end
  end

  @doc """
  Records the verified identity on a pending attempt and mints the finish
  token. Returns the token, which exists nowhere else (only its hash is stored).

  The identity must come from the verifier, for the environment of the attempt.
  After this the attempt expires `finish_token_seconds/0` from `:now`.
  """
  @spec record_verified(Attempt.t(), PhoenixKitAuthSmartID.Identity.t(), keyword()) ::
          {:ok, String.t()}
          | {:error,
             :identity_key_missing | :environment_mismatch | :method_mismatch | :not_pending}
  def record_verified(%Attempt{} = attempt, identity, opts \\ [])
      when is_struct(identity, PhoenixKitAuthSmartID.Identity) do
    now = usec(Keyword.get(opts, :now) || DateTime.utc_now())

    with {:ok, result} <- verified_result(attempt, identity) do
      token = random_token()

      {count, _} =
        Store.update_all(
          from(a in Attempt,
            where: a.uuid == ^attempt.uuid and a.status == :pending and a.expires_at > ^now
          ),
          set: [
            status: :verified,
            result: result,
            finish_token_hash: token_hash(token),
            expires_at: DateTime.add(now, @finish_token_seconds, :second),
            updated_at: now
          ]
        )

      if count == 1, do: {:ok, token}, else: {:error, :not_pending}
    end
  end

  @doc """
  Records the verified identity on a pending LINK attempt. No finish token is
  made: the attempt is taken by `consume_link/4`, within `finish_token_seconds/0`
  of `:now`. Any other attempt is `{:error, :not_a_link}`.
  """
  @spec record_link_verified(Attempt.t(), PhoenixKitAuthSmartID.Identity.t(), keyword()) ::
          :ok
          | {:error,
             :not_a_link
             | :identity_key_missing
             | :environment_mismatch
             | :method_mismatch
             | :not_pending}
  def record_link_verified(attempt, identity, opts \\ [])

  def record_link_verified(%Attempt{intent: :link} = attempt, identity, opts)
      when is_struct(identity, PhoenixKitAuthSmartID.Identity) do
    now = usec(Keyword.get(opts, :now) || DateTime.utc_now())

    with {:ok, result} <- verified_result(attempt, identity) do
      {count, _} =
        Store.update_all(
          from(a in Attempt,
            where:
              a.uuid == ^attempt.uuid and a.intent == :link and a.status == :pending and
                a.expires_at > ^now
          ),
          set: [
            status: :verified,
            result: result,
            expires_at: DateTime.add(now, @finish_token_seconds, :second),
            updated_at: now
          ]
        )

      if count == 1, do: :ok, else: {:error, :not_pending}
    end
  end

  def record_link_verified(%Attempt{}, _identity, _opts), do: {:error, :not_a_link}

  @doc """
  Takes a verified link attempt out, once, for `user_uuid` in the session with this
  `binding_hash/1` of its token only: one `DELETE ... RETURNING` whose condition names
  the attempt, the link intent, the verified status, the user and the session, so
  neither another user nor another session ever gets it or spends it (and of two tabs
  of one session exactly one gets it). `{:error, :unknown_attempt}` for anything else,
  `{:error, :confirmation_expired}` when its time is up.
  """
  @spec consume_link(String.t(), String.t(), binary() | nil, DateTime.t()) ::
          {:ok, Attempt.t()} | {:error, :unknown_attempt | :confirmation_expired}
  def consume_link(uuid, user_uuid, binding_hash, now \\ DateTime.utc_now())

  def consume_link(uuid, user_uuid, binding_hash, now)
      when is_binary(uuid) and is_binary(user_uuid) and is_binary(binding_hash) do
    with {:ok, uuid} <- Ecto.UUID.cast(uuid),
         {:ok, user_uuid} <- Ecto.UUID.cast(user_uuid) do
      uuid |> take_link(user_uuid, binding_hash) |> check_link_taken(usec(now))
    else
      :error -> {:error, :unknown_attempt}
    end
  end

  def consume_link(_uuid, _user_uuid, _binding_hash, _now), do: {:error, :unknown_attempt}

  @doc """
  Exchanges a finish token for its attempt, once. See the moduledoc for what
  each error means and when the token is spent.

  The returned attempt has been deleted; its `:result` holds the verified
  identity (hash and names), `:user_uuid` the user of a link, `:return_to` the
  target to hand to `log_in_user/4`.
  """
  @spec consume_finish_token(String.t(), String.t() | nil, DateTime.t()) ::
          {:ok, Attempt.t()}
          | {:error, :unknown_token | :confirmation_expired | :binding_mismatch}
  def consume_finish_token(token, binding, now \\ DateTime.utc_now())

  def consume_finish_token(token, binding, now) when is_binary(token) do
    case decode_token(token) do
      {:ok, hash} -> take_by_token_hash(hash, binding, usec(now))
      :error -> {:error, :unknown_token}
    end
  end

  def consume_finish_token(_token, _binding, _now), do: {:error, :unknown_token}

  @doc """
  A fresh random value for a Web2App callback URL (URL-safe, unpadded, 256 bits):
  unique and unpredictable, as SK's callback rules require.
  """
  @spec new_callback_value() :: String.t()
  def new_callback_value, do: random_token()

  @doc """
  Takes the pending attempt of this callback out, once, whether it is to sign in or to
  link: one `DELETE ... RETURNING` whose condition names the hash of `value`, the pending
  status and an unexpired attempt. The value is spent by the FIRST request that presents
  it, whoever presents it (as for a finish token): a URL relayed to the browser of someone
  else, or opened there first, is useless to whoever started it. A value that is unknown,
  already used, late or malformed is `{:error, :unknown_callback}` and reveals nothing.

  The returned attempt has been deleted and NOT been judged: the caller goes by its
  `:intent`, and asks `bound_to?/2` before anything else.
  """
  @spec take_callback(term(), DateTime.t()) :: {:ok, Attempt.t()} | {:error, :unknown_callback}
  def take_callback(value, now \\ DateTime.utc_now())

  def take_callback(value, now) when is_binary(value) do
    case decode_token(value) do
      {:ok, hash} -> take_by_callback_hash(hash, usec(now))
      :error -> {:error, :unknown_callback}
    end
  end

  def take_callback(_value, _now), do: {:error, :unknown_callback}

  @doc """
  Whether the attempt was started by whoever holds `binding`: the binding of the browser
  for a sign-in, the token of the session for a link. Not for `nil`.
  """
  @spec bound_to?(Attempt.t(), String.t() | nil) :: boolean()
  def bound_to?(%Attempt{binding_hash: stored}, binding), do: binding_matches?(stored, binding)

  @doc """
  Deletes an attempt that failed. Always `:ok`. A row that has been verified meanwhile
  stays: its finish token is out, and the person has confirmed. What the person cancels
  goes whatever its status (`cancel_login/2`, `cancel_link/3`).
  """
  @spec discard(Attempt.t()) :: :ok
  def discard(%Attempt{uuid: uuid}) do
    Store.delete_all(from(a in Attempt, where: a.uuid == ^uuid and a.status == :pending))
    :ok
  end

  @doc """
  The person cancels the sign-in attempt that this browser started: its row goes whatever
  its status, so that an answer that is being verified finds nothing to record, and one
  that was recorded is not taken up by the next page. Of either method. Always `:ok`.
  """
  @spec cancel_login(String.t(), binary()) :: :ok
  def cancel_login(uuid, binding_hash) when is_binary(uuid) and is_binary(binding_hash) do
    Store.delete_all(
      from(a in Attempt,
        where: a.uuid == ^uuid and a.intent == :login and a.binding_hash == ^binding_hash
      )
    )

    :ok
  end

  @doc """
  `cancel_login/2` for the link attempt that this user started in the session with this
  `binding_hash/1` of its token.
  """
  @spec cancel_link(String.t(), String.t(), binary()) :: :ok
  def cancel_link(uuid, user_uuid, binding_hash)
      when is_binary(uuid) and is_binary(user_uuid) and is_binary(binding_hash) do
    Store.delete_all(
      from(a in Attempt,
        where:
          a.uuid == ^uuid and a.intent == :link and a.user_uuid == ^user_uuid and
            a.binding_hash == ^binding_hash
      )
    )

    :ok
  end

  @doc """
  Deletes every open `:link` attempt of the account with this uuid, confirmed on the phone
  or not. One that a page or the callback has taken out already is not in the table: it is
  refused when the identity is stored, once the sessions have ended
  (`PhoenixKitAuthSmartID.Links.complete/3`).
  """
  @spec cancel_links_of(String.t()) :: :ok
  def cancel_links_of(user_uuid) when is_binary(user_uuid) do
    Store.delete_all(from(a in Attempt, where: a.user_uuid == ^user_uuid and a.intent == :link))
    :ok
  end

  @doc """
  Deletes an attempt nobody watches any more, unless another process claimed it after
  this copy was read (`claim_pending/2`). Always `:ok`.
  """
  @spec discard_abandoned(Attempt.t()) :: :ok
  def discard_abandoned(%Attempt{uuid: uuid, updated_at: claimed_at}) do
    Store.delete_all(
      from(a in Attempt,
        where: a.uuid == ^uuid and a.status == :pending and a.updated_at == ^claimed_at
      )
    )

    :ok
  end

  @doc "Deletes every attempt whose time is up. Returns how many."
  @spec sweep_expired(DateTime.t()) :: non_neg_integer()
  def sweep_expired(now \\ DateTime.utc_now()) do
    {count, _} = Store.delete_all(from(a in Attempt, where: a.expires_at <= ^now))
    count
  end

  # ── internals ────────────────────────────────────────────────────────────

  defp result_map(identity, hash) do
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

  defp usec(%DateTime{} = datetime) do
    datetime |> DateTime.to_unix(:microsecond) |> DateTime.from_unix!(:microsecond)
  end

  defp take_link(uuid, user_uuid, binding_hash) do
    Store.delete_all(
      from(a in Attempt,
        where:
          a.uuid == ^uuid and a.intent == :link and a.status == :verified and
            a.user_uuid == ^user_uuid and a.binding_hash == ^binding_hash,
        select: a
      )
    )
  end

  defp check_link_taken({1, [attempt]}, now) do
    if DateTime.compare(attempt.expires_at, now) == :gt,
      do: {:ok, attempt},
      else: {:error, :confirmation_expired}
  end

  defp check_link_taken(_taken, _now), do: {:error, :unknown_attempt}

  defp take_by_callback_hash(hash, now) do
    {count, rows} =
      Store.delete_all(
        from(a in Attempt,
          where: a.callback_value_hash == ^hash and a.status == :pending and a.expires_at > ^now,
          select: a
        )
      )

    case {count, rows} do
      {1, [attempt]} -> {:ok, attempt}
      _ -> {:error, :unknown_callback}
    end
  end

  defp take_by_token_hash(hash, binding, now) do
    {count, rows} =
      Store.delete_all(from(a in Attempt, where: a.finish_token_hash == ^hash, select: a))

    case {count, rows} do
      {1, [attempt]} -> check_taken(attempt, binding, now)
      _ -> {:error, :unknown_token}
    end
  end

  # The person has confirmed in time, so a late token is not `:expired`, which is the poller's
  # word for a wait that nobody ended.
  defp check_taken(attempt, binding, now) do
    cond do
      DateTime.compare(attempt.expires_at, now) != :gt -> {:error, :confirmation_expired}
      not binding_matches?(attempt.binding_hash, binding) -> {:error, :binding_mismatch}
      true -> {:ok, attempt}
    end
  end

  defp binding_matches?(stored, binding) when is_binary(binding) do
    presented = binding_hash(binding)
    byte_size(stored) == byte_size(presented) and :crypto.hash_equals(stored, presented)
  end

  defp binding_matches?(_stored, _binding), do: false

  defp insert_replacing(%Attempt{} = attempt, binding_hash) do
    changeset =
      attempt
      |> Ecto.Changeset.change()
      |> Ecto.Changeset.foreign_key_constraint(:user_uuid,
        name: :phoenix_kit_auth_smartid_attempts_user_uuid_fkey
      )

    Store.transaction(fn ->
      # Only the pending ones: a verified attempt has its finish token on its
      # way to the browser, and a click in another tab must not spend it.
      Store.delete_all(
        from(a in Attempt, where: a.binding_hash == ^binding_hash and a.status == :pending)
      )

      case Store.insert(changeset) do
        {:ok, inserted} -> inserted
        {:error, failed} -> Store.rollback(failed)
      end
    end)
  end

  defp fetch_binding_hash(%{binding_hash: hash}) when is_binary(hash), do: {:ok, hash}

  defp fetch_binding_hash(%{binding: binding}) when is_binary(binding),
    do: {:ok, binding_hash(binding)}

  defp fetch_binding_hash(_attrs), do: {:error, :binding_required}

  defp encrypt(value) when is_binary(value) do
    case EncryptedString.encrypt(value) do
      {:ok, ciphertext} -> {:ok, ciphertext}
      :error -> {:error, :encryption_unavailable}
    end
  end

  defp check_intent(:login, _user), do: :ok
  defp check_intent(:link, %User{}), do: :ok
  defp check_intent(:link, _user), do: {:error, :user_required}

  # A callback needs a session that carries the URL and a value that is a well-formed one;
  # no callback needs a session without one.
  defp check_callback(%Session{initial_callback_url: url}, value)
       when is_binary(url) and is_binary(value) do
    with {:ok, hash} <- decode_token(value),
         true <- url_value(url) == value do
      {:ok, %{hash: hash, url: url}}
    else
      _ -> {:error, :callback_mismatch}
    end
  end

  defp check_callback(%Session{initial_callback_url: nil}, nil), do: {:ok, nil}
  defp check_callback(_session, _value), do: {:error, :callback_mismatch}

  defp url_value(url) do
    case URI.parse(url) do
      %URI{query: query} when is_binary(query) -> query |> URI.decode_query() |> Map.get("value")
      _ -> nil
    end
  end

  defp encrypt_callback(nil), do: {:ok, nil}
  defp encrypt_callback(%{url: url}), do: encrypt(url)

  defp check_return_to(nil), do: :ok

  defp check_return_to(value) when is_binary(value) and byte_size(value) <= @return_to_max,
    do: :ok

  defp check_return_to(_value), do: {:error, :return_to_too_long}

  defp check_same_environment(attempt, identity) do
    if attempt.environment == identity.environment, do: :ok, else: {:error, :environment_mismatch}
  end

  defp check_same_method(attempt, identity) do
    if attempt.method == identity.method, do: :ok, else: {:error, :method_mismatch}
  end

  defp random_token,
    do: @token_bytes |> :crypto.strong_rand_bytes() |> Base.url_encode64(padding: false)

  defp token_hash(token) do
    {:ok, hash} = decode_token(token)
    hash
  end

  defp decode_token(token) do
    case Base.url_decode64(token, padding: false) do
      {:ok, bytes} when byte_size(bytes) == @token_bytes -> {:ok, :crypto.hash(:sha256, bytes)}
      _ -> :error
    end
  end
end
