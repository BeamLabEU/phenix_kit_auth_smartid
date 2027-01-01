defmodule PhoenixKitAuthSmartID.Registrations do
  @moduledoc """
  Pending registrations: the verified identity of a person who has no account
  yet, kept for one confirmation period while the person is asked for an e-mail
  address. The table is
  `phoenix_kit_auth_smartid_registrations`, a table of its own because an attempt
  row is deleted when it is used, lives five minutes and has no place for an
  address, a mail token or a count of submits.

  ## Life of a pending registration

    1. `begin/4`, when a verified identity turned out to be linked to no account
       (`PhoenixKitAuthSmartID.Web.SignIn`): the identity HASH and the verified names
       are stored, tied to the hash of the browser binding. The personal code
       is not stored and nothing goes into the cookie session but the binding
       that is there already. A browser has one pending registration: a new
       one replaces the old. `pending/2` reads it to draw the page of the form,
       which charges and changes nothing.
    2. `count_submit/2` charges every submit of the e-mail form against
       `max_submits/0`, in one statement.
    3. `claim_mail/4` is the right to send ONE mail (the confirmation link, or
       the notice to the holder of a taken address): it is given once per
       `mail_interval_seconds/0`, atomically, so two submits in the same moment
       cannot both send. The mail goes out after the reply; one that fails gives its
       own claim back (`release_mail/1`), and not that of a mail claimed since. A
       confirmation claim also stores the SHA-256 of a fresh
       token; the token itself exists only in the mail. Sending moves the
       expiry to one confirmation period from now, so the life of a pending
       registration is bounded by `max_submits/0 + 1` periods (6 x 30 minutes,
       3 hours, by default) from its start, not by one: a person who keeps
       asking just before it ends gets a link that works for a full period each
       time.
    4. `redeem/4` is the link: `take/3`, one `DELETE ... RETURNING` whose condition
       names the token hash, the browser binding hash and an unexpired registration, in
       one transaction with what the link is for. It is single-use because the row is
       gone (a second click waits for the first one's transaction), and it is not used
       up by an error, which undoes both. It works only in the
       browser that holds the binding, because the binding is in the condition.
       A request that does not match deletes nothing, so something that opens
       the link without the cookie (a mail scanner) does not spend it. (A
       finish token is spent on the first presenter, whoever it is; this link is
       a secret in a mailbox, not a bearer URL of the browser, and a scanner is
       the usual first presenter of such a link.)

  The confirmation period is core's magic-link registration one
  (`PhoenixKit.Users.MagicLinkRegistration.get_expiry_minutes/0`).
  """

  import Ecto.Query

  alias PhoenixKit.RepoHelper
  alias PhoenixKit.Users.MagicLinkRegistration
  alias PhoenixKitAuthSmartID.Attempts
  alias PhoenixKitAuthSmartID.Schemas.Registration
  alias PhoenixKitAuthSmartID.Store

  @max_submits 5
  @mail_interval_seconds 180
  @token_bytes 32

  @typedoc "One claimed mail: `token` is `nil` for a notice."
  @type claim :: %{uuid: String.t(), token: String.t() | nil, sent_at: DateTime.t()}

  @doc "How often the e-mail form may be submitted for one pending registration."
  @spec max_submits() :: pos_integer()
  def max_submits, do: @max_submits

  @doc "The shortest time between two mails of one pending registration, in seconds."
  @spec mail_interval_seconds() :: pos_integer()
  def mail_interval_seconds, do: @mail_interval_seconds

  @doc "How long a pending registration, and a link sent for it, lives, in seconds."
  @spec lifetime_seconds() :: pos_integer()
  def lifetime_seconds, do: MagicLinkRegistration.get_expiry_minutes() * 60

  @doc """
  Stores the verified identity of an attempt (`result`: the map of
  `PhoenixKitAuthSmartID.Attempts.verified_result/2`: hash, names, country, level,
  environment, method) for the browser whose binding hash is `binding_hash`, and
  replaces any pending registration of that browser. `opts`: `:now`.
  """
  @spec begin(map(), binary(), String.t() | nil, keyword()) ::
          {:ok, Registration.t()} | {:error, term()}
  def begin(result, binding_hash, return_to, opts \\ [])
      when is_map(result) and is_binary(binding_hash) do
    now = usec(Keyword.get(opts, :now) || DateTime.utc_now())

    row = %Registration{
      environment: environment(result["environment"]),
      method: method(result["method"]),
      binding_hash: binding_hash,
      identity_hash: result["identity_hash"],
      country: result["country"],
      given_name: result["given_name"],
      surname: result["surname"],
      certificate_level: result["certificate_level"],
      return_to: return_to,
      submit_count: 0,
      expires_at: DateTime.add(now, lifetime_seconds(), :second)
    }

    Store.transaction(fn ->
      Store.delete_all(from(r in Registration, where: r.binding_hash == ^binding_hash))

      case insert(RepoHelper.repo(), row) do
        {:ok, inserted} -> inserted
        {:error, failed} -> Store.rollback(failed)
      end
    end)
  end

  # The unique index on the binding hash is the guard of "one per browser": two
  # sign-ins of one browser that finish at once both delete nothing and both
  # insert, and the second is an error here (the caller falls back to the "not
  # connected" page), not an exception.
  @doc false
  @spec insert(module(), Registration.t()) ::
          {:ok, Registration.t()} | {:error, Ecto.Changeset.t()}
  def insert(repo, %Registration{} = row) do
    row
    |> Ecto.Changeset.change()
    |> Ecto.Changeset.unique_constraint(:binding_hash,
      name: :phoenix_kit_auth_smartid_registrations_binding_hash_index
    )
    |> repo.insert(Store.opts())
  end

  @doc """
  The method that proved the pending registration of this browser binding, Smart-ID
  when there is none: for the words of a page only.
  """
  @spec method_of(String.t() | nil) :: :smart_id | :mobile_id
  def method_of(binding) when is_binary(binding) do
    hash = Attempts.binding_hash(binding)

    RepoHelper.repo().one(
      from(r in Registration, where: r.binding_hash == ^hash, select: r.method),
      Store.opts()
    ) || :smart_id
  end

  def method_of(_binding), do: :smart_id

  @doc """
  The pending registration of this browser binding that is not over yet: what the page of
  the e-mail form is drawn from. Only a read: nothing is charged to it (`count_submit/2`
  does that, for the submit), so drawing the page again and again costs nothing.
  """
  @spec pending(String.t() | nil, DateTime.t()) ::
          {:ok, Registration.t()} | {:error, :unavailable}
  def pending(binding, now \\ DateTime.utc_now())

  def pending(binding, now) when is_binary(binding) do
    hash = Attempts.binding_hash(binding)

    case RepoHelper.repo().one(
           from(r in Registration, where: r.binding_hash == ^hash and r.expires_at > ^now),
           Store.opts()
         ) do
      nil -> {:error, :unavailable}
      registration -> {:ok, registration}
    end
  end

  def pending(_binding, _now), do: {:error, :unavailable}

  @doc "Deletes the pending registration of this browser binding (the value), if there is one."
  @spec discard(String.t() | nil) :: :ok
  def discard(binding) when is_binary(binding) do
    hash = Attempts.binding_hash(binding)
    Store.delete_all(from(r in Registration, where: r.binding_hash == ^hash))
    :ok
  end

  def discard(_binding), do: :ok

  @doc """
  Charges one submit of the e-mail form to the pending registration of this
  binding, in one statement. `{:error, :unavailable}` when there is none, it
  is over, or its submits are used up.
  """
  @spec count_submit(String.t() | nil, DateTime.t()) ::
          {:ok, Registration.t()} | {:error, :unavailable}
  def count_submit(binding, now \\ DateTime.utc_now())

  def count_submit(binding, now) when is_binary(binding) do
    hash = Attempts.binding_hash(binding)

    {count, rows} =
      Store.update_all(
        from(r in Registration,
          where:
            r.binding_hash == ^hash and r.expires_at > ^now and r.submit_count < ^@max_submits,
          select: r
        ),
        inc: [submit_count: 1],
        set: [updated_at: usec(now)]
      )

    case {count, rows} do
      {1, [registration]} -> {:ok, registration}
      _ -> {:error, :unavailable}
    end
  end

  def count_submit(_binding, _now), do: {:error, :unavailable}

  @doc """
  Claims the right to send one mail for `registration` to `email`. `kind` is
  `:confirmation` (a token is made and its hash stored; the plain token is in the
  claim) or `:notice` (no token: any earlier one is dropped). Given only when
  no mail was claimed within `mail_interval_seconds/0`, whatever the kind, in
  one statement; otherwise `{:error, :throttled}`. `opts`: `:now`.
  """
  @spec claim_mail(Registration.t(), String.t(), :confirmation | :notice, keyword()) ::
          {:ok, claim()} | {:error, :throttled}
  def claim_mail(%Registration{uuid: uuid}, email, kind, opts \\ [])
      when is_binary(email) and kind in [:confirmation, :notice] do
    now = usec(Keyword.get(opts, :now) || DateTime.utc_now())
    threshold = DateTime.add(now, -@mail_interval_seconds, :second)
    token = if kind == :confirmation, do: random_token()

    {count, _} =
      Store.update_all(
        from(r in Registration,
          where:
            r.uuid == ^uuid and r.expires_at > ^now and
              (is_nil(r.mail_sent_at) or r.mail_sent_at <= ^threshold)
        ),
        set: [
          email: email,
          token_hash: token && token_hash(token),
          mail_sent_at: now,
          expires_at: DateTime.add(now, lifetime_seconds(), :second),
          updated_at: now
        ]
      )

    if count == 1,
      do: {:ok, %{uuid: uuid, token: token, sent_at: now}},
      else: {:error, :throttled}
  end

  @doc """
  Gives `claim` back, for a mail that could not be handed to the mailer: the
  token is dropped and the next submit may send at once. Does nothing when another mail
  was claimed since: a relay can take longer to fail than the interval lasts, and the
  link of the newer mail must go on working.
  """
  @spec release_mail(claim()) :: :ok
  def release_mail(%{uuid: uuid, sent_at: sent_at}) do
    Store.update_all(
      from(r in Registration, where: r.uuid == ^uuid and r.mail_sent_at == ^sent_at),
      set: [token_hash: nil, mail_sent_at: nil, updated_at: usec(DateTime.utc_now())]
    )

    :ok
  end

  @doc """
  Takes the registration the link's `token` belongs to out, once and only for
  the browser holding `binding`: one `DELETE ... RETURNING` (see the
  moduledoc). `{:error, :unknown_registration}` for anything else, and nothing
  is deleted then.
  """
  @spec take(term(), term(), DateTime.t()) ::
          {:ok, Registration.t()} | {:error, :unknown_registration}
  def take(token, binding, now \\ DateTime.utc_now())

  def take(token, binding, now) when is_binary(token) and is_binary(binding) do
    case decode_token(token) do
      {:ok, hash} -> delete_matching(hash, Attempts.binding_hash(binding), now)
      :error -> {:error, :unknown_registration}
    end
  end

  def take(_token, _binding, _now), do: {:error, :unknown_registration}

  @doc """
  Uses the link of `token` in the browser holding `binding`: takes the registration
  (`take/3`), asks `check` whether it may be used and has `create` make something of it,
  in one transaction.

    * `{:ok, registration, result}`: all of it is committed;
    * `{:error, category}` of `check` or `create`: a refusal by rule. The link is spent,
      nothing else is written;
    * `{:error, :unknown_registration}`: nothing to take;
    * `{:error, :rolled_back}`, or an exception: the database failed, and the link can be
      used again. `check` may have swallowed the error and answered with a refusal, so a
      refusal of `check` counts only when the transaction can be committed, and
      `{:error, :settings_unreadable}` of `check` is no refusal at all. This does not
      hold for `create`: an error that is swallowed there and becomes a refusal
      (`PhoenixKitAuthSmartID.Policy.privileged?/1` answers "privileged" when the roles cannot
      be read) spends the link like a refusal by rule.

  `create` writes, and undoes that itself when it refuses (a transaction of its own that
  it rolls back). That takes the outer transaction with it, so the link is then deleted
  by a statement of its own.

  Nothing in `check` or `create` may wait for the network. The row of the link is locked
  until they are done, and every other click on it, and every "Cancel", waits for that
  lock with a connection of its own: one mailed link could take all the connections of
  the site.
  """
  @spec redeem(
          term(),
          term(),
          (Registration.t() -> :ok | {:error, atom()}),
          (Registration.t() -> {:ok, result} | {:error, atom()})
        ) :: {:ok, Registration.t(), result} | {:error, atom()}
        when result: term()
  def redeem(token, binding, check, create) do
    outcome =
      Store.transaction(fn ->
        with {:ok, registration} <- take(token, binding),
             :ok <- decided(check.(registration)),
             do: {:ok, registration, created(create.(registration))}
      end)

    case outcome do
      {:ok, result} ->
        result

      {:error, {:refused, category}} ->
        _ = take(token, binding)
        {:error, category}

      {:error, :rollback} ->
        {:error, :rolled_back}
    end
  end

  # nobody has decided anything, so the link stays
  defp decided({:error, :settings_unreadable}), do: Store.rollback(:rollback)
  defp decided(answer), do: answer

  defp created({:ok, result}), do: result
  # what `Store.transaction/1` answers when the database failed, not a rule
  defp created({:error, :rollback}), do: Store.rollback(:rollback)
  defp created({:error, category}), do: Store.rollback({:refused, category})

  defp delete_matching(hash, binding_hash, now) do
    {count, rows} =
      Store.delete_all(
        from(r in Registration,
          where:
            r.token_hash == ^hash and r.binding_hash == ^binding_hash and r.expires_at > ^now,
          select: r
        )
      )

    case {count, rows} do
      {1, [registration]} -> {:ok, registration}
      _ -> {:error, :unknown_registration}
    end
  end

  @doc "Deletes every registration whose time is up. Returns how many."
  @spec sweep_expired(DateTime.t()) :: non_neg_integer()
  def sweep_expired(now \\ DateTime.utc_now()) do
    {count, _} =
      Store.delete_all(from(r in Registration, where: r.expires_at <= ^now))

    count
  end

  defp environment("demo"), do: :demo
  defp environment("prod"), do: :prod

  # The result map is JSON of this module; anything unknown in it is Smart-ID.
  defp method("mobile_id"), do: :mobile_id
  defp method(_other), do: :smart_id

  defp usec(%DateTime{} = datetime) do
    datetime |> DateTime.to_unix(:microsecond) |> DateTime.from_unix!(:microsecond)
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
