defmodule PhoenixKitAuthSmartID.Links do
  @moduledoc """
  Linking and unlinking a Smart-ID or Mobile-ID identity from the user's own
  profile. The profile tab
  (`PhoenixKitAuthSmartID.Web.ProfileLive`) calls this and only this, and so does the callback of
  the app link for an attempt that was started there (`PhoenixKitAuthSmartID.Web.CallbackLink`);
  the flow underneath is the one of the sign-in (`PhoenixKitAuthSmartID.Web.Flow` for the QR and
  the app link, `PhoenixKitAuthSmartID.Web.MobileIdFlow` for a phone number and a personal code,
  the poller, the attempts), with the intent `:link`. Both methods prove the
  same identity (one hash for a person, see `PhoenixKitAuthSmartID.Identities`).

  ## Who may link

  `check_may_add/2` holds the rules of adding a passkey
  (`PhoenixKit.Users.Passkeys.check_may_add/2`), which cannot be called here as it
  is: it also asks whether PASSKEYS are switched on, and its freshness check is
  private. What it checks, with the public parts of core it is made of:

    * the module, the method (`opts[:method]`: `:smart_id`, `:mobile_id`, or
      `:any` for a page that offers both) and the host are open
      (`PhoenixKitAuthSmartID.Web.Gate`), and the environment is usable;
    * the account may sign in on the web (not `api_only`, not a managed
      organization, active) - read from the database, not from the socket;
    * the session is not borrowed (`PhoenixKitWeb.Users.MultiSession.impersonated?/1`,
      computed by the page from its session, never assumed);
    * the demo rule (`PhoenixKitAuthSmartID.Policy`);
    * the e-mail address of the account is confirmed, also where the site does not ask for
      that (`require_email_confirmation` off). An address nobody has confirmed may be
      somebody else's: its owner can take the account over by a sign-in link, and core then
      ends every way in of whoever made it, the identities included
      (`PhoenixKitAuthSmartID.sign_in_credentials/2`);
    * the session is younger than `Passkeys.fresh_session_minutes/0`: its token
      row (`PhoenixKit.Users.Auth.UserToken`, context `"session"`) was made that
      recently and still exists, so a signed-out session fails here too.

  It runs when the click would start a paid session, and again when the
  verified result comes back (`complete/3`), on a user read again. The first
  saves the money, the second is the one that counts: the attempt can be five
  minutes old.

  ## Completing

  `complete/3` takes the verified attempt out of the table for THIS user in THIS
  session only (`PhoenixKitAuthSmartID.Attempts.consume_link/4`; a link attempt can never
  be completed for anyone else, nor in another session of the same user), checks the
  rules again and links the identity (`PhoenixKitAuthSmartID.Identities.link_verified/3`).
  `complete_taken/3` does the same for an attempt that the callback has taken and judged. No
  finish token exists, and no session is created or changed: the module never signs
  anyone in from here.
  """

  import Ecto.Query

  alias PhoenixKit.Users.Auth
  alias PhoenixKit.Users.Auth.User
  alias PhoenixKit.Users.Auth.UserToken
  alias PhoenixKit.Users.Passkeys
  alias PhoenixKitAuthSmartID.Attempts
  alias PhoenixKitAuthSmartID.Identities
  alias PhoenixKitAuthSmartID.LinkNotices
  alias PhoenixKitAuthSmartID.Policy
  alias PhoenixKitAuthSmartID.Schemas.Attempt
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Store
  alias PhoenixKitAuthSmartID.Web.Flow
  alias PhoenixKitAuthSmartID.Web.Gate
  alias PhoenixKitAuthSmartID.Web.MobileIdFlow

  @type refusal ::
          :disabled
          | :not_allowed
          | :impersonated
          | :stale_session
          | :privileged_in_demo
          | :unconfirmed

  @type shown :: %{
          uuid: String.t(),
          given_name: String.t() | nil,
          surname: String.t() | nil,
          country: String.t() | nil,
          level: String.t() | nil,
          method: :smart_id | :mobile_id,
          environment: :demo | :prod,
          linked_at: DateTime.t(),
          updated_at: DateTime.t(),
          last_used_at: DateTime.t() | nil
        }

  @doc "How recent a session must be to link (core's rule for adding a passkey)."
  @spec fresh_session_minutes() :: pos_integer()
  def fresh_session_minutes, do: Passkeys.fresh_session_minutes()

  @doc """
  Whether the user with this uuid may link an identity from this session, as
  the user is NOW. `opts`: `:host` (the host of the page), `:method` (default
  `:smart_id`), `:impersonated`
  (a boolean the caller computed from the session: anything but `false`
  refuses) and `:session_token` (the session's own token).
  """
  @spec check_may_add(String.t(), keyword()) :: {:ok, User.t()} | {:error, refusal()}
  def check_may_add(user_uuid, opts) when is_binary(user_uuid) do
    with {:ok, environment} <-
           open(Keyword.get(opts, :host), Keyword.get(opts, :method, :smart_id)),
         %User{} = user <- Auth.get_user(user_uuid) || {:error, :not_allowed},
         :ok <- may_sign_in_on_the_web(user),
         :ok <- not_borrowed(Keyword.get(opts, :impersonated, true)),
         # before the age of the session: nobody is sent to sign in again only to be
         # refused for what they are
         :ok <- Policy.check(user, environment),
         :ok <- confirmed(user),
         :ok <- fresh_session(user, Keyword.get(opts, :session_token)) do
      {:ok, user}
    end
  end

  def check_may_add(_user_uuid, _opts), do: {:error, :not_allowed}

  defp open(host, method) do
    with true <- Gate.open?(host, method),
         {:ok, environment} <- Settings.environment() do
      {:ok, environment}
    else
      _ -> {:error, :disabled}
    end
  end

  defp may_sign_in_on_the_web(%User{api_only: true}), do: {:error, :not_allowed}
  defp may_sign_in_on_the_web(%User{managed_by_members: true}), do: {:error, :not_allowed}
  defp may_sign_in_on_the_web(%User{is_active: false}), do: {:error, :not_allowed}
  defp may_sign_in_on_the_web(%User{}), do: :ok

  defp confirmed(%User{confirmed_at: nil}), do: {:error, :unconfirmed}
  defp confirmed(%User{}), do: :ok

  defp not_borrowed(false), do: :ok
  defp not_borrowed(_impersonated), do: {:error, :impersonated}

  defp fresh_session(%User{uuid: uuid}, token) when is_binary(token) do
    fresh? =
      Store.exists?(
        from(t in UserToken,
          where:
            t.token == ^token and t.context == "session" and t.user_uuid == ^uuid and
              t.inserted_at > ago(^fresh_session_minutes(), "minute")
        )
      )

    if fresh?, do: :ok, else: {:error, :stale_session}
  end

  defp fresh_session(_user, _token), do: {:error, :stale_session}

  @doc """
  The click: the rules, then the QR flow (limits, the paid SK session, the
  attempt, its poller). `{:ok, attempt_uuid}`, or `{:error, reason}` where the
  reason is a `t:refusal/0` or a category of `PhoenixKitAuthSmartID.Web.Flow`.
  `opts` as in `check_may_add/2`, `:ip`, and `:spent`, the uuid of a Smart-ID attempt that SK
  has answered already, so that it is replaced and not resumed; for
  `method: :mobile_id` also the typed `:phone` and `:code` (used for this call only) and the page's `:locale`.
  """
  @spec start(String.t(), keyword()) :: {:ok, String.t()} | {:error, atom()}
  def start(user_uuid, opts) do
    with {:ok, user} <- check_may_add(user_uuid, opts) do
      start_flow(Keyword.get(opts, :method, :smart_id), user, opts)
    end
  end

  defp start_flow(:mobile_id, user, opts) do
    MobileIdFlow.start_link(%{
      user: user,
      host: Keyword.get(opts, :host),
      ip: Keyword.get(opts, :ip),
      phone: Keyword.get(opts, :phone),
      code: Keyword.get(opts, :code),
      locale: Keyword.get(opts, :locale),
      binding_hash: session_hash(opts)
    })
  end

  defp start_flow(_smart_id, user, opts) do
    Flow.start_link(%{
      user: user,
      host: Keyword.get(opts, :host),
      ip: Keyword.get(opts, :ip),
      spent: Keyword.get(opts, :spent),
      binding_hash: session_hash(opts)
    })
  end

  @doc """
  The attempt that this user started in the session of `opts[:session_token]` and that
  is still open: a `:verified` one, which waits to be completed (`complete/3`), before a
  `:pending` one. `nil` when there is none.
  """
  @spec open_attempt(String.t(), keyword()) :: PhoenixKitAuthSmartID.Schemas.Attempt.t() | nil
  def open_attempt(user_uuid, opts) do
    hash = session_hash(opts)
    # In this order: an attempt that is verified between the two reads is found by the second.
    pending = Attempts.get_pending_link(user_uuid, hash)
    Attempts.get_verified_link(user_uuid, hash) || pending
  end

  @doc """
  The person cancels the attempt that this user started in the session of
  `opts[:session_token]`: nothing can complete it any more, confirmed or not. Always `:ok`.
  """
  @spec cancel(String.t(), String.t(), keyword()) :: :ok
  def cancel(attempt_uuid, user_uuid, opts) do
    case session_hash(opts) do
      nil -> :ok
      hash -> Attempts.cancel_link(attempt_uuid, user_uuid, hash)
    end
  end

  # What ties an attempt to the session that started it.
  defp session_hash(opts) do
    case Keyword.get(opts, :session_token) do
      token when is_binary(token) -> Attempts.binding_hash(token)
      _ -> nil
    end
  end

  @doc """
  The verified attempt comes back: takes it for this user and session, checks the rules
  again and links (or refreshes) the identity.

    * `{:ok, :linked, shown}` - a new link; the user is told (activity,
      notification, e-mail);
    * `{:ok, :refreshed, shown}` - the user held it already; nothing is added
      and nobody is told;
    * `{:error, :linked_to_other_user}` - another account holds it; nothing
      changed;
    * `{:error, reason}` - a `t:refusal/0`, `:unknown_attempt`,
      `:confirmation_expired`, `:environment_mismatch` or a changeset.
  """
  @spec complete(String.t(), String.t(), keyword()) ::
          {:ok, :linked | :refreshed, shown()} | {:error, atom() | Ecto.Changeset.t()}
  def complete(attempt_uuid, user_uuid, opts) do
    with {:ok, attempt} <- Attempts.consume_link(attempt_uuid, user_uuid, session_hash(opts)),
         do: link(attempt, user_uuid, opts)
  end

  @doc """
  `complete/3` for the callback of the app link (`PhoenixKitAuthSmartID.Web.CallbackLink`), which
  has taken the attempt out by its one-time value, asked whether it was started by this user
  in this session, and verified SK's answer (the `:result`). The rules are checked here: SK
  can take ten seconds to answer.
  """
  @spec complete_taken(Attempt.t(), String.t(), keyword()) ::
          {:ok, :linked | :refreshed, shown()} | {:error, atom() | Ecto.Changeset.t()}
  def complete_taken(%Attempt{intent: :link, user_uuid: user_uuid} = attempt, user_uuid, opts),
    do: link(attempt, user_uuid, opts)

  defp link(%{method: method} = attempt, user_uuid, opts) do
    with {:ok, user} <- check_may_add(user_uuid, Keyword.put(opts, :method, method)),
         {:ok, environment} <- Settings.environment(),
         {:ok, kind, link} <- store(user, attempt.result, environment, opts) do
      if kind == :linked, do: LinkNotices.linked(user, link.environment, method)
      {:ok, kind, shown(link)}
    end
  end

  # Core locks the row of an account and then ends its sessions, when it ends the ways into it
  # or the password changes. So the session is looked at once more under a lock that waits for
  # that and makes it wait: an identity is in the table before the sessions end, where core's
  # count after them finds it, or it is refused. The transaction ends before anybody is told.
  defp store(user, result, environment, opts) do
    {:ok, stored} =
      Store.transaction(fn ->
        with :ok <- hold(user),
             :ok <- fresh_session(user, Keyword.get(opts, :session_token)),
             do: Identities.link_verified(user, result, environment)
      end)

    stored
  end

  defp hold(%User{uuid: uuid}) do
    case Store.one(from(u in User, where: u.uuid == ^uuid, select: u.uuid, lock: "FOR SHARE")) do
      nil -> {:error, :not_allowed}
      _uuid -> :ok
    end
  end

  @doc "The identities this user has linked, as the profile tab shows them."
  @spec list(String.t()) :: [shown()]
  def list(user_uuid) do
    case Auth.get_user(user_uuid) do
      %User{} = user -> user |> Identities.list_for_user() |> Enum.map(&shown/1)
      nil -> []
    end
  end

  @doc """
  Removes one of the user's own links. The owner only, and not from a borrowed
  session (`opts[:impersonated]`, as in `check_may_add/2`). The user is told.
  """
  @spec unlink(String.t(), String.t(), keyword()) ::
          :ok | {:error, :impersonated | :not_found}
  def unlink(user_uuid, link_uuid, opts) do
    with :ok <- not_borrowed(Keyword.get(opts, :impersonated, true)),
         %User{} = user <- Auth.get_user(user_uuid) || {:error, :not_found},
         %{} = link <-
           Enum.find(Identities.list_for_user(user), &(&1.uuid == link_uuid)) ||
             {:error, :not_found},
         :ok <- Identities.unlink(user, link.uuid) do
      LinkNotices.unlinked(user, link.environment, link.method)
      :ok
    end
  end

  @doc "A link as the pages show it (never the hash)."
  @spec shown(PhoenixKitAuthSmartID.Schemas.LinkedIdentity.t()) :: shown()
  def shown(link) do
    %{
      uuid: link.uuid,
      given_name: link.given_name,
      surname: link.surname,
      country: link.country,
      level: link.certificate_level,
      method: link.method,
      environment: link.environment,
      linked_at: link.inserted_at,
      updated_at: link.updated_at,
      last_used_at: link.last_used_at
    }
  end
end
