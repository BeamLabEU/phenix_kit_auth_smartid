defmodule PhoenixKitAuthSmartID.Web.CallbackLink do
  @moduledoc """
  The end of an attempt to connect Smart-ID in the profile that the app link completed: the
  counterpart of `PhoenixKitAuthSmartID.Web.SignIn` for
  `PhoenixKitAuthSmartID.Web.CallbackController`, which has spent the one-time value by now.

  The return is a GET that carries the session cookie, and any page can make a browser open
  an address. What must not come of it is that the identity of whoever sent the address is
  connected to the account that is signed in: they could then sign in to it. So nothing of the
  attempt is believed. All of this is asked of THIS request, in this order:

    1. the token of its active session is the one the attempt was started in
       (`PhoenixKitAuthSmartID.Web.ActiveSession`);
    2. the account that is signed in is the one the attempt was started for;
    3. it may connect an identity now, from this session
       (`PhoenixKitAuthSmartID.Links.check_may_add/2`: not a borrowed session, nor an old one);
    4. the app and SK confirm it (`PhoenixKitAuthSmartID.Web.CallbackAnswer`);
    5. the rules of 3 hold still, SK can take ten seconds
       (`PhoenixKitAuthSmartID.Links.complete_taken/3`).

  Without 1 and 2 the answer is the page of an address that belongs to nobody here, and SK is
  not asked. From there on it is the person who pressed "Connect", so whatever happens they
  get back to the profile, with a word on it. Nobody is ever signed in here.
  """

  require Logger

  import Phoenix.Controller, only: [put_flash: 3, redirect: 2]
  import Plug.Conn, only: [get_session: 1]

  alias PhoenixKitAuthSmartID.Attempts
  alias PhoenixKitAuthSmartID.Links
  alias PhoenixKitAuthSmartID.Schemas.Attempt
  alias PhoenixKitAuthSmartID.Web.ActiveSession
  alias PhoenixKitAuthSmartID.Web.CallbackAnswer
  alias PhoenixKitAuthSmartID.Web.LinkWords
  alias PhoenixKitAuthSmartID.Web.Respond
  alias PhoenixKitAuthSmartID.Web.Verification
  alias PhoenixKitWeb.Components.ProfileSettingsTabs
  alias PhoenixKitWeb.Users.MultiSession

  @doc "Answers the callback of a link attempt that has been taken. `params` are those of its URL."
  @spec complete(Plug.Conn.t(), Attempt.t(), map()) :: Plug.Conn.t()
  def complete(conn, %Attempt{intent: :link} = attempt, params) do
    case starter(conn, attempt) do
      {:ok, user} ->
        conn |> connect(attempt, user.uuid, params) |> to_profile(conn, attempt)

      {:error, category} ->
        log_refused(category)
        Respond.not_here(conn)
    end
  end

  defp starter(conn, attempt) do
    with true <- Attempts.bound_to?(attempt, ActiveSession.token(conn)),
         {:ok, user} <- signed_in_as(conn, attempt.user_uuid) do
      {:ok, user}
    else
      false -> {:error, :binding_mismatch}
      {:error, _category} = refused -> refused
    end
  end

  # Core has no user for a session that has ended, nor for an account that is not active.
  defp signed_in_as(%{assigns: %{phoenix_kit_current_user: %{uuid: uuid} = user}}, uuid),
    do: {:ok, user}

  defp signed_in_as(_conn, _uuid), do: {:error, :wrong_account}

  # Nothing is written before `write/3`: what raises here has connected nothing.
  defp connect(conn, attempt, user_uuid, params) do
    rules = rules(conn, attempt)

    with {:ok, _user} <- Links.check_may_add(user_uuid, rules),
         {:ok, attempt} <- CallbackAnswer.verified(attempt, params),
         do: write(attempt, user_uuid, rules)
  rescue
    error -> raised(error, {:error, :raised})
  catch
    :exit, _reason -> exited({:error, :raised})
  end

  # What raises here may have come after the identity was connected.
  defp write(attempt, user_uuid, rules) do
    Links.complete_taken(attempt, user_uuid, rules)
  rescue
    error -> raised(error, :not_known)
  catch
    :exit, _reason -> exited(:not_known)
  end

  defp rules(conn, attempt) do
    [
      host: conn.host,
      method: attempt.method,
      impersonated: MultiSession.impersonated?(get_session(conn)),
      session_token: ActiveSession.token(conn)
    ]
  end

  # The tab reads the list anew, so an identity that is connected is in it, and shows the
  # outcome as its own message, as after a QR code.
  defp to_profile(result, conn, attempt) do
    with {:error, reason} <- result, do: log_refused(reason)

    conn
    |> put_flash(LinkWords.flash_key(), LinkWords.outcome(result, attempt.environment))
    |> redirect(to: ProfileSettingsTabs.path("smart-id"))
  end

  defp log_refused(reason),
    do: Logger.info("PhoenixKitAuthSmartID: callback refused (#{Verification.category(reason)})")

  # The kind of the exception only: its message can carry data.
  defp raised(%module{}, outcome) do
    Logger.warning("PhoenixKitAuthSmartID: callback failed (#{inspect(module)})")
    outcome
  end

  defp exited(outcome) do
    Logger.warning("PhoenixKitAuthSmartID: callback failed (exit)")
    outcome
  end
end
