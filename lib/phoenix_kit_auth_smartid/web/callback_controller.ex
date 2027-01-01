defmodule PhoenixKitAuthSmartID.Web.CallbackController do
  @moduledoc """
  `GET /users/smart-id/callback?value=...`: where the Smart-ID app sends the
  browser back after the app link was used (SK's "Callback URLs" page), on the sign-in page
  or in the profile. The app adds `sessionSecretDigest` and `userChallengeVerifier` to the
  URL; the rest of the query is the `value` this module put in the `initialCallbackUrl`.

  In order:

    1. the module, the method and the host are checked again (the router's gate
       ran first), and the host must be one the site is itself served on
       (`PhoenixKitAuthSmartID.Settings.trusted_host?/1`): the URL was built with such
       a host, so a request for another one cannot be the app's. The value is not
       spent either while the settings that decide the sign-in cannot be read
       (`PhoenixKitAuthSmartID.Web.SignIn.site/2`). Only the environment is read once more
       after SK has answered: whether a new account is made is asked again when the e-mail
       form is sent, and must not cost a person who has an account the sign-in that the
       phone has confirmed;
    2. `PhoenixKitAuthSmartID.Attempts.take_callback/2` takes the attempt out by
       the hash of `value`, pending only, in one statement: the value works ONCE,
       for the first request that presents it, whoever that is (as SK's
       "Callback URLs" page asks), and whatever comes of it. A URL that was relayed to
       someone else's browser cannot be used afterwards by the one who started the attempt.
       A page that still shows the code of the attempt is
       told that the callback has it (`PhoenixKitAuthSmartID.Web.Poller.returned/1`);
    3. the intent that is stored in the row decides between two ways, which share no
       question of who the person is. An attempt to connect goes to
       `PhoenixKitAuthSmartID.Web.CallbackLink`, which signs nobody in;
    4. a sign-in must be of this browser (its binding, in the cookie session);
    5. the app and SK confirm it (`PhoenixKitAuthSmartID.Web.CallbackAnswer`);
    6. the end is the one of `finish` (`PhoenixKitAuthSmartID.Web.SignIn`), which knows nothing
       of connecting.

  A value that is unknown, used or late, and one that was opened in another browser, in
  another session or with another account, get ONE page, the same for a visitor who is signed
  in and for one who is not (`PhoenixKitAuthSmartID.Web.Respond.not_here/1`): it reveals neither
  the reason nor what the request was for. The log has the category (`binding_mismatch` is a
  phishing signal).

  The poller of a page that is still open never completes a Web2App session
  (`PhoenixKitAuthSmartID.Web.Poller`): this controller is the only completion of
  that flow, so there is never a second one, whatever the order of events.
  A refusal of a sign-in after step 4 is the page of `finish`, with what the person is told of
  it (`PhoenixKitAuthSmartID.Web.Reason`); the category goes to the log only. The response is
  never cached and sends no referrer; the route has `log: false` and the URL is never logged.
  """

  use Phoenix.Controller, formats: [:html]

  require Logger

  alias PhoenixKitAuthSmartID.Attempts
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Web.Binding
  alias PhoenixKitAuthSmartID.Web.CallbackAnswer
  alias PhoenixKitAuthSmartID.Web.CallbackLink
  alias PhoenixKitAuthSmartID.Web.Gate
  alias PhoenixKitAuthSmartID.Web.Poller
  alias PhoenixKitAuthSmartID.Web.Respond
  alias PhoenixKitAuthSmartID.Web.SignIn
  alias PhoenixKitAuthSmartID.Web.Verification

  def callback(conn, params) do
    conn = Respond.private(conn)

    if Gate.open?(conn.host) and Settings.trusted_host?(conn.host) do
      complete_if_readable(conn, params)
    else
      Gate.not_found(conn)
    end
  end

  defp complete_if_readable(conn, params) do
    # the app link is Smart-ID's only
    case SignIn.site(conn, :smart_id) do
      {:ok, site} ->
        complete(conn, params, site)

      {:error, :settings_unreadable} ->
        log_refused(:settings_unreadable)
        Respond.failed_unasked(conn, :settings_unreadable)
    end
  end

  # Spent before anything is judged, and before it is known what it was for.
  defp complete(conn, params, site) do
    case take(params["value"]) do
      {:ok, attempt} ->
        # SK can take ten seconds: the page of the code must not offer a cancel meanwhile
        Poller.returned(attempt.uuid)
        go_on(conn, attempt, params, site)

      {:error, :raised} ->
        Respond.failed_unasked(conn, :raised)

      {:error, category} ->
        log_refused(category)
        Respond.not_here(conn)
    end
  end

  defp take(value) do
    Attempts.take_callback(value)
  rescue
    error ->
      log_failure(error)
      {:error, :raised}
  catch
    :exit, _reason ->
      log_exit()
      {:error, :raised}
  end

  # What the attempt was started for is in its row. The two ways share no check of who the
  # person is, and neither can be reached with the attempt of the other.
  defp go_on(conn, %{intent: :login} = attempt, params, site),
    do: sign_in(conn, attempt, params, site)

  defp go_on(conn, %{intent: :link} = attempt, params, _site),
    do: CallbackLink.complete(conn, attempt, params)

  defp sign_in(conn, %{intent: :login} = attempt, params, site) do
    if Attempts.bound_to?(attempt, Binding.fetch(conn)) do
      finish(conn, attempt, params, site)
    else
      log_refused(:binding_mismatch)
      Respond.not_here(conn)
    end
  rescue
    error ->
      log_failure(error)
      Respond.failed(conn, :raised)
  catch
    :exit, _reason ->
      log_exit()
      Respond.failed(conn, :raised)
  end

  defp finish(conn, attempt, params, site) do
    case CallbackAnswer.verified(attempt, params) do
      {:ok, attempt} ->
        # again: SK can take ten seconds, and the site may run in another environment
        site = Map.put(site, :environment, Settings.environment())
        SignIn.conclude(conn, attempt, site, "callback")

      {:error, reason} ->
        log_refused(reason)

        Respond.failed(conn, reason,
          environment: attempt.environment,
          return_to: attempt.return_to
        )
    end
  end

  defp log_refused(reason),
    do: Logger.info("PhoenixKitAuthSmartID: callback refused (#{Verification.category(reason)})")

  defp log_exit, do: Logger.warning("PhoenixKitAuthSmartID: callback failed (exit)")

  # The kind of the exception only: its message can carry data.
  defp log_failure(%module{}),
    do: Logger.warning("PhoenixKitAuthSmartID: callback failed (#{inspect(module)})")
end
