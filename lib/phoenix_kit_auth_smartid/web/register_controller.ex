defmodule PhoenixKitAuthSmartID.Web.RegisterController do
  @moduledoc """
  The e-mail step of a first sign-in: a verified identity that is linked to no
  account was offered an e-mail form (`PhoenixKitAuthSmartID.Web.SignIn`); these are
  its five routes, shared by both methods.

  ## `GET /users/smart-id/register` - the form

  Where the end of a sign-in sends the browser: the form has an address of its own, so it
  survives a reload, Back from "Check your mailbox" and a change of language. It is drawn
  from the pending registration of this browser and nothing else: no parameter is read, and
  nothing is charged or changed (`Registrations.pending/2`). A browser that is signed in is
  told so. The offer is asked again as for a submit, with the same answers: a site that has
  closed it keeps nothing of the person (the one case in which drawing the page deletes
  something), one whose settings cannot be read says "not now". With no pending registration
  (run out, cancelled, used, another browser, no cookie) it is the page of a refused submit.

  ## `POST /users/smart-id/register` - the address

  The form takes ONE field, the address. The names of the account come from the
  verified identity that the server kept (`PhoenixKitAuthSmartID.Registrations`);
  nothing else a request carries is read.

  In order: the module, the method and the host are checked again; a browser
  that is signed in is refused; the visitor's network is charged
  (`Limits.check_ip/2` with a namespace of its own, so with no known address the
  shared strict bucket applies, as for creating a session); the submit is charged
  to the pending registration of the browser (`Registrations.count_submit/2`);
  the offer is checked again for the method that proved the identity
  (`PhoenixKitAuthSmartID.SignUp.check/3`; a site that has closed it keeps nothing of the
  person, one whose settings cannot be read shows the form again and keeps what a second
  try needs); the address is
  checked for its form; then the TARGET address is charged to core's registration
  limiter (`PhoenixKit.Users.RateLimiter.check_registration_rate_limit/3`: the
  address, the network and the install's hourly sign-up cap, as core's
  magic-link registration does for the same request) and its domain is checked;
  only then is the account looked at. Every limit comes BEFORE the lookup, so
  none of them says anything about who has an account. The account is made at
  the link with `rate_limit: false` (`PhoenixKitAuthSmartID.SignUp`), so one mail is
  charged once, as core does for a link it mailed.

  The reply on screen is THE SAME whether the address belongs to an account or
  not: "check your mailbox", a page that carries nothing of the address. It does not
  wait for the mail, which a task sends (`PhoenixKitAuthSmartID.MailTask`), so the time it
  takes does not tell the two apart either.
  The mail is the difference, and the reader of the mailbox is who learns it:

    * a free address gets the link that makes the account;
    * a taken one gets a notice that somebody verified as the names of the
      certificate tried to use it, only where `Auth.unsolicited_mail_allowed?/1`
      lets it go; nothing is created and nothing is linked.

  Whichever it is, the pending registration may send one mail per
  `Registrations.mail_interval_seconds/0`; a submit inside that time gets the
  same reply and no mail.

  ## `POST /users/smart-id/register/cancel` - "Not you? Cancel"

  Deletes the pending registration of this browser and its binding.

  ## `POST /users/smart-id/register/have-account` - "I already have an account"

  Deletes the same, and sends the person to the log-in page with the profile tab as
  `return_to`. NOTHING is carried over: the sign-in that follows connects no identity, the
  person presses Connect in the profile and confirms once more. The page of a site that
  makes no account has this button too, with nothing left to delete. The answer does not
  depend on what was there. The form names the method (`method`), for the words only. A
  browser that is signed in by now goes straight to the tab.

  Neither this nor "Not you? Cancel" depends on the database: where the row cannot be
  deleted, the browser forgets its binding all the same, and nothing else reaches the row.

  ## `GET /users/smart-id/register/confirm?token=...` - the link

  The account is made only when the link is opened in the SAME browser (the
  binding is in the condition of the `DELETE ... RETURNING` that takes the
  registration out) and only once. In the transaction of that `DELETE`
  (`Registrations.redeem/4`), in order: the
  environment of the registration is still the site's, the offer still stands
  (`allow_registration`, registration by the method, the Owner rules:
  `PhoenixKitAuthSmartID.SignUp.check/3`),
  the address is still free and the identity still linked to nobody, the account
  is created (`PhoenixKitAuthSmartID.SignUp.create_account/4`). After the commit
  the person is signed in through `PhoenixKitAuthSmartID.Web.SignIn.start_session/4`
  (so `log_in_user/4`, and the referral gate of an invite-only site applies after
  it, as for every sign-in). A refusal by one of these rules uses the link up; an
  error of the database does not: the page says that the link can be opened again. Every
  refusal by a rule is one text of the page `registration_refused`, for a link, and another
  one for a submit; the reason goes to the log as a category only.

  Responses are never cached and send no referrer (the link carries a credential);
  the link route has `log: false` and the URL is never logged.
  """

  use Phoenix.Controller, formats: [:html]
  use Gettext, backend: PhoenixKitAuthSmartID.Gettext

  require Logger

  alias PhoenixKit.Users.Auth
  alias PhoenixKit.Users.EmailDomain
  alias PhoenixKit.Users.RateLimiter
  alias PhoenixKit.Users.Setup
  alias PhoenixKit.Utils.IpAddress
  alias PhoenixKit.Utils.Routes
  alias PhoenixKitAuthSmartID.Limits
  alias PhoenixKitAuthSmartID.MailTask
  alias PhoenixKitAuthSmartID.RegistrationMails
  alias PhoenixKitAuthSmartID.Registrations
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.SignUp
  alias PhoenixKitAuthSmartID.Web.Binding
  alias PhoenixKitAuthSmartID.Web.Gate
  alias PhoenixKitAuthSmartID.Web.Respond
  alias PhoenixKitAuthSmartID.Web.SignIn
  alias PhoenixKitWeb.Components.ProfileSettingsTabs

  @email_pattern ~r/^[^\s@]+@[^\s@]+\.[^\s@]+$/
  # Core's own limit for an address (its user changeset): a longer one would pass
  # here, get its mail and fail at the link.
  @email_max 160

  @doc "The longest address the form takes, in characters."
  @spec email_max() :: pos_integer()
  def email_max, do: @email_max

  def form(conn, _params) do
    conn = Respond.private(conn)

    if Gate.open?(conn.host, :any) do
      guarded(conn, "register form", fn -> do_form(conn) end)
    else
      Gate.not_found(conn)
    end
  end

  def submit(conn, params) do
    conn = Respond.private(conn)

    if Gate.open?(conn.host, :any) do
      guarded(conn, "register", fn -> do_submit(conn, params) end)
    else
      Gate.not_found(conn)
    end
  end

  def confirm(conn, params) do
    conn = Respond.private(conn)

    if Gate.open?(conn.host, :any) do
      guarded(conn, "register confirmation", :link, fn -> do_confirm(conn, params) end)
    else
      Gate.not_found(conn)
    end
  end

  # The person at the browser is not the one who was verified, or has changed
  # their mind: what was kept for the e-mail step goes at once, instead of waiting
  # half an hour on a shared computer.
  def cancel(conn, _params) do
    conn = Respond.private(conn)

    guarded(conn, "register cancel", fn ->
      conn
      |> Binding.forget_identity()
      |> put_flash(:info, gettext("Cancelled. No account was created."))
      |> redirect(to: Routes.path("/users/log-in"))
    end)
  end

  # A link would leave the verified name in this browser for half an hour, hence a POST.
  # What the sign-in was to return to is lost: the profile tab takes its place.
  def have_account(conn, params) do
    conn = Respond.private(conn)

    guarded(conn, "register have-account", fn ->
      signed_out = signed_out(conn)
      conn |> Binding.forget_identity() |> to_profile_tab(signed_out, params["method"])
    end)
  end

  # Signed in meanwhile, in another tab: there is nothing to sign in to first.
  defp to_profile_tab(conn, {:error, :already_signed_in}, _method),
    do: redirect(conn, to: ProfileSettingsTabs.path("smart-id"))

  defp to_profile_tab(conn, :ok, method) do
    tab = ProfileSettingsTabs.path("smart-id")

    conn
    |> put_flash(:info, sign_in_first_text(method))
    |> redirect(to: Routes.path("/users/log-in") <> Routes.return_to_query(tab))
  end

  defp sign_in_first_text("mobile_id") do
    gettext(
      "Sign in with your password or in another way. Then press \"Connect Mobile-ID\" on the page that opens."
    )
  end

  defp sign_in_first_text(_smart_id) do
    gettext(
      "Sign in with your password or in another way. Then press \"Connect Smart-ID\" on the page that opens."
    )
  end

  # ── the form ─────────────────────────────────────────────────────────────

  defp do_form(conn) do
    with :ok <- signed_out(conn),
         {:ok, registration} <- Registrations.pending(Binding.fetch(conn)) do
      case offered(conn, registration) do
        :ok ->
          Respond.refuse(conn, :register_email, :ok, method: registration.method)

        {:error, :registration_closed} ->
          closed(conn, registration)

        {:error, :settings_unreadable} ->
          not_now(conn, registration, "")

        {:error, category} ->
          refused(conn, "register", :form, category, registration.return_to)
      end
    else
      {:error, category} -> refused(conn, "register", :form, category)
    end
  end

  # ── the address ──────────────────────────────────────────────────────────

  defp do_submit(conn, params) do
    with :ok <- signed_out(conn),
         :ok <- charge_address(conn),
         {:ok, registration} <- Registrations.count_submit(Binding.fetch(conn)) do
      case offered(conn, registration) do
        :ok ->
          reply_to(conn, registration, params["email"])

        {:error, :registration_closed} ->
          closed(conn, registration)

        {:error, :settings_unreadable} ->
          not_now(conn, registration, params["email"])

        {:error, category} ->
          refused(conn, "register", :form, category, registration.return_to)
      end
    else
      {:error, :rate_limited} ->
        log_refused("register", :rate_limited)

        Respond.refuse(conn, :register_email, :too_many_requests,
          error: :rate_limited,
          method: Registrations.method_of(Binding.fetch(conn))
        )

      {:error, category} ->
        refused(conn, "register", :form, category)
    end
  end

  # Switched off since the sign-in: a closed site keeps nothing of the person.
  defp closed(conn, registration) do
    log_refused("register", :registration_closed)

    conn
    |> Binding.forget_identity()
    |> Respond.refuse(:unknown_identity, :ok,
      method: registration.method,
      return_to: registration.return_to
    )
  end

  # Nobody has closed anything: the identity stays for the next submit.
  defp not_now(conn, registration, address) do
    log_refused("register", :settings_unreadable)
    form_error(conn, registration, address, :not_now, :service_unavailable)
  end

  defp reply_to(conn, registration, address) do
    case normalize(address) do
      {:ok, email} ->
        with :ok <- charge_target(conn, email),
             :ok <- EmailDomain.check(email) do
          send_mail(conn, registration, email)
        else
          {:error, :rate_limited} ->
            log_refused("register", :rate_limited)
            form_error(conn, registration, address, :rate_limited, :too_many_requests)

          {:error, :no_mail_host} ->
            log_refused("register", :no_mail_host)
            form_error(conn, registration, address, :no_mail_host)
        end

      :error ->
        log_refused("register", :invalid_email)
        form_error(conn, registration, address, :invalid_email)
    end
  end

  defp form_error(conn, registration, address, error, status \\ :unprocessable_entity) do
    Respond.refuse(conn, :register_email, status,
      email: if(is_binary(address), do: String.slice(address, 0, @email_max), else: ""),
      error: error,
      method: registration.method
    )
  end

  # The claim is taken before the reply, so that two submits cannot both send; the mail
  # goes out after it. The address of the link reads settings, so it is made for a taken
  # address as well: before the reply the two do nearly the same work (the notice to a
  # taken, confirmed address reads one setting more, for the link in it).
  defp send_mail(conn, registration, email) do
    locale = conn.assigns[:current_locale]
    url = RegistrationMails.confirm_url(locale, conn.host)
    user = Auth.get_user_by_email(email)
    kind = if user, do: :notice, else: :confirmation

    with {:ok, claim} <- Registrations.claim_mail(registration, email, kind) do
      if user,
        do: user |> notice(registration) |> start_mail(claim),
        else:
          email |> RegistrationMails.confirmation(claim.token, url, locale) |> start_mail(claim)
    end

    Respond.refuse(conn, :check_mailbox, :ok,
      method: registration.method,
      return_to: registration.return_to
    )
  end

  defp notice(user, registration) do
    RegistrationMails.taken_notice(
      user,
      registration.given_name,
      registration.surname,
      registration.method
    )
  end

  # No mail to a mailbox that may not be written to: the claim is kept, like that of a
  # mail that was sent.
  defp start_mail(nil, _claim), do: :ok

  # A person whose mail failed is told nothing different, and may ask again at once.
  defp start_mail(mail, claim) do
    MailTask.start("the registration mail", mail, fn -> Registrations.release_mail(claim) end)
  end

  defp normalize(address) when is_binary(address) do
    email = address |> String.trim() |> String.downcase()

    if String.length(email) <= @email_max and Regex.match?(@email_pattern, email),
      do: {:ok, email},
      else: :error
  end

  defp normalize(_address), do: :error

  # ── the link ─────────────────────────────────────────────────────────────

  defp do_confirm(conn, %{"token" => token}) when is_binary(token) do
    with :ok <- signed_out(conn),
         {:ok, registration, user} <- redeem(conn, token) do
      SignIn.start_session(conn, user, registration.identity_hash, registration.return_to,
        method: registration.method
      )
    else
      {:error, :rolled_back} ->
        Logger.warning("PhoenixKitAuthSmartID: register confirmation failed (rolled_back)")
        Respond.refuse(conn, :registration_refused, :bad_request, step: :link_kept)

      {:error, {:raised, kind}} ->
        Logger.warning("PhoenixKitAuthSmartID: register confirmation failed (#{kind})")
        Respond.refuse(conn, :registration_refused, :bad_request, step: :link_kept)

      {:error, category} ->
        refused(conn, "register confirmation", :link, category)
    end
  end

  defp do_confirm(conn, _params), do: refused(conn, "register confirmation", :link, :no_token)

  # An exception leaves the link as good as it was, like `:rolled_back`. One that comes
  # later, when the account is there, does not (`guarded/4`).
  defp redeem(conn, token) do
    Registrations.redeem(
      token,
      Binding.fetch(conn),
      &may_register(conn, &1),
      &create_account(conn, &1)
    )
  rescue
    error -> {:error, {:raised, kind(error)}}
  catch
    :exit, _reason -> {:error, {:raised, "exit"}}
  end

  defp may_register(conn, registration) do
    with :ok <- offered(conn, registration), do: free(registration)
  end

  defp create_account(conn, registration) do
    SignUp.create_account(
      registration,
      registration.email,
      claim(conn),
      IpAddress.extract_from_conn(conn)
    )
  end

  defp free(%{email: email} = registration) when is_binary(email),
    do: SignUp.check_free(registration, email)

  defp free(_registration), do: {:error, :no_email}

  # ── shared ───────────────────────────────────────────────────────────────

  defp signed_out(%{assigns: %{phoenix_kit_current_user: %{}}}), do: {:error, :already_signed_in}
  defp signed_out(_conn), do: :ok

  # The target address, the visitor's network and the install's hourly sign-up
  # cap, in core's own order and before the lookup of the account, as core's
  # magic-link registration does: the answer says nothing about who has one.
  # The account is made at the link with `rate_limit: false` (see `SignUp`), so
  # one mail is charged once.
  defp charge_target(conn, email) do
    case RateLimiter.check_registration_rate_limit(email, visitor_address(conn), site_wide: true) do
      :ok -> :ok
      {:error, :rate_limit_exceeded} -> {:error, :rate_limited}
    end
  end

  defp charge_address(conn),
    do: Limits.check_ip(visitor_address(conn), namespace: "smart_id_register")

  # The visitor's address as the sign-in page's socket knows it
  # (`IpAddress.client_address_from_socket/1`): a request that comes from a
  # proxy and names nobody behind it has NO address, which `Limits.check_ip/2`
  # puts in the one shared strict bucket (`IpAddress.client_address/1` would
  # answer with the proxy's own address).
  defp visitor_address(conn) do
    address = IpAddress.client_address(conn)
    own = IpAddress.extract_ip_address(%{address: conn.remote_ip})

    if address == own and IpAddress.trusted_proxy?(conn.remote_ip), do: nil, else: address
  end

  # Whether the site still makes an account of this registration. The routes are open
  # while either method is; a registration belongs to the method that proved the
  # identity, and that one must still be on. `:settings_unreadable` is no decision.
  defp offered(conn, registration) do
    with :ok <- Gate.check(conn.host, registration.method),
         {:ok, environment} <- environment_of(registration),
         do: SignUp.check(claim(conn), environment, registration.method)
  end

  # The registration counts only while the site still runs in the environment
  # its identity was verified in.
  defp environment_of(%{environment: environment}) do
    case Settings.environment() do
      {:ok, ^environment} -> {:ok, environment}
      {:error, :settings_unreadable} = unreadable -> unreadable
      _ -> {:error, :environment_changed}
    end
  end

  defp claim(conn), do: Setup.claim_from_conn(conn)

  defp log_refused(what, category),
    do: Logger.info("PhoenixKitAuthSmartID: #{what} refused (#{category})")

  # `return_to` is that of this browser's own registration, where the caller has it.
  defp refused(conn, what, step, category, return_to \\ nil) do
    log_refused(what, category)
    Respond.refuse(conn, :registration_refused, :bad_request, step: step, return_to: return_to)
  end

  # `step` is what the page speaks of: the form or the mailed link.
  defp guarded(conn, what, step \\ :form, fun) do
    fun.()
  rescue
    error -> failed(conn, what, step, kind(error))
  catch
    :exit, _reason -> failed(conn, what, step, "exit")
  end

  defp failed(conn, what, step, kind) do
    Logger.warning("PhoenixKitAuthSmartID: #{what} failed (#{kind})")
    Respond.refuse(conn, :registration_refused, :bad_request, step: step)
  end

  # The kind of the exception only: its message can carry data.
  defp kind(%module{}), do: inspect(module)
end
