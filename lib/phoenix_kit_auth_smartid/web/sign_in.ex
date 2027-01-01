defmodule PhoenixKitAuthSmartID.Web.SignIn do
  @moduledoc """
  The end of a sign-in, shared by `PhoenixKitAuthSmartID.Web.FinishController` (the
  QR flow, after its token) and `PhoenixKitAuthSmartID.Web.CallbackController` (the
  Web2App flow, after its checks): there is one implementation of it. An attempt to connect
  an identity never comes here: `PhoenixKitAuthSmartID.Web.CallbackLink`.

  `conclude/4` takes an attempt that carries a verified `:result` and:

    1. refuses a browser that is already signed in (it is never switched to
       another account: `log_in_user/4` renews the session and would drop the
       stack of accounts);
    2. requires the result's environment to be the one the site still runs in;
    3. requires a login attempt;
    4. finds the account by identity hash. An unknown identity ends in
       `unknown_identity/3`: nothing of the identity is put in the session, so a
       later password sign-in in this browser links nothing; where
       the site lets a new account be made by this method
       (`PhoenixKitAuthSmartID.SignUp.check/3`) the person chooses between the account they
       have and a new one, for which an e-mail address is asked, and the identity is kept
       server-side as a pending registration tied to this browser
       (`PhoenixKitAuthSmartID.Registrations`, the only place it is carried to: the
       explicit e-mail step), and the browser is sent to the page of that step
       (`GET /users/smart-id/register`), which can be reloaded and gone back to;
       otherwise the page says the Smart-ID is not
       connected and what an earlier sign-in kept for this browser is dropped.
       An account core does not let in (deactivated, a service account, a managed
       one) gets the same answer as an unknown identity: the answer must not tell
       whoever holds a public test identity which kind of account it is linked to;
    5. applies the demo rule (`PhoenixKitAuthSmartID.Policy`): an
       identity linked to a privileged account gets exactly the answer of an
       unknown identity, the e-mail form included (and the link of the e-mail step
       then refuses, as the identity is linked);
    6. `PhoenixKitWeb.Users.Auth.log_in_user/4` signs the person in, with the
       remember-me default and the `return_to` of the attempt, exactly like the
       OAuth callback. This module never creates a session token itself.
  """

  require Logger

  use Gettext, backend: PhoenixKitAuthSmartID.Gettext

  import Phoenix.Controller, only: [put_flash: 3, redirect: 2]

  alias PhoenixKit.Users.Auth
  alias PhoenixKit.Users.Setup
  alias PhoenixKit.Utils.Routes
  alias PhoenixKitAuthSmartID.Identities
  alias PhoenixKitAuthSmartID.LinkNotices
  alias PhoenixKitAuthSmartID.Policy
  alias PhoenixKitAuthSmartID.Registrations
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.SignUp
  alias PhoenixKitAuthSmartID.Web.Binding
  alias PhoenixKitAuthSmartID.Web.Respond
  alias PhoenixKitWeb.Users.Auth, as: UserAuth

  @typedoc "What the site has decided: its environment, and whether a method makes a new account."
  @type site :: %{
          environment: {:ok, Settings.environment()} | {:error, atom()},
          new_account: :ok | {:error, :registration_closed}
        }

  @doc """
  What `conclude/4` decides by, read BEFORE a route spends its token: where it cannot be
  read, `{:error, :settings_unreadable}`, nothing is spent and the person can open the
  address again. Whether a new account is made by `method` is asked for everybody, because who
  the person is, is not known before.
  """
  @spec site(Plug.Conn.t(), Settings.method()) :: {:ok, site()} | {:error, :settings_unreadable}
  def site(conn, method) do
    with {:ok, environment} <- Settings.environment(),
         new_account = SignUp.check(Setup.claim_from_conn(conn), environment, method),
         true <- new_account != {:error, :settings_unreadable} do
      {:ok, %{environment: {:ok, environment}, new_account: new_account}}
    else
      {:error, category} when category != :settings_unreadable ->
        {:ok, %{environment: {:error, category}, new_account: {:error, :registration_closed}}}

      _unreadable ->
        {:error, :settings_unreadable}
    end
  end

  @doc "`source` (`finish` or `callback`) names the route in the log lines."
  @spec conclude(Plug.Conn.t(), PhoenixKitAuthSmartID.Schemas.Attempt.t(), site(), String.t()) ::
          Plug.Conn.t()
  def conclude(conn, attempt, site, source) do
    with :ok <- check_signed_out(conn),
         {:ok, environment} <- environment(attempt, site),
         :ok <- check_login(attempt) do
      case find_user(attempt, source) do
        {:ok, user} -> sign_in(conn, user, attempt, site, environment, source)
        {:error, :unknown_identity} -> unknown_identity(conn, attempt, site)
        {:error, category} -> failed(conn, attempt, category, source)
      end
    else
      {:error, category} -> failed(conn, attempt, category, source)
    end
  end

  defp failed(conn, attempt, category, source) do
    Logger.info("PhoenixKitAuthSmartID: #{source} refused (#{category})")

    Respond.failed(conn, category,
      method: attempt.method,
      environment: attempt.environment,
      return_to: attempt.return_to
    )
  end

  # A sign-in does not replace a signed-in session. Core's own routes never lead
  # here with a user, and the start routes keep a signed-in visitor out; this is
  # the check at the step that acts.
  defp check_signed_out(%{assigns: %{phoenix_kit_current_user: %{}}}),
    do: {:error, :already_signed_in}

  defp check_signed_out(_conn), do: :ok

  # The attempt was verified for an environment; it counts only while the site
  # still runs in it.
  defp environment(%{result: %{"environment" => name}}, site) when is_binary(name) do
    case site.environment do
      {:ok, environment} ->
        if Atom.to_string(environment) == name,
          do: {:ok, environment},
          else: {:error, :environment_changed}

      {:error, _} ->
        {:error, :environment_unavailable}
    end
  end

  defp environment(_attempt, _site), do: {:error, :no_result}

  defp check_login(%{intent: :login}), do: :ok
  defp check_login(_attempt), do: {:error, :not_a_login}

  defp find_user(%{result: %{"identity_hash" => hash}}, source) when is_binary(hash) do
    case Identities.find_user_by_hash(hash) do
      nil -> {:error, :unknown_identity}
      user -> may_sign_in(user, source)
    end
  end

  defp find_user(_attempt, _source), do: {:error, :no_result}

  # Core refuses a deactivated account, a service account and a managed one with
  # a redirect and a message of its own. That would tell whoever holds the
  # identity (a public test one, in the demo) that it is linked to such an
  # account, so the answer is that of an identity connected to no account, as
  # under the demo rule.
  defp may_sign_in(user, source) do
    case Auth.sign_in_refusal(user) do
      nil ->
        {:ok, user}

      refusal ->
        Logger.info("PhoenixKitAuthSmartID: #{source} refused (#{refusal})")
        {:error, :unknown_identity}
    end
  end

  defp sign_in(conn, user, attempt, site, environment, source) do
    case Policy.check(user, environment) do
      :ok ->
        start_session(conn, user, attempt.result["identity_hash"], attempt.return_to,
          method: attempt.method
        )

      {:error, :privileged_in_demo} ->
        # The answer of an identity that is connected to no account, in status,
        # body and session: whether a public test identity is linked to a
        # privileged account is not for anyone holding the public test data to
        # learn from the answer.
        Logger.info("PhoenixKitAuthSmartID: #{source} refused (privileged_in_demo)")
        unknown_identity(conn, attempt, site)
    end
  end

  @doc """
  Signs `user` in through core's `log_in_user/4`, with the remember-me default
  and `return_to` (untrusted: core resolves it), records the use of the link of
  `identity_hash` and greets. The one place a session is started: the end of
  `finish`, of the Web2App callback and of the e-mail step's link
  (`PhoenixKitAuthSmartID.Web.RegisterController`) all come here.
  """
  @spec start_session(
          Plug.Conn.t(),
          PhoenixKit.Users.Auth.User.t(),
          String.t(),
          String.t() | nil,
          keyword()
        ) :: Plug.Conn.t()
  def start_session(conn, user, identity_hash, return_to, opts \\ []) do
    params = Map.put(UserAuth.remember_me_params(), "return_to", return_to)

    conn
    |> record_use_and_greet(user, identity_hash, Keyword.get(opts, :method, :smart_id))
    |> UserAuth.log_in_user(user, params)
  end

  # The notice is for a sign-in that happens: `may_sign_in/2` has let the
  # account in, so core's own refusal cannot follow.
  defp record_use_and_greet(conn, user, identity_hash, method) do
    case Identities.record_use(identity_hash, method) do
      {:first_use, link} -> LinkNotices.first_use(user, link.environment, method)
      :ok -> :ok
    end

    put_flash(conn, :info, signed_in_text(method))
  end

  # An identity that no account can be signed in with. Where the site lets a new
  # account be made, the person is asked for an e-mail address and the verified
  # identity is kept server-side for that step, tied to this browser's binding
  # (which is why the binding is kept), on a page with an address of its own, since
  # the token or value that brought the browser here is spent; everywhere else a page
  # says it is not connected and the binding goes, and with it what an earlier
  # sign-in kept for this browser: its link could not be used without the
  # binding. The answer does not depend on WHY nobody can be signed in.
  defp unknown_identity(conn, attempt, site) do
    if site.new_account == :ok and begin_registration(attempt) do
      redirect(conn, to: Routes.path("/users/smart-id/register"))
    else
      conn
      |> Binding.forget_identity()
      |> Respond.refuse(:unknown_identity, :ok,
        method: attempt.method,
        return_to: attempt.return_to
      )
    end
  end

  defp begin_registration(attempt) do
    match?(
      {:ok, _},
      Registrations.begin(attempt.result, attempt.binding_hash, attempt.return_to)
    )
  end

  defp signed_in_text(:mobile_id),
    do: gettext("Signed in with Mobile-ID.")

  defp signed_in_text(_method),
    do: gettext("Signed in with Smart-ID.")
end
