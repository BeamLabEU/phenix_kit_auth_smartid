defmodule PhoenixKitAuthSmartID.Web.Pages do
  @moduledoc """
  The pages `PhoenixKitAuthSmartID.Web.FinishController`,
  `PhoenixKitAuthSmartID.Web.CallbackController` and
  `PhoenixKitAuthSmartID.Web.RegisterController` answer with when they do
  not sign anyone in. Each is a plain card on core's auth page layout, with a
  way back to the sign-in page. None of them shows anything about the identity
  that was verified. The words name the method the person used (`:method`).

  Only the e-mail form has core's language switcher: it has an address that can be opened
  again (`GET /users/smart-id/register`). The other pages answer a token, a value or a
  submit that is gone, so their language is that of the page the sign-in started on.
  """

  use Phoenix.Component
  use Gettext, backend: PhoenixKitAuthSmartID.Gettext

  import PhoenixKitWeb.Components.Core.Input, only: [input: 1]

  alias PhoenixKit.Utils.Routes
  alias PhoenixKitAuthSmartID.Web.Reason
  alias PhoenixKitWeb.Components.AuthPageWrapper

  attr(:flash, :map, default: %{})
  attr(:method, :atom, default: :smart_id)
  attr(:return_to, :string, default: nil)

  @doc """
  The identity is connected to no account, and the site does not make one: the way of a
  person who has an account already is the only one.
  """
  def unknown_identity(assigns) do
    ~H"""
    <AuthPageWrapper.auth_page_wrapper
      flash={@flash}
      page_title={not_connected(@method)}
      show_language_switcher={false}
    >
      <div id="smart-id-unknown-identity">
        <.not_connected_yet method={@method} />
        <.have_account method={@method} />
        <.back_link return_to={@return_to} />
      </div>
    </AuthPageWrapper.auth_page_wrapper>
    """
  end

  attr(:flash, :map, default: %{})
  attr(:method, :atom, default: :smart_id)
  attr(:reason, :atom, required: true)
  attr(:place, :atom, default: :sign_in, values: [:sign_in, :elsewhere])
  attr(:return_to, :string, default: nil)

  @doc """
  Every other failure, with what the person is told of it
  (`PhoenixKitAuthSmartID.Web.Reason`). It is reached from the log-in and from the
  registration page, so it speaks of neither. "Try again" and "Sign in another way" go on
  to `return_to`, where the caller has the attempt that knew it. A browser that is signed in
  (`:signed_in`, or `place` `:elsewhere`) is offered "Continue" instead of both.
  """
  def failed(assigns) do
    ~H"""
    <AuthPageWrapper.auth_page_wrapper
      flash={@flash}
      page_title={continue_with(@method)}
      show_language_switcher={false}
    >
      <div id="smart-id-failed">
        <h1 class="text-2xl font-bold text-center mb-4">{continue_with(@method)}</h1>
        <Reason.notice id="smart-id-failed-reason" reason={@reason} method={@method} place={@place} />
        <a
          :if={Reason.retry?(@reason) and not signed_in?(@reason, @place)}
          id="smart-id-failed-retry"
          href={Routes.path(start_path(@method)) <> Routes.return_to_query(@return_to)}
          class="btn btn-primary w-full mt-4"
        >
          {gettext("Try again")}
        </a>
        <.another_way
          :if={not signed_in?(@reason, @place)}
          id="smart-id-failed-another-way"
          return_to={@return_to}
        />
        <.continue :if={signed_in?(@reason, @place)} id="smart-id-failed-continue" />
      </div>
    </AuthPageWrapper.auth_page_wrapper>
    """
  end

  attr(:id, :string, required: true)
  attr(:return_to, :string, default: nil)

  @doc "The way out of a sign-in that did not work: the log-in page."
  def another_way(assigns) do
    ~H"""
    <a
      id={@id}
      href={Routes.path("/users/log-in") <> Routes.return_to_query(@return_to)}
      class="btn btn-ghost w-full mt-2"
    >
      {gettext("Sign in another way")}
    </a>
    """
  end

  defp signed_in?(reason, place), do: reason == :signed_in or place == :elsewhere

  attr(:id, :string, required: true)

  # Core sends a signed-in browser from the log-in page to where it belongs.
  defp continue(assigns) do
    ~H"""
    <a id={@id} href={Routes.path("/users/log-in")} class="btn btn-primary w-full mt-4">
      {gettext("Continue")}
    </a>
    """
  end

  attr(:flash, :map, default: %{})
  attr(:method, :atom, default: :smart_id)

  @doc """
  The Web2App callback that belongs to nothing this browser started: another browser,
  session or account, a link used before or too late, a request the user cancelled. One page
  for all of them, signed in or not, so it speaks of signing in and of connecting alike; it
  points to the browser the user is in, as SK's guidance does (the app opens the default
  browser).
  """
  def other_browser(assigns) do
    ~H"""
    <AuthPageWrapper.auth_page_wrapper
      flash={@flash}
      page_title={gettext("Smart-ID could not continue here")}
      show_language_switcher={false}
    >
      <div id="smart-id-other-browser">
        <h1 class="text-2xl font-bold text-center mb-4">
          {gettext("Smart-ID could not continue here")}
        </h1>
        <p class="text-center text-base-content/70">
          {gettext(
            "Smart-ID returned you to this browser, but the request was started in another browser or session, was cancelled, or its link was already used. If you are not done yet, start again in this browser: on the log-in page to sign in, in your profile to connect Smart-ID."
          )}
        </p>
        <.continue id="smart-id-other-browser-continue" />
      </div>
    </AuthPageWrapper.auth_page_wrapper>
    """
  end

  attr(:flash, :map, default: %{})
  attr(:method, :atom, default: :smart_id)
  attr(:email, :string, default: "")
  attr(:error, :atom, default: nil)

  @doc """
  A verified identity that is linked to no account, on a site that lets it make
  one: the way of a person who has an account already, and the form for a new one. The form
  asks for the e-mail address and for nothing else; it is folded away until it is chosen,
  and open when it comes back with an error. It is the answer of
  `GET /users/smart-id/register` and of a submit with an error, and the switcher links to
  the former in the other language. The one way back is "Not you? Cancel", which
  forgets the identity: a link would leave it in the browser.
  """
  def register_email(assigns) do
    ~H"""
    <AuthPageWrapper.auth_page_wrapper
      flash={@flash}
      page_title={not_connected(@method)}
      current_path={Routes.path("/users/smart-id/register")}
    >
      <div id="smart-id-register">
        <.not_connected_yet method={@method} />
        <.have_account method={@method} />
        <details id="smart-id-new-account" class="mt-4" open={@error != nil}>
          <summary class="btn btn-outline w-full">{gettext("Create a new account")}</summary>
          <p class="text-center text-base-content/70 text-sm mt-3 mb-3">
            {gettext("Enter your e-mail address and we will send you a link that creates the account.")}
          </p>
          <.form
            for={%{}}
            id="smart-id-register-form"
            action={Routes.path("/users/smart-id/register")}
            method="post"
            class="space-y-3"
          >
            <.input
              id="smart-id-register-email"
              name="email"
              type="email"
              value={@email}
              label={gettext("E-mail address")}
              errors={email_errors(@error, @method)}
              autocomplete="email"
              maxlength={PhoenixKitAuthSmartID.Web.RegisterController.email_max()}
              required
            />
            <button id="smart-id-register-submit" type="submit" class="btn btn-primary w-full">
              {gettext("Send the link")}
            </button>
          </.form>
        </details>
        <.cancel_form />
      </div>
    </AuthPageWrapper.auth_page_wrapper>
    """
  end

  attr(:flash, :map, default: %{})
  attr(:method, :atom, default: :smart_id)
  attr(:return_to, :string, default: nil)

  @doc """
  The reply to the e-mail form. It is the same whether the address belongs to
  an account or not, and carries nothing that depends on the address. The link back forgets
  nothing, or the link in the mail would be dead.
  """
  def check_mailbox(assigns) do
    ~H"""
    <AuthPageWrapper.auth_page_wrapper
      flash={@flash}
      page_title={gettext("Check your mailbox")}
      show_language_switcher={false}
    >
      <div id="smart-id-check-mailbox">
        <h1 class="text-2xl font-bold text-center mb-4">{gettext("Check your mailbox")}</h1>
        <p class="text-center text-base-content/70">
          {gettext(
            "If this address can be used, we have sent it a message. Open the link in it in this browser. If nothing arrives within a few minutes, start the sign-in again."
          )}
        </p>
        <p id="smart-id-mailbox-have-account" class="text-center text-base-content/70 mt-3">
          {have_account_instead(@method)}
        </p>
        <.have_account_form method={@method} />
        <.cancel_form />
        <.back_link return_to={@return_to} />
      </div>
    </AuthPageWrapper.auth_page_wrapper>
    """
  end

  attr(:flash, :map, default: %{})
  attr(:method, :atom, default: :smart_id)

  attr(:step, :atom, required: true, values: [:form, :link, :link_kept])
  attr(:return_to, :string, default: nil)

  @doc """
  The page of every refusal of the e-mail step. It says which step it was, and no reason:

    * `:form` - the form, or a button beside it;
    * `:link` - the mailed link. It is not used up in another browser, so the page says
      where it works;
    * `:link_kept` - the database failed while the link was used: the link still works.
  """
  def registration_refused(assigns) do
    ~H"""
    <AuthPageWrapper.auth_page_wrapper
      flash={@flash}
      page_title={refused_title(@step)}
      show_language_switcher={false}
    >
      <div id="smart-id-registration-refused">
        <h1 class="text-2xl font-bold text-center mb-4">{refused_title(@step)}</h1>
        <p id={refused_id(@step)} class="text-center text-base-content/70 mb-4">
          {refused_text(@step)}
        </p>
        <.another_way id="smart-id-refused-another-way" return_to={@return_to} />
      </div>
    </AuthPageWrapper.auth_page_wrapper>
    """
  end

  attr(:method, :atom, required: true)

  defp not_connected_yet(assigns) do
    ~H"""
    <h1 class="text-2xl font-bold text-center mb-4">{not_connected(@method)}</h1>
    <p class="text-center text-base-content/70 mb-4">{not_connected_text(@method)}</p>
    """
  end

  # The words are the same whoever the identity belongs to. The hidden field is for the
  # words of the next page: a site that makes no account keeps nothing that knows the method.
  attr(:method, :atom, required: true)

  defp have_account_form(assigns) do
    ~H"""
    <.form
      for={%{}}
      id="smart-id-have-account-form"
      action={Routes.path("/users/smart-id/register/have-account")}
      method="post"
      class="mt-3"
    >
      <input type="hidden" name="method" value={@method} />
      <button id="smart-id-have-account" type="submit" class="btn btn-outline w-full">
        {gettext("I already have an account")}
      </button>
    </.form>
    """
  end

  attr(:method, :atom, required: true)

  defp have_account(assigns) do
    ~H"""
    <.have_account_form method={@method} />
    <p id="smart-id-have-account-text" class="text-center text-base-content/70 text-sm mt-2">
      {have_account_text(@method)}
    </p>
    """
  end

  defp not_connected(:mobile_id), do: gettext("Mobile-ID not connected")
  defp not_connected(_smart_id), do: gettext("Smart-ID not connected")

  defp not_connected_text(:mobile_id),
    do: gettext("This Mobile-ID is not connected to an account here yet.")

  defp not_connected_text(_smart_id),
    do: gettext("This Smart-ID is not connected to an account here yet.")

  defp have_account_text(:mobile_id),
    do: gettext("Sign in to it the way you usually do, then connect Mobile-ID in your profile.")

  defp have_account_text(_smart_id),
    do: gettext("Sign in to it the way you usually do, then connect Smart-ID in your profile.")

  defp have_account_instead(:mobile_id) do
    gettext(
      "If you have an account here already, sign in to it another way and connect Mobile-ID in your profile."
    )
  end

  defp have_account_instead(_smart_id) do
    gettext(
      "If you have an account here already, sign in to it another way and connect Smart-ID in your profile."
    )
  end

  defp refused_id(:form), do: "smart-id-form-refused"
  defp refused_id(:link), do: "smart-id-link-refused"
  defp refused_id(:link_kept), do: "smart-id-link-kept"

  defp refused_title(:form), do: gettext("The account was not created")
  defp refused_title(:link), do: gettext("This link did not work")
  defp refused_title(:link_kept), do: gettext("Something went wrong")

  defp refused_text(:form) do
    gettext(
      "The account could not be created: the time ran out, you left this step, the form was sent too often, or new accounts are not possible right now. Start again from the log-in page, or sign in another way."
    )
  end

  defp refused_text(:link) do
    gettext(
      "If you opened the link in another browser, copy it into the browser where you started. Otherwise it is not valid any more or cannot be used: start again from the log-in page, or sign in another way."
    )
  end

  defp refused_text(:link_kept) do
    gettext("No account was created yet. The link still works: open it again in a moment.")
  end

  # a page that knows no method
  defp continue_with(nil), do: gettext("Sign in")
  defp continue_with(:mobile_id), do: gettext("Continue with Mobile-ID")
  defp continue_with(_smart_id), do: gettext("Continue with Smart-ID")

  defp start_path(:mobile_id), do: "/users/mobile-id/start"
  defp start_path(_smart_id), do: "/users/smart-id/start"

  defp email_errors(:invalid_email, _method),
    do: [gettext("Please enter a valid e-mail address.")]

  defp email_errors(:no_mail_host, _method),
    do: [gettext("This e-mail domain cannot receive mail. Please check the address.")]

  defp email_errors(:rate_limited, _method),
    do: [gettext("Too many attempts. Please try again later.")]

  defp email_errors(:not_now, method), do: [Reason.text(:unavailable, method, :elsewhere)]
  defp email_errors(_none, _method), do: []

  # Forgets the verified identity at once: the next person at a shared computer
  # must not find it waiting for an address.
  defp cancel_form(assigns) do
    ~H"""
    <.form
      for={%{}}
      id="smart-id-register-cancel-form"
      action={Routes.path("/users/smart-id/register/cancel")}
      method="post"
      class="mt-3"
    >
      <button id="smart-id-register-cancel" type="submit" class="btn btn-ghost btn-sm w-full">
        {gettext("Not you? Cancel")}
      </button>
    </.form>
    """
  end

  attr(:return_to, :string, default: nil)

  defp back_link(assigns) do
    ~H"""
    <div class="text-center mt-6 text-sm">
      <a
        id="smart-id-back"
        href={Routes.path("/users/log-in") <> Routes.return_to_query(@return_to)}
        class="font-semibold text-primary hover:underline"
      >
        {gettext("Back to sign in")}
      </a>
    </div>
    """
  end
end
