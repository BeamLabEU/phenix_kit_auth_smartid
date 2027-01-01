defmodule PhoenixKitAuthSmartID.Web.Reason do
  @moduledoc """
  What a person is told of a sign-in, a registration or a connection that did not work.

  The log has the category; `of/3` makes the public reason of it, the one place that does.
  The pages show `notice/1` and offer "Try again" where `retry?/1`. A category without a row
  here is "did not work": it says nothing, so a new one can only be too quiet. One for which
  trying again can never help needs a row, so that nobody is asked to.

  ## What a page may not tell

    * Mobile-ID: anyone can type the phone number and the personal code of somebody else.
      Whether they belong to a Mobile-ID client, and whether that person has used the site
      today, must not be in the text (a limit does answer sooner than SK). So everything
      that SK answers about a request, everything that is found out after it, and the limits
      of the number and of the code are ONE reason, `:phone`. A reason of its own has only
      what cannot depend on what was typed (the site and its contract with SK, the visitor's
      address, no connection to SK) and what is wrong with the typed text itself.
      SK's revocation service is asked only about a person who has confirmed: that it cannot
      be reached is `:phone` too.
    * The accounts nobody is signed in to (`PhoenixKitAuthSmartID.Web.SignIn`): that an identity
      belongs to an account that cannot use the demo or is deactivated is no reason here.

  `:not_issued` explains a refusal of SK's DEMO, which knows only the certificates that were
  uploaded to it. In production the same answer of SK is an ordinary revocation, and no page
  of a site in production points to the demo: an attempt that was started before the switch
  is told the ordinary one too.
  """

  use Phoenix.Component
  use Gettext, backend: PhoenixKitAuthSmartID.Gettext

  alias PhoenixKitAuthSmartID.Settings

  @type t ::
          :cancelled
          | :timed_out
          | :account_unusable
          | :country
          | :revoked
          | :not_issued
          | :not_confirmed
          | :unavailable
          | :closed
          | :check_input
          | :phone
          | :still_open
          | :not_started
          | :signed_in
          | :failed

  @reasons [
    :cancelled,
    :timed_out,
    :account_unusable,
    :country,
    :revoked,
    :not_issued,
    :not_confirmed,
    :unavailable,
    :closed,
    :check_input,
    :phone,
    :still_open,
    :not_started,
    :signed_in,
    :failed
  ]

  @type method :: :smart_id | :mobile_id

  # Nothing that a visitor could change by trying again now.
  @closed Map.from_keys(
            [
              :closed,
              :method_closed,
              :disabled,
              :rate_limited,
              :ip_day_limit,
              :daily_cap_reached,
              :prod_not_available,
              :rp_uuid_missing,
              :rp_name_missing,
              :identity_key_missing,
              :encryption_unavailable,
              :untrusted_host,
              :display_text,
              :invalid_config,
              :invalid_extra_pins,
              :pins_unavailable,
              :pins_expired,
              # refused at the start; the verifier meets it only when a file is damaged while
              # a request is open
              :trust_unavailable,
              # Mobile-ID, with none of its countries among those the site accepts
              :no_country,
              # SK does not know the site, or this release
              :unauthorized,
              :forbidden,
              :client_too_old
            ],
            :closed
          )

  @unavailable Map.from_keys(
                 [:transport, :maintenance, :settings_unreadable, :environment_unavailable],
                 :unavailable
               )

  # The first two of these depend on the person's own session only: a page of the session
  # that has the open request, and a browser that is signed in.
  @both @closed
        |> Map.merge(@unavailable)
        |> Map.put(:other_method_pending, :still_open)
        |> Map.put(:already_signed_in, :signed_in)
        # the page was not opened from the log-in page: nothing was asked yet
        |> Map.put(:no_binding, :not_started)

  # The certificate of this account is not one that signs in here, and is the same the next
  # time.
  @account Map.from_keys(
             [
               :document_unusable,
               :account_unusable,
               :certificate_level_not_qualified,
               :certificate_expired,
               :extended_key_usage_mismatch,
               :key_usage_mismatch,
               :policy_mismatch,
               :leaf_is_ca,
               :unsupported_key_type,
               :identity_type_not_allowed,
               :country_mismatch,
               :bad_identity,
               :bad_subject,
               :ocsp_no_responder
             ],
             :account_unusable
           )

  @smart_id Map.merge(Map.merge(@both, @account), %{
              user_refused: :cancelled,
              user_refused_interaction: :cancelled,
              user_refused_cert_choice: :cancelled,
              session_timeout: :timed_out,
              expired: :timed_out,
              country_not_allowed: :country,
              ocsp_revoked: :revoked,
              ocsp_not_issued: :revoked,
              crl_revoked: :revoked,
              ocsp_unknown: :not_confirmed,
              server_error: :unavailable,
              ocsp_unreachable: :unavailable,
              ocsp_not_successful: :unavailable,
              crl_unreachable: :unavailable,
              # what this release knows of SK's CAs does not do
              untrusted_chain: :closed,
              issuer_expired: :closed,
              ocsp_critical_extension: :closed,
              crl_no_anchor: :closed,
              crl_no_distribution_point: :closed,
              crl_unsupported: :closed
            })

  @mobile_id Map.put(@both, :invalid_input, :check_input)

  @doc "Every reason there is."
  @spec all() :: [t()]
  def all, do: @reasons

  @doc """
  The public reason of `category` (what the log says; a failed poll is `{:poll_failed,
  category}`). `environment` is the one of the ATTEMPT, for `:not_issued`: the reason is
  given where it AND the site's present one are the demo. One that is not given, or that
  cannot be read, is not the demo.
  """
  @spec of(method(), term(), :demo | :prod) :: t()
  def of(method, category, environment \\ :prod)

  def of(method, {:poll_failed, category}, environment), do: of(method, category, environment)

  def of(:smart_id, :ocsp_not_issued, :demo),
    do: if(Settings.environment() == {:ok, :demo}, do: :not_issued, else: :revoked)

  def of(:smart_id, category, _environment), do: Map.get(@smart_id, category, :failed)
  def of(:mobile_id, category, _environment), do: Map.get(@mobile_id, category, :phone)

  @doc "Whether trying again now can help."
  @spec retry?(t()) :: boolean()
  def retry?(reason),
    do:
      reason not in [
        :closed,
        :revoked,
        :account_unusable,
        :country,
        :still_open,
        :not_started,
        :signed_in
      ]

  @doc """
  The reason on a page whose daily cap may be reached: then trying again is refused, so a
  reason that invites to it gives way to `:closed`.

  It keeps a secret too: the limit of a phone number is asked before the cap is, so a page
  that kept the two apart would tell whether a number has been used today.
  """
  @spec under_cap(t(), boolean()) :: t()
  def under_cap(reason, true), do: if(retry?(reason), do: :closed, else: reason)
  def under_cap(reason, false), do: reason

  attr(:id, :string, required: true)
  attr(:reason, :atom, required: true)
  attr(:method, :atom, required: true)
  attr(:place, :atom, default: :sign_in, values: [:sign_in, :elsewhere])

  @doc "The reason as an alert: nothing in it depends on the category but the reason."
  def notice(assigns) do
    ~H"""
    <div id={@id} role="alert" class="alert alert-error">
      <div>
        <p>{text(@reason, @method, @place)}</p>
        <%!-- in the demo only: `of/3` --%>
        <ul :if={@reason == :not_issued} id="smart-id-demo-certificate" class="mt-2 space-y-1">
          <li>
            <a
              href="https://sid.demo.sk.ee/portal/login"
              target="_blank"
              rel="noopener noreferrer"
              class="link"
            >
              {gettext("Download it: \"Authentication certificate\"")}
            </a>
          </li>
          <li>
            <a
              href="https://demo.sk.ee/upload_cert/"
              target="_blank"
              rel="noopener noreferrer"
              class="link"
            >
              {gettext("Upload it to the SK ID Solutions demo")}
            </a>
          </li>
        </ul>
      </div>
    </div>
    """
  end

  @doc """
  What happened and what to do. `place` is `:sign_in` where the person can sign in another
  way instead, `:elsewhere` (the profile, the e-mail form) where not.
  """
  @spec text(t(), method(), :sign_in | :elsewhere) :: String.t()
  def text(reason, method, place \\ :sign_in)

  def text(:signed_in, _method, _place), do: gettext("You are signed in already.")

  def text(reason, :mobile_id, :sign_in) when reason in [:unavailable, :closed],
    do: gettext("Mobile-ID is not available right now. Sign in another way.")

  def text(reason, :mobile_id, _elsewhere) when reason in [:unavailable, :closed],
    do: gettext("Mobile-ID is not available right now. Try again later.")

  def text(:still_open, _method, _place),
    do:
      gettext(
        "A request is still open on your other device or tab: finish it there or cancel it."
      )

  def text(:not_started, _method, _place), do: gettext("Open this page from the log-in page.")

  def text(:check_input, :mobile_id, _place) do
    gettext(
      "This phone number or personal code cannot be used. Check the country prefix of the number and all 11 digits of the code."
    )
  end

  def text(_any, :mobile_id, _place) do
    gettext(
      "Mobile-ID did not work. Check the phone number and the personal code, keep the phone on and in coverage, and enter PIN1 when it asks. If it keeps failing, wait ten minutes."
    )
  end

  def text(reason, _smart_id, :sign_in) when reason in [:unavailable, :closed],
    do: gettext("Smart-ID is not available right now. Sign in another way.")

  def text(reason, _smart_id, _elsewhere) when reason in [:unavailable, :closed],
    do: gettext("Smart-ID is not available right now. Try again later.")

  def text(:cancelled, _smart_id, _place),
    do: gettext("The request was cancelled in the Smart-ID app. You can try again.")

  def text(:timed_out, _smart_id, _place),
    do: gettext("The time to confirm in the Smart-ID app ran out. Try again.")

  def text(:account_unusable, _smart_id, _place),
    do:
      gettext(
        "Your Smart-ID account cannot be used. Look in the Smart-ID app or ask SK ID Solutions."
      )

  def text(:country, _smart_id, :sign_in) do
    gettext("This site does not accept Smart-ID accounts of this country. Sign in another way.")
  end

  def text(:country, _smart_id, _elsewhere),
    do: gettext("This site does not accept Smart-ID accounts of this country.")

  def text(:revoked, _smart_id, _place),
    do:
      gettext(
        "SK ID Solutions says that this certificate is revoked. Look in the Smart-ID app or ask SK ID Solutions."
      )

  def text(:not_confirmed, _smart_id, _place),
    do:
      gettext(
        "SK ID Solutions did not confirm this certificate. Try again, or ask SK ID Solutions."
      )

  def text(:not_issued, _smart_id, _place) do
    gettext(
      "The SK ID Solutions demo does not know this certificate. Download it, upload it to that demo, then try again."
    )
  end

  def text(_failed, _smart_id, _place), do: gettext("Smart-ID did not work. Try again.")
end
