defmodule PhoenixKitAuthSmartID.Web.StatusCard do
  @moduledoc """
  The first two cards of the settings page: what works on which host
  (`PhoenixKitAuthSmartID.Web.Status`), and in the demo how to try it.

  The reasons are for whoever runs the site, so they are exact and say where to change it.
  What a visitor is told is `PhoenixKitAuthSmartID.Web.Reason`, which stays vague on purpose:
  the two tables have nothing in common.
  """

  use Phoenix.Component
  use Gettext, backend: PhoenixKitAuthSmartID.Gettext

  alias PhoenixKitAuthSmartID.Registrations

  # ── the status ───────────────────────────────────────────────────────────

  attr(:lines, :list, required: true, doc: "of `PhoenixKitAuthSmartID.Web.Status.lines/1`")

  @doc "One line for each method and host. The `data-` attributes carry the answers as they are."
  def status(assigns) do
    assigns = assign(assigns, :hosts, assigns.lines |> Enum.uniq_by(& &1.host) |> length())

    ~H"""
    <div id="smart-id-status" class="card bg-base-100 shadow">
      <div class="card-body space-y-2">
        <h2 class="card-title">{dgettext("admin", "Status")}</h2>
        <ul class="divide-y divide-base-300 text-sm">
          <li
            :for={line <- @lines}
            data-method={line.method}
            data-host={line.host}
            data-current={to_string(line.current?)}
            data-sign-in={kind(line.sign_in)}
            data-sign-in-reason={reason(line.sign_in)}
            data-registration={kind(line.registration)}
            data-registration-reason={reason(line.registration)}
            data-countries={countries(line)}
            class="space-y-1 py-2"
          >
            <p class="flex flex-wrap items-center gap-x-2">
              <span class="font-medium">{method_label(line.method)}</span>
              <span class="break-all">{line.host}</span>
              <span :if={line.current? and @hosts > 1} class="badge badge-ghost badge-sm">
                {dgettext("admin", "this page")}
              </span>
            </p>
            <%= if line.sign_in == line.registration do %>
              <.answer what={dgettext("admin", "Sign-in and registration")} state={line.sign_in} />
            <% else %>
              <.answer what={dgettext("admin", "Sign-in")} state={line.sign_in} />
              <.answer what={dgettext("admin", "Registration")} state={line.registration} />
            <% end %>
            <p :if={countries(line)} class="text-base-content/70">
              {countries_text(line.countries)}
              <a href="#smart-id-card-limits" class="link">{dgettext("admin", "Limits and lists")}</a>
            </p>
          </li>
        </ul>
        <p id="smart-id-status-scope" class="text-xs text-base-content/60">
          {dgettext("admin", "This is what the site can tell by itself: SK is not asked. The Owner can check SK's revocation service for production there:")}
          <a href="#smart-id-readiness-title" class="link">{dgettext("admin", "Production readiness")}</a>
        </p>
      </div>
    </div>
    """
  end

  attr(:what, :string, required: true)
  attr(:state, :any, required: true)

  defp answer(assigns) do
    assigns = assign(assigns, :place, place(reason(assigns.state)))

    ~H"""
    <div class="flex flex-wrap items-center gap-x-2">
      <span>{@what}:</span>
      <span class={["badge badge-sm h-auto", badge(@state)]}>{state_label(@state)}</span>
      <p :if={reason(@state)} class="basis-full text-base-content/70">
        {reason_text(reason(@state))}
        <a :if={match?({_id, _label}, @place)} href={"#" <> elem(@place, 0)} class="link">
          {elem(@place, 1)}
        </a>
        <span :if={is_binary(@place)} class="font-medium">{@place}</span>
      </p>
    </div>
    """
  end

  # The accepted countries, where a button is shown and they are not the reason already.
  defp countries(%{sign_in: {:hidden, _reason}}), do: nil
  defp countries(%{sign_in: {:fails, :settings_unreadable}}), do: nil
  defp countries(%{countries: {:ok, []}}), do: nil
  defp countries(%{countries: {:ok, countries}}), do: Enum.join(countries, ", ")
  defp countries(%{countries: {:error, :settings_unreadable}}), do: "unreadable"

  defp countries_text({:ok, countries}),
    do: dgettext("admin", "Accounts of: %{countries}.", countries: Enum.join(countries, ", "))

  defp countries_text({:error, :settings_unreadable}),
    do: dgettext("admin", "The accepted countries cannot be read right now.")

  defp kind(:works), do: "works"
  defp kind({kind, _reason}), do: Atom.to_string(kind)

  defp reason(:works), do: nil
  defp reason({_kind, reason}), do: reason

  defp badge(:works), do: "badge-success"
  defp badge({:fails, _reason}), do: "badge-error"
  defp badge({:hidden, _reason}), do: "badge-ghost"

  defp state_label(:works), do: dgettext("admin", "Works")
  defp state_label({:fails, _}), do: dgettext("admin", "Shown, but every attempt fails")
  defp state_label({:hidden, _}), do: dgettext("admin", "Not shown")

  defp method_label(:smart_id), do: dgettext("admin", "Smart-ID")
  defp method_label(:mobile_id), do: dgettext("admin", "Mobile-ID")

  # ── the reasons, and where each is changed ───────────────────────────────

  @doc "The reason in words for the owner."
  @spec reason_text(atom()) :: String.t()
  def reason_text(:module_off),
    do: dgettext("admin", "The module is switched off, here or on the Modules page.")

  def reason_text(:method_off), do: dgettext("admin", "Sign-in by this method is switched off.")

  def reason_text(:host_not_listed),
    do: dgettext("admin", "This host is not in the list \"Hosts that show the button\".")

  def reason_text(:settings_unreadable),
    do: dgettext("admin", "A setting cannot be read right now. Reload the page in a moment.")

  def reason_text(:sign_ups_closed),
    do: dgettext("admin", "The site is closed for registration (\"Anyone can register\" is off).")

  def reason_text(:registration_off),
    do: dgettext("admin", "Registration by this method is switched off.")

  def reason_text(:organizations_only) do
    dgettext(
      "admin",
      "The site registers organizations only, and this method makes accounts for persons."
    )
  end

  def reason_text(:demo_without_owner) do
    dgettext(
      "admin",
      "The site has no active Owner, and in the demo nobody can register before it has one (mix phoenix_kit.create_owner)."
    )
  end

  def reason_text(:no_owner) do
    dgettext(
      "admin",
      "The site has no active Owner, and nobody can register before it has one (mix phoenix_kit.create_owner)."
    )
  end

  def reason_text(:prod_not_available) do
    dgettext(
      "admin",
      "Production is selected, but the contract of a method that is switched on cannot be used. The checklist says what is missing."
    )
  end

  def reason_text(:invalid_environment),
    do: dgettext("admin", "The stored environment is not a known value. Select one again.")

  def reason_text(:identity_key_missing) do
    dgettext(
      "admin",
      "The identity key is missing or shorter than 32 bytes: set SMART_ID_IDENTITY_KEY and restart the site."
    )
  end

  def reason_text(:encryption_unavailable) do
    dgettext(
      "admin",
      "The site's encryption key for integrations does not work. It is set in the site's configuration."
    )
  end

  def reason_text(:invalid_extra_pins) do
    dgettext(
      "admin",
      "The extra TLS pins (extra_tls_pins in the site's configuration) are not usable."
    )
  end

  def reason_text(:pins_expired) do
    dgettext(
      "admin",
      "No pinned certificate of SK's server is valid today. Update the module, or add the new certificate to the site's configuration."
    )
  end

  def reason_text(reason) when reason in [:pins_unavailable, :invalid_config] do
    dgettext(
      "admin",
      "The bundled certificates of SK's server cannot be read. Install the module again."
    )
  end

  def reason_text(:trust_unavailable) do
    dgettext(
      "admin",
      "The bundled certificates of SK that a person's certificate is checked against cannot be read. Install the module again."
    )
  end

  def reason_text(:no_country) do
    dgettext(
      "admin",
      "Mobile-ID is for Estonia and Lithuania, and \"Certificate countries\" has neither EE nor LT."
    )
  end

  def reason_text(:display_text) do
    dgettext(
      "admin",
      "The name of this host cannot be shown on the phone: it is too long or not a plain host name."
    )
  end

  def reason_text(:untrusted_host) do
    dgettext(
      "admin",
      "The site is not known to be served on this host. List every host of the site, this one too, in \"Hosts that show the button\"."
    )
  end

  def reason_text(:cap_used_up) do
    dgettext(
      "admin",
      "Today's sessions are used up. New ones are counted from midnight UTC, or raise the daily cap."
    )
  end

  def reason_text(:cap_zero), do: dgettext("admin", "The daily cap is 0, which lets nobody in.")

  def reason_text(_other),
    do: dgettext("admin", "The attempt is refused; the log has the reason.")

  # The card of the page as {id, heading}, or a page of PhoenixKit. The headings are those of
  # the cards, so a translation cannot name another one.
  defp place(reason) when reason in [:module_off, :method_off, :registration_off],
    do: {"smart-id-card-switches", dgettext("admin", "Switches")}

  defp place(reason)
       when reason in [:host_not_listed, :untrusted_host, :no_country, :cap_used_up, :cap_zero],
       do: {"smart-id-card-limits", dgettext("admin", "Limits and lists")}

  defp place(reason) when reason in [:prod_not_available, :invalid_environment],
    do: {"smart-id-card-environment", dgettext("admin", "Environment")}

  defp place(reason)
       when reason in [:invalid_extra_pins, :pins_expired, :pins_unavailable, :trust_unavailable],
       do: {"smart-id-card-certificates", dgettext("admin", "Certificates and TLS pins")}

  defp place(reason) when reason in [:sign_ups_closed, :organizations_only],
    do: dgettext("admin", "Settings → Users")

  defp place(_reason), do: nil

  # ── how to try the demo ──────────────────────────────────────────────────

  attr(:trials, :list, required: true, doc: "of `PhoenixKitAuthSmartID.Web.Status.trials/1`")
  attr(:revocation, :atom, required: true, doc: "the mode of the revocation check")

  @doc """
  The first sign-in in the demo, step by step: the same facts as in `README.md`. For a page
  of a site in the demo only: production does not point to SK's demo. The steps are those of
  the methods that work; while none does, the status above comes first.
  """
  def try_it(assigns) do
    assigns =
      assign(assigns,
        methods: Enum.map(assigns.trials, & &1.method),
        logins: by(assigns.trials, & &1.url),
        ends: by(assigns.trials, & &1.registration?),
        minutes: div(Registrations.lifetime_seconds(), 60)
      )

    ~H"""
    <div id="smart-id-try-it" class="card bg-base-100 shadow">
      <div class="card-body space-y-2">
        <h2 class="card-title">{dgettext("admin", "Try it")}</h2>
        <p :if={@trials == []} id="smart-id-try-not-yet" class="text-sm">
          {dgettext("admin", "Nobody can sign in yet: first correct what the status above says.")}
        </p>
        <ol :if={@trials != []} class="list-decimal space-y-2 pl-5 text-sm">
          <li id="smart-id-try-login">
            {dgettext("admin", "Open the log-in page in a private window: a signed-in visitor does not see the buttons.")}
            <span :for={{url, methods} <- @logins} class="block">
              <a href={url} class="link break-all">{url}</a>
              <span :if={length(@logins) > 1}>({names(methods)})</span>
            </span>
          </li>
          <li>
            {dgettext("admin", "Use an ordinary account or make a new one: an account that can open the admin area cannot use test identities.")}
          </li>
          <li :if={:mobile_id in @methods} id="smart-id-try-mobile-id">
            {dgettext("admin", "Mobile-ID is the quickest: it confirms by itself after a few seconds.")}
            <span class="block">
              {dgettext("admin", "Phone number")}: <code class="font-mono">+37200000766</code>
            </span>
            <span class="block">
              {dgettext("admin", "Personal code")}: <code class="font-mono">60001019906</code>
            </span>
          </li>
          <li :if={:smart_id in @methods} id="smart-id-try-smart-id">
            {dgettext("admin", "Smart-ID needs the demo app on a phone, with an account registered in it, and SK's demo must know the certificate of that account:")}
            <ul class="list-disc space-y-1 pl-5 pt-1">
              <li>
                <.sk href="https://sk-eid.github.io/smart-id-documentation/demo.html">
                  {dgettext("admin", "Install the Smart-ID demo app and register an account")}
                </.sk>
              </li>
              <li>
                <.sk href="https://sid.demo.sk.ee/portal/login">
                  {dgettext("admin", "Download its certificate")}
                </.sk>
                <span class="block text-base-content/70">
                  {dgettext("admin", "Take the authentication certificate, not the signature one: both files have the same name.")}
                </span>
              </li>
              <li>
                <.sk href="https://demo.sk.ee/upload_cert/">
                  {dgettext("admin", "Upload the certificate and see \"Good\"")}
                </.sk>
              </li>
            </ul>
            <span id="smart-id-try-phone" class="block pt-1">
              {dgettext("admin", "That phone alone is enough: open this site on it and press \"Open Smart-ID app\" under the code.")}
            </span>
            <span :if={@revocation != :off} id="smart-id-try-refused" class="block pt-1 text-base-content/70">
              {dgettext("admin", "Until then every attempt is refused: SK's demo does not know this certificate. An account that is registered anew needs its own upload.")}
            </span>
          </li>
          <li
            :for={{registration?, methods} <- @ends}
            id={if registration?, do: "smart-id-try-register", else: "smart-id-try-connect"}
          >
            <span :if={length(@ends) > 1} class="font-medium">{names(methods)}:</span>
            <%= if registration? do %>
              {dgettext("admin", "An identity that is new here is asked for an e-mail address. The link in the mail makes the account: it works for %{minutes} minutes, and only in the same browser.", minutes: @minutes)}
            <% else %>
              {dgettext("admin", "Registration is not possible, so an identity that is new here ends at \"not connected\". Choose \"I already have an account\" there, sign in, and connect it in your profile.")}
            <% end %>
          </li>
        </ol>
      </div>
    </div>
    """
  end

  # [{value, methods}], in the order of the methods
  defp by(trials, value) do
    for found <- trials |> Enum.map(value) |> Enum.uniq(),
        do: {found, for(trial <- trials, value.(trial) == found, do: trial.method)}
  end

  defp names(methods), do: Enum.map_join(methods, ", ", &method_label/1)

  attr(:href, :string, required: true)
  slot(:inner_block, required: true)

  defp sk(assigns) do
    ~H"""
    <a href={@href} target="_blank" rel="noopener noreferrer" class="link">
      {render_slot(@inner_block)}
    </a>
    """
  end
end
