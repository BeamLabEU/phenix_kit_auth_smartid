defmodule PhoenixKitAuthSmartID do
  @moduledoc """
  Sign-in with Smart-ID and Mobile-ID of SK ID Solutions for PhoenixKit.

  This module is the integration point: the callbacks of `PhoenixKit.Module` that
  PhoenixKit reads (settings page, permission, profile tab, sign-in buttons,
  routes, migrations). The parts behind them:

    * the services of SK: `PhoenixKitAuthSmartID.Client` (Smart-ID RP API v3) and
      `PhoenixKitAuthSmartID.Client.MobileId`, over TLS pinned to SK's certificates
      (`PhoenixKitAuthSmartID.Client.Pinning`, `PhoenixKitAuthSmartID.ExtraPins`);
    * the proof: `PhoenixKitAuthSmartID.Verifier`, the trust anchors
      (`PhoenixKitAuthSmartID.Trust`) and revocation (`PhoenixKitAuthSmartID.Revocation`);
    * the accounts: `PhoenixKitAuthSmartID.Identities`, `PhoenixKitAuthSmartID.Links` (the
      profile tab), `PhoenixKitAuthSmartID.SignUp` and
      `PhoenixKitAuthSmartID.Registrations` (a first sign-in);
    * the operator's side: `PhoenixKitAuthSmartID.Admin`, `PhoenixKitAuthSmartID.Settings`,
      `PhoenixKitAuthSmartID.Readiness` (the production checklist) and
      `PhoenixKitAuthSmartID.Expiry` (the warning before a certificate runs out).

  The README says how to install and run it, `guides/how-it-works.md` how a sign-in
  goes and why.
  """

  # Read while the module is compiled: a host on an older OTP is told so.
  PhoenixKitAuthSmartID.Requirements.check_otp!()

  use PhoenixKit.Module
  use Gettext, backend: PhoenixKitAuthSmartID.Gettext

  require Logger

  alias PhoenixKit.Dashboard.Tab
  alias PhoenixKit.Settings
  alias PhoenixKit.Utils.Routes
  alias PhoenixKitAuthSmartID.Attempts
  alias PhoenixKitAuthSmartID.Identities
  alias PhoenixKitAuthSmartID.Web.Gate
  alias PhoenixKitAuthSmartID.Web.ProfileLive
  alias PhoenixKitAuthSmartID.Web.SettingsLive

  @version Mix.Project.config()[:version]
  @enabled_key "auth_smartid_enabled"
  @module_key "auth_smartid"

  @impl PhoenixKit.Module
  def module_key, do: @module_key

  @impl PhoenixKit.Module
  def module_name, do: "Smart-ID"

  @impl PhoenixKit.Module
  def version, do: @version

  @doc """
  Whether the module is switched on. Any failure to read the setting (no
  database yet, settings cache not started) counts as "off".
  """
  @impl PhoenixKit.Module
  def enabled? do
    Settings.get_boolean_setting(@enabled_key, false)
  rescue
    _ -> false
  catch
    :exit, _ -> false
  end

  # The label is a function: it runs when the page resolves its methods, in the
  # request's locale. Core links the button to the path as it is, with no locale
  # of its own, so the path carries the language of the page (`start_path/1`).
  @impl PhoenixKit.Module
  def sign_in_methods do
    [
      %{
        id: "smart-id",
        label: fn -> gettext("Smart-ID") end,
        icon: "hero-identification",
        path: start_path("/users/smart-id/start"),
        pages: [:login, :register],
        visible: &Gate.visible?/1
      }
      | mobile_id_sign_in_methods()
    ]
  end

  # `path` as core writes it for the language of the request (`/de/users/...`, or
  # with no segment for the primary language), without the URL prefix, which core
  # puts in front.
  defp start_path(path) do
    localized = Routes.path(path)

    case Routes.url_prefix() do
      "/" -> localized
      prefix -> String.replace_prefix(localized, prefix, "")
    end
  rescue
    _ -> path
  catch
    :exit, _ -> path
  end

  # Offered while its own switch is on (the module's, the host's and that of registration
  # are `visible`'s business, as for Smart-ID). A setting that cannot be read
  # leaves it out.
  defp mobile_id_sign_in_methods do
    if PhoenixKitAuthSmartID.Settings.method_switch_on?(:mobile_id) do
      [
        %{
          id: "mobile-id",
          label: fn -> gettext("Mobile-ID") end,
          icon: "hero-device-phone-mobile",
          path: start_path("/users/mobile-id/start"),
          pages: [:login, :register],
          visible: &Gate.visible_mobile_id?/1
        }
      ]
    else
      []
    end
  rescue
    _ -> []
  catch
    :exit, _ -> []
  end

  @impl PhoenixKit.Module
  @doc """
  The connected identities of an account, for core, which counts and ends the ways into it
  that are not its own (`confirm_user_from_external_proof` of `PhoenixKit.Users.Auth`).

    * `:count` - how many identities are connected;
    * `:end` - removes them, and what the account has begun to connect
      (`PhoenixKitAuthSmartID.Attempts.cancel_links_of/1`), and answers how many identities
      there were.

  Core asks a disabled module too, so nothing here looks at a switch, the environment or
  the identity key: what is stored signs in again once it may. `0` where the database has no
  table of identities. Any failure raises, a table that is there and out of sight of the
  connection included, and core takes that as "a way in may remain".

  Core ends the sessions a moment after `:end`, and until then a page of one of them can
  still finish connecting. Such an identity stays: core finds it when it counts again after
  its commit, and does not call the account its holder's alone (it does not count again
  inside a transaction of its caller, nor for an account it has called that before). None is
  stored once the sessions have ended (`PhoenixKitAuthSmartID.Links.complete/3`).

  Nobody is told from here. Core writes the entry of the activity log, with the counts, once
  all of it has succeeded; the line in the log is for the case that it has not.
  """
  @spec sign_in_credentials(String.t(), :count | :end) :: non_neg_integer()
  def sign_in_credentials(user_uuid, action) when action in [:count, :end] do
    if Identities.set_up?(), do: connected(action, user_uuid), else: 0
  end

  defp connected(:count, user_uuid), do: Identities.count_for_user(user_uuid)

  # What was begun goes first, or it could become an identity after the others are gone.
  defp connected(:end, user_uuid) do
    :ok = Attempts.cancel_links_of(user_uuid)
    count = Identities.unlink_all(user_uuid)
    if count > 0, do: log_ended(count, user_uuid)
    count
  end

  defp log_ended(count, user_uuid) do
    what = if count == 1, do: "1 identity", else: "#{count} identities"

    Logger.info(
      "PhoenixKitAuthSmartID: #{what} removed from account #{user_uuid}: " <>
        "PhoenixKit ends every way into it"
    )
  end

  @impl PhoenixKit.Module
  def profile_settings_tabs do
    [
      %{
        id: "smart-id",
        label: &ProfileLive.tab_label/0,
        icon: "hero-identification",
        after: "security",
        visible: &ProfileLive.visible?/1,
        live_view: ProfileLive
      }
    ]
  end

  # The key of the settings page. Core hides the page and answers
  # a mount with a redirect to whoever does not hold it, and treats a disabled
  # module as off for everyone.
  @impl PhoenixKit.Module
  def permission_metadata do
    %{
      key: PhoenixKitAuthSmartID.Admin.permission(),
      label: "Smart-ID",
      icon: "hero-identification",
      description: "Sign-in with Smart-ID: settings and the identities connected to accounts"
    }
  end

  @impl PhoenixKit.Module
  def settings_tabs do
    [
      Tab.new!(
        id: :admin_settings_auth_smartid,
        label: "Smart-ID / Mobile-ID",
        icon: "hero-identification",
        path: "smart-id",
        # Right below Authorization (912). Core's Organization is 913 too: this id sorts first.
        priority: 913,
        level: :admin,
        parent: :admin_settings,
        permission: PhoenixKitAuthSmartID.Admin.permission(),
        live_view: {SettingsLive, :index},
        gettext_backend: PhoenixKitAuthSmartID.Gettext,
        gettext_domain: "admin",
        metadata: settings_metadata()
      )
    ]
  end

  # What the overview of the settings shows and finds of the page. Every label is a
  # heading or a field of it, so its text is in the `admin` catalogue already.
  defp settings_metadata do
    %{
      description:
        dgettext_noop(
          "admin",
          "Sign in with Smart-ID: switches, limits and the identities connected to accounts."
        ),
      keywords: "smart-id mobile-id sk eid login authorization authentication sign-in",
      search: [
        %{label: dgettext_noop("admin", "Status"), keywords: "works fails host reason"},
        %{
          label: dgettext_noop("admin", "Switches"),
          keywords: "enable disable button registration"
        },
        %{
          label: dgettext_noop("admin", "Environment"),
          keywords: "demo prod",
          items: [dgettext_noop("admin", "Production readiness")]
        },
        %{label: dgettext_noop("admin", "Revocation checking"), keywords: "ocsp crl"},
        %{
          label: dgettext_noop("admin", "Limits and lists"),
          items: [
            dgettext_noop("admin", "Daily cap of sessions (for each method)"),
            dgettext_noop("admin", "Certificate countries"),
            dgettext_noop("admin", "Hosts that show the button"),
            dgettext_noop("admin", "Name the demo shows in the Smart-ID app")
          ]
        },
        %{label: dgettext_noop("admin", "Smart-ID production contract"), keywords: "rp uuid"},
        %{label: dgettext_noop("admin", "Mobile-ID production contract"), keywords: "rp uuid"},
        %{label: dgettext_noop("admin", "Certificates and TLS pins"), keywords: "expiry pinning"},
        %{label: dgettext_noop("admin", "Connected identities"), keywords: "unlink remove"}
      ]
    }
  end

  @impl PhoenixKit.Module
  def email_templates, do: PhoenixKitAuthSmartID.MailTemplates.entries()

  @impl PhoenixKit.Module
  def route_module, do: PhoenixKitAuthSmartID.Web.Routes

  # The registry and supervisors of the per-attempt pollers
  # (`PhoenixKitAuthSmartID.Web.Poller`).
  @impl PhoenixKit.Module
  def children do
    [
      {Registry, keys: :unique, name: PhoenixKitAuthSmartID.PollerRegistry},
      {Task.Supervisor, name: PhoenixKitAuthSmartID.TaskSupervisor},
      {DynamicSupervisor, strategy: :one_for_one, name: PhoenixKitAuthSmartID.PollerSupervisor}
    ]
  end

  @impl PhoenixKit.Module
  def migration_module, do: PhoenixKitAuthSmartID.Migrations

  # What `mix phoenix_kit.doctor` and `repair` check the module's tables against.
  # Generated: regenerate it after any change to the chain (the command is in its
  # header); `expected_schema_test.exs` fails while it is stale.
  @impl PhoenixKit.Module
  def expected_schema, do: PhoenixKitAuthSmartID.ExpectedSchema

  @impl PhoenixKit.Module
  def css_sources, do: [:phoenix_kit_auth_smartid]

  @impl PhoenixKit.Module
  def oban_crons do
    [
      {"*/10 * * * *", PhoenixKitAuthSmartID.Workers.SweepAttempts},
      {"17 5 * * *", PhoenixKitAuthSmartID.Workers.CheckExpiry}
    ]
  end

  @impl PhoenixKit.Module
  def enable_system do
    Settings.update_boolean_setting_with_module(@enabled_key, true, @module_key)
  end

  @impl PhoenixKit.Module
  def disable_system do
    Settings.update_boolean_setting_with_module(@enabled_key, false, @module_key)
  end
end
