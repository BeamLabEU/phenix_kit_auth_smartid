defmodule PhoenixKitAuthSmartID.Signals do
  @moduledoc """
  What the owner of the site is told, as opposed to what a visitor sees.

  `daily_cap_reached/3` is called once per UTC day, environment and method, by
  the one session that uses the cap up (`PhoenixKitAuthSmartID.Limits.claim_session/3`).
  It writes one entry to core's activity log, which administrators read, and an
  in-app notification to every account that holds the Owner role. Neither
  carries anything but the environment, the method and the number. The notice is
  worded in the site's language, not in that of the visitor whose click used the
  cap up. There is no e-mail.

  `certificates_expiring/3` is the same for the certificates bundled with the
  module that are about to expire (`PhoenixKitAuthSmartID.Expiry`).

  A signal must never break a sign-in: every failure is swallowed and logged as
  a category. `certificates_expiring/3` says `:error` when neither the entry nor a
  notice could be written, so that it is told again the next day.
  """

  use Gettext, backend: PhoenixKitAuthSmartID.Gettext

  require Logger

  alias PhoenixKit.Activity
  alias PhoenixKit.Notifications
  alias PhoenixKit.Users.Role
  alias PhoenixKit.Users.Roles
  alias PhoenixKit.Utils.RecipientLocale
  alias PhoenixKitAuthSmartID.LinkNotices

  @doc "Tells the owners that today's cap of SK sessions is used up. Always `:ok`."
  @spec daily_cap_reached(:demo | :prod, :smart_id | :mobile_id, pos_integer()) :: :ok
  def daily_cap_reached(environment, method, cap) do
    Logger.warning(
      "PhoenixKitAuthSmartID: the daily cap of #{method} sessions is used up; sign-in is switched off until tomorrow (UTC)"
    )

    log_activity(environment, method, cap)
    notify_owners(environment, method, cap)
    :ok
  end

  @doc """
  Tells the owners that bundled certificates of `environment` expire within `days`
  days or have expired (`PhoenixKitAuthSmartID.Expiry`): an activity entry that names
  each certificate (file, kind, method, date) and an in-app notice with the
  methods, the environment and the earliest date. `:error` when neither was written.
  """
  @spec certificates_expiring(:demo | :prod, pos_integer(), [map()]) :: :ok | :error
  def certificates_expiring(environment, days, [_ | _] = findings) do
    Logger.warning(
      "PhoenixKitAuthSmartID: #{length(findings)} bundled certificate(s) of #{environment} expire within #{days} days or have expired"
    )

    recorded = log_expiry_activity(environment, days, findings)
    noticed = notify_owners_expiry(environment, findings)

    if match?({:ok, %_entry{}}, recorded) or
         match?({:ok, n} when is_integer(n) and n > 0, noticed),
       do: :ok,
       else: :error
  end

  defp log_expiry_activity(environment, days, findings) do
    Activity.log("auth_smartid", "auth_smartid.certificates_expiring",
      mode: "auto",
      metadata: %{
        "environment" => Atom.to_string(environment),
        "warning_days" => days,
        "certificates" =>
          Enum.map(findings, fn finding ->
            %{
              "method" => Atom.to_string(finding.method),
              "kind" => Atom.to_string(finding.kind),
              "file" => finding.file,
              "expires" => Date.to_iso8601(DateTime.to_date(finding.not_after)),
              "expired" => finding.expired?
            }
          end)
      }
    )
  rescue
    error -> not_recorded("certificate expiry", :activity, error)
  catch
    :exit, _ -> not_recorded("certificate expiry", :activity, :exit)
  end

  defp notify_owners_expiry(environment, findings) do
    owners = Roles.users_with_role(Role.system_roles().owner)

    Notifications.create_many(Enum.map(owners, & &1.uuid), %{
      text: in_site_language(fn -> expiry_text(environment, findings) end),
      icon: "hero-exclamation-triangle"
    })
  rescue
    error -> not_recorded("certificate expiry", :notification, error)
  catch
    :exit, _ -> not_recorded("certificate expiry", :notification, :exit)
  end

  defp expiry_text(environment, findings) do
    methods =
      for method <- [:smart_id, :mobile_id],
          Enum.any?(findings, &(&1.method == method)),
          do: LinkNotices.method_name(method)

    first = findings |> Enum.map(& &1.not_after) |> Enum.min(DateTime)

    gettext(
      "%{methods}: certificates of SK bundled with the module expire soon or have expired, the first on %{date} (%{environment}). Without an update of the module the sign-in will stop. The settings page lists the certificates.",
      methods: Enum.join(methods, ", "),
      date: first |> DateTime.to_date() |> Date.to_iso8601(),
      environment: environment_name(environment)
    )
  end

  defp log_activity(environment, method, cap) do
    Activity.log("auth_smartid", "auth_smartid.daily_cap_reached",
      mode: "auto",
      metadata: %{
        "environment" => Atom.to_string(environment),
        "method" => Atom.to_string(method),
        "cap" => cap
      }
    )
  rescue
    error -> not_recorded("daily cap", :activity, error)
  catch
    :exit, _ -> not_recorded("daily cap", :activity, :exit)
  end

  defp notify_owners(environment, method, cap) do
    owners = Roles.users_with_role(Role.system_roles().owner)

    Notifications.create_many(Enum.map(owners, & &1.uuid), %{
      text: in_site_language(fn -> cap_text(environment, method, cap) end),
      icon: "hero-exclamation-triangle"
    })
  rescue
    error -> not_recorded("daily cap", :notification, error)
  catch
    :exit, _ -> not_recorded("daily cap", :notification, :exit)
  end

  defp cap_text(environment, method, cap) do
    gettext(
      "%{method}: sign-in is switched off until tomorrow (UTC), because the daily limit of %{cap} sessions is used up (%{environment}).",
      method: LinkNotices.method_name(method),
      cap: cap,
      environment: environment_name(environment)
    )
  end

  defp environment_name(:prod), do: gettext("production")
  defp environment_name(_demo), do: gettext("demo")

  # The session that uses the cap up is some visitor's click, and the process
  # that runs this carries THEIR language. The owners read the notice in the
  # site's own (the content language of the site, as core's own messages to
  # people with no preference of their own are), whoever clicked.
  defp in_site_language(fun) do
    locale = RecipientLocale.for_rendering(nil)
    Gettext.with_locale(PhoenixKitAuthSmartID.Gettext, RecipientLocale.global_locale(locale), fun)
  end

  # The kind of the failure only: its message can carry data.
  defp not_recorded(signal, what, %module{}), do: not_recorded(signal, what, inspect(module))

  defp not_recorded(signal, what, kind) do
    Logger.warning(
      "PhoenixKitAuthSmartID: could not record the #{signal} signal (#{what}: #{kind})"
    )
  end
end
