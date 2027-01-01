defmodule PhoenixKitAuthSmartID.Web.SettingsLive do
  @moduledoc """
  The settings page of the module, `/admin/settings/smart-id`, behind the `auth_smartid`
  permission (`c:PhoenixKit.Module.settings_tabs/0`): what works on which host, and in the
  demo how to try it (`PhoenixKitAuthSmartID.Web.StatusCard`), the switches (the module's, and
  those of each method for sign-in and for registration), the environment (the production
  checklist, and for the Owner the buttons that check it against SK's OCSP responder and
  switch), the lists and the cap, today's use of the cap, the
  production relying party UUID (WRITE-ONLY), the switch, the production name and UUID
  of Mobile-ID (its own contract with SK) and the TLS pins of both services, and a
  search for the identities linked to an account, which an administrator may remove.

  Core's route gate decides who may OPEN the page; every event decides again
  (`PhoenixKitAuthSmartID.Admin.authorize/3`: the actor is read from the database
  each time, so a permission taken away since the page was opened ends its
  actions, and a borrowed session, which is known from the session once on
  mount, may do none). The page holds no secret: the production UUID is a
  field that is never given a value, its submitted text is neither kept in the
  assigns nor put back after an error, and what the page shows of it is "set"
  or "not set" (`PhoenixKitAuthSmartID.Settings.prod_rp_uuid_set?/0`, which does not
  decrypt). A module that is switched off here is closed to everyone by core on
  the next page load, the Owner included; it is switched on again from the
  Modules page.
  """

  # `log: false`: LiveView logs the parameters of every event at debug level, and
  # the event that sets the production UUID carries it.
  use Phoenix.LiveView, log: false
  use Gettext, backend: PhoenixKitAuthSmartID.Gettext

  # The page is for the people who run the site: its strings are in the "admin"
  # domain, those of the visitors' pages in the default one.

  import PhoenixKitWeb.Components.Core.AdminPageHeader, only: [admin_page_header: 1]
  import PhoenixKitWeb.Components.Core.Icon, only: [icon: 1]
  import PhoenixKitWeb.Components.Core.Input, only: [input: 1]
  import PhoenixKitWeb.Components.Core.Modal, only: [confirm_modal: 1]
  import PhoenixKitAuthSmartID.Web.StatusCard, only: [status: 1, try_it: 1]

  require Logger

  alias PhoenixKit.Utils.IpAddress
  alias PhoenixKit.Utils.Routes
  alias PhoenixKitAuthSmartID.Admin
  alias PhoenixKitAuthSmartID.Expiry
  alias PhoenixKitAuthSmartID.ExtraPins
  alias PhoenixKitAuthSmartID.Limits
  alias PhoenixKitAuthSmartID.Migrations
  alias PhoenixKitAuthSmartID.Overrides
  alias PhoenixKitAuthSmartID.Readiness
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Trust
  alias PhoenixKitAuthSmartID.Web.Gate
  alias PhoenixKitAuthSmartID.Web.Status
  alias PhoenixKitWeb.Users.MultiSession

  # The events that store a field of a contract: see `contract_field/1`.
  @contract_events ~w(save_prod_rp_name save_rp_uuid save_mobile_id_rp_name
    save_mobile_id_rp_uuid)

  # The events whose parameters hold what must not reach a log: a relying party UUID or
  # name, or the address that is searched for. This is about the last message of a crash
  # report. The names and the address are on the page, so also in its state, which OTP
  # prints at the debug level only; a UUID never is.
  @typed_events ["search" | @contract_events]

  # The Postgres schema the install lives in, as the Ecto schemas read it.
  @prefix Application.compile_env(:phoenix_kit, :prefix)

  @impl Phoenix.LiveView
  def mount(_params, session, socket) do
    user = socket.assigns[:phoenix_kit_current_user]

    socket =
      socket
      |> assign(
        page_section: dgettext("admin", "Settings"),
        page_section_path: Routes.path("/admin/settings"),
        page_crumbs: [],
        page_title: dgettext("admin", "Smart-ID / Mobile-ID"),
        actor_uuid: user && user.uuid,
        impersonated: MultiSession.impersonated?(session),
        message: nil,
        errors: %{},
        form: nil,
        search: "",
        search_error: nil,
        searched?: false,
        known_links: MapSet.new(),
        removing: nil,
        checked: nil,
        busy: nil,
        switching: nil,
        switch_rev: 0,
        answered: Map.new(@contract_events, &{&1, 0}),
        # The address this page's own connection carries is what the sign-in pages
        # get: none here means none there.
        address_missing?:
          connected?(socket) and is_nil(IpAddress.client_address_from_socket(socket))
      )
      |> stream_configure(:found, dom_id: &"smart-id-found-#{&1.user.uuid}")
      |> stream(:found, [])
      |> load()

    {:ok, socket}
  end

  # ── events ───────────────────────────────────────────────────────────────

  # OTP prints the last message of a process that crashes, and LiveView renders after an
  # event that changed something. So an event with such a value changes nothing: it keeps the
  # value in a closure, which a report prints without what it holds, and sends the page a
  # message of its own, as `PhoenixKitAuthSmartID.Web.MobileIdSubmit` does. What fails to be
  # drawn after that is drawn for that message.
  @impl Phoenix.LiveView
  def handle_event(event, params, socket) when event in @typed_events do
    send(self(), {:smart_id_admin, :typed})
    waiting = socket.private[:smart_id_typed] || []
    typed = {event, fn -> params end}

    {:noreply, put_private(socket, :smart_id_typed, waiting ++ [typed])}
  end

  def handle_event(event, params, socket), do: {:noreply, act(event, params, socket)}

  @impl Phoenix.LiveView
  def handle_info(
        {:smart_id_admin, :typed},
        %{private: %{smart_id_typed: [{event, params} | rest]}} = socket
      ) do
    {:noreply, act(event, params.(), put_private(socket, :smart_id_typed, rest))}
  end

  def handle_info(_message, socket), do: {:noreply, socket}

  # A crash would be reported with what the page holds: whatever goes wrong ends in an error
  # that names no more than the kind of the failure and its place in this code, and the page
  # stays.
  defp act(event, params, socket) do
    {:noreply, socket} = event(event, params, socket)
    field_answered(socket, event)
  rescue
    error -> event_failed(socket, event, kind_of(error), __STACKTRACE__)
  catch
    :exit, _reason -> event_failed(socket, event, "exit", __STACKTRACE__)
  end

  defp event_failed(socket, event, kind, stacktrace) do
    Logger.warning(
      "PhoenixKitAuthSmartID: an action of the settings page failed (#{kind})#{place(stacktrace)}"
    )

    socket
    |> assign(:removing, nil)
    |> saved({:error, failure(event)})
    |> field_answered(event)
  end

  # Four settings, written one by one: some of them may be stored.
  defp failure("save_settings"), do: :not_saved
  defp failure("search"), do: :not_searched
  defp failure(_event), do: :failed

  # Never the frame as it is: that of a function with no matching clause holds its arguments.
  # The runtime keeps the last few frames only, so there may be none of this code.
  defp place(stacktrace) do
    Enum.find_value(stacktrace, "", fn
      {module, function, arity, location} ->
        if String.starts_with?(Atom.to_string(module), "Elixir.PhoenixKitAuthSmartID"),
          do: " in #{inspect(module)}.#{function}/#{count(arity)}#{line(location[:line])}"

      _anonymous ->
        nil
    end)
  end

  defp count(arguments) when is_list(arguments), do: length(arguments)
  defp count(arity), do: arity

  # A function that does not exist has none.
  defp line(nil), do: ""
  defp line(number), do: ", line #{number}"

  defp event("close_message", _params, socket), do: {:noreply, assign(socket, :message, nil)}

  # The page offers nothing while it cannot read the settings, so an event was sent from
  # what it showed before: it only looks again.
  defp event(_event, _params, %{assigns: %{unreadable?: true}} = socket),
    do: {:noreply, socket |> answered() |> load()}

  defp event("toggle_module", _params, socket) do
    result =
      Admin.set_module_enabled(actor(socket), not socket.assigns.module_on?, rules(socket))

    {:noreply, saved(socket, result)}
  end

  defp event("toggle_method", _params, socket),
    do: {:noreply, switch_method(socket, :smart_id, not socket.assigns.method_on?)}

  defp event("toggle_mobile_id", _params, socket),
    do: {:noreply, switch_method(socket, :mobile_id, not socket.assigns.mobile_id_on?)}

  defp event("toggle_registration", %{"method" => "smart_id"}, socket),
    do: {:noreply, switch_registration(socket, :smart_id)}

  defp event("toggle_registration", %{"method" => "mobile_id"}, socket),
    do: {:noreply, switch_registration(socket, :mobile_id)}

  defp event("save_settings", %{"settings" => params}, socket) when is_map(params) do
    case Admin.save_settings(actor(socket), params, rules(socket)) do
      :ok ->
        {:noreply, socket |> assign(errors: %{}) |> saved(:ok)}

      {:error, errors} when is_map(errors) ->
        # what was typed stays in the form; nothing was written
        {:noreply,
         socket
         |> assign(errors: errors, form: form_of(params))
         |> assign(
           :message,
           {:error, dgettext("admin", "Some settings are not valid. Nothing was saved.")}
         )}

      {:error, reason} ->
        {:noreply, saved(socket, {:error, reason})}
    end
  end

  # The production UUID: what is submitted goes to the setter and nowhere else.
  defp event("save_rp_uuid", %{"rp_uuid" => %{"value" => value}}, socket)
       when is_binary(value) do
    result = Admin.set_prod_rp_uuid(actor(socket), String.trim(value), rules(socket))

    {:noreply, saved(socket, result)}
  end

  # The Mobile-ID production UUID: the same rules as the Smart-ID one.
  defp event("save_mobile_id_rp_uuid", %{"rp_uuid" => %{"value" => value}}, socket)
       when is_binary(value) do
    result =
      Admin.set_mobile_id_prod_rp_uuid(actor(socket), String.trim(value), rules(socket))

    {:noreply, saved(socket, result)}
  end

  defp event("save_prod_rp_name", %{"rp_name" => %{"value" => value}}, socket)
       when is_binary(value) do
    result = Admin.set_prod_rp_name(actor(socket), value, rules(socket))

    {:noreply, saved(socket, result)}
  end

  defp event("save_mobile_id_rp_name", %{"rp_name" => %{"value" => value}}, socket)
       when is_binary(value) do
    result = Admin.set_mobile_id_prod_rp_name(actor(socket), value, rules(socket))

    {:noreply, saved(socket, result)}
  end

  # The production checklist with a real OCSP request (SK's production responder).
  # Display only: the switch decides again.
  defp event("check_readiness", _params, %{assigns: %{busy: nil}} = socket) do
    actor = actor(socket)
    rules = rules(socket)

    {:noreply,
     socket
     |> assign(:busy, :check)
     |> start_async(:check, fn -> Admin.check_readiness(actor, rules) end)}
  end

  # What is sent is the name of an environment, never a value to store.
  defp event(
         "select_environment",
         %{"environment" => name},
         %{assigns: %{busy: nil}} = socket
       )
       when name in ["demo", "prod"] do
    actor = actor(socket)
    rules = rules(socket)
    environment = if name == "prod", do: :prod, else: :demo

    {:noreply,
     socket
     |> assign(:busy, :switch)
     |> start_async(:switch, fn -> Admin.set_environment(actor, environment, rules) end)}
  end

  defp event("save_ocsp_mode", %{"ocsp" => %{"mode" => mode}}, socket)
       when mode in ["enforce", "best_effort", "off"] do
    mode = String.to_existing_atom(mode)
    {:noreply, saved(socket, Admin.set_ocsp_mode(actor(socket), mode, rules(socket)))}
  end

  defp event("search", %{"search" => %{"query" => query}}, socket) when is_binary(query) do
    case Admin.search_users(actor(socket), query, rules(socket)) do
      {:ok, found} ->
        {:noreply,
         socket |> assign(search: query, search_error: nil, message: nil) |> show(found)}

      # said next to the field: nothing was searched, so it is not "nothing matches"
      {:error, :query_too_short} ->
        {:noreply,
         socket
         |> assign(
           search: query,
           search_error: dgettext("admin", "Type at least 3 characters."),
           message: nil
         )
         |> show([])
         |> assign(:searched?, false)}

      {:error, reason} ->
        {:noreply, saved(socket, {:error, reason})}
    end
  end

  defp event("ask_unlink", %{"user" => user_uuid, "id" => link_uuid}, socket)
       when is_binary(user_uuid) and is_binary(link_uuid) do
    # What is removed is a link the server showed, never a parameter.
    if MapSet.member?(socket.assigns.known_links, {user_uuid, link_uuid}),
      do: {:noreply, assign(socket, :removing, {user_uuid, link_uuid})},
      else: {:noreply, socket}
  end

  defp event("cancel_unlink", _params, socket),
    do: {:noreply, assign(socket, :removing, nil)}

  defp event(
         "confirm_unlink",
         _params,
         %{assigns: %{removing: {user_uuid, link_uuid}}} = socket
       ) do
    socket = assign(socket, :removing, nil)

    case Admin.unlink(actor(socket), user_uuid, link_uuid, rules(socket)) do
      :ok ->
        {:noreply,
         socket
         |> refresh_search()
         |> assign(
           :message,
           {:info,
            dgettext(
              "admin",
              "Identity removed. The person is told if their notifications are on or mail reaches them."
            )}
         )}

      {:error, :not_found} ->
        {:noreply,
         socket
         |> refresh_search()
         |> assign(:message, {:error, dgettext("admin", "That identity no longer exists.")})}

      {:error, reason} ->
        {:noreply, refresh_search(saved(socket, {:error, reason}))}
    end
  end

  defp event(_event, _params, socket), do: {:noreply, socket}

  # ── asynchronous results (a probe waits for SK, up to several seconds) ───

  @impl Phoenix.LiveView
  def handle_async(:check, {:ok, {:ok, checks}}, socket),
    do: {:noreply, socket |> assign(busy: nil, checked: checks) |> load()}

  def handle_async(:check, {:ok, {:error, reason}}, socket),
    do: {:noreply, saved(assign(socket, :busy, nil), {:error, reason})}

  def handle_async(:switch, {:ok, result}, socket),
    do: {:noreply, saved(assign(socket, busy: nil, switching: nil), result)}

  # a crash of the task: say that it failed and nothing more
  def handle_async(name, {:exit, _reason}, socket) when name in [:check, :switch] do
    Logger.warning("PhoenixKitAuthSmartID: the #{name} action of the settings page failed")
    {:noreply, saved(assign(socket, busy: nil, switching: nil), {:error, :failed})}
  end

  # ── steps ────────────────────────────────────────────────────────────────

  defp actor(socket), do: socket.assigns.actor_uuid

  # Bringing a method live in production waits for SK's responder (a probe), so
  # it runs like the environment switch: off the page's process, one at a time. Its toggle
  # shows "on" and cannot be used until SK has answered. Anything else is a plain write.
  defp switch_method(%{assigns: %{environment: :prod, busy: nil}} = socket, method, true) do
    actor = actor(socket)
    rules = rules(socket)

    socket
    |> assign(busy: :switch, switching: method)
    |> start_async(:switch, fn -> Admin.set_method_enabled(actor, method, true, rules) end)
  end

  defp switch_method(%{assigns: %{environment: :prod}} = socket, _method, true),
    do: answered(socket)

  defp switch_method(socket, method, enabled),
    do: saved(socket, Admin.set_method_enabled(actor(socket), method, enabled, rules(socket)))

  # No probe here: sign-in by the method is on, and was judged when it was switched on.
  defp switch_registration(socket, method) do
    enabled = method not in socket.assigns.registrations_on

    saved(
      socket,
      Admin.set_registration_enabled(actor(socket), method, enabled, rules(socket))
    )
  end

  defp kind_of(%module{}), do: inspect(module)

  defp rules(socket) do
    [
      impersonated: socket.assigns.impersonated,
      session_token: socket.assigns[:phoenix_kit_session_token]
    ]
  end

  # Anything that was saved or refused may have changed the checklist: the
  # snapshot of a "check" button is dropped, not carried over.
  defp saved(socket, :ok),
    do:
      socket
      |> answered()
      |> assign(:checked, nil)
      |> load()
      |> assign(:message, {:info, dgettext("admin", "Saved.")})

  # What was typed goes: the fields that were not saved must not look as if they were.
  defp saved(socket, {:error, :not_saved}) do
    socket = socket |> answered() |> assign(checked: nil, errors: %{}) |> load()
    text = error_text(:not_saved)

    if socket.assigns.unreadable? do
      assign(socket, :message, {:error, text})
    else
      shown = dgettext("admin", "The page shows what is stored now.")
      socket |> update(:form, &sent_again/1) |> assign(:message, {:error, text <> " " <> shown})
    end
  end

  defp saved(socket, {:error, reason}),
    do:
      socket
      |> answered()
      |> assign(:checked, nil)
      |> load()
      |> assign(:message, {:error, error_text(reason)})

  # An event of the switches was answered, whatever the answer: see `method_switches/1`.
  defp answered(socket), do: update(socket, :switch_rev, &(&1 + 1))

  # An event of one field of a contract was, whatever the answer: see `contract_field/1`.
  defp field_answered(socket, event) when event in @contract_events,
    do: update(socket, :answered, &Map.update!(&1, event, fn n -> n + 1 end))

  defp field_answered(socket, _event), do: socket

  defp refresh_search(%{assigns: %{searched?: false}} = socket), do: socket

  defp refresh_search(socket) do
    case Admin.search_users(actor(socket), socket.assigns.search, rules(socket)) do
      {:ok, found} -> show(socket, found)
      {:error, _reason} -> show(socket, [])
    end
  rescue
    error -> not_searched(socket, kind_of(error))
  catch
    :exit, _reason -> not_searched(socket, "exit")
  end

  # What was removed before is removed: the page must not say that nothing was saved.
  defp not_searched(socket, kind) do
    Logger.warning("PhoenixKitAuthSmartID: the search could not be repeated (#{kind})")
    show(socket, [])
  end

  defp show(socket, found) do
    known =
      for %{user: user, links: links} <- found, link <- links, into: MapSet.new() do
        {user.uuid, link.uuid}
      end

    socket
    |> stream(:found, found, reset: true)
    |> assign(searched?: true, known_links: known, found_count: length(found))
  end

  # All of what the page shows, or `unreadable?`: a page with the defaults in place of what
  # is stored would offer to save them over it.
  defp load(socket) do
    case values(socket) do
      {:ok, values} ->
        socket |> assign(values) |> assign(:unreadable?, false)

      {:error, reason} ->
        assign(socket,
          unreadable?: true,
          migration_due?: reason == :migration_due,
          errors: %{},
          searched?: false,
          known_links: MapSet.new(),
          removing: nil
        )
    end
  end

  defp values(socket) do
    with {:ok, stored} <- Settings.overview() do
      now = Overrides.flow_option(:clock, &DateTime.utc_now/0).()
      environment = stored.environment
      days = stored.expiry_days
      usable = Settings.environment()
      status = Status.lines(Gate.host(socket))

      {:ok,
       %{
         status: status,
         trials: if(usable == {:ok, :demo} and tried?(stored), do: Status.trials(status)),
         module_on?: stored.module_on?,
         method_on?: :smart_id in stored.methods_on,
         mobile_id_on?: :mobile_id in stored.methods_on,
         registrations_on: stored.registrations_on,
         # What is stored, so that a production that is selected but not usable is
         # shown as production, with its checklist, not as demo.
         environment: environment,
         # production enforces, whatever was chosen in the demo
         ocsp_mode: if(environment == :prod, do: :enforce, else: stored.ocsp_mode),
         usable?: match?({:ok, _}, usable),
         invalid_environment?: usable == {:error, :invalid_environment},
         owner?: owner?(socket),
         checks: socket.assigns.checked || Readiness.checks(),
         form: form(socket, stored),
         used_today: Limits.used_today(environment, :smart_id),
         mobile_id_used_today: Limits.used_today(environment, :mobile_id),
         daily_cap: stored.daily_cap,
         rp_uuid_set?: stored.rp_uuid_set?,
         prod_rp_name: stored.prod_rp_name || "",
         mobile_id_rp_uuid_set?: stored.mobile_id_rp_uuid_set?,
         mobile_id_rp_name: stored.mobile_id_rp_name || "",
         expiry_days: days,
         pins: Enum.map([:demo, :prod], &pin_state(&1, now, days, :smart_id)),
         mobile_id_pins: Enum.map([:demo, :prod], &pin_state(&1, now, days, :mobile_id))
       }}
    end
  rescue
    # the counters and the account are read as well, and the database may go in between
    error -> error |> kind_of() |> not_read() |> or_migration_due(error)
  catch
    :exit, _ -> not_read("exit")
  end

  # Asked only when a table or a column was not there.
  defp or_migration_due(unreadable, %Postgrex.Error{postgres: %{code: code}})
       when code in [:undefined_table, :undefined_column] do
    if Migrations.due?(prefix: @prefix), do: {:error, :migration_due}, else: unreadable
  end

  defp or_migration_due(unreadable, _error), do: unreadable

  # Whether there is anything to try at all; whether it works, the status says.
  defp tried?(stored), do: stored.module_on? and stored.methods_on != []

  defp not_read(kind) do
    Logger.warning("PhoenixKitAuthSmartID: the settings page could not be read (#{kind})")
    {:error, :settings_unreadable}
  end

  # What is stored, except while what was typed was refused.
  defp form(%{assigns: %{errors: errors, form: form}}, _stored)
       when map_size(errors) > 0 and form != nil,
       do: form

  defp form(_socket, stored) do
    form_of(%{
      "hosts" => Enum.join(stored.hosts, ", "),
      "countries" => Enum.join(stored.countries, ", "),
      "daily_cap" => Integer.to_string(stored.daily_cap),
      "rp_name" => stored.rp_name
    })
  end

  defp form_of(params), do: to_form(params, as: :settings)

  # LiveView sends a field only when it differs from the one it sent before, and does not
  # know what was typed since. The fields and the form have ids of their own.
  defp sent_again(form), do: %{form | id: "settings-#{System.unique_integer([:positive])}"}

  defp owner?(%{assigns: %{actor_uuid: actor}} = socket) when is_binary(actor),
    do: match?({:ok, _}, Admin.authorize(actor, :environment, rules(socket)))

  defp owner?(_socket), do: false

  defp pin_state(environment, now, days, method) do
    case ExtraPins.certificate_status(environment, method: method) do
      {:ok, status} ->
        %{
          environment: environment,
          pins: status.tls_pins,
          anchors: status.anchors,
          issuers: status.issuers,
          warning: Trust.pin_warning(status.tls_pins, now, days),
          now: now,
          days: days,
          due: due_certificates(status, method, now, days)
        }

      {:error, reason} ->
        Logger.warning(
          "PhoenixKitAuthSmartID: the certificates of #{environment} cannot be used (#{category(reason)})"
        )

        %{
          environment: environment,
          pins: [],
          anchors: [],
          issuers: [],
          warning: if(reason == :invalid_extra_pins, do: reason, else: :unreadable),
          now: now,
          days: days,
          due: MapSet.new()
        }
    end
  end

  # The certificates the daily signal would list (`PhoenixKitAuthSmartID.Expiry`),
  # so that the page marks what the Owner is told about: of the TLS pins only
  # the newest counts.
  defp due_certificates(status, method, now, days) do
    status
    |> Expiry.due(method, now, days)
    |> MapSet.new(&{&1.kind, &1.file})
  end

  defp category({:trust_file, _file, reason}) when is_atom(reason), do: Atom.to_string(reason)
  defp category(reason) when is_atom(reason), do: Atom.to_string(reason)
  defp category(_reason), do: "unexpected"

  # ── texts ────────────────────────────────────────────────────────────────

  defp error_text(:impersonated),
    do: dgettext("admin", "Smart-ID cannot be changed while you are signed in as someone else.")

  defp error_text(:not_allowed), do: dgettext("admin", "You do not have permission to do that.")

  defp error_text(:invalid_rp_uuid),
    do: dgettext("admin", "That is not a valid relying party UUID.")

  defp error_text(:encryption_unavailable),
    do:
      dgettext(
        "admin",
        "The UUID cannot be stored: there is no working encryption key for the site's integrations."
      )

  defp error_text({:prod_not_ready, failed}) do
    dgettext("admin", "Production is not ready: %{items}.",
      items: Enum.map_join(failed, "; ", &item_label/1)
    )
  end

  defp error_text(:settings_unreadable),
    do: dgettext("admin", "The settings could not be read, so nothing was changed.")

  defp error_text(:sign_in_off),
    do: dgettext("admin", "Registration works only while sign-in by this method is on.")

  defp error_text(:links_in_other_environment),
    do:
      dgettext(
        "admin",
        "The environment cannot be changed while identities connected in the other environment exist. Remove them first under \"Connected identities\" below (search by e-mail address)."
      )

  defp error_text(:demo_only),
    do: dgettext("admin", "Revocation checking can be changed only in the demo.")

  defp error_text(:not_saved), do: dgettext("admin", "Not everything could be saved.")

  defp error_text(:not_searched),
    do: dgettext("admin", "The search did not work. Please try again.")

  defp error_text(_other), do: dgettext("admin", "The change could not be saved.")

  defp item_label({:method_switch, _}),
    do: dgettext("admin", "no sign-in method is switched on")

  defp item_label({:encryption_key, _}),
    do: dgettext("admin", "the site's encryption key does not work")

  defp item_label({:identity_key, _}), do: dgettext("admin", "the identity key is missing")

  defp item_label({:rp_uuid, method}),
    do:
      dgettext("admin", "%{method}: the production UUID is not stored",
        method: method_label(method)
      )

  defp item_label({:rp_name, method}),
    do:
      dgettext("admin", "%{method}: the production name is not stored",
        method: method_label(method)
      )

  defp item_label({:certificates, method}),
    do:
      dgettext("admin", "%{method}: a certificate has expired or cannot be used",
        method: method_label(method)
      )

  defp item_label({:ocsp, method}),
    do:
      dgettext(
        "admin",
        "%{method}: SK's OCSP responder did not answer, or the CRL of the issuing CA's root could not be used",
        method: method_label(method)
      )

  defp method_label(:smart_id), do: dgettext("admin", "Smart-ID")
  defp method_label(:mobile_id), do: dgettext("admin", "Mobile-ID")

  defp sign_in_label(:smart_id), do: dgettext("admin", "Sign in with Smart-ID")
  defp sign_in_label(:mobile_id), do: dgettext("admin", "Sign in with Mobile-ID")

  defp registration_label(:smart_id), do: dgettext("admin", "Register with Smart-ID")
  defp registration_label(:mobile_id), do: dgettext("admin", "Register with Mobile-ID")

  defp field_error(:invalid_host), do: dgettext("admin", "Hosts are written like shop.example.")

  defp field_error(:invalid_country),
    do: dgettext("admin", "Give two-letter country codes, like EE, LV, LT.")

  defp field_error(:invalid_cap), do: dgettext("admin", "Give a whole number from 0 to 1000000.")
  defp field_error(:invalid_rp_name), do: dgettext("admin", "Give a name of 1 to 100 characters.")
  defp field_error(_other), do: dgettext("admin", "This value is not valid.")

  defp errors_for(errors, field) do
    case Map.get(errors, field) do
      nil -> []
      reason -> [field_error(reason)]
    end
  end

  defp date(%DateTime{} = at), do: Calendar.strftime(at, "%Y-%m-%d")

  defp short(fingerprint), do: String.slice(fingerprint, 0, 16) <> "…"

  defp check_badge(:ok), do: "badge-success"
  defp check_badge(:failed), do: "badge-error"
  defp check_badge(:unchecked), do: "badge-ghost"

  defp check_status_label(:ok), do: dgettext("admin", "ready")
  defp check_status_label(:failed), do: dgettext("admin", "not ready")
  defp check_status_label(:unchecked), do: dgettext("admin", "not checked")

  defp check_label(%{item: :method_switch}),
    do: dgettext("admin", "At least one sign-in method is switched on")

  defp check_label(%{item: :encryption_key}),
    do: dgettext("admin", "The site's encryption key works")

  defp check_label(%{item: :identity_key}), do: dgettext("admin", "The identity key is set")

  defp check_label(%{item: :rp_uuid, method: method}),
    do:
      dgettext("admin", "%{method}: production relying party UUID (stored encrypted)",
        method: method_label(method)
      )

  defp check_label(%{item: :rp_name, method: method}),
    do:
      dgettext("admin", "%{method}: production relying party name", method: method_label(method))

  defp check_label(%{item: :certificates, method: method}),
    do:
      dgettext("admin", "%{method}: the production certificates are valid",
        method: method_label(method)
      )

  defp check_label(%{item: :ocsp, method: method}),
    do:
      dgettext(
        "admin",
        "%{method}: SK's OCSP responder answers a test request and the CRL of the issuing CA's root is valid",
        method: method_label(method)
      )

  defp environment_label(:demo), do: "DEMO"
  defp environment_label(:prod), do: dgettext("admin", "Production")

  defp link_name(link),
    do: [link.given_name, link.surname] |> Enum.reject(&is_nil/1) |> Enum.join(" ")

  attr(:state, :map, required: true)
  attr(:prefix, :string, required: true)
  attr(:service, :string, required: true)

  defp pins_block(assigns) do
    ~H"""
    <div id={"#{@prefix}-pins-#{@state.environment}"} class="space-y-2">
      <h3 class="font-medium">{environment_label(@state.environment)}</h3>

      <div
        :if={@state.warning == :unreadable}
        id={"#{@prefix}-pin-warning-#{@state.environment}"}
        class="alert alert-error"
      >
        <span>{dgettext("admin", "The bundled certificates cannot be read.")}</span>
      </div>
      <div
        :if={@state.warning == :invalid_extra_pins}
        id={"#{@prefix}-pin-warning-#{@state.environment}"}
        class="alert alert-error"
      >
        <span>
          {dgettext("admin", "The extra TLS pins in the site's configuration (extra_tls_pins) are not usable: each must be a server certificate of the %{service} host. Sign-in with %{service} is refused until they are corrected.", service: @service)}
        </span>
      </div>
      <div
        :if={@state.warning == :expired}
        id={"#{@prefix}-pin-warning-#{@state.environment}"}
        class="alert alert-error"
      >
        <span>
          {dgettext("admin", "Every pinned certificate has expired. %{service} calls will fail until the module is updated or the new certificate is added to the site's configuration.", service: @service)}
        </span>
      </div>
      <div
        :if={match?({:expiring, _}, @state.warning)}
        id={"#{@prefix}-pin-warning-#{@state.environment}"}
        class="alert alert-warning"
      >
        <span>
          {dgettext("admin", "The newest pinned certificate expires in %{days} days. Before then, update the module or add the next certificate to the site's configuration.", days: elem(@state.warning, 1))}
        </span>
      </div>

      <.certificates_table
        :if={@state.pins != []}
        id={"#{@prefix}-pin-list-#{@state.environment}"}
        kind={:tls_pin}
        title={dgettext("admin", "TLS pins")}
        rows={@state.pins}
        state={@state}
      />
      <.certificates_table
        :if={@state.anchors != []}
        id={"#{@prefix}-anchor-list-#{@state.environment}"}
        kind={:anchor}
        title={dgettext("admin", "Trust anchors")}
        rows={@state.anchors}
        state={@state}
      />
      <.certificates_table
        :if={@state.issuers != []}
        id={"#{@prefix}-issuer-list-#{@state.environment}"}
        kind={:issuer}
        title={dgettext("admin", "Issuing CAs")}
        rows={@state.issuers}
        state={@state}
      />
    </div>
    """
  end

  attr(:id, :string, required: true)
  attr(:kind, :atom, required: true)
  attr(:title, :string, required: true)
  attr(:rows, :list, required: true)
  attr(:state, :map, required: true)

  defp certificates_table(assigns) do
    ~H"""
    <table id={@id} class="table table-sm">
      <thead>
        <tr>
          <th>{@title}</th>
          <th>{dgettext("admin", "SHA-256")}</th>
          <th>{dgettext("admin", "Expires")}</th>
        </tr>
      </thead>
      <tbody>
        <tr :for={row <- @rows}>
          <td>{row.file}</td>
          <td class="font-mono text-xs">{short(row.fingerprint)}</td>
          <td>
            {date(row.not_after)}
            <span
              :if={{@kind, row.file} in @state.due}
              class="badge badge-warning badge-sm ml-1"
            >
              {dgettext("admin", "due")}
            </span>
          </td>
        </tr>
      </tbody>
    </table>
    """
  end

  attr(:id, :string, required: true)
  attr(:method, :atom, required: true)
  attr(:sign_in_event, :string, required: true)
  attr(:sign_in_on?, :boolean, required: true)
  attr(:registration_on?, :boolean, required: true)
  attr(:switching?, :boolean, required: true)
  attr(:rev, :integer, required: true)

  # A row of the switches. That of registration keeps showing what is stored while it cannot
  # be changed. While the method is being switched on (production asks SK first) that is what
  # its toggle shows, and it waits.
  #
  # `rev` is there for the browser. A refused click changes nothing the row is drawn from,
  # so LiveView would skip the row and leave the toggle as it was clicked, not as it is
  # stored. The number changes with every answer, and the row is drawn again.
  defp method_switches(assigns) do
    ~H"""
    <tr data-rev={@rev} class={not @sign_in_on? && "border-b-0"}>
      <th scope="row" class="pl-0 pr-2 font-medium">
        {method_label(@method)}
      </th>
      <td class="px-2 text-center">
        <input
          id={@id}
          type="checkbox"
          class="toggle toggle-primary"
          aria-label={sign_in_label(@method)}
          aria-describedby={"#{@id}-note"}
          checked={@sign_in_on? or @switching?}
          disabled={@switching?}
          aria-busy={@switching? && "true"}
          phx-click={@sign_in_event}
        />
      </td>
      <td class="pl-2 pr-0 text-center">
        <input
          id={"#{@id}-registration"}
          type="checkbox"
          class="toggle toggle-primary"
          aria-label={registration_label(@method)}
          aria-describedby={
            ["smart-id-registration-note", not @sign_in_on? && "#{@id}-registration-reason"]
            |> Enum.filter(& &1)
            |> Enum.join(" ")
          }
          checked={@registration_on?}
          disabled={not @sign_in_on?}
          phx-click="toggle_registration"
          phx-value-method={@method}
        />
      </td>
    </tr>
    """
  end

  attr(:id, :string, required: true)

  # Under the row of its method and over the whole width: in the first column it made the
  # table too wide for a phone.
  defp registration_reason(assigns) do
    ~H"""
    <tr>
      <td id={"#{@id}-registration-reason"} colspan="3" class="px-0 pt-0 text-xs text-base-content/60">
        {dgettext("admin", "Registration works only while sign-in by this method is on.")}
      </td>
    </tr>
    """
  end

  attr(:id, :string, required: true)
  attr(:event, :string, required: true)
  attr(:name, :string, required: true)
  attr(:value, :string, default: "", doc: "what is stored; never given for a UUID")
  attr(:label, :string, required: true)
  attr(:placeholder, :string, default: nil)
  attr(:rev, :integer, required: true)

  # One field of a contract, with its own button. It is a component for the browser: LiveView
  # sends one again only when something it is given has changed, and what the page draws
  # itself at every answer. So text that is typed here and not saved yet outlives a click on
  # a switch. `rev` changes with every answer to the field's own event: then it is sent, and
  # shows what is stored, or nothing in place of a UUID. It is in the id of the field too: the
  # browser leaves what stands in a field that has the focus, as after Enter, and so gets a
  # new field.
  defp contract_field(assigns) do
    ~H"""
    <form
      id={"#{@id}-form"}
      phx-submit={@event}
      autocomplete="off"
      data-rev={@rev}
      class="flex gap-2 items-end"
    >
      <input
        id={"#{@id}-#{@rev}"}
        name={@name}
        type="text"
        value={@value}
        autocomplete="off"
        class="input w-full"
        aria-label={@label}
        placeholder={@placeholder || @label}
      />
      <button id={"#{@id}-save"} type="submit" class="btn btn-primary btn-sm">
        {dgettext("admin", "Set")}
      </button>
    </form>
    """
  end

  # ── rendering ────────────────────────────────────────────────────────────

  attr(:message, :any, required: true)

  defp top(assigns) do
    ~H"""
    <.admin_page_header
      back={Routes.path("/admin/settings")}
      title={dgettext("admin", "Smart-ID / Mobile-ID")}
      subtitle={dgettext("admin", "Sign in with Smart-ID: switches, limits and the identities connected to accounts.")}
    />

    <%!-- The controls are far below the header: the answer stays in view. --%>
    <div :if={@message} class="toast toast-top toast-center z-50 w-full max-w-lg whitespace-normal">
      <div
        id="smart-id-admin-message"
        role="alert"
        class={[
          "alert flex items-start justify-between gap-2 shadow-lg",
          if(elem(@message, 0) == :error, do: "alert-error", else: "alert-success")
        ]}
      >
        <span class="min-w-0 flex-1 break-words">{elem(@message, 1)}</span>
        <button
          id="smart-id-admin-message-close"
          type="button"
          class="btn btn-ghost btn-xs btn-square shrink-0"
          phx-click="close_message"
          aria-label={dgettext("admin", "Close")}
        >
          <.icon name="hero-x-mark" class="size-4" />
        </button>
      </div>
    </div>
    """
  end

  @impl Phoenix.LiveView
  def render(%{unreadable?: true} = assigns) do
    ~H"""
    <div id="smart-id-admin" class="flex w-full max-w-4xl flex-col gap-6 px-4 py-6">
      <.top message={@message} />

      <div
        :if={@migration_due?}
        id="smart-id-settings-migration"
        role="alert"
        class="alert alert-error"
      >
        <span>
          {dgettext("admin", "The database tables of this module are missing or out of date, so sign-in with Smart-ID and Mobile-ID does not work. Run mix phoenix_kit.update, then reload this page.")}
        </span>
      </div>

      <div
        :if={not @migration_due?}
        id="smart-id-settings-unreadable"
        role="alert"
        class="alert alert-error"
      >
        <span>
          {dgettext("admin", "The settings cannot be read right now. Sign-in with Smart-ID and Mobile-ID is closed until they can be. Reload the page in a moment.")}
        </span>
      </div>
    </div>
    """
  end

  def render(assigns) do
    ~H"""
    <div id="smart-id-admin" class="flex w-full max-w-4xl flex-col gap-6 px-4 py-6">
      <.top message={@message} />

      <div :if={@address_missing?} id="smart-id-address-missing" role="alert" class="alert alert-warning">
        <span>
          {dgettext("admin", "The site does not see the visitors' addresses, so all of them share one limit of a few sign-ins in ten minutes. Add :x_headers and :peer_data to the connect_info of the LiveView socket in the site's endpoint, and set the trusted proxies. The module's README has the lines.")}
        </span>
      </div>

      <.status lines={@status} />

      <%!-- nil in production, and while nothing is switched on --%>
      <.try_it :if={@trials} trials={@trials} revocation={@ocsp_mode} />

      <div id="smart-id-card-switches" class="card bg-base-100 shadow">
        <div class="card-body space-y-4">
          <h2 class="card-title">{dgettext("admin", "Switches")}</h2>

          <label class="flex items-center justify-between gap-4 cursor-pointer">
            <span>
              <span class="font-medium">{dgettext("admin", "Smart-ID module")}</span>
              <span class="block text-xs text-base-content/60">
                {dgettext("admin", "Switched off here, the module is closed on the next page load. Switch it on again from the Modules page.")}
              </span>
            </span>
            <input
              id="smart-id-switch-module"
              type="checkbox"
              class="toggle toggle-primary"
              checked={@module_on?}
              data-rev={@switch_rev}
              phx-click="toggle_module"
            />
          </label>

          <div class="overflow-x-auto">
            <table id="smart-id-switches" class="table">
              <thead>
                <tr>
                  <th scope="col" class="pl-0 pr-2 whitespace-normal">
                    {dgettext("admin", "Method")}
                  </th>
                  <th scope="col" class="px-2 whitespace-normal text-center">
                    {dgettext("admin", "Sign-in")}
                  </th>
                  <th scope="col" class="pl-2 pr-0 whitespace-normal text-center">
                    {dgettext("admin", "Registration")}
                  </th>
                </tr>
              </thead>
              <tbody>
                <.method_switches
                  id="smart-id-switch-method"
                  method={:smart_id}
                  sign_in_event="toggle_method"
                  sign_in_on?={@method_on?}
                  registration_on?={:smart_id in @registrations_on}
                  switching?={@switching == :smart_id}
                  rev={@switch_rev}
                />
                <.registration_reason :if={not @method_on?} id="smart-id-switch-method" />
                <.method_switches
                  id="smart-id-switch-mobile-id"
                  method={:mobile_id}
                  sign_in_event="toggle_mobile_id"
                  sign_in_on?={@mobile_id_on?}
                  registration_on?={:mobile_id in @registrations_on}
                  switching?={@switching == :mobile_id}
                  rev={@switch_rev}
                />
                <.registration_reason :if={not @mobile_id_on?} id="smart-id-switch-mobile-id" />
              </tbody>
            </table>
          </div>

          <p :if={@switching} id="smart-id-switching" role="status" class="text-xs text-base-content/60">
            {dgettext("admin", "Waiting for SK's responder (a few seconds)...")}
          </p>
          <p
            :if={@environment == :prod and not @owner?}
            id="smart-id-switches-owner-note"
            class="text-xs text-base-content/60"
          >
            {dgettext("admin", "In production only the Owner can switch a method or its registration on.")}
          </p>

          <div class="space-y-2 text-xs text-base-content/60">
            <p id="smart-id-switch-method-note">
              <span class="font-medium">{sign_in_label(:smart_id)}.</span>
              {dgettext("admin", "Shows the Smart-ID button on the log-in page and the Smart-ID tab in profiles.")}
            </p>
            <p id="smart-id-switch-mobile-id-note">
              <span class="font-medium">{sign_in_label(:mobile_id)}.</span>
              {dgettext("admin", "Shows the Mobile-ID button on the log-in page and the Mobile-ID option in profiles. Mobile-ID is a separate contract with SK; the demo needs none. Turning it on also lets every account connected with Smart-ID sign in by Mobile-ID, with the same personal code: a request goes to the phone number that is typed. About the first such sign-in the account holder is sent a notice on this site and an e-mail, where the site and their account allow them.")}
            </p>
            <p id="smart-id-registration-note">
              <span class="font-medium">{dgettext("admin", "Registration")}.</span>
              {dgettext("admin", "With registration on, the button is on the registration page too, and a person whose identity is connected to no account can create one.")}
            </p>
          </div>
        </div>
      </div>

      <div id="smart-id-card-environment" class="card bg-base-100 shadow">
        <div class="card-body space-y-2">
          <h2 class="card-title">{dgettext("admin", "Environment")}</h2>
          <p id="smart-id-environment">
            <span
              :if={@invalid_environment?}
              id="smart-id-environment-invalid-badge"
              class="badge badge-error"
            >
              {dgettext("admin", "Unknown")}
            </span>
            <span
              :if={not @invalid_environment?}
              class={["badge", if(@environment == :prod, do: "badge-success", else: "badge-warning")]}
            >
              {environment_label(@environment)}
            </span>
          </p>
          <p
            :if={@environment == :prod and not @usable?}
            id="smart-id-environment-unusable"
            class="alert alert-error text-sm"
          >
            {dgettext("admin", "The contract of a method that is switched on cannot be used. The checklist says what is missing; or go back to demo. While identities connected in production exist, remove them first under \"Connected identities\" below (search by e-mail address).")}
          </p>
          <p
            :if={@invalid_environment?}
            id="smart-id-environment-invalid"
            class="alert alert-error text-sm"
          >
            {dgettext("admin", "The stored environment is not a known value. Select one again.")}
          </p>
          <p id="smart-id-environment-note" class="text-sm text-base-content/70">
            {dgettext("admin", "The demo knows test identities only, which are public. Production needs everything below to be ready.")}
          </p>

          <h3 id="smart-id-readiness-title" class="font-medium pt-2">
            {dgettext("admin", "Production readiness")}
          </h3>
          <ul id="smart-id-readiness" class="text-sm space-y-1">
            <li
              :for={check <- @checks}
              id={"smart-id-readiness-#{check.item}-#{check.method || "all"}"}
              class="flex items-center gap-2"
            >
              <span class={["badge badge-sm", check_badge(check.status)]} data-status={check.status}>
                {check_status_label(check.status)}
              </span>
              <span>{check_label(check)}</span>
            </li>
          </ul>

          <p id="smart-id-readiness-ocsp-gap" class="text-xs text-base-content/60">
            {dgettext("admin", "The revocation test (an OCSP request and the CRL of the root) asks about one issuing CA per method (EID-Q 2024E for Smart-ID, EID-Q 2021E for Mobile-ID). The other bundled issuing CAs (EID-Q 2024R, ESTEID-SK 2015, EID-SK 2016) are not tested, so a passed result does not prove that their responders answer; a sign-in with a certificate of one of them is refused if its responder does not.")}
          </p>

          <div :if={@owner?} id="smart-id-environment-actions" class="flex flex-wrap gap-2 pt-1">
            <button
              id="smart-id-check-readiness"
              type="button"
              phx-click="check_readiness"
              disabled={@busy != nil}
              class="btn btn-sm btn-outline"
            >
              {dgettext("admin", "Check SK's OCSP responder")}
            </button>
            <button
              :if={@environment == :demo}
              id="smart-id-select-prod"
              type="button"
              phx-click="select_environment"
              phx-value-environment="prod"
              disabled={@busy != nil}
              data-confirm={dgettext("admin", "Switch to production? Real people will sign in with real identities.")}
              class="btn btn-sm btn-primary"
            >
              {dgettext("admin", "Switch to production")}
            </button>
            <button
              :if={@environment == :prod or @invalid_environment?}
              id="smart-id-select-demo"
              type="button"
              phx-click="select_environment"
              phx-value-environment="demo"
              disabled={@busy != nil}
              class="btn btn-sm btn-outline"
            >
              {dgettext("admin", "Back to demo")}
            </button>
          </div>
          <p :if={@busy} id="smart-id-busy" class="text-xs text-base-content/60">
            {dgettext("admin", "Waiting for SK's responder (a few seconds)...")}
          </p>
          <p :if={not @owner?} id="smart-id-environment-owner-note" class="text-xs text-base-content/60">
            {dgettext("admin", "Only the Owner can change the environment.")}
          </p>
        </div>
      </div>

      <div class="card bg-base-100 shadow">
        <div class="card-body space-y-3">
          <h2 class="card-title">{dgettext("admin", "Revocation checking")}</h2>
          <p class="text-sm text-base-content/70">
            {dgettext("admin", "Every sign-in asks SK's OCSP responder whether the person's certificate is revoked. Production always enforces this.")}
          </p>
          <%!-- a page of production does not point to SK's demo --%>
          <p :if={@environment != :prod} id="smart-id-ocsp-demo-note" class="text-sm text-base-content/70">
            {dgettext("admin", "In the demo you can relax it. SK's demo answers \"revoked\" for an account of the demo app until its certificate is uploaded at demo.sk.ee/upload_cert: upload it, and use \"Off\" only when that does not help. It knows the test identities.")}
          </p>
          <p
            :if={@environment == :prod}
            id="smart-id-ocsp-demo-only"
            class="text-sm text-base-content/70"
          >
            {dgettext("admin", "This setting is for the demo. It cannot be changed while the site is in production.")}
          </p>
          <.form
            for={to_form(%{"mode" => Atom.to_string(@ocsp_mode)}, as: :ocsp)}
            id="smart-id-ocsp-form"
            phx-submit="save_ocsp_mode"
            class="flex gap-2 items-end"
          >
            <select
              id="smart-id-ocsp-mode"
              name="ocsp[mode]"
              disabled={@environment == :prod}
              class="select select-sm"
              aria-label={dgettext("admin", "Revocation checking in the demo")}
            >
              <option value="enforce" selected={@ocsp_mode == :enforce}>
                {dgettext("admin", "Enforce (refuse when it cannot be checked)")}
              </option>
              <option value="best_effort" selected={@ocsp_mode == :best_effort}>
                {dgettext("admin", "Best effort (let through when SK cannot be reached)")}
              </option>
              <option value="off" selected={@ocsp_mode == :off}>
                {dgettext("admin", "Off")}
              </option>
            </select>
            <button
              id="smart-id-ocsp-save"
              type="submit"
              class="btn btn-primary btn-sm"
              disabled={@environment == :prod}
            >
              {dgettext("admin", "Save")}
            </button>
          </.form>
        </div>
      </div>

      <div id="smart-id-card-limits" class="card bg-base-100 shadow">
        <div class="card-body space-y-3">
          <h2 class="card-title">{dgettext("admin", "Limits and lists")}</h2>

          <p id="smart-id-usage" class="text-sm">
            {dgettext("admin", "Sessions today (UTC): %{used} of %{cap}", used: @used_today, cap: @daily_cap)}
          </p>
          <p id="smart-id-usage-mobile-id" class="text-sm">
            {dgettext("admin", "Mobile-ID sessions today (UTC): %{used} of %{cap}", used: @mobile_id_used_today, cap: @daily_cap)}
          </p>

          <.form for={@form} id="smart-id-settings-form" phx-submit="save_settings" class="space-y-3">
            <.input
              field={@form[:hosts]}
              id="smart-id-hosts"
              type="text"
              label={dgettext("admin", "Hosts that show the button")}
              errors={errors_for(@errors, :hosts)}
            />
            <p class="text-xs text-base-content/60 -mt-2">
              {dgettext("admin", "Separated by commas. Empty: every host of the site.")}
            </p>
            <.input
              field={@form[:countries]}
              id="smart-id-countries"
              type="text"
              label={dgettext("admin", "Certificate countries")}
              errors={errors_for(@errors, :countries)}
            />
            <.input
              field={@form[:daily_cap]}
              id="smart-id-daily-cap"
              type="text"
              inputmode="numeric"
              label={dgettext("admin", "Daily cap of sessions (for each method)")}
              errors={errors_for(@errors, :daily_cap)}
            />
            <.input
              field={@form[:rp_name]}
              id="smart-id-rp-name"
              type="text"
              label={dgettext("admin", "Name the demo shows in the Smart-ID app")}
              errors={errors_for(@errors, :rp_name)}
            />
            <button id="smart-id-save" type="submit" class="btn btn-primary btn-sm">
              {dgettext("admin", "Save")}
            </button>
          </.form>
        </div>
      </div>

      <div class="card bg-base-100 shadow">
        <div class="card-body space-y-3">
          <h2 class="card-title">{dgettext("admin", "Smart-ID production contract")}</h2>
          <p class="text-xs text-base-content/60">
            {dgettext("admin", "Production has its own relying party name, apart from the one the demo shows, so preparing it changes nothing for the demo.")}
          </p>
          <p :if={@environment == :prod and not @owner?} class="text-xs text-warning" id="smart-id-contract-owner-only">
            {dgettext("admin", "While production is selected, only the Owner can change the contract.")}
          </p>

          <.contract_field
            id="smart-id-prod-rp-name"
            event="save_prod_rp_name"
            name="rp_name[value]"
            value={@prod_rp_name}
            label={dgettext("admin", "Smart-ID production relying party name")}
            rev={@answered["save_prod_rp_name"]}
          />

          <p id="smart-id-rp-uuid-status" class="text-sm">
            <span :if={@rp_uuid_set?} class="badge badge-success">{dgettext("admin", "set")}</span>
            <span :if={not @rp_uuid_set?} class="badge badge-ghost">{dgettext("admin", "not set")}</span>
          </p>
          <p class="text-xs text-base-content/60">
            {dgettext("admin", "The value is stored encrypted and is never shown again. Entering a new one replaces it.")}
          </p>
          <.contract_field
            id="smart-id-rp-uuid"
            event="save_rp_uuid"
            name="rp_uuid[value]"
            placeholder="00000000-0000-4000-8000-000000000000"
            label={dgettext("admin", "Production relying party UUID")}
            rev={@answered["save_rp_uuid"]}
          />
        </div>
      </div>

      <div class="card bg-base-100 shadow">
        <div class="card-body space-y-3">
          <h2 class="card-title">{dgettext("admin", "Mobile-ID production contract")}</h2>
          <p class="text-xs text-base-content/60">
            {dgettext("admin", "Mobile-ID has its own relying party name and UUID, apart from Smart-ID's. The demo uses SK's public ones; production needs both.")}
          </p>
          <p :if={@environment == :prod and not @owner?} class="text-xs text-warning" id="mobile-id-contract-owner-only">
            {dgettext("admin", "While production is selected, only the Owner can change the contract.")}
          </p>

          <.contract_field
            id="smart-id-mobile-id-rp-name"
            event="save_mobile_id_rp_name"
            name="rp_name[value]"
            value={@mobile_id_rp_name}
            label={dgettext("admin", "Mobile-ID production relying party name")}
            rev={@answered["save_mobile_id_rp_name"]}
          />

          <p id="smart-id-mobile-id-rp-uuid-status" class="text-sm">
            <span :if={@mobile_id_rp_uuid_set?} class="badge badge-success">{dgettext("admin", "set")}</span>
            <span :if={not @mobile_id_rp_uuid_set?} class="badge badge-ghost">{dgettext("admin", "not set")}</span>
          </p>
          <.contract_field
            id="smart-id-mobile-id-rp-uuid"
            event="save_mobile_id_rp_uuid"
            name="rp_uuid[value]"
            placeholder="00000000-0000-4000-8000-000000000000"
            label={dgettext("admin", "Mobile-ID production relying party UUID")}
            rev={@answered["save_mobile_id_rp_uuid"]}
          />
        </div>
      </div>

      <div id="smart-id-card-certificates" class="card bg-base-100 shadow">
        <div class="card-body space-y-3">
          <h2 class="card-title">{dgettext("admin", "Certificates and TLS pins")}</h2>
          <p class="text-xs text-base-content/60">
            {dgettext("admin", "The connection to Smart-ID is accepted only with these server certificates. SK announces the next one before it changes them: a release of the module brings it, or the site adds it in its own configuration (extra_tls_pins).")}
          </p>
          <p id="smart-id-expiry-note" class="text-xs text-base-content/60">
            {dgettext("admin", "The Owner is told when a certificate below (a pin, a trust anchor or an issuing CA of a switched-on method) expires within %{days} days, and again every seven days; \"due\" marks those.", days: @expiry_days)}
          </p>

          <.pins_block :for={state <- @pins} state={state} prefix="smart-id" service={method_label(:smart_id)} />

          <p class="text-xs text-base-content/60 pt-2">
            {dgettext("admin", "Mobile-ID (a separate service of SK, with its own certificates):")}
          </p>
          <.pins_block
            :for={state <- @mobile_id_pins}
            state={state}
            prefix="mobile-id"
            service={method_label(:mobile_id)}
          />
        </div>
      </div>

      <div class="card bg-base-100 shadow">
        <div class="card-body space-y-3">
          <h2 class="card-title">{dgettext("admin", "Connected identities")}</h2>
          <p id="smart-id-search-note" class="text-xs text-base-content/60">
            {dgettext("admin", "Find an account by its e-mail address to see the identities connected to it and remove one. The person is then sent a notice on this site and an e-mail, where the site and their account allow them.")}
          </p>

          <.form
            for={to_form(%{"query" => @search}, as: :search)}
            id="smart-id-search-form"
            phx-submit="search"
            class="flex gap-2 items-end"
          >
            <input
              id="smart-id-search"
              name="search[query]"
              type="text"
              value={@search}
              autocomplete="off"
              class={["input w-full", @search_error && "input-error"]}
              aria-invalid={@search_error && "true"}
              aria-describedby={@search_error && "smart-id-search-error"}
              aria-label={dgettext("admin", "E-mail address")}
              placeholder={dgettext("admin", "E-mail address")}
            />
            <button id="smart-id-search-submit" type="submit" class="btn btn-primary btn-sm">
              {dgettext("admin", "Search")}
            </button>
          </.form>

          <p :if={@search_error} id="smart-id-search-error" role="alert" class="text-sm text-error">
            {@search_error}
          </p>

          <p :if={@searched? and @found_count == 0} id="smart-id-no-results" class="text-sm text-base-content/60">
            {dgettext("admin", "No account with a connected identity matches.")}
          </p>

          <div id="smart-id-found" phx-update="stream" class="space-y-3">
            <div
              :for={{dom_id, found} <- @streams.found}
              id={dom_id}
              class="rounded-lg border border-base-300 p-3 space-y-2"
            >
              <div class="font-medium">{found.user.email}</div>
              <div
                :for={link <- found.links}
                id={"smart-id-admin-link-#{link.uuid}"}
                class="flex items-center justify-between gap-4"
              >
                <div class="text-sm">
                  {link_name(link)}
                  <span :if={link.environment == :demo} class="badge badge-warning badge-sm ml-1">
                    DEMO
                  </span>
                  <span class="text-xs text-base-content/60">
                    · {link.country} · {dgettext("admin", "Connected %{date}", date: date(link.linked_at))}
                  </span>
                </div>
                <button
                  id={"smart-id-admin-unlink-#{link.uuid}"}
                  type="button"
                  class="btn btn-ghost btn-sm text-error"
                  phx-click="ask_unlink"
                  phx-value-user={found.user.uuid}
                  phx-value-id={link.uuid}
                >
                  {dgettext("admin", "Remove")}
                </button>
              </div>
            </div>
          </div>
        </div>
      </div>

      <.confirm_modal
        id="smart-id-admin-unlink-modal"
        show={@removing != nil}
        on_confirm="confirm_unlink"
        on_cancel="cancel_unlink"
        title={dgettext("admin", "Remove identity")}
        title_icon="hero-identification"
        confirm_text={dgettext("admin", "Remove")}
        prompt={dgettext("admin", "The person will not be able to sign in with this identity any more, by Smart-ID or Mobile-ID. A notice on this site and an e-mail about the removal are sent to them, where the site and their account allow them.")}
        danger={true}
      />
    </div>
    """
  end
end
