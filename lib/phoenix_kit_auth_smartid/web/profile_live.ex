defmodule PhoenixKitAuthSmartID.Web.ProfileLive do
  @moduledoc """
  The "Smart-ID" tab of the user's profile settings (`/profile/settings/smart-id`),
  which also offers Mobile-ID while that method is on (the tab keeps
  its address; its label names the methods that are on): the identities the
  user has linked, "Connect Smart-ID" (a QR and an app link) and "Connect Mobile-ID" (a phone
  number and a personal code) actions, and removal. Both prove ONE identity per
  person (`PhoenixKitAuthSmartID.Identities`), so removing a link removes both ways
  to sign in with it.

  Core declares the route (`c:PhoenixKit.Module.profile_settings_tabs/0` names this
  LiveView) in its AUTHENTICATED `live_session`, so the user and the scope are
  already on the socket (`:phoenix_kit_current_user`, `:phoenix_kit_current_scope`)
  and the page is never reached signed out. The route exists whether or not the
  module is on; the tab is offered only while it is
  (`visible?/1`), and this page checks the switches again on mount.

  Connecting runs the sign-in's own flow (`PhoenixKitAuthSmartID.Links.start/2`,
  `PhoenixKitAuthSmartID.Web.Flow` or `PhoenixKitAuthSmartID.Web.MobileIdFlow`, the
  poller) entirely inside this page: nothing is paid for on mount, one click or
  submit creates one SK session, the QR is redrawn once a second (or the
  verification code of the phone request is shown), and on completion
  `PhoenixKitAuthSmartID.Links.complete/3` links the identity of the verified
  attempt to THIS page's user. The QR and the "Open Smart-ID app" link beside it are one SK
  session; what the app link completes is not finished here but by the callback, in the tab
  the app opens (`PhoenixKitAuthSmartID.Web.CallbackLink`), and the page says so (status
  `:returned`): there is nothing to cancel then (only the address the app opens, in this
  session, could still complete the attempt, until it expires), and "Connect" starts another
  one. For half a minute it looks at the list and says so when the callback has connected the
  identity. The tab of the callback is told the outcome in a flash of the module's own
  (`PhoenixKitAuthSmartID.Web.LinkWords.flash_key/0`) and shows it as its message. An
  attempt belongs to the session that started it: a page
  of that session that mounts again goes on with it, or completes it when it was
  confirmed while no page was there; another session of the user has attempts of its own.
  There is no finish token and no new session. "Cancel" ends the open attempt of the
  session, on whichever of its pages it was started: they all go back to their start, and a
  page that was refused because of an attempt of the other method offers it too. Where the
  attempt could not be deleted, the page says that it did not work. Of two pages
  that wait for one attempt the faster one completes it; the other one learns from the list
  of links what came of it. What did not work is said in the words of
  `PhoenixKitAuthSmartID.Web.Reason` and `PhoenixKitAuthSmartID.Web.LinkWords`, and a page that
  cannot tell whether an identity was connected says that.

  The page holds the user's uuid, the attempt's uuid, and the QR image with the app link or the
  4-digit verification code only; the session secret stays in the poller and
  the row, and the typed phone number and personal code live for the length of
  the submit event only, never in an assign: the event hands them to a task and changes
  nothing itself, so that no crash report of the page can print them
  (`mobile_id_submit.ex`).

  The rules (who may link, from which session) are
  `PhoenixKitAuthSmartID.Links.check_may_add/2`'s; the page only shows what it says.
  Whether the session is borrowed is read from the LiveView session
  (`PhoenixKitWeb.Users.MultiSession.impersonated?/1`) once, on mount.
  """

  # `log: false`: LiveView logs the parameters of every mount and event at
  # debug level, and the unlink events carry the id of a link.
  use Phoenix.LiveView, layout: {PhoenixKitWeb.Layouts, :app}, log: false
  use Gettext, backend: PhoenixKitAuthSmartID.Gettext

  import PhoenixKitWeb.Components.Core.Icon, only: [icon: 1]
  import PhoenixKitWeb.Components.Core.Modal, only: [confirm_modal: 1]

  require Logger

  alias Phoenix.LiveView.JS
  alias PhoenixKit.Settings, as: CoreSettings
  alias PhoenixKit.Utils.IpAddress
  alias PhoenixKit.Utils.Routes
  alias PhoenixKitAuthSmartID.Links
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Web.Flow
  alias PhoenixKitAuthSmartID.Web.Gate
  alias PhoenixKitAuthSmartID.Web.LinkWords
  alias PhoenixKitAuthSmartID.Web.MobileIdFlow
  alias PhoenixKitAuthSmartID.Web.MobileIdSubmit
  alias PhoenixKitAuthSmartID.Web.Qr
  alias PhoenixKitAuthSmartID.Web.Reason
  alias PhoenixKitAuthSmartID.Web.StartTask
  alias PhoenixKitAuthSmartID.Web.Watch
  alias PhoenixKitWeb.Components.LayoutWrapper
  alias PhoenixKitWeb.Components.ProfileSettingsTabs
  alias PhoenixKitWeb.Users.MultiSession

  @refusals LinkWords.refusals()
  @tab "smart-id"
  # Until the page looks at the list again when another one has taken the attempt.
  @second_look_ms 1_000
  # While the callback works in the tab the app opened: SK and the revocation service can take
  # ten seconds, after the person has got there.
  @look_ms 2_000
  @looks 15

  @doc """
  The label of the tab, in the language of the request: the methods that are on.
  """
  @spec tab_label() :: String.t()
  def tab_label do
    case {Settings.method_enabled?(:smart_id), Settings.method_enabled?(:mobile_id)} do
      {false, true} -> gettext("Mobile-ID")
      {true, true} -> gettext("Smart-ID / Mobile-ID")
      _ -> gettext("Smart-ID")
    end
  rescue
    _ -> gettext("Smart-ID")
  catch
    :exit, _ -> gettext("Smart-ID")
  end

  @doc """
  `:visible` of the tab: the module is on (the registry asks that) and so is
  one of the methods. The host is not known here, so the list of allowed hosts
  is the page's business (`mount/3`).
  """
  @spec visible?(term()) :: boolean()
  def visible?(_scope) do
    Settings.method_enabled?(:smart_id) or Settings.method_enabled?(:mobile_id)
  rescue
    _ -> false
  catch
    :exit, _ -> false
  end

  @impl Phoenix.LiveView
  def mount(_params, session, socket) do
    user = socket.assigns[:phoenix_kit_current_user]
    host = Gate.host(socket)

    # how the callback of the app link ended, if it sent the browser here
    outcome = LinkWords.told(Phoenix.Flash.get(socket.assigns.flash, LinkWords.flash_key()))

    if is_nil(user) or not Gate.open?(host, :any) do
      {:ok, socket |> say_elsewhere(outcome) |> redirect(to: Routes.path("/profile/settings"))}
    else
      socket =
        socket
        |> assign(
          page_title: tab_label(),
          project_title: CoreSettings.get_project_title(),
          url_path: ProfileSettingsTabs.path(@tab),
          user_uuid: user.uuid,
          impersonated: MultiSession.impersonated?(session),
          host: host,
          # The address is known on the connected mount only.
          ip: if(connected?(socket), do: IpAddress.client_address_from_socket(socket)),
          demo?: match?({:ok, :demo}, Settings.environment()),
          cap_reached?: Flow.cap_reached?(true),
          mobile_id_cap_reached?: MobileIdFlow.cap_reached?(true),
          status: :idle,
          waiting_method: :smart_id,
          attempt_uuid: nil,
          poller_ref: nil,
          qr_svg: nil,
          web2app_link: nil,
          verification_code: nil,
          message: outcome,
          open_request?: false,
          second_look: nil,
          # The attempt that the app has answered last. When no callback followed it is still
          # pending, and its SK session is complete: "Connect" replaces it.
          spent: nil,
          looking: nil,
          rewatched: nil,
          removing: nil,
          smart_id_on?: Gate.open?(host, :smart_id),
          mobile_id_on?: Gate.open?(host, :mobile_id),
          # Until the list is read. A page that cannot read it offers nothing and does
          # not say that nothing is connected.
          link_ids: [],
          link_methods: %{},
          links_now: nil,
          list_read?: false,
          may_add: {:error, :disabled}
        )
        |> stream_configure(:links, dom_id: &"smart-id-link-#{&1.uuid}")
        |> stream(:links, [])
        |> reload()

      # The page that connects gets the flash from the one that is drawn before.
      if connected?(socket),
        do:
          {:ok,
           socket
           |> clear_flash(LinkWords.flash_key())
           |> Watch.resume(&resume/1, &not_resumed/1)},
        else: {:ok, socket}
    end
  end

  # The tab was closed while SK was asked: core's page has no place for it but its flash.
  defp say_elsewhere(socket, nil), do: socket

  defp say_elsewhere(socket, {:failed, reason, method}),
    do: put_flash(socket, :error, Reason.text(reason, method, :elsewhere))

  defp say_elsewhere(socket, {kind, text}), do: put_flash(socket, kind, text)

  # ── events ───────────────────────────────────────────────────────────────

  @impl Phoenix.LiveView
  def handle_event("connect", _params, %{assigns: %{status: status}} = socket)
      when status in [:idle, :failed, :returned] do
    # a Mobile-ID submit may be on its way before the page has said so
    if StartTask.running?(socket),
      do: {:noreply, socket},
      else: {:noreply, connect_smart_id(socket)}
  end

  # The event that carries the typed values changes nothing on the page
  # (`PhoenixKitAuthSmartID.Web.MobileIdSubmit`).
  def handle_event("connect_mobile_id", params, %{assigns: %{status: status}} = socket)
      when status in [:idle, :failed, :returned] do
    user_uuid = socket.assigns.user_uuid

    opts =
      rules(socket, :mobile_id) ++
        [ip: socket.assigns.ip, locale: Gettext.get_locale(PhoenixKitAuthSmartID.Gettext)]

    {:noreply,
     MobileIdSubmit.run(socket, params, "link start", fn phone, code ->
       Links.start(user_uuid, opts ++ [phone: phone, code: code])
     end)}
  end

  def handle_event("cancel", _params, %{assigns: %{status: :waiting}} = socket) do
    case canceller(socket).(socket.assigns.attempt_uuid) do
      :ok -> {:noreply, cancelled(socket)}
      :error -> {:noreply, fail(socket, socket.assigns.waiting_method, :unavailable)}
    end
  end

  def handle_event("cancel", _params, %{assigns: %{status: :starting}} = socket),
    do: {:noreply, socket |> StartTask.cancel(canceller(socket)) |> cancelled()}

  # The page was refused because of a request that another page of the session shows, or one
  # that nobody watches any more.
  def handle_event(
        "cancel_open",
        _params,
        %{assigns: %{status: :failed, open_request?: true, message: {:failed, _, method}}} =
          socket
      ) do
    case guarded(fn -> Links.open_attempt(socket.assigns.user_uuid, rules(socket)) end) do
      {:error, {:raised, kind}} ->
        Logger.warning("PhoenixKitAuthSmartID: an open attempt could not be looked up (#{kind})")
        {:noreply, still_open(socket, method)}

      nil ->
        {:noreply, cancelled(socket)}

      attempt ->
        case canceller(socket).(attempt.uuid) do
          :ok -> {:noreply, cancelled(socket)}
          :error -> {:noreply, not_cancelled(socket, attempt.uuid, method)}
        end
    end
  end

  def handle_event("ask_unlink", %{"id" => uuid}, socket) when is_binary(uuid) do
    # What is removed is the link the server shows, never a parameter.
    if uuid in socket.assigns.link_ids,
      do: {:noreply, assign(socket, :removing, uuid)},
      else: {:noreply, socket}
  end

  def handle_event("cancel_unlink", _params, socket),
    do: {:noreply, assign(socket, :removing, nil)}

  def handle_event("confirm_unlink", _params, %{assigns: %{removing: uuid}} = socket)
      when is_binary(uuid) do
    method = Map.get(socket.assigns.link_methods, uuid, :smart_id)
    # The message is about the removal from here on: a second look only reads the list.
    socket = assign(socket, removing: nil, second_look: nil, looking: nil)

    case unlink(socket, uuid) do
      :ok ->
        {:noreply, socket |> reload() |> assign(:message, {:info, removed_text(method)})}

      {:error, :impersonated} ->
        Logger.info("PhoenixKitAuthSmartID: link not removed (impersonated)")
        {:noreply, refuse(socket, :impersonated, method)}

      {:error, :not_found} ->
        {:noreply,
         socket
         |> reload()
         |> assign(:message, {:error, gone_text(method)})}

      # What raised may have come after the link was removed: the list says whether it was.
      {:error, {:raised, kind}} ->
        Logger.warning("PhoenixKitAuthSmartID: link not removed (#{kind})")
        socket = reload(socket)
        {:noreply, assign(socket, :message, removal_message(socket.assigns, uuid, method))}
    end
  end

  def handle_event(_event, _params, socket), do: {:noreply, socket}

  @impl Phoenix.LiveView
  def handle_async({step, _id} = task, result, socket)
      when step in [:smart_id_start, :mobile_id_submit] do
    method = if step == :mobile_id_submit, do: :mobile_id, else: :smart_id

    case StartTask.answered(socket, task, result) do
      {:current, %{assigns: %{status: :starting}} = socket} ->
        {:noreply, step_done(socket, method, result)}

      {:kept, %{assigns: %{status: :idle}} = socket} ->
        {:noreply, fail(socket, method, :unavailable)}

      # The page does not wait for it any more.
      {_answer, socket} ->
        {:noreply, socket}
    end
  end

  # ── messages from the poller ─────────────────────────────────────────────

  # The Mobile-ID submit is on its way: the page waits.
  @impl Phoenix.LiveView
  def handle_info({:smart_id, :starting}, %{assigns: %{status: status}} = socket)
      when status in [:idle, :failed, :returned],
      do: {:noreply, starting(socket, :mobile_id)}

  # Only of the attempt this page waits for: what is sent of one that was cancelled comes late.
  def handle_info(
        {:smart_id, :qr, uuid, svg},
        %{assigns: %{status: :waiting, attempt_uuid: uuid}} = socket
      ),
      do: {:noreply, assign(socket, :qr_svg, svg)}

  def handle_info(
        {:smart_id, :web2app, uuid, link},
        %{assigns: %{status: :waiting, attempt_uuid: uuid}} = socket
      ),
      do: {:noreply, assign(socket, :web2app_link, link)}

  # The app link has been used: the rest is the callback's, in the tab the app opens.
  def handle_info(
        {:smart_id, :returned, uuid},
        %{assigns: %{status: :waiting, attempt_uuid: uuid}} = socket
      ),
      do:
        {:noreply,
         socket
         |> stop_waiting()
         |> assign(status: :returned, spent: uuid, message: nil)
         |> look_later(@looks)}

  def handle_info(
        {:smart_id, :code, uuid, code},
        %{assigns: %{status: :waiting, attempt_uuid: uuid}} = socket
      ),
      do: {:noreply, assign(socket, :verification_code, code)}

  # On another page of this session.
  def handle_info(
        {:smart_id, :cancelled, uuid},
        %{assigns: %{status: :waiting, attempt_uuid: uuid}} = socket
      ),
      do: {:noreply, cancelled(socket)}

  def handle_info(
        {:smart_id, :link_verified, uuid},
        %{assigns: %{status: :waiting, attempt_uuid: uuid}} = socket
      ) do
    {:noreply, take_up(socket, uuid, socket.assigns.waiting_method)}
  end

  # The poller of another node may have recorded the answer all the same.
  def handle_info(
        {:smart_id, :failed, uuid, reason},
        %{assigns: %{status: :waiting, attempt_uuid: uuid}} = socket
      ) do
    method = socket.assigns.waiting_method

    case complete(socket, uuid, method) do
      {:error, :unknown_attempt} -> {:noreply, fail(socket, method, reason)}
      result -> {:noreply, show(socket, result, method)}
    end
  end

  def handle_info({:smart_id, :second_look, ref}, socket) do
    case socket.assigns.second_look do
      {^ref, method} ->
        {:noreply, socket |> assign(:second_look, nil) |> tell_by_the_list(method)}

      # The person has started another attempt since: the page speaks of that one.
      _ ->
        {:noreply, reload(socket)}
    end
  end

  # The callback has a tab of its own. This one looks whether it has connected the identity,
  # until the person starts something else (`:looking` is another one or `nil` then).
  def handle_info({:smart_id, :look, ref}, %{assigns: %{looking: {ref, left}}} = socket) do
    socket = reload(socket)

    case news(socket, :smart_id) do
      none when none in [nil, :unknown] -> {:noreply, look_later(socket, left - 1)}
      kind -> {:noreply, socket |> stop_waiting() |> tell_success(kind, :smart_id)}
    end
  end

  # The poller went away without telling the page (it announces its own end).
  def handle_info(
        {:DOWN, ref, :process, _pid, reason},
        %{assigns: %{poller_ref: ref, status: :waiting}} = socket
      ) do
    %{attempt_uuid: uuid, waiting_method: method} = socket.assigns
    {:noreply, poller_gone(socket, uuid, method, Watch.down_category(reason))}
  end

  def handle_info(_other, socket), do: {:noreply, socket}

  # ── steps ────────────────────────────────────────────────────────────────

  defp connect_smart_id(socket) do
    user_uuid = socket.assigns.user_uuid
    opts = rules(socket, :smart_id) ++ [ip: socket.assigns.ip, spent: socket.assigns.spent]

    socket
    |> starting(:smart_id)
    |> StartTask.run(:smart_id_start, "link start", fn -> Links.start(user_uuid, opts) end)
  end

  # What was connected before is read now, not when the page was opened: what another page
  # has connected since then is not the work of this attempt.
  defp starting(socket, method) do
    assign(socket,
      status: :starting,
      waiting_method: method,
      second_look: nil,
      looking: nil,
      links_before: links_before(socket)
    )
  end

  defp look_later(socket, 0), do: assign(socket, :looking, nil)

  defp look_later(socket, looks) do
    ref = make_ref()
    Process.send_after(self(), {:smart_id, :look, ref}, @look_ms)
    assign(socket, :looking, {ref, looks})
  end

  # `nil`: not known.
  defp links_before(socket) do
    socket.assigns.user_uuid |> Links.list() |> versions()
  rescue
    _error -> socket.assigns.links_now
  catch
    :exit, _reason -> socket.assigns.links_now
  end

  defp versions(links), do: Map.new(links, &{&1.uuid, {&1.method, &1.updated_at}})

  # Ends the attempt with this uuid, if it belongs to the user and the session of the page.
  defp canceller(socket) do
    user_uuid = socket.assigns.user_uuid
    opts = rules(socket)
    fn uuid -> Watch.cancel(uuid, fn -> Links.cancel(uuid, user_uuid, opts) end) end
  end

  # Another page may have connected just before: the list shows it.
  defp cancelled(socket), do: socket |> stop_waiting() |> assign(:message, nil) |> reload()

  # The open request could not be deleted: the phone can still complete it, and the person
  # can try to cancel it again. What failed may have come after the row was gone.
  defp not_cancelled(socket, uuid, method) do
    if open?(socket, uuid), do: still_open(socket, method), else: cancelled(socket)
  end

  defp still_open(socket, method), do: fail(socket, method, :still_open)

  defp step_done(socket, method, {:ok, result}), do: started(socket, method, result)

  # The reason of the exit is not logged: it is the task's own state.
  defp step_done(socket, method, {:exit, _reason}) do
    Logger.warning("PhoenixKitAuthSmartID: link start failed (exit)")
    fail(socket, method, Reason.of(method, :raised))
  end

  defp started(socket, method, result) do
    case result do
      {:ok, uuid} ->
        socket |> assign(message: nil) |> watch(uuid, method) |> assign(:qr_svg, nil)

      {:error, reason} when reason in @refusals ->
        Logger.info("PhoenixKitAuthSmartID: link start refused (#{reason})")
        socket |> refuse(reason, method) |> assign(status: :idle)

      {:error, category} ->
        Logger.info("PhoenixKitAuthSmartID: link start refused (#{category})")
        fail(socket, method, Reason.of(method, category))
    end
  end

  # The attempt is spent by now: whatever happens, the page must be there to say so.
  defp complete(socket, uuid, method),
    do: guarded(fn -> Links.complete(uuid, socket.assigns.user_uuid, rules(socket, method)) end)

  defp unlink(%{assigns: %{user_uuid: user_uuid, impersonated: impersonated}}, uuid),
    do: guarded(fn -> Links.unlink(user_uuid, uuid, impersonated: impersonated) end)

  defp guarded(fun) do
    fun.()
  rescue
    error -> {:error, {:raised, kind(error)}}
  catch
    :exit, _reason -> {:error, {:raised, "exit"}}
  end

  defp kind(%module{}), do: inspect(module)

  # What raised may have come after the link was written: the list says whether it was.
  defp show(socket, {:error, {:raised, kind}}, method) do
    Logger.warning("PhoenixKitAuthSmartID: link not completed (#{kind})")
    socket |> stop_waiting() |> tell_by_the_list(method)
  end

  defp show(socket, result, method),
    do: socket |> stop_waiting() |> tell(result, method) |> reload()

  defp tell_by_the_list(socket, method) do
    socket = reload(socket)

    case news(socket, method) do
      :unknown ->
        assign(fail(socket, method, :failed), :message, {:error, LinkWords.unsure(method)})

      nil ->
        fail(socket, method, Reason.of(method, :raised))

      kind ->
        tell_success(socket, kind, method)
    end
  end

  # What the wait for an attempt of `method` has changed in the list. An identity that was
  # there keeps the method it was first connected with, so any link counts as refreshed;
  # a sign-in leaves `updated_at` alone. `:unknown` when the list could not be read, before
  # or now.
  defp news(%{assigns: %{links_before: before, list_read?: read?}}, _method)
       when is_nil(before) or not read?,
       do: :unknown

  defp news(%{assigns: %{links_before: before, links_now: now}}, method) do
    cond do
      Enum.any?(now, fn {uuid, {proved_by, _at}} ->
        proved_by == method and not is_map_key(before, uuid)
      end) ->
        :linked

      Enum.any?(now, fn {uuid, {_method, at}} -> newer?(at, Map.get(before, uuid)) end) ->
        :refreshed

      true ->
        nil
    end
  end

  defp newer?(_at, nil), do: false
  defp newer?(at, {_method, before}), do: DateTime.compare(at, before) == :gt

  defp stop_waiting(socket) do
    socket
    |> unwatch()
    |> assign(
      status: :idle,
      attempt_uuid: nil,
      qr_svg: nil,
      web2app_link: nil,
      verification_code: nil,
      looking: nil
    )
  end

  defp tell(socket, {:ok, kind, _shown}, method), do: tell_success(socket, kind, method)

  defp tell(socket, {:error, reason}, method) do
    Logger.info("PhoenixKitAuthSmartID: link not completed (#{category(reason)})")
    assign(socket, :message, LinkWords.message({:error, reason}, method))
  end

  defp tell_success(socket, :linked, method),
    do: assign(socket, :message, {:info, LinkWords.connected(method)})

  defp tell_success(socket, :refreshed, method),
    do: assign(socket, :message, {:info, LinkWords.refreshed(method)})

  # The kind of the failure only: a changeset can carry data.
  defp category(reason) when is_atom(reason), do: Atom.to_string(reason)
  defp category(_reason), do: "unexpected"

  # `method` is the one the rules are asked for: `:any` for the page as a whole.
  defp rules(socket, method \\ :any) do
    [
      host: socket.assigns.host,
      impersonated: socket.assigns.impersonated,
      session_token: socket.assigns[:phoenix_kit_session_token],
      method: method
    ]
  end

  # It must not be able to raise (a database that fails once fails again), so the
  # flags keep their values when the count cannot be read.
  defp fail(socket, method, reason) do
    cap_reached? = Flow.cap_reached?(socket.assigns.cap_reached?)
    mobile_id_cap_reached? = MobileIdFlow.cap_reached?(socket.assigns.mobile_id_cap_reached?)
    cap_of_method = if method == :mobile_id, do: mobile_id_cap_reached?, else: cap_reached?

    socket
    |> unwatch()
    |> assign(
      status: :failed,
      attempt_uuid: nil,
      qr_svg: nil,
      web2app_link: nil,
      verification_code: nil,
      cap_reached?: cap_reached?,
      mobile_id_cap_reached?: mobile_id_cap_reached?,
      open_request?: reason == :still_open,
      message: {:failed, Reason.under_cap(reason, cap_of_method), method}
    )
  end

  defp refuse(socket, reason, method),
    do: socket |> reload() |> assign(:message, {:error, LinkWords.refusal(reason, method)})

  # Core's page that sends the mail again; it brings a person whose address is confirmed back.
  defp confirm_address_path do
    Routes.path("/users/confirm") <>
      Routes.return_to_query(ProfileSettingsTabs.path("smart-id"))
  end

  defp load(socket) do
    links = Links.list(socket.assigns.user_uuid)
    host = socket.assigns.host

    socket
    |> stream(:links, links, reset: true)
    |> assign(
      link_ids: Enum.map(links, & &1.uuid),
      link_methods: Map.new(links, &{&1.uuid, &1.method}),
      links_now: versions(links),
      list_read?: true,
      smart_id_on?: Gate.open?(host, :smart_id),
      mobile_id_on?: Gate.open?(host, :mobile_id),
      may_add: may_add(socket)
    )
  end

  # `load/1` where the database may be gone: the page keeps what it shows.
  defp reload(socket) do
    load(socket)
  rescue
    error -> not_reloaded(socket, kind(error))
  catch
    :exit, _reason -> not_reloaded(socket, "exit")
  end

  defp not_reloaded(socket, kind) do
    Logger.warning("PhoenixKitAuthSmartID: the connected identities could not be read (#{kind})")
    assign(socket, :list_read?, false)
  end

  defp may_add(socket) do
    case Links.check_may_add(socket.assigns.user_uuid, rules(socket)) do
      {:ok, _user} -> :ok
      {:error, reason} -> {:error, reason}
    end
  end

  # A remounted page picks up the link attempt its session already has, but only a
  # page that may link: a borrowed or stale session must not see the QR of a
  # link the owner is in the middle of, nor be told when it completes.
  defp resume(%{assigns: %{may_add: :ok}} = socket) do
    socket = assign(socket, :links_before, socket.assigns.links_now)

    case Links.open_attempt(socket.assigns.user_uuid, rules(socket)) do
      %{status: :verified, uuid: uuid, method: method} -> take_up(socket, uuid, method)
      %{uuid: uuid, method: method} -> watch(socket, uuid, method)
      nil -> socket
    end
  end

  defp resume(socket), do: socket

  defp not_resumed(socket),
    do: fail(socket, page_method(socket.assigns.smart_id_on?), :unavailable)

  # Confirmed. When the attempt is gone, another page of the session was faster.
  defp take_up(socket, uuid, method) do
    case complete(socket, uuid, method) do
      {:error, :unknown_attempt} -> taken_elsewhere(socket, method)
      result -> show(socket, result, method)
    end
  end

  # Nobody may be looking at the page that was faster, so this one has to say how it ended.
  # The list tells. The other page may not have written the link yet, hence the second
  # look; only that one takes a list without news for a failure.
  defp taken_elsewhere(socket, method) do
    socket = socket |> stop_waiting() |> assign(:message, nil) |> reload()

    case news(socket, method) do
      none when none in [nil, :unknown] ->
        ref = make_ref()
        Process.send_after(self(), {:smart_id, :second_look, ref}, @second_look_ms)
        assign(socket, :second_look, {ref, method})

      kind ->
        tell_success(socket, kind, method)
    end
  end

  # The poller ends without a word to a page it has not heard of yet. It may have
  # recorded the answer just then, for a page that is gone: then the link is there
  # to be completed, or another page has completed it. Or the database did not say whether
  # it stored the answer: then this finds out. An attempt that is open still goes on: a new
  # poller asks SK again, and says it to a page that is on its list. Once for each attempt.
  defp poller_gone(socket, uuid, method, category) do
    case complete(socket, uuid, method) do
      {:error, :unknown_attempt} ->
        case ended_in_peace?(category) && {open?(socket, uuid), socket.assigns.rewatched} do
          {false, _rewatched} ->
            taken_elsewhere(socket, method)

          {true, other} when other != uuid ->
            socket |> assign(:rewatched, uuid) |> watch(uuid, method)

          _ ->
            Logger.warning(
              "PhoenixKitAuthSmartID: the poller of a link attempt stopped (#{category})"
            )

            fail(socket, method, Reason.of(method, :no_attempt))
        end

      result ->
        show(socket, result, method)
    end
  end

  # As opposed to a crash, a shutdown and a refusal (`PhoenixKitAuthSmartID.Web.Poller`). The
  # last two: it had ended before the page could subscribe.
  defp ended_in_peace?(category), do: category in ["normal", "noproc", "no_attempt"]

  # An attempt that nobody has answered and nobody polls. One that cannot be read counts.
  defp open?(socket, uuid) do
    match?(%{uuid: ^uuid}, Links.open_attempt(socket.assigns.user_uuid, rules(socket)))
  rescue
    _error -> true
  catch
    :exit, _reason -> true
  end

  defp watch(socket, uuid, method) do
    case Watch.subscribe(uuid, Gettext.get_locale(PhoenixKitAuthSmartID.Gettext)) do
      {:ok, ref} ->
        assign(socket,
          status: :waiting,
          waiting_method: method,
          attempt_uuid: uuid,
          poller_ref: ref
        )

      {:error, category} ->
        poller_gone(socket, uuid, method, category)
    end
  end

  defp unwatch(%{assigns: %{poller_ref: ref}} = socket) do
    Watch.release(ref)
    assign(socket, :poller_ref, nil)
  end

  # ── texts ────────────────────────────────────────────────────────────────

  defp starting_id(:mobile_id), do: "mobile-id-starting"
  defp starting_id(_smart_id), do: "smart-id-starting"

  defp starting_text(:mobile_id), do: gettext("Sending the request to your phone…")
  defp starting_text(_smart_id), do: gettext("Preparing the QR code…")

  defp removal_message(%{list_read?: false}, _uuid, _method),
    do:
      {:error,
       gettext(
         "It could not be checked whether it was removed. Reload the page and look at the list."
       )}

  defp removal_message(%{link_ids: ids}, uuid, method) do
    if uuid in ids,
      do: {:error, not_removed_text(method)},
      else: {:info, removed_text(method)}
  end

  defp not_removed_text(:mobile_id), do: gettext("Mobile-ID was not removed. Try again.")
  defp not_removed_text(_smart_id), do: gettext("Smart-ID was not removed. Try again.")

  defp removed_text(:mobile_id), do: gettext("Mobile-ID removed.")
  defp removed_text(_smart_id), do: gettext("Smart-ID removed.")

  defp gone_text(:mobile_id), do: gettext("That Mobile-ID no longer exists.")
  defp gone_text(_smart_id), do: gettext("That Smart-ID no longer exists.")

  # Page-level texts speak of Smart-ID while it is on, and of Mobile-ID only
  # when it is the only method.
  defp page_method(true), do: :smart_id
  defp page_method(false), do: :mobile_id

  defp intro_text(true, false),
    do: gettext("Connect your Smart-ID to sign in with it instead of a password.")

  defp intro_text(false, _mobile_id),
    do: gettext("Connect your Mobile-ID to sign in with it instead of a password.")

  defp intro_text(true, true),
    do: gettext("Connect your Smart-ID or Mobile-ID to sign in with it instead of a password.")

  defp empty_text(false), do: gettext("No Smart-ID is connected to your account.")
  defp empty_text(true), do: gettext("No Smart-ID or Mobile-ID is connected to your account.")

  # One identity can be proved by either method, so removing it ends both.
  defp remove_title(false), do: gettext("Remove Smart-ID")
  defp remove_title(true), do: gettext("Remove identity")

  defp remove_prompt(false),
    do: gettext("You will not be able to sign in with this Smart-ID any more.")

  defp remove_prompt(true),
    do:
      gettext(
        "You will not be able to sign in with this identity, by Smart-ID or Mobile-ID, any more."
      )

  defp level_text(%{method: :mobile_id}), do: gettext("Mobile-ID")
  # SK's name of the certificate's level says nothing here: every one is qualified.
  defp level_text(_smart_id), do: gettext("Smart-ID")

  defp date(nil), do: nil
  defp date(%DateTime{} = at), do: Calendar.strftime(at, "%Y-%m-%d")

  # ── rendering ────────────────────────────────────────────────────────────

  attr(:method, :atom, required: true)

  defp cancel_button(assigns) do
    ~H"""
    <button
      id={if(@method == :mobile_id, do: "mobile-id-cancel", else: "smart-id-cancel")}
      type="button"
      phx-click="cancel"
      class="btn btn-ghost btn-sm"
    >
      {gettext("Cancel")}
    </button>
    """
  end

  @impl Phoenix.LiveView
  def render(assigns) do
    ~H"""
    <LayoutWrapper.app_layout
      socket={@socket}
      flash={@flash}
      phoenix_kit_current_scope={assigns[:phoenix_kit_current_scope]}
      page_title={@page_title}
      page_section={gettext("Profile Settings")}
      page_section_path={Routes.path("/profile/settings")}
      current_path={@url_path}
      project_title={@project_title}
      current_locale={assigns[:current_locale]}
    >
      <div class="px-4 py-6">
        <ProfileSettingsTabs.profile_tabs
          active="smart-id"
          scope={assigns[:phoenix_kit_current_scope]}
        />

        <div id="smart-id-profile" class="max-w-3xl mx-auto space-y-6">
          <div>
            <h2 class="text-lg font-semibold flex items-center gap-2">
              <.icon name="hero-identification" class="w-5 h-5 text-primary" />
              {tab_label()}
              <span :if={@demo?} id="smart-id-demo-badge" class="badge badge-warning">DEMO</span>
            </h2>
            <p class="text-sm text-base-content/60 mt-1">
              {intro_text(@smart_id_on?, @mobile_id_on?)}
            </p>
            <p :if={@demo?} id="smart-id-demo-note" class="text-xs text-warning mt-1">
              {gettext("Demo mode: test identities only. Accounts that can open the admin area cannot use it.")}
            </p>
          </div>

          <Reason.notice
            :if={match?({:failed, _, _}, @message)}
            id="smart-id-message"
            reason={elem(@message, 1)}
            method={elem(@message, 2)}
            place={:elsewhere}
          />
          <button
            :if={match?({:failed, _, _}, @message) and @open_request? and @status == :failed}
            id="smart-id-cancel-open"
            type="button"
            phx-click="cancel_open"
            class="btn btn-ghost btn-sm"
          >
            {gettext("Cancel the open request")}
          </button>
          <div
            :if={match?({_, _}, @message)}
            id="smart-id-message"
            role="alert"
            class={[
              "alert",
              if(elem(@message, 0) == :error, do: "alert-error", else: "alert-success")
            ]}
          >
            <span>{elem(@message, 1)}</span>
          </div>

          <ul
            id="smart-id-links"
            phx-update="stream"
            class={["space-y-2", is_nil(@links_now) && "hidden"]}
          >
            <li
              id="smart-id-links-empty"
              class="hidden only:block text-sm text-base-content/60"
            >
              {empty_text(@mobile_id_on?)}
            </li>
            <li
              :for={{dom_id, link} <- @streams.links}
              id={dom_id}
              class="flex items-center justify-between gap-4 rounded-lg border border-base-300 p-3"
            >
              <div>
                <div class="font-medium">
                  {[link.given_name, link.surname] |> Enum.reject(&is_nil/1) |> Enum.join(" ")}
                  <span :if={link.environment == :demo} class="badge badge-warning badge-sm ml-1">
                    DEMO
                  </span>
                </div>
                <div class="text-xs text-base-content/60">
                  {link.country} · {level_text(link)}
                </div>
                <div class="text-xs text-base-content/60">
                  {gettext("Connected %{date}", date: date(link.linked_at))}
                  <span :if={link.last_used_at}>
                    · {gettext("last used %{date}", date: date(link.last_used_at))}
                  </span>
                </div>
              </div>
              <button
                id={"smart-id-unlink-#{link.uuid}"}
                type="button"
                class="btn btn-ghost btn-sm text-error"
                phx-click="ask_unlink"
                phx-value-id={link.uuid}
              >
                {gettext("Remove")}
              </button>
            </li>
          </ul>

          <%!-- There before what appears in it: only then is it announced. --%>
          <div id="smart-id-profile-live" aria-live="polite">
            <div
              :if={@status == :waiting and @waiting_method == :smart_id}
              id="smart-id-waiting"
              class="flex flex-col items-center gap-4"
            >
              <%!-- the image is replaced every second: that is not to be read out --%>
              <div id="smart-id-qr" aria-live="off" class="min-h-72 flex items-center justify-center">
                <span :if={is_nil(@qr_svg)} class="loading loading-spinner loading-md"></span>
                {Phoenix.HTML.raw(Qr.named(@qr_svg, gettext("QR code for the Smart-ID app")))}
              </div>
              <ol class="space-y-2 text-sm text-base-content/70">
                <li>1. {gettext("Open the Smart-ID app on your phone.")}</li>
                <li>2. {gettext("Scan the code above and confirm with your PIN.")}</li>
              </ol>
              <div :if={@web2app_link} id="smart-id-web2app" class="w-full text-center">
                <p class="text-base-content/60 text-sm mb-2">
                  {gettext("Using this device? Open the Smart-ID app directly.")}
                </p>
                <%!-- the phx-click keeps the page alive: see the sign-in page --%>
                <a
                  id="smart-id-open-app"
                  phx-click={%JS{}}
                  href={@web2app_link.url}
                  rel="noopener noreferrer"
                  referrerpolicy="no-referrer"
                  class="btn btn-secondary"
                >
                  {gettext("Open Smart-ID app")}
                </a>
              </div>
              <.cancel_button method={:smart_id} />
            </div>

            <div
              :if={@status == :starting}
              id={starting_id(@waiting_method)}
              role="status"
              class="flex flex-col items-center gap-4"
            >
              <span class="loading loading-spinner loading-md"></span>
              <span class="sr-only">{starting_text(@waiting_method)}</span>
              <.cancel_button method={@waiting_method} />
            </div>

            <div
              :if={@status == :waiting and @waiting_method == :mobile_id}
              id="mobile-id-waiting"
              class="flex flex-col items-center gap-4"
            >
              <p class="text-base-content/70 text-sm text-center">
                {gettext("Check your phone. Confirm the request only if it shows this verification code:")}
              </p>
              <div
                id="mobile-id-verification-code"
                class="text-4xl font-mono font-bold tracking-widest"
                aria-live="polite"
                aria-atomic="true"
              >
                <span :if={is_nil(@verification_code)} class="loading loading-spinner loading-md">
                </span>
                {@verification_code}
              </div>
              <.cancel_button method={:mobile_id} />
            </div>

            <div :if={@status == :returned} id="smart-id-returned" role="alert" class="alert alert-info">
              <span>
                {gettext(
                  "Smart-ID has answered. Continue in the tab the Smart-ID app opened. If no tab opened, press \"Connect Smart-ID\" again."
                )}
              </span>
            </div>
          </div>

          <div :if={@status not in [:starting, :waiting]} class="space-y-4">
            <%= cond do %>
              <% @may_add == :ok -> %>
                <button
                  :if={@smart_id_on? and not @cap_reached?}
                  id="smart-id-connect"
                  type="button"
                  class="btn btn-primary btn-sm"
                  phx-click="connect"
                >
                  <.icon name="hero-plus" class="w-4 h-4" /> {gettext("Connect Smart-ID")}
                </button>

                <%!-- no phx-change, method="post": see the moduledoc --%>
                <form
                  :if={@mobile_id_on? and not @mobile_id_cap_reached?}
                  id="mobile-id-connect-form"
                  method="post"
                  phx-submit="connect_mobile_id"
                  autocomplete="off"
                  class="space-y-3"
                >
                  <p class="text-sm text-base-content/60">
                    {gettext("Enter your phone number with the country prefix and your personal code. A request will arrive on your phone.")}
                  </p>
                  <label class="flex w-full flex-col gap-1">
                    <span class="text-sm font-medium">{gettext("Phone number")}</span>
                    <input
                      id="mobile-id-connect-phone"
                      name="phone"
                      type="tel"
                      inputmode="tel"
                      autocomplete="off"
                      maxlength="24"
                      placeholder="+372 5555 5555"
                      required
                      class="input w-full"
                    />
                  </label>
                  <label class="flex w-full flex-col gap-1">
                    <span class="text-sm font-medium">{gettext("Personal code")}</span>
                    <input
                      id="mobile-id-connect-code"
                      name="code"
                      type="text"
                      inputmode="numeric"
                      autocomplete="off"
                      maxlength="11"
                      pattern="[0-9]{11}"
                      required
                      class="input w-full"
                    />
                  </label>
                  <button id="mobile-id-connect-submit" type="submit" class="btn btn-primary btn-sm">
                    <.icon name="hero-plus" class="w-4 h-4" /> {gettext("Connect Mobile-ID")}
                  </button>
                </form>

                <p
                  :if={
                    (not @smart_id_on? or @cap_reached?) and
                      (not @mobile_id_on? or @mobile_id_cap_reached?)
                  }
                  id="smart-id-unavailable"
                  class="text-sm text-base-content/60"
                >
                  {Reason.text(:closed, page_method(@smart_id_on?), :elsewhere)}
                </p>
              <% true -> %>
                <% {:error, reason} = @may_add %>
                <p id="smart-id-refusal" class="text-sm text-base-content/60">
                  {LinkWords.refusal(reason, page_method(@smart_id_on?))}
                </p>
                <.link
                  :if={reason == :unconfirmed}
                  id="smart-id-confirm-address"
                  href={confirm_address_path()}
                  class="btn btn-outline btn-sm mt-3"
                >
                  {gettext("Confirm the address")}
                </.link>
            <% end %>
          </div>
        </div>

        <.confirm_modal
          id="smart-id-unlink-modal"
          show={@removing != nil}
          on_confirm="confirm_unlink"
          on_cancel="cancel_unlink"
          title={remove_title(@mobile_id_on?)}
          title_icon="hero-identification"
          confirm_text={gettext("Remove")}
          prompt={remove_prompt(@mobile_id_on?)}
          danger={true}
        />
      </div>
    </LayoutWrapper.app_layout>
    """
  end
end
