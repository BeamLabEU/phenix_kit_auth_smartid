defmodule PhoenixKitAuthSmartID.Web.MobileIdSignInLive do
  @moduledoc """
  The Mobile-ID sign-in page: a phone number and a personal code, then a waiting
  view with the 4-digit verification code the phone shows, and a cancel, which is there
  while the request is being sent too (`PhoenixKitAuthSmartID.Web.StartTask.cancel/2`).

  Mounting creates nothing at SK. The paid session is created only by the
  submit (`PhoenixKitAuthSmartID.Web.MobileIdFlow.start/1`); a remount (a socket
  reconnect, a reload) finds the attempt of this browser's binding: a pending one is
  resumed, and the poller sends the verification code again; one that was confirmed
  while the page was away is finished
  (`PhoenixKitAuthSmartID.Web.Watch.confirmed_token/2`). The page never
  signs anyone in: a verified attempt hands over the one-time finish token, and
  the browser is sent to `/users/mobile-id/finish`, the same
  `PhoenixKitAuthSmartID.Web.FinishController` as the Smart-ID flow ends in.

  ## What this page keeps of the person

  The phone number and the personal code are in the submit event and nowhere
  else: not in an assign, not in the form's own state (the inputs are plain
  HTML, with no `phx-change`, so the server never sees a half-typed value), not
  in a log line. `log: false` silences LiveView's own parameter logging, and the
  event does nothing but hand the values to a task
  (`PhoenixKitAuthSmartID.Web.MobileIdSubmit`), so that no crash of the page can
  report the event that carried them. The form is `method="post"` so that a
  browser without JavaScript does not put them in a URL. The only
  secret-derived thing on the page is the 4-digit verification code, which the
  phone shows too.

  A refusal, of the start or of the verification, shows what the person may be told of
  it (`PhoenixKitAuthSmartID.Web.Reason`), which is one text for everything that SK answers
  and for the limits of the number and of the code; the category goes to the log only.
  """

  # `log: false`: see above.
  use Phoenix.LiveView, layout: {PhoenixKitWeb.Layouts, :app}, log: false
  use Gettext, backend: PhoenixKitAuthSmartID.Gettext

  require Logger

  alias PhoenixKit.Utils.IpAddress
  alias PhoenixKit.Utils.Routes
  alias PhoenixKitAuthSmartID.Attempts
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Web.Binding
  alias PhoenixKitAuthSmartID.Web.Flow
  alias PhoenixKitAuthSmartID.Web.Gate
  alias PhoenixKitAuthSmartID.Web.MobileIdFlow
  alias PhoenixKitAuthSmartID.Web.MobileIdSubmit
  alias PhoenixKitAuthSmartID.Web.Pages
  alias PhoenixKitAuthSmartID.Web.Reason
  alias PhoenixKitAuthSmartID.Web.StartTask
  alias PhoenixKitAuthSmartID.Web.Watch

  @impl Phoenix.LiveView
  def mount(params, session, socket) do
    binding_hash =
      case session[Binding.session_key()] do
        value when is_binary(value) and value != "" -> Attempts.binding_hash(value)
        _ -> nil
      end

    socket =
      assign(socket,
        page_title: gettext("Continue with Mobile-ID"),
        binding_hash: binding_hash,
        host: Gate.host(socket),
        # The address is known on the connected mount only.
        ip: if(connected?(socket), do: IpAddress.client_address_from_socket(socket)),
        return_to: Flow.clean_return_to(params["return_to"]),
        demo?: match?({:ok, :demo}, Settings.environment()),
        cap_reached?: MobileIdFlow.cap_reached?(true),
        status: initial_status(binding_hash),
        reason: nil,
        attempt_uuid: nil,
        poller_ref: nil,
        verification_code: nil
      )

    if connected?(socket),
      do: {:ok, Watch.resume(socket, &resume/1, &failed(&1, :unavailable))},
      else: {:ok, socket}
  end

  @impl Phoenix.LiveView
  def handle_event("start", params, %{assigns: %{status: status}} = socket)
      when status in [:idle, :failed] do
    {:noreply, submit(socket, params)}
  end

  def handle_event("cancel", _params, %{assigns: %{status: :waiting}} = socket) do
    case cancel_attempt(socket.assigns.attempt_uuid, socket.assigns.binding_hash) do
      :ok -> {:noreply, idle(socket)}
      :error -> {:noreply, failed(socket, :unavailable)}
    end
  end

  def handle_event("cancel", _params, %{assigns: %{status: :starting}} = socket) do
    hash = socket.assigns.binding_hash
    {:noreply, socket |> StartTask.cancel(&cancel_attempt(&1, hash)) |> idle()}
  end

  def handle_event(_event, _params, socket), do: {:noreply, socket}

  @impl Phoenix.LiveView
  def handle_async({:mobile_id_submit, _id} = task, result, socket) do
    case StartTask.answered(socket, task, result) do
      {:current, socket} -> {:noreply, started(socket, result)}
      {:kept, %{assigns: %{status: :idle}} = socket} -> {:noreply, failed(socket, :unavailable)}
      {_dropped, socket} -> {:noreply, socket}
    end
  end

  # The submit is on its way.
  @impl Phoenix.LiveView
  def handle_info({:smart_id, :starting}, %{assigns: %{status: status}} = socket)
      when status in [:idle, :failed],
      do: {:noreply, assign(socket, :status, :starting)}

  # Only of the attempt this page waits for: what is sent of one that was cancelled comes late.
  def handle_info(
        {:smart_id, :code, uuid, code},
        %{assigns: %{status: :waiting, attempt_uuid: uuid}} = socket
      ),
      do: {:noreply, assign(socket, :verification_code, code)}

  # On another page of this browser.
  def handle_info(
        {:smart_id, :cancelled, uuid},
        %{assigns: %{status: :waiting, attempt_uuid: uuid}} = socket
      ),
      do: {:noreply, idle(socket)}

  def handle_info(
        {:smart_id, :done, uuid, token},
        %{assigns: %{status: :waiting, attempt_uuid: uuid}} = socket
      ),
      do: {:noreply, finish(socket, token)}

  def handle_info(
        {:smart_id, :failed, uuid, reason},
        %{assigns: %{status: :waiting, attempt_uuid: uuid}} = socket
      ),
      do: {:noreply, finish_or_fail(socket, reason)}

  # The poller went away without telling the page (it announces its own end).
  def handle_info(
        {:DOWN, ref, :process, _pid, reason},
        %{assigns: %{poller_ref: ref, status: :waiting}} = socket
      ) do
    {:noreply, poller_gone(socket, Watch.down_category(reason))}
  end

  def handle_info(_other, socket), do: {:noreply, socket}

  defp initial_status(nil), do: :no_binding
  defp initial_status(_hash), do: :idle

  defp started(socket, {:ok, {:ok, uuid}}), do: watch(socket, uuid)

  defp started(socket, {:ok, {:error, category}}) do
    Logger.info("PhoenixKitAuthSmartID: sign-in start refused (#{category})")
    failed(socket, Reason.of(:mobile_id, category))
  end

  # The reason of the exit is not logged: it is the task's own state.
  defp started(socket, {:exit, _reason}) do
    Logger.warning("PhoenixKitAuthSmartID: sign-in start failed (exit)")
    failed(socket, :phone)
  end

  defp cancel_attempt(uuid, binding_hash),
    do: Watch.cancel(uuid, fn -> Attempts.cancel_login(uuid, binding_hash) end)

  # The start of the page. Like `failed/2`, it must not be able to raise.
  defp idle(socket) do
    socket
    |> unwatch()
    |> assign(
      status: :idle,
      attempt_uuid: nil,
      verification_code: nil,
      cap_reached?: MobileIdFlow.cap_reached?(socket.assigns.cap_reached?)
    )
  end

  defp finish(socket, token) do
    finish = Routes.path("/users/mobile-id/finish")

    socket
    |> unwatch()
    |> assign(status: :done, verification_code: nil)
    |> redirect(to: finish <> "?" <> URI.encode_query(%{"token" => token}))
  end

  # It must not be able to raise (a database that fails once fails again), so the
  # flag keeps its value when the count cannot be read.
  defp failed(socket, reason) do
    socket
    |> unwatch()
    |> assign(
      status: :failed,
      reason: reason,
      attempt_uuid: nil,
      verification_code: nil,
      cap_reached?: MobileIdFlow.cap_reached?(socket.assigns.cap_reached?)
    )
  end

  defp submit(%{assigns: %{binding_hash: nil}} = socket, _params) do
    Logger.info("PhoenixKitAuthSmartID: sign-in start refused (no_binding)")
    failed(socket, Reason.of(:mobile_id, :no_binding))
  end

  # The event that carries the typed values changes nothing on the page
  # (`PhoenixKitAuthSmartID.Web.MobileIdSubmit`).
  defp submit(%{assigns: assigns} = socket, params) do
    input = %{
      binding_hash: assigns.binding_hash,
      host: assigns.host,
      ip: assigns.ip,
      return_to: assigns.return_to,
      locale: Gettext.get_locale(PhoenixKitAuthSmartID.Gettext)
    }

    MobileIdSubmit.run(socket, params, "sign-in start", fn phone, code ->
      input |> Map.merge(%{phone: phone, code: code}) |> MobileIdFlow.start()
    end)
  end

  # A remounted page picks up the attempt its browser already has. In this order: an
  # attempt that is confirmed between the two reads is found by the second.
  defp resume(%{assigns: %{binding_hash: nil}} = socket), do: socket

  defp resume(%{assigns: %{binding_hash: hash}} = socket) do
    pending = Attempts.get_pending_by_binding_hash(hash, DateTime.utc_now(), :mobile_id)

    case {Watch.confirmed_token(hash, :mobile_id), pending} do
      {{:ok, token}, _pending} -> finish(socket, token)
      {:none, %{uuid: uuid}} -> watch(socket, uuid)
      {:none, nil} -> socket
    end
  end

  # The answer may be recorded all the same: for a page that is gone, or by the poller of
  # another node.
  defp finish_or_fail(socket, reason) do
    case Watch.confirmed_token(socket.assigns.binding_hash, :mobile_id) do
      {:ok, token} -> finish(socket, token)
      :none -> failed(socket, reason)
    end
  end

  # The poller ends without a word to a page it has not heard of yet.
  defp poller_gone(socket, category) do
    socket = finish_or_fail(socket, :phone)

    if socket.assigns.status == :failed,
      do: Logger.warning("PhoenixKitAuthSmartID: the poller of an attempt stopped (#{category})")

    socket
  end

  # Subscribes to the attempt's poller and monitors it. A poller that is gone
  # by now is the same as one that ends later.
  defp watch(socket, uuid) do
    case Watch.subscribe(uuid, Gettext.get_locale(PhoenixKitAuthSmartID.Gettext)) do
      {:ok, ref} ->
        assign(socket, status: :waiting, attempt_uuid: uuid, poller_ref: ref)

      {:error, category} ->
        poller_gone(socket, category)
    end
  end

  defp unwatch(%{assigns: %{poller_ref: ref}} = socket) do
    Watch.release(ref)
    assign(socket, :poller_ref, nil)
  end

  # What the page says of a submit that did not work, or instead of the form.
  defp shown_reason(%{status: :no_binding}), do: Reason.of(:mobile_id, :no_binding)
  defp shown_reason(%{status: :idle, cap_reached?: true}), do: :closed

  defp shown_reason(%{status: :failed, reason: reason, cap_reached?: cap_reached?}),
    do: Reason.under_cap(reason, cap_reached?)

  defp shown_reason(_assigns), do: nil

  # The form is the "Try again" of this page.
  defp form?(%{status: :idle, cap_reached?: cap_reached?}), do: not cap_reached?
  defp form?(%{status: :failed, shown_reason: reason}), do: Reason.retry?(reason)
  defp form?(_assigns), do: false

  @impl Phoenix.LiveView
  def render(assigns) do
    assigns = assign(assigns, :shown_reason, shown_reason(assigns))
    assigns = assign(assigns, :form?, form?(assigns))

    ~H"""
    <PhoenixKitWeb.Components.AuthPageWrapper.auth_page_wrapper
      flash={@flash}
      phoenix_kit_current_scope={assigns[:phoenix_kit_current_scope]}
      page_title={@page_title}
      current_path={Routes.path("/users/mobile-id/new") <> Routes.return_to_query(@return_to)}
    >
      <h1 class="text-2xl font-bold text-center mb-2">
        {gettext("Continue with Mobile-ID")}
        <span :if={@demo?} id="mobile-id-demo-badge" class="badge badge-warning align-middle ml-2">
          DEMO
        </span>
      </h1>
      <p :if={@demo?} id="mobile-id-demo-note" class="text-center text-warning text-xs mb-2">
        {gettext("Demo mode: test identities only. Accounts that can open the admin area cannot use it.")}
      </p>

      <div :if={@form?} id="mobile-id-start" class="my-6">
        <div :if={@shown_reason} id="mobile-id-error" class="mb-4">
          <Reason.notice id="mobile-id-reason" reason={@shown_reason} method={:mobile_id} />
        </div>
        <p class="text-base-content/60 text-sm mb-4">
          {gettext(
            "Enter your phone number with the country prefix and your personal code. A request will arrive on your phone."
          )}
        </p>
        <form id="mobile-id-form" method="post" phx-submit="start" autocomplete="off">
          <label class="flex w-full flex-col gap-1 mb-3">
            <span class="text-sm font-medium">{gettext("Phone number")}</span>
            <input
              id="mobile-id-phone"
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
          <label class="flex w-full flex-col gap-1 mb-4">
            <span class="text-sm font-medium">{gettext("Personal code")}</span>
            <input
              id="mobile-id-code"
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
          <button id="mobile-id-submit" type="submit" class="btn btn-primary w-full">
            {gettext("Continue")}
          </button>
        </form>
        <Pages.another_way :if={@shown_reason} id="mobile-id-another-way" return_to={@return_to} />
      </div>

      <%!-- There before what appears in it: only then is it announced. --%>
      <div id="mobile-id-live" aria-live="polite">
        <div
          :if={@status == :starting}
          id="mobile-id-starting"
          role="status"
          class="my-6 flex flex-col items-center gap-4"
        >
          <span class="loading loading-spinner loading-md"></span>
          <span class="sr-only">{gettext("Sending the request to your phone…")}</span>
          <.cancel_button />
        </div>

        <div
          :if={@status == :waiting}
          id="mobile-id-waiting"
          class="my-6 flex flex-col items-center gap-4"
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
            <span :if={is_nil(@verification_code)} class="loading loading-spinner loading-md"></span>
            {@verification_code}
          </div>
          <.cancel_button />
        </div>
      </div>

      <div :if={@shown_reason && not @form?} id="mobile-id-unavailable" class="my-6">
        <Reason.notice id="mobile-id-reason" reason={@shown_reason} method={:mobile_id} />
        <.link
          :if={@status == :no_binding}
          id="mobile-id-restart"
          href={Routes.path("/users/log-in") <> Routes.return_to_query(@return_to)}
          class="btn btn-primary w-full mt-4"
        >
          {gettext("Back to sign in")}
        </.link>
        <Pages.another_way
          :if={@status != :no_binding}
          id="mobile-id-another-way"
          return_to={@return_to}
        />
      </div>

      <div :if={is_nil(@shown_reason)} class="text-center mt-4 text-sm">
        <.link
          id="mobile-id-back"
          href={Routes.path("/users/log-in") <> Routes.return_to_query(@return_to)}
          class="font-semibold text-primary hover:underline"
        >
          {gettext("Back to sign in")}
        </.link>
      </div>
    </PhoenixKitWeb.Components.AuthPageWrapper.auth_page_wrapper>
    """
  end

  defp cancel_button(assigns) do
    ~H"""
    <button id="mobile-id-cancel" type="button" phx-click="cancel" class="btn btn-ghost w-full">
      {gettext("Cancel")}
    </button>
    """
  end
end
