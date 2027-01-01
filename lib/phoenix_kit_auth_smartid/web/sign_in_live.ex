defmodule PhoenixKitAuthSmartID.Web.SignInLive do
  @moduledoc """
  The sign-in page: one button, then a QR code that the Smart-ID app scans and,
  under it, an "Open Smart-ID app" link (Web2App) for the device the page is
  shown on: ONE SK session serves both, on every device (no user-agent guess).

  Mounting creates nothing at SK. The paid session is created only by the click
  on "Show QR code" (`PhoenixKitAuthSmartID.Web.Flow.start/1`); a remount (a socket
  reconnect, a reload) finds the attempt of this browser's binding: a pending one is
  resumed, and one that was confirmed while the page was away is finished
  (`PhoenixKitAuthSmartID.Web.Watch.confirmed_token/2`). The click asks SK in a task
  (`PhoenixKitAuthSmartID.Web.StartTask`): the page says that it is starting meanwhile. The
  session secret never reaches this process: the page holds the hash of the binding, the
  attempt's uuid and the current QR image, and `PhoenixKitAuthSmartID.Web.Poller` does the
  rest and messages it.

  A refusal, of the start or of the verification, shows what the person may be told of
  it (`PhoenixKitAuthSmartID.Web.Reason`), a "Try again" button where that can help, and the
  way to the log-in page; the category goes to the log only.

  "Cancel" ends the request of this browser, whichever of its pages it was started on
  (`PhoenixKitAuthSmartID.Web.Watch.cancel/2`): each of them goes back to its start, a late
  answer finds no attempt, and the callback says that the request was cancelled. It is
  there as well while the session is being made (`PhoenixKitAuthSmartID.Web.StartTask.cancel/2`).
  Where the attempt could not be deleted, the page says that it did not work.

  A session completed through the Web2App link is NOT finished here: that is the
  callback's (`PhoenixKitAuthSmartID.Web.CallbackController`, in the tab the app
  opens). The page then says so (status `:returned`) and offers a fresh start,
  which replaces the attempt. There is nothing to cancel any more: the person has
  confirmed, and the callback has the attempt or is about to take it.
  """

  # `log: false`: LiveView logs the parameters of every mount and event at
  # debug level. This page's carry only `return_to` today; the page is the door
  # of a sign-in, so it stays silent whatever a later event carries.
  use Phoenix.LiveView, layout: {PhoenixKitWeb.Layouts, :app}, log: false
  use Gettext, backend: PhoenixKitAuthSmartID.Gettext

  require Logger

  alias Phoenix.LiveView.JS
  alias PhoenixKit.Utils.IpAddress
  alias PhoenixKit.Utils.Routes
  alias PhoenixKitAuthSmartID.Attempts
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Web.Binding
  alias PhoenixKitAuthSmartID.Web.Flow
  alias PhoenixKitAuthSmartID.Web.Gate
  alias PhoenixKitAuthSmartID.Web.Pages
  alias PhoenixKitAuthSmartID.Web.Qr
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
        page_title: gettext("Continue with Smart-ID"),
        binding_hash: binding_hash,
        host: Gate.host(socket),
        # The address is known on the connected mount only.
        ip: if(connected?(socket), do: IpAddress.client_address_from_socket(socket)),
        return_to: Flow.clean_return_to(params["return_to"]),
        demo?: match?({:ok, :demo}, Settings.environment()),
        cap_reached?: Flow.cap_reached?(true),
        status: initial_status(binding_hash),
        reason: nil,
        attempt_uuid: nil,
        poller_ref: nil,
        qr_svg: nil,
        web2app_link: nil,
        # The attempt that the app has answered last. When no callback followed it is still
        # pending, and its SK session is complete: the next click replaces it.
        spent: nil
      )

    if connected?(socket),
      do: {:ok, Watch.resume(socket, &resume/1, &failed(&1, :unavailable))},
      else: {:ok, socket}
  end

  @impl Phoenix.LiveView
  def handle_event("show_qr", _params, %{assigns: %{status: status}} = socket)
      when status in [:idle, :failed, :returned] do
    input =
      socket.assigns
      |> Map.take([:binding_hash, :host, :ip, :return_to, :spent])

    {:noreply,
     socket
     |> assign(status: :starting, qr_svg: nil, web2app_link: nil)
     |> StartTask.run(:smart_id_start, "sign-in start", fn -> Flow.start(input) end)}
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
  def handle_async({:smart_id_start, _id} = task, result, socket) do
    case StartTask.answered(socket, task, result) do
      {:current, %{assigns: %{status: :starting}} = socket} -> {:noreply, started(socket, result)}
      {:kept, %{assigns: %{status: :idle}} = socket} -> {:noreply, failed(socket, :unavailable)}
      # The page does not wait for it any more.
      {_answer, socket} -> {:noreply, socket}
    end
  end

  # Only of the attempt this page waits for: what is sent of one that was cancelled comes late.
  @impl Phoenix.LiveView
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

  # On another page of this browser.
  def handle_info(
        {:smart_id, :cancelled, uuid},
        %{assigns: %{status: :waiting, attempt_uuid: uuid}} = socket
      ),
      do: {:noreply, idle(socket)}

  def handle_info(
        {:smart_id, :returned, uuid},
        %{assigns: %{status: :waiting, attempt_uuid: uuid}} = socket
      ),
      do:
        {:noreply,
         socket
         |> unwatch()
         |> assign(status: :returned, spent: uuid, qr_svg: nil, web2app_link: nil)}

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
    failed(socket, Reason.of(:smart_id, category))
  end

  # The reason of the exit is not logged: it is the task's own state.
  defp started(socket, {:exit, _reason}) do
    Logger.warning("PhoenixKitAuthSmartID: sign-in start failed (exit)")
    failed(socket, :failed)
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
      qr_svg: nil,
      web2app_link: nil,
      cap_reached?: Flow.cap_reached?(socket.assigns.cap_reached?)
    )
  end

  defp finish(socket, token) do
    finish = Routes.path("/users/smart-id/finish")

    socket
    |> unwatch()
    |> assign(status: :done, qr_svg: nil, web2app_link: nil)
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
      qr_svg: nil,
      web2app_link: nil,
      cap_reached?: Flow.cap_reached?(socket.assigns.cap_reached?)
    )
  end

  # A remounted page picks up the attempt its browser already has. In this order: an
  # attempt that is confirmed between the two reads is found by the second.
  defp resume(%{assigns: %{binding_hash: nil}} = socket), do: socket

  defp resume(%{assigns: %{binding_hash: hash}} = socket) do
    pending = Attempts.get_pending_by_binding_hash(hash)

    case {Watch.confirmed_token(hash, :smart_id), pending} do
      {{:ok, token}, _pending} -> finish(socket, token)
      {:none, %{uuid: uuid}} -> watch(socket, uuid)
      {:none, nil} -> socket
    end
  end

  # The answer may be recorded all the same: for a page that is gone, or by the poller of
  # another node.
  defp finish_or_fail(socket, reason) do
    case Watch.confirmed_token(socket.assigns.binding_hash, :smart_id) do
      {:ok, token} -> finish(socket, token)
      :none -> failed(socket, reason)
    end
  end

  # The poller ends without a word to a page it has not heard of yet.
  defp poller_gone(socket, category) do
    socket = finish_or_fail(socket, :failed)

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

  # What the page says instead of offering the QR code, if anything.
  defp shown_reason(%{status: :no_binding}), do: Reason.of(:smart_id, :no_binding)
  defp shown_reason(%{status: :idle, cap_reached?: true}), do: :closed

  defp shown_reason(%{status: :failed, reason: reason, cap_reached?: cap_reached?}),
    do: Reason.under_cap(reason, cap_reached?)

  defp shown_reason(_assigns), do: nil

  @impl Phoenix.LiveView
  def render(assigns) do
    assigns = assign(assigns, :shown_reason, shown_reason(assigns))

    ~H"""
    <PhoenixKitWeb.Components.AuthPageWrapper.auth_page_wrapper
      flash={@flash}
      phoenix_kit_current_scope={assigns[:phoenix_kit_current_scope]}
      page_title={@page_title}
      current_path={Routes.path("/users/smart-id/qr") <> Routes.return_to_query(@return_to)}
    >
      <h1 class="text-2xl font-bold text-center mb-2">
        {gettext("Continue with Smart-ID")}
        <span :if={@demo?} id="smart-id-demo-badge" class="badge badge-warning align-middle ml-2">
          DEMO
        </span>
      </h1>
      <p :if={@demo?} id="smart-id-demo-note" class="text-center text-warning text-xs mb-2">
        {gettext("Demo mode: test identities only. Accounts that can open the admin area cannot use it.")}
      </p>

      <div :if={@status == :idle and not @cap_reached?} id="smart-id-start" class="my-6 text-center">
        <p class="text-base-content/60 text-sm mb-4">
          {gettext(
            "On a computer, scan the code with the Smart-ID app on your phone. On a phone, open the app with the button under the code."
          )}
        </p>
        <button id="smart-id-show-qr" type="button" phx-click="show_qr" class="btn btn-primary w-full">
          {gettext("Show QR code")}
        </button>
      </div>

      <%!-- There before what appears in it: only then is it announced. --%>
      <div id="smart-id-live" aria-live="polite">
        <div
          :if={@status == :starting}
          id="smart-id-starting"
          role="status"
          class="my-6 flex flex-col items-center gap-4"
        >
          <span class="loading loading-spinner loading-md"></span>
          <span class="sr-only">{gettext("Preparing the QR code…")}</span>
          <.cancel_button />
        </div>

        <div
          :if={@status == :waiting}
          id="smart-id-waiting"
          class="my-6 flex flex-col items-center gap-4"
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
            <%!-- The click goes to another origin. LiveView 1.1 takes a plain link for the end of
            this page and disconnects it, and the page would not hear how the sign-in ended;
            a link with a phx-click is left alone. Never an empty string: on 1.2 that is what
            disconnects the page. --%>
            <a
              id="smart-id-open-app"
              phx-click={%JS{}}
              href={@web2app_link.url}
              rel="noopener noreferrer"
              referrerpolicy="no-referrer"
              class="btn btn-secondary w-full"
            >
              {gettext("Open Smart-ID app")}
            </a>
          </div>
          <.cancel_button />
        </div>
      </div>

      <div :if={@status == :returned} id="smart-id-returned" class="my-6">
        <div role="alert" class="alert alert-info">
          <span>
            {gettext(
              "Smart-ID has answered. Continue in the tab the Smart-ID app opened. If no tab opened, try again."
            )}
          </span>
        </div>
        <button
          :if={not @cap_reached?}
          id="smart-id-returned-retry"
          type="button"
          phx-click="show_qr"
          class="btn btn-primary w-full mt-4"
        >
          {gettext("Try again")}
        </button>
      </div>

      <div :if={@shown_reason} id="smart-id-error" class="my-6">
        <Reason.notice id="smart-id-reason" reason={@shown_reason} method={:smart_id} />
        <button
          :if={@status == :failed and Reason.retry?(@shown_reason)}
          id="smart-id-retry"
          type="button"
          phx-click="show_qr"
          class="btn btn-primary w-full mt-4"
        >
          {gettext("Try again")}
        </button>
        <.link
          :if={@status == :no_binding}
          id="smart-id-restart"
          href={Routes.path("/users/log-in") <> Routes.return_to_query(@return_to)}
          class="btn btn-primary w-full mt-4"
        >
          {gettext("Back to sign in")}
        </.link>
        <Pages.another_way
          :if={@status != :no_binding}
          id="smart-id-another-way"
          return_to={@return_to}
        />
      </div>

      <div :if={is_nil(@shown_reason)} class="text-center mt-4 text-sm">
        <.link
          id="smart-id-back"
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
    <button id="smart-id-cancel" type="button" phx-click="cancel" class="btn btn-ghost w-full">
      {gettext("Cancel")}
    </button>
    """
  end
end
