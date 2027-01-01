defmodule PhoenixKitAuthSmartID.Web.Poller do
  @moduledoc """
  The process behind one sign-in attempt, from "QR shown" to "token handed over".

  It is the only process that touches the session secret: it loads the attempt
  from its row (which decrypts the secret), and nothing of it is ever sent to a
  page. Once a second it renders a fresh QR (`PhoenixKitAuthSmartID.DeviceLink`,
  `EQRCode`) and sends the SVG to the pages that subscribed; meanwhile it
  long-polls SK in a task. A completed session goes through
  `PhoenixKitAuthSmartID.Verifier` against the data stored with the attempt.

  Messages to a subscribed page (the pid that called `subscribe/1`):

    * `{:smart_id, :qr, uuid, svg}` - the current QR image;
    * `{:smart_id, :web2app, uuid, link}` - the "Open Smart-ID app" link of an attempt
      that carries a callback (static: it has no `elapsedSeconds`; sent once to
      each subscriber, with its `authCode`, never with the callback value), as a
      `PhoenixKitAuthSmartID.Web.AppLink`, which no log prints;
    * `{:smart_id, :returned, uuid}` - the callback has the attempt (`returned/1`), or SK
      reports the session completed through the Web2App link, of a sign-in or of a link. That completion is the callback's alone
      (`PhoenixKitAuthSmartID.Web.CallbackController`: it has the browser's session
      and the two digests): the poller verifies nothing, mints no token, keeps
      the row and stops. The page shows "continue in the tab the app opened";
    * `{:smart_id, :done, uuid, token}` - verified: the one-time finish token. It is
      minted ONLY when a page is there to receive it;
    * `{:smart_id, :link_verified, uuid}` - the same for a LINK attempt (the
      profile page): the result is stored with the attempt, no finish token is
      made, and the message carries the attempt's uuid only. The page takes the
      result with `PhoenixKitAuthSmartID.Attempts.consume_link/4`;
    * `{:smart_id, :failed, uuid, reason}` - any refusal or timeout, with what the person
      is told of it (`t:PhoenixKitAuthSmartID.Web.Reason.t/0`); the category is only logged;
    * `{:smart_id, :cancelled, uuid}` - the person cancelled, on this page or on another
      one that showed the same attempt: not a failure.

  Every message names its attempt: a page that cancelled goes on to the next one while the
  poller of the first may still be verifying, and hears of it later.

  Only a QR completion is verified here (`PhoenixKitAuthSmartID.Web.Verification`,
  flow type `QR`): of the poller and the callback, exactly one can complete an
  attempt, by the flow type SK reports. A process nobody watches any more stops
  WITHOUT deleting the row of a Web2App attempt, because the app being in front
  of the browser is exactly that case and the callback needs the row.

  A session that completes while no page is subscribed (a reconnect in
  progress) keeps the verified identity in memory, and the token is minted when
  a page subscribes again. A page that is still on the list although its browser
  is gone is told the result all the same, and the process stops. The page that
  comes back then takes the verified attempt up from its row
  (`PhoenixKitAuthSmartID.Web.Watch.confirmed_token/2`,
  `PhoenixKitAuthSmartID.Links.open_attempt/2`), and so does one that subscribed while
  the answer was being verified, which sees this process end without a word: with
  `:normal`, or with `{:shutdown, :refused}` when the attempt failed. A LINK attempt whose
  result was verified, but which the database did not say it had stored, ends with
  `:normal` and without a word for every page. A sign-in is `:failed` then: no page was
  given a token.

  A process nobody has been subscribed to for `idle_ms` (60 s) gives up: polling SK on
  behalf of nobody stops there. The row of a Mobile-ID attempt is deleted with it, the row of
  a Smart-ID one, which has a callback, stays until it expires: a page of the same browser or
  session that opens within that time starts a process again, which finds what the person has
  confirmed meanwhile. One whose attempt has expired deletes it. However the
  process ends (this, a verified result, a shutdown of its supervisor), the poll
  task that is in flight ends with it (`terminate/2`).

  ## Mobile-ID attempts

  The same process serves a Mobile-ID attempt (`method: :mobile_id`, flow
  `:phone`), with these differences: there is no QR and no Web2App link; a
  subscriber is sent the 4-digit verification code of the hash the phone was
  asked to sign (`{:smart_id, :code, uuid, code}`: computed from the stored hash, so
  a page that remounts gets it again, and the typed phone number and personal
  code are not in this process at all); the long poll is a few seconds
  (`mobile_id_poll_timeout_ms`); and a failure is
  reported no earlier than `failure_floor_ms` (default 3 s) after the attempt was made:
  SK answers "not a Mobile-ID client" in milliseconds and the other refusals after
  seconds, and the page must not tell them apart.

  A process registered under its attempt `uuid` in `PhoenixKitAuthSmartID.PollerRegistry`;
  `ensure_started/1` starts one from the row when there is none (after a
  restart of the node). The registry is this node's: on several nodes one attempt can
  have a poller on each. The first to record the result wins, and neither deletes a row
  that is verified. One that gives up leaves a row the other claimed later. The later
  one, when it gives up, and either one, when it fails for another reason, deletes the
  row of both: the page of the other is told `:failed`, and the person tries again.
  """

  use GenServer, restart: :temporary

  require Logger

  alias PhoenixKitAuthSmartID.Attempts
  alias PhoenixKitAuthSmartID.DeviceLink
  alias PhoenixKitAuthSmartID.DeviceLink.Params
  alias PhoenixKitAuthSmartID.Overrides
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Web.AppLink
  alias PhoenixKitAuthSmartID.Web.Qr
  alias PhoenixKitAuthSmartID.Web.Reason
  alias PhoenixKitAuthSmartID.Web.Verification

  @registry PhoenixKitAuthSmartID.PollerRegistry
  @supervisor PhoenixKitAuthSmartID.PollerSupervisor
  @tasks PhoenixKitAuthSmartID.TaskSupervisor

  @poll_ms 1_000
  @idle_ms 60_000
  @max_errors 5
  @mobile_id_poll_timeout_ms 8_000
  @failure_floor_ms 3_000

  # ── API ──────────────────────────────────────────────────────────────────

  @doc false
  # The least time a Mobile-ID attempt is open before its failure is shown.
  @spec failure_floor_ms() :: non_neg_integer()
  def failure_floor_ms, do: @failure_floor_ms

  @doc "The process of this attempt, started from the row if need be."
  @spec ensure_started(String.t()) :: {:ok, pid()} | {:error, :no_attempt | term()}
  def ensure_started(uuid) when is_binary(uuid) do
    case Registry.lookup(@registry, uuid) do
      [{pid, _}] -> {:ok, pid}
      [] -> start(uuid)
    end
  end

  defp start(uuid) do
    case DynamicSupervisor.start_child(@supervisor, {__MODULE__, uuid}) do
      {:ok, pid} -> {:ok, pid}
      {:error, {:already_started, pid}} -> {:ok, pid}
      :ignore -> {:error, :no_attempt}
      {:error, reason} -> {:error, reason}
    end
  end

  @doc """
  Subscribes the calling process, starting the poller first when needed, and
  returns the poller's pid so the caller can monitor it: a poller that dies
  without a word (a crashed database call) must not leave a page showing a
  stale QR for good. `locale` is the language of the page: the "Open Smart-ID
  app" link it receives names it (`lang`), for SK's fallback page.
  """
  @spec subscribe(String.t(), String.t() | nil) :: {:ok, pid()} | {:error, :no_attempt | term()}
  def subscribe(uuid, locale \\ nil) do
    with {:ok, pid} <- ensure_started(uuid) do
      GenServer.cast(pid, {:subscribe, self(), locale})
      {:ok, pid}
    end
  end

  @doc """
  Cancels an attempt: the process stops, and no more codes are drawn or answers asked for.
  A page that is subscribed to it may do that, and anyone who has deleted its row, which
  takes the person's browser or session (`PhoenixKitAuthSmartID.Web.Watch.cancel/2`); any other
  cancel is ignored. The process may hear it only after it has recorded an answer, which is
  why the page deletes the row itself.
  """
  @spec cancel(String.t()) :: :ok
  def cancel(uuid) when is_binary(uuid) do
    case Registry.lookup(@registry, uuid) do
      [{pid, _}] -> GenServer.cast(pid, {:cancel, self()})
      [] -> :ok
    end
  end

  @doc """
  The callback of the app link has taken the row of this attempt: the pages hear `:returned`
  at once, not when SK reports the session complete, and have nothing to cancel any more.
  Reaches the poller of this node only.
  """
  @spec returned(String.t()) :: :ok
  def returned(uuid) when is_binary(uuid) do
    case Registry.lookup(@registry, uuid) do
      [{pid, _}] -> GenServer.cast(pid, :returned)
      [] -> :ok
    end
  end

  def start_link(uuid) do
    GenServer.start_link(__MODULE__, uuid, name: {:via, Registry, {@registry, uuid}})
  end

  # ── GenServer ────────────────────────────────────────────────────────────

  @impl GenServer
  def init(uuid) do
    with %{} = attempt <- Attempts.claim_pending(uuid),
         {:ok, config} <- Settings.client_config(attempt.environment, attempt.method) do
      state = %{
        uuid: uuid,
        attempt: attempt,
        config: config,
        client: client(attempt),
        failing: nil,
        poll_ms: Overrides.flow_option(:poll_ms, @poll_ms),
        idle_ms: Overrides.flow_option(:idle_ms, @idle_ms),
        subscribers: %{},
        unwatched_since: now_ms(),
        poll: nil,
        errors: 0,
        verified: nil
      }

      # so that a shutdown by the supervisor reaches `terminate/2` too
      Process.flag(:trap_exit, true)
      send(self(), :tick)
      send(self(), :poll)
      {:ok, state}
    else
      _ -> :ignore
    end
  end

  @impl GenServer
  def handle_cast({:subscribe, pid, locale}, state) do
    state =
      if Map.has_key?(state.subscribers, pid) do
        state
      else
        ref = Process.monitor(pid)
        %{state | subscribers: Map.put(state.subscribers, pid, ref), unwatched_since: nil}
      end

    greet(pid, state.attempt, locale)
    deliver_if_verified(state)
  end

  def handle_cast({:cancel, pid}, state) do
    if Map.has_key?(state.subscribers, pid) or is_nil(Attempts.get_pending(state.uuid)) do
      Attempts.discard(state.attempt)
      cancelled(state)
    else
      {:noreply, state}
    end
  rescue
    error -> not_cancelled(state, kind(error))
  catch
    :exit, _reason -> not_cancelled(state, "exit")
  end

  def handle_cast(:returned, state), do: returned_to_callback(state)

  @impl GenServer
  def handle_info(:tick, state) do
    Process.send_after(self(), :tick, state.poll_ms)

    cond do
      state.failing != nil -> {:noreply, state}
      expired?(state.attempt) -> fail(state, :expired)
      idle?(state) -> abandon(state)
      state.attempt.method == :mobile_id -> {:noreply, state}
      true -> {:noreply, broadcast(state, {:smart_id, :qr, state.uuid, render_qr(state.attempt)})}
    end
  end

  def handle_info(:poll, %{verified: nil, poll: nil, failing: nil} = state),
    do: {:noreply, start_poll(state)}

  def handle_info(:poll, state), do: {:noreply, state}

  def handle_info({:fail_now, reason}, state), do: finish_failure(state, reason)

  def handle_info({ref, {result, took_ms}}, %{poll: {ref, _}} = state) do
    Process.demonitor(ref, [:flush])
    handle_poll(result, took_ms, %{state | poll: nil})
  end

  def handle_info({:DOWN, ref, :process, _pid, _reason}, %{poll: {ref, _}} = state) do
    handle_poll({:error, :poll_crashed}, 0, %{state | poll: nil})
  end

  def handle_info({:DOWN, _ref, :process, pid, _reason}, state) do
    {:noreply,
     %{state | subscribers: Map.delete(state.subscribers, pid)}
     |> mark_unwatched()}
  end

  def handle_info(_other, state), do: {:noreply, state}

  # The poll task is started unlinked (`async_nolink`), so its end does not
  # follow the poller's, whichever way the poller stops: a long poll that is
  # still in flight would run on for the rest of its time, polling SK on behalf
  # of nobody and holding a connection of the pool. It is ended here.
  @impl GenServer
  def terminate(_reason, %{poll: {_ref, pid}}) do
    Task.Supervisor.terminate_child(@tasks, pid)
    :ok
  end

  def terminate(_reason, _state), do: :ok

  # ── the ends that are no failure ─────────────────────────────────────────

  defp cancelled(state) do
    broadcast(state, {:smart_id, :cancelled, state.uuid})
    {:stop, :normal, state}
  end

  defp returned_to_callback(state) do
    broadcast(state, {:smart_id, :returned, state.uuid})
    {:stop, :normal, state}
  end

  # The row may be there still, so this is not told as a cancel: a page that waits sees
  # that the process is gone. A crash would write the state to the log.
  defp not_cancelled(state, kind) do
    Logger.warning("PhoenixKitAuthSmartID: a cancel could not be carried out (#{kind})")
    {:stop, {:shutdown, :not_cancelled}, state}
  end

  defp kind(%module{}), do: inspect(module)

  # ── polling ──────────────────────────────────────────────────────────────

  defp start_poll(state) do
    %{client: client, config: config, attempt: attempt} = state
    session_id = attempt.sid_session_id
    timeout_ms = poll_timeout_ms(attempt)

    task =
      Task.Supervisor.async_nolink(@tasks, fn ->
        started = now_ms()
        {client.get_session_status(config, session_id, timeout_ms), now_ms() - started}
      end)

    %{state | poll: {task.ref, task.pid}}
  end

  defp handle_poll({:ok, %{state: "RUNNING"}}, took_ms, state) do
    Process.send_after(self(), :poll, max(state.poll_ms - took_ms, 0))
    {:noreply, %{state | errors: 0}}
  end

  defp handle_poll({:ok, %{response: response}}, _took_ms, state) do
    if web2app_completion?(response, state.attempt),
      do: returned_to_callback(state),
      else: verify(response, state)
  end

  defp handle_poll({:error, category}, _took_ms, state) do
    errors = state.errors + 1

    if errors > @max_errors do
      fail(state, {:poll_failed, category})
    else
      Process.send_after(self(), :poll, state.poll_ms)
      {:noreply, %{state | errors: errors}}
    end
  end

  # A completion through the Web2App link of an attempt that has a callback. On
  # any other attempt it is a flow type that was not offered: the verifier
  # refuses it.
  defp web2app_completion?(
         %{
           "state" => "COMPLETE",
           "result" => %{"endResult" => "OK"},
           "signature" => %{"flowType" => "Web2App"}
         },
         %{flow: :web2app}
       ),
       do: true

  defp web2app_completion?(_response, _attempt), do: false

  defp verify(response, state) do
    case Verification.verify(state.attempt, response) do
      {:ok, identity} -> {:noreply, %{state | verified: identity}} |> deliver_or_wait()
      {:error, reason} -> fail(state, reason)
    end
  end

  # ── delivery ─────────────────────────────────────────────────────────────

  defp deliver_or_wait({:noreply, state}), do: deliver_if_verified(state)

  defp deliver_if_verified(%{verified: nil} = state), do: {:noreply, state}

  defp deliver_if_verified(%{subscribers: subscribers} = state) when map_size(subscribers) == 0,
    do: {:noreply, mark_unwatched(state)}

  defp deliver_if_verified(%{verified: identity, attempt: %{intent: :link}} = state) do
    case recorded(fn -> Attempts.record_link_verified(state.attempt, identity) end) do
      :ok ->
        broadcast(state, {:smart_id, :link_verified, state.uuid})
        {:stop, :normal, state}

      {:error, reason} ->
        not_recorded(state, reason)
    end
  end

  defp deliver_if_verified(%{verified: identity} = state) do
    case recorded(fn -> Attempts.record_verified(state.attempt, identity) end) do
      {:ok, token} ->
        broadcast(state, {:smart_id, :done, state.uuid, token})
        {:stop, :normal, state}

      {:error, reason} ->
        not_recorded(state, reason)
    end
  end

  # The statement may have been carried out although its answer was lost. A crash would write
  # the state, with the identity in it, to the log.
  defp recorded(record) do
    record.()
  rescue
    error -> result_not_stored(kind(error))
  catch
    :exit, _reason -> result_not_stored("exit")
  end

  defp result_not_stored(kind) do
    Logger.warning("PhoenixKitAuthSmartID: a verified answer could not be recorded (#{kind})")
    {:error, :result_not_stored}
  end

  # Without a row the person has most likely cancelled, and this process has not read it yet;
  # the log says what is known. A row that
  # is finished was finished by the poller of another node.
  defp not_recorded(state, :not_pending) do
    if row?(state.uuid) do
      fail(state, :not_pending)
    else
      Logger.info(
        "PhoenixKitAuthSmartID: #{state.attempt.intent} attempt answered, its row is gone"
      )

      cancelled(state)
    end
  end

  defp not_recorded(state, reason), do: fail(state, reason)

  # A row that cannot be looked for counts as there: only what is known to be gone is
  # called cancelled.
  defp row?(uuid) do
    Attempts.exists?(uuid)
  rescue
    _ -> true
  catch
    :exit, _reason -> true
  end

  # The row of a Web2App attempt stays: the callback is still to come, and the
  # row expires on its own (and the sweep removes it).
  defp abandon(%{attempt: %{flow: :web2app}} = state), do: {:stop, :normal, state}
  defp abandon(state), do: fail(state, :abandoned)

  # A Mobile-ID failure waits out the floor (see the moduledoc) before it is
  # reported; nothing else happens meanwhile.
  defp fail(%{failing: nil, attempt: %{method: :mobile_id}} = state, reason) do
    case failure_wait_ms(state.attempt) do
      wait when wait > 0 ->
        Process.send_after(self(), {:fail_now, reason}, wait)
        {:noreply, %{state | failing: reason}}

      _ ->
        finish_failure(state, reason)
    end
  end

  defp fail(%{failing: failing} = state, _reason) when failing != nil, do: {:noreply, state}
  defp fail(state, reason), do: finish_failure(state, reason)

  defp finish_failure(state, reason) do
    Logger.warning(
      "PhoenixKitAuthSmartID: #{state.attempt.intent} attempt refused (#{Verification.category(reason)})"
    )

    discard_failed(state.attempt, reason)
    tell_failed(state, reason)
  end

  defp discard_failed(attempt, reason) do
    if reason == :abandoned,
      do: Attempts.discard_abandoned(attempt),
      else: Attempts.discard(attempt)
  rescue
    error -> log_not_deleted(kind(error))
  catch
    :exit, _reason -> log_not_deleted("exit")
  end

  defp log_not_deleted(kind),
    do: Logger.warning("PhoenixKitAuthSmartID: a failed attempt could not be deleted (#{kind})")

  # It may be stored, and one page may have connected it by the time another one asks. A page
  # whose poller ends without a word looks at the list before it says how it went.
  defp tell_failed(%{attempt: %{intent: :link}} = state, :result_not_stored),
    do: {:stop, :normal, state}

  defp tell_failed(%{attempt: attempt} = state, reason) do
    told = Reason.of(attempt.method, reason, attempt.environment)
    broadcast(state, {:smart_id, :failed, state.uuid, told})
    {:stop, {:shutdown, :refused}, state}
  end

  defp failure_wait_ms(attempt) do
    floor = Overrides.flow_option(:failure_floor_ms, @failure_floor_ms)
    floor - DateTime.diff(DateTime.utc_now(), attempt.inserted_at, :millisecond)
  end

  defp broadcast(state, message) do
    for {pid, _ref} <- state.subscribers, do: send(pid, message)
    state
  end

  # ── helpers ──────────────────────────────────────────────────────────────

  defp client(%{method: :mobile_id}),
    do: Overrides.flow_option(:mobile_id_client, PhoenixKitAuthSmartID.Client.MobileId)

  defp client(_attempt), do: Overrides.flow_option(:client, PhoenixKitAuthSmartID.Client)

  defp poll_timeout_ms(%{method: :mobile_id}),
    do: Overrides.flow_option(:mobile_id_poll_timeout_ms, @mobile_id_poll_timeout_ms)

  defp poll_timeout_ms(_attempt), do: 1_000

  # What a page gets when it subscribes: the QR and the Web2App link of a
  # Smart-ID attempt, the verification code of a Mobile-ID one.
  defp greet(pid, %{method: :mobile_id, uuid: uuid, rp_challenge: challenge}, _locale) do
    case Base.decode64(challenge || "") do
      {:ok, hash} when byte_size(hash) > 0 ->
        send(
          pid,
          {:smart_id, :code, uuid, PhoenixKitAuthSmartID.MobileId.verification_code(hash)}
        )

      _ ->
        :ok
    end
  end

  defp greet(pid, attempt, locale) do
    send(pid, {:smart_id, :qr, attempt.uuid, render_qr(attempt)})
    send_web2app(pid, attempt, locale)
  end

  defp render_qr(attempt) do
    elapsed = max(DateTime.diff(DateTime.utc_now(), attempt.inserted_at, :second), 0)

    case device_link(attempt, elapsed) do
      {:ok, link} -> qr_svg(link)
      {:error, _reason} -> ""
    end
  end

  defp send_web2app(pid, attempt, locale) do
    case web2app_link(attempt, locale) do
      {:ok, link} -> send(pid, {:smart_id, :web2app, attempt.uuid, %AppLink{url: link}})
      :error -> :ok
    end
  end

  @doc """
  The Web2App device link of a stored attempt that has a callback URL (`:error`
  for one that has none). It carries no `elapsedSeconds` and is never
  regenerated; its `authCode` covers the callback URL, which is not in the link.
  `locale` is the language of the page (`PhoenixKitAuthSmartID.DeviceLink.lang/1`).
  """
  @spec web2app_link(PhoenixKitAuthSmartID.Schemas.Attempt.t(), String.t() | nil) ::
          {:ok, String.t()} | :error
  def web2app_link(attempt, locale \\ nil)

  def web2app_link(%{initial_callback_url: url} = attempt, locale) when is_binary(url) do
    case DeviceLink.build(%Params{
           type: :web2app,
           environment: attempt.environment,
           device_link_base: attempt.device_link_base,
           session_token: attempt.session_token,
           session_secret: attempt.session_secret,
           rp_challenge: attempt.rp_challenge,
           rp_name: attempt.rp_name,
           interactions: attempt.interactions,
           callback_url: url,
           lang: DeviceLink.lang(locale)
         }) do
      {:ok, link} -> {:ok, link}
      {:error, _reason} -> :error
    end
  end

  def web2app_link(_attempt, _locale), do: :error

  @doc """
  The QR device link of a stored attempt `elapsed` seconds after its session was
  created, with its `authCode` (the pages use the elapsed time of the row).
  """
  @spec device_link(PhoenixKitAuthSmartID.Schemas.Attempt.t(), non_neg_integer()) ::
          {:ok, String.t()} | {:error, atom()}
  def device_link(attempt, elapsed) do
    DeviceLink.build(%Params{
      type: :qr,
      environment: attempt.environment,
      device_link_base: attempt.device_link_base,
      session_token: attempt.session_token,
      session_secret: attempt.session_secret,
      rp_challenge: attempt.rp_challenge,
      rp_name: attempt.rp_name,
      interactions: attempt.interactions,
      elapsed_seconds: elapsed
    })
  end

  @doc "The SVG image of a link."
  @spec qr_svg(String.t()) :: String.t()
  def qr_svg(link), do: Qr.svg(link)

  defp expired?(attempt), do: DateTime.compare(attempt.expires_at, DateTime.utc_now()) != :gt

  defp idle?(%{unwatched_since: nil}), do: false
  defp idle?(state), do: now_ms() - state.unwatched_since > state.idle_ms

  defp mark_unwatched(%{subscribers: subscribers, unwatched_since: nil} = state)
       when map_size(subscribers) == 0,
       do: %{state | unwatched_since: now_ms()}

  defp mark_unwatched(state), do: state

  defp now_ms, do: System.monotonic_time(:millisecond)
end
