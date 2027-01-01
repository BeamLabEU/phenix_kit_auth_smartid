defmodule PhoenixKitAuthSmartID.Test.StubMobileIdClient do
  @moduledoc false
  # Stands in for `PhoenixKitAuthSmartID.Client.MobileId` in the offline web tests,
  # switched on through the compile-gated `:test_flow` seam
  # (`PhoenixKitAuthSmartID.Overrides`: `:mobile_id_client`, `:mobile_id_trust`).
  # It counts the calls, records what SK would have been sent, and when a test
  # says "the phone approved" it answers the poll with a response that a
  # throwaway PKI signed over the hash it was sent, with a certificate of the
  # person the request named (unless the test says otherwise), so the real
  # Verifier runs on it.

  use Agent

  alias PhoenixKitAuthSmartID.Client.SessionStatus
  alias PhoenixKitAuthSmartID.Test.OcspResponder
  alias PhoenixKitAuthSmartID.Test.StubClient
  alias PhoenixKitAuthSmartID.TestPki

  @verify_clock ~U[2001-06-01 12:00:00Z]

  def start_link(%{keys: keys}) do
    chain = TestPki.chain(keys)

    Agent.start_link(
      fn ->
        %{
          keys: keys,
          chain: chain,
          sessions: %{},
          order: [],
          start_result: :ok,
          mode: :running,
          polls: 0,
          gates: %{}
        }
      end,
      name: __MODULE__
    )
  end

  @doc "Forgets every session and call, and answers RUNNING again."
  def reset do
    Agent.update(
      __MODULE__,
      &%{&1 | sessions: %{}, order: [], start_result: :ok, mode: :running, polls: 0, gates: %{}}
    )
  end

  @doc "The `:test_flow` configuration that routes Mobile-ID to this stub (merge it into the Smart-ID one)."
  def flow_config(extra \\ []) do
    chain = Agent.get(__MODULE__, & &1.chain)

    Keyword.merge(
      [
        mobile_id_client: __MODULE__,
        mobile_id_trust: TestPki.trust(chain),
        mobile_id_poll_timeout_ms: 1_000,
        failure_floor_ms: 0
      ],
      extra
    )
  end

  def verify_clock, do: @verify_clock

  @doc """
  The `:ocsp_fetch` of a responder of these certificates (`OcspResponder.response/1` has
  the options). A certificate that names it: `approve(leaf: naming_responder(url))`.
  """
  def responder(opts) do
    %{keys: keys, chain: chain} = Agent.get(__MODULE__, & &1)
    StubClient.responder(keys, chain, opts)
  end

  @doc "The list of the root above the issuing CA of these certificates (`:crl_fetch`)."
  def crl, do: Agent.get(__MODULE__, & &1.chain.crl)

  @doc "The options of `TestPki.leaf/2` for a certificate that names an OCSP responder at `url`."
  def naming_responder(url),
    do: [extensions: TestPki.mid_leaf_extensions(extra: [OcspResponder.aia_extension(url)])]

  # ── what the tests drive ────────────────────────────────────────────────

  def start_count, do: Agent.get(__MODULE__, &length(&1.order))
  def poll_count, do: Agent.get(__MODULE__, & &1.polls)

  @doc "What SK was sent, oldest first: `%{phone_number, national_identity_number, hash, ...}`."
  def start_params,
    do:
      Agent.get(
        __MODULE__,
        &Enum.reverse(Enum.map(&1.order, fn id -> &1.sessions[id].params end))
      )

  def fail_next_start(reason),
    do: Agent.update(__MODULE__, &%{&1 | start_result: {:error, reason}})

  @doc "The next start raises with this message (a client that blows up, and says what it was sent)."
  def crash_next_start(message),
    do: Agent.update(__MODULE__, &%{&1 | start_result: {:raise, message}})

  @doc """
  The next polls answer COMPLETE/OK, signed over the hash that was sent.
  Options: `:key` (`:ec`, `:ec384` or `:rsa`; default `:ec`), `:serial` (the
  `serialNumber` of the certificate; default `PNO<CC>-<the code that was
  sent>`), `:country`, `:subject` (more overrides of `TestPki.subject/1`),
  `:leaf` (options of `TestPki.leaf/2`, e.g. `extensions:`), `:response`
  (options of `TestPki.mid_response/5`, e.g. `signed_over:`).
  """
  def approve(opts \\ []), do: Agent.update(__MODULE__, &%{&1 | mode: {:complete, opts}})

  @doc "The next polls answer COMPLETE with this result (e.g. `\"USER_REFUSED\"`)."
  def end_with(result), do: Agent.update(__MODULE__, &%{&1 | mode: {:ended, result}})

  @doc "The first `polls` polls answer RUNNING, then as `approve/1`."
  def approve_after(polls, opts \\ []),
    do: Agent.update(__MODULE__, &%{&1 | mode: {:after, polls, {:complete, opts}}})

  def approve_nobody, do: Agent.update(__MODULE__, &%{&1 | mode: :running})

  @doc "The next polls fail with this client error."
  def poll_error(reason), do: Agent.update(__MODULE__, &%{&1 | mode: {:error, reason}})

  @doc "The next polls answer this response as it is (a map, as SK's JSON)."
  def answer_with(response) when is_map(response),
    do: Agent.update(__MODULE__, &%{&1 | mode: {:raw, response}})

  @doc """
  Holds every following call of `which` (`:start` or `:poll`) until the test
  says so: the call sends `{:stub_waiting, which, pid}` to `owner` and then
  waits for `:release` (or `:stop`, which makes it answer `{:error, :transport}`).
  """
  def hold(which, owner) when which in [:start, :poll],
    do: Agent.update(__MODULE__, &%{&1 | gates: Map.put(&1.gates, which, owner)})

  def unhold(which), do: Agent.update(__MODULE__, &%{&1 | gates: Map.delete(&1.gates, which)})

  defp wait_at_gate(which) do
    case Agent.get(__MODULE__, & &1.gates[which]) do
      nil ->
        :go

      owner ->
        send(owner, {:stub_waiting, which, self()})

        receive do
          :release -> :go
          :stop -> :stop
        end
    end
  end

  # ── the Client API ──────────────────────────────────────────────────────

  def start_authentication(_config, params) do
    case wait_at_gate(:start) do
      :go -> params |> Map.new() |> do_start() |> raise_or_return()
      :stop -> {:error, :transport}
    end
  end

  defp raise_or_return({:raise, message}), do: raise(message)
  defp raise_or_return(result), do: result

  defp do_start(params) do
    Agent.get_and_update(__MODULE__, fn state ->
      case state.start_result do
        :ok ->
          id = "stub-mid-session-#{System.unique_integer([:positive])}"
          sessions = Map.put(state.sessions, id, %{params: params})
          {{:ok, id}, %{state | sessions: sessions, order: [id | state.order]}}

        {:error, reason} ->
          {{:error, reason}, %{state | start_result: :ok}}

        {:raise, message} ->
          {{:raise, message}, %{state | start_result: :ok}}
      end
    end)
  end

  def get_session_status(_config, session_id, _timeout_ms) do
    case wait_at_gate(:poll) do
      :go -> do_poll(session_id)
      :stop -> {:error, :transport}
    end
  end

  defp do_poll(session_id) do
    Process.sleep(5)

    Agent.get_and_update(__MODULE__, fn state ->
      state = %{state | polls: state.polls + 1}
      {state, mode} = step(state)
      {answer(%{state | mode: mode}, session_id), state}
    end)
  end

  defp step(%{mode: {:after, polls, next}} = state) when polls > 0,
    do: {%{state | mode: {:after, polls - 1, next}}, :running}

  defp step(%{mode: {:after, 0, next}} = state), do: {%{state | mode: next}, next}
  defp step(%{mode: mode} = state), do: {state, mode}

  defp answer(%{mode: :running}, _id), do: {:ok, running()}
  defp answer(%{mode: {:error, reason}}, _id), do: {:error, reason}

  defp answer(%{mode: {:ended, result}}, _id) do
    response = %{"state" => "COMPLETE", "result" => result}
    {:ok, %SessionStatus{state: "COMPLETE", end_result: result, response: response}}
  end

  defp answer(%{mode: {:raw, response}}, _id),
    do:
      {:ok,
       %SessionStatus{
         state: response["state"],
         end_result: response["result"],
         response: response
       }}

  defp answer(%{mode: {:complete, opts}} = state, session_id) do
    case state.sessions do
      %{^session_id => %{params: params}} ->
        response = signed_response(state.keys, params, opts)
        {:ok, %SessionStatus{state: "COMPLETE", end_result: "OK", response: response}}

      _ ->
        {:error, :not_found}
    end
  end

  defp signed_response(keys, params, opts) do
    key = leaf_key(keys, Keyword.get(opts, :key, :ec))
    country = Keyword.get(opts, :country, country_of(params.phone_number))
    serial = Keyword.get(opts, :serial, "PNO#{country}-#{params.national_identity_number}")

    subject =
      TestPki.subject(
        Keyword.merge(
          [country: country, serial: serial, given_name: "TESTA", surname: "MOBILE"],
          Keyword.get(opts, :subject, [])
        )
      )

    leaf =
      TestPki.leaf(
        keys,
        Keyword.merge([key: key, subject: subject], Keyword.get(opts, :leaf, []))
      )

    TestPki.mid_response(
      leaf,
      key,
      params.hash,
      params.hash_type,
      Keyword.get(opts, :response, [])
    )
  end

  defp leaf_key(keys, :ec), do: keys.ec_leaf
  defp leaf_key(keys, :ec384), do: keys.ec384_leaf
  defp leaf_key(keys, :rsa), do: keys.leaf

  defp country_of("+370" <> _), do: "LT"
  defp country_of(_phone), do: "EE"

  defp running,
    do: %SessionStatus{state: "RUNNING", end_result: nil, response: %{"state" => "RUNNING"}}
end
