defmodule PhoenixKitAuthSmartID.Test.StubClient do
  @moduledoc false
  # Stands in for `PhoenixKitAuthSmartID.Client` in the offline web tests, switched
  # on through the compile-gated `:test_flow` seam (`PhoenixKitAuthSmartID.Overrides`).
  # It counts the paid calls, and when a test says "the phone approved" it
  # answers the poll with a response signed by a throwaway PKI over the
  # attempt's own stored data, so the real Verifier runs on it.

  use Agent

  alias PhoenixKitAuthSmartID.Client.Session
  alias PhoenixKitAuthSmartID.Client.SessionStatus
  alias PhoenixKitAuthSmartID.Test.OcspResponder
  alias PhoenixKitAuthSmartID.TestPki

  @verify_clock ~U[2001-06-01 12:00:00Z]
  # a day on which every bundled TLS pin is valid: the suite does not end with one of them
  @tls_clock ~U[2027-01-01 12:00:00Z]

  def start_link(%{keys: keys}) do
    chain = TestPki.chain(keys)

    Agent.start_link(
      fn ->
        %{
          keys: keys,
          chain: chain,
          base_chain: chain,
          subject: TestPki.subject(),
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

  @doc "Forgets every session and call, answers RUNNING again, and signs as the default person."
  def reset do
    Agent.update(
      __MODULE__,
      &%{
        &1
        | chain: &1.base_chain,
          subject: TestPki.subject(),
          sessions: %{},
          order: [],
          start_result: :ok,
          mode: :running,
          polls: 0,
          gates: %{}
      }
    )
  end

  @doc """
  From now on the certificate of the person who approves carries `subject`
  (`TestPki.subject/1` overrides, e.g. `given_name:`), until the next `reset/0`.
  Call `flow_config/1` again and put it where the flow reads it: the trust list
  is that of the new chain.
  """
  def sign_as(subject) do
    Agent.update(__MODULE__, fn state ->
      subject = TestPki.subject(subject)
      %{state | subject: subject, chain: TestPki.chain(state.keys, subject: subject)}
    end)
  end

  @doc """
  From now on the certificate of the person who approves names an OCSP responder at `url`,
  until the next `reset/0`. Returns the `:ocsp_fetch` that answers there
  (`OcspResponder.response/1` has the options). As for `sign_as/1`, call `flow_config/1`
  again, with `revocation: nil` for the check to be made.
  """
  def ask_responder(url, opts) do
    extensions = TestPki.leaf_extensions(extra: [OcspResponder.aia_extension(url)])

    Agent.get_and_update(__MODULE__, fn %{keys: keys} = state ->
      chain = TestPki.chain(keys, leaf_extensions: extensions, subject: state.subject)
      {{keys, chain}, %{state | chain: chain}}
    end)
    |> then(fn {keys, chain} -> responder(keys, chain, opts) end)
  end

  @doc false
  def responder(keys, chain, opts) do
    signed = [
      issuer: chain.intermediate,
      signer: {keys.intermediate, nil},
      this_update: @verify_clock
    ]

    OcspResponder.fetcher(signed ++ opts)
  end

  @doc "The sessions created so far, oldest first (the secrets of each, for what a test hunts for)."
  def sessions,
    do:
      Agent.get(
        __MODULE__,
        &Enum.reverse(Enum.map(&1.order, fn id -> &1.sessions[id].session end))
      )

  @doc """
  Holds every following call of `which` (`:start` or `:poll`) until the test
  says so: the call sends `{:stub_waiting, which, pid}` to `owner` and then waits
  for `:release` (or `:stop`, which makes it answer `{:error, :transport}`).
  """
  def hold(which, owner) when which in [:start, :poll],
    do: Agent.update(__MODULE__, &%{&1 | gates: Map.put(&1.gates, which, owner)})

  @doc "Stops holding calls of `which`."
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

  @doc "The `:test_flow` configuration that routes the flow to this stub."
  def flow_config(extra \\ []) do
    chain = Agent.get(__MODULE__, & &1.chain)

    Keyword.merge(
      [
        client: __MODULE__,
        trust: TestPki.trust(chain),
        # the test leaves carry no OCSP address; tests of revocation set their own
        revocation: :skip,
        # and the list of the root above the leaves' issuing CA, for those that do
        crl_fetch: fn _url -> {:ok, chain.crl} end,
        clock: fn -> @verify_clock end,
        tls_clock: fn -> @tls_clock end,
        poll_ms: 25,
        idle_ms: 60_000
      ],
      extra
    )
  end

  # ── what the tests drive ────────────────────────────────────────────────

  def start_count, do: Agent.get(__MODULE__, &length(&1.order))
  def poll_count, do: Agent.get(__MODULE__, & &1.polls)

  def start_params,
    do:
      Agent.get(
        __MODULE__,
        &Enum.reverse(Enum.map(&1.order, fn id -> &1.sessions[id].params end))
      )

  @doc "Starts are answered again."
  def start_again, do: Agent.update(__MODULE__, &%{&1 | start_result: :ok})

  def fail_next_start(reason),
    do: Agent.update(__MODULE__, &%{&1 | start_result: {:error, reason}})

  @doc "The next polls answer COMPLETE/OK (a response signed over the attempt's data)."
  def approve(response_opts \\ []),
    do: Agent.update(__MODULE__, &%{&1 | mode: {:complete, response_opts}})

  @doc "The next polls answer COMPLETE with this end result (e.g. `\"TIMEOUT\"`)."
  def end_with(end_result), do: Agent.update(__MODULE__, &%{&1 | mode: {:ended, end_result}})

  @doc """
  The first `polls` polls answer RUNNING, then the polls answer COMPLETE/OK as
  `approve/1` does: the phone answers a moment after the browser came back.
  """
  def approve_after(polls, response_opts \\ []),
    do: Agent.update(__MODULE__, &%{&1 | mode: {:after, polls, {:complete, response_opts}}})

  @doc "The next polls answer RUNNING again."
  def approve_nobody, do: Agent.update(__MODULE__, &%{&1 | mode: :running})

  @doc "The next polls fail with this client error."
  def poll_error(reason), do: Agent.update(__MODULE__, &%{&1 | mode: {:error, reason}})

  def verify_clock, do: @verify_clock

  # ── the Client API ──────────────────────────────────────────────────────

  def start_anonymous_device_link_auth(config, params) do
    case wait_at_gate(:start) do
      :go -> do_start(config, params)
      :stop -> {:error, :transport}
    end
  end

  defp do_start(config, params) do
    Agent.get_and_update(__MODULE__, fn state ->
      case state.start_result do
        :ok ->
          n = map_size(state.sessions) + 1
          params = Map.new(params)

          interactions =
            Base.encode64(
              ~s([{"type":"displayTextAndPIN","displayText60":#{JSON.encode!(params.display_text)}}])
            )

          session = %Session{
            session_id: "stub-session-#{System.unique_integer([:positive])}-#{n}",
            session_token: "stub-token-#{n}",
            session_secret: Base.encode64("stub-session-secret-#{n}-#{:rand.uniform(1_000_000)}"),
            device_link_base: "https://smart-id.com/device-link",
            rp_challenge: Base.encode64(:crypto.strong_rand_bytes(64)),
            interactions: interactions,
            rp_name: config.relying_party_name,
            hash_algorithm: "SHA-512",
            created_at_ms: System.monotonic_time(:millisecond),
            created_at: DateTime.utc_now(),
            initial_callback_url: params[:initial_callback_url]
          }

          sessions =
            Map.put(state.sessions, session.session_id, %{session: session, params: params})

          {{:ok, session},
           %{state | sessions: sessions, order: [session.session_id | state.order]}}

        {:error, reason} ->
          {{:error, reason}, %{state | start_result: :ok}}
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

    answer =
      Agent.get_and_update(__MODULE__, fn state ->
        state = %{state | polls: state.polls + 1}
        {state, mode} = step(state)
        {answer(%{state | mode: mode}, session_id), state}
      end)

    # a client that blows up: the crash report of the polling task is what the
    # secrets tests read
    if answer == {:error, :raise}, do: raise("stub client crashed"), else: answer
  end

  # `approve_after/2`: RUNNING for a number of polls, then the mode that follows
  defp step(%{mode: {:after, polls, next}} = state) when polls > 0,
    do: {%{state | mode: {:after, polls - 1, next}}, :running}

  defp step(%{mode: {:after, 0, next}} = state), do: {%{state | mode: next}, next}
  defp step(%{mode: mode} = state), do: {state, mode}

  defp answer(%{mode: :running}, _id), do: {:ok, running()}
  defp answer(%{mode: {:error, reason}}, _id), do: {:error, reason}

  defp answer(%{mode: {:ended, end_result}}, _id) do
    response = %{"state" => "COMPLETE", "result" => %{"endResult" => end_result}}
    {:ok, %SessionStatus{state: "COMPLETE", end_result: end_result, response: response}}
  end

  defp answer(%{mode: {:complete, opts}} = state, session_id) do
    case state.sessions do
      %{^session_id => %{session: session}} ->
        attempt = %{
          rp_challenge: session.rp_challenge,
          interactions: session.interactions,
          rp_name: session.rp_name
        }

        # a Web2App completion is signed over the callback URL the session was created with
        opts = Keyword.put_new(opts, :callback_url, session.initial_callback_url)
        response = TestPki.response(state.chain.leaf, state.keys.leaf, attempt, opts)
        {:ok, %SessionStatus{state: "COMPLETE", end_result: "OK", response: response}}

      _ ->
        {:error, :not_found}
    end
  end

  defp running,
    do: %SessionStatus{state: "RUNNING", end_result: nil, response: %{"state" => "RUNNING"}}
end
