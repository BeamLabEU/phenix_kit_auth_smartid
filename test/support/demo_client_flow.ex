defmodule PhoenixKitAuthSmartID.DemoClientFlow do
  @moduledoc false
  # One live QR authentication against SK's PUBLIC demo environment, driven
  # through PhoenixKitAuthSmartID.Client (pinned TLS) and finished by the mock
  # service. Used by the tests tagged :demo only (network). Public demo values.

  alias PhoenixKitAuthSmartID.Client
  alias PhoenixKitAuthSmartID.Client.Config
  alias PhoenixKitAuthSmartID.DeviceLink
  alias PhoenixKitAuthSmartID.DeviceLink.Params
  alias PhoenixKitAuthSmartID.Verifier.Expectation

  @mock "https://sid.demo.sk.ee/mock/device-link"

  def config do
    %Config{
      environment: :demo,
      relying_party_uuid: "00000000-0000-4000-8000-000000000000",
      relying_party_name: "DEMO"
    }
  end

  def run(document_number, hash \\ "SHA-512", config \\ config()) do
    {:ok, session} =
      Client.start_anonymous_device_link_auth(config,
        display_text: "Log in to demo.example",
        hash_algorithm: hash
      )

    elapsed = div(System.monotonic_time(:millisecond) - session.created_at_ms, 1000)

    {:ok, link} =
      DeviceLink.build(%Params{
        type: :qr,
        environment: config.environment,
        device_link_base: session.device_link_base,
        session_token: session.session_token,
        session_secret: session.session_secret,
        rp_challenge: session.rp_challenge,
        rp_name: session.rp_name,
        interactions: session.interactions,
        elapsed_seconds: elapsed
      })

    mock =
      PhoenixKitAuthSmartID.DemoHttp.post!(@mock,
        json: %{"documentNumber" => document_number, "deviceLink" => link},
        receive_timeout: 70_000
      )

    %{
      mock_status: mock.status,
      status: poll(config, session.session_id),
      expectation: %Expectation{
        environment: config.environment,
        rp_challenge: session.rp_challenge,
        interactions: session.interactions,
        rp_name: session.rp_name,
        hash_algorithm: session.hash_algorithm,
        flow_types: ["QR"],
        allowed_countries: ["EE", "LV", "LT"]
      }
    }
  end

  @doc """
  One live authentication of a session that carries an `initialCallbackUrl`
  (so it serves the QR AND the Web2App link), completed through the mock service
  as `via` says (`:qr` or `:web2app`). For `:web2app` the mock does not call the
  callback itself (`disableCallbackGetRequest`, the test endpoint is not
  public): the callback URL it would have called is read back from it, with the
  `sessionSecretDigest` and `userChallengeVerifier` SK made.
  """
  def run_with_callback(document_number, via, config \\ config()) do
    initial =
      "https://www.example.com/phoenix_kit/users/smart-id/callback?value=" <>
        (:crypto.strong_rand_bytes(32) |> Base.url_encode64(padding: false))

    {:ok, session} =
      Client.start_anonymous_device_link_auth(config,
        display_text: "Log in to demo.example",
        initial_callback_url: initial
      )

    {link, extra} = link_for(via, config, session, initial)

    mock =
      PhoenixKitAuthSmartID.DemoHttp.post!(@mock,
        json: Map.merge(%{"documentNumber" => document_number, "deviceLink" => link}, extra),
        receive_timeout: 70_000
      )

    final =
      if via == :web2app do
        PhoenixKitAuthSmartID.DemoHttp.get!(
          @mock <> "/callback-url/" <> session.session_token,
          params: [timeoutMs: 20_000],
          receive_timeout: 70_000
        ).body["callbackUrl"]
      end

    %{
      mock_status: mock.status,
      session: session,
      initial_callback_url: initial,
      final_callback_url: final,
      status: poll(config, session.session_id),
      expectation: %Expectation{
        environment: config.environment,
        rp_challenge: session.rp_challenge,
        interactions: session.interactions,
        rp_name: session.rp_name,
        hash_algorithm: session.hash_algorithm,
        flow_types: if(via == :web2app, do: ["Web2App"], else: ["QR"]),
        callback_url: initial,
        allowed_countries: ["EE", "LV", "LT"]
      }
    }
  end

  defp link_for(:qr, config, session, _initial) do
    {:ok, link} =
      DeviceLink.build(%Params{
        type: :qr,
        environment: config.environment,
        device_link_base: session.device_link_base,
        session_token: session.session_token,
        session_secret: session.session_secret,
        rp_challenge: session.rp_challenge,
        rp_name: session.rp_name,
        interactions: session.interactions,
        elapsed_seconds: 0
      })

    {link, %{}}
  end

  defp link_for(:web2app, config, session, initial) do
    {:ok, link} =
      DeviceLink.build(%Params{
        type: :web2app,
        environment: config.environment,
        device_link_base: session.device_link_base,
        session_token: session.session_token,
        session_secret: session.session_secret,
        rp_challenge: session.rp_challenge,
        rp_name: session.rp_name,
        interactions: session.interactions,
        callback_url: initial
      })

    {link, %{"browserCookie" => "smart_id_test=1", "disableCallbackGetRequest" => true}}
  end

  # A poll that got no answer is asked again, as the module's own poller does: the
  # network between here and SK's demo is not what these tests are about.
  defp poll(config, session_id, errors \\ 0) do
    case Client.get_session_status(config, session_id, 20_000) do
      {:ok, %{state: "RUNNING"}} -> poll(config, session_id)
      {:ok, status} -> status
      {:error, :transport} when errors < 5 -> poll(config, session_id, errors + 1)
    end
  end
end
