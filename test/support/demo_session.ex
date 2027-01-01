defmodule PhoenixKitAuthSmartID.DemoSession do
  @moduledoc false
  # One live QR authentication against SK's PUBLIC demo environment and its mock
  # service. Used by the tests tagged :demo only (network). Public demo values.

  alias PhoenixKitAuthSmartID.DeviceLink
  alias PhoenixKitAuthSmartID.DeviceLink.Params
  alias PhoenixKitAuthSmartID.Verifier.Expectation

  @base "https://sid.demo.sk.ee/smart-id-rp/v3"
  @mock "https://sid.demo.sk.ee/mock"
  @rp_uuid "00000000-0000-4000-8000-000000000000"
  @rp_name "DEMO"

  def run(document_number \\ "PNOEE-40404040009-MOCK-Q", hash \\ "SHA-512") do
    rp_challenge = Base.encode64(:crypto.strong_rand_bytes(64))

    interactions =
      Base.encode64(~s([{"type":"displayTextAndPIN","displayText60":"Log in to demo.example"}]))

    body = %{
      "relyingPartyUUID" => @rp_uuid,
      "relyingPartyName" => @rp_name,
      "certificateLevel" => "QUALIFIED",
      "signatureProtocol" => "ACSP_V2",
      "signatureProtocolParameters" => %{
        "rpChallenge" => rp_challenge,
        "signatureAlgorithm" => "rsassa-pss",
        "signatureAlgorithmParameters" => %{"hashAlgorithm" => hash}
      },
      "interactions" => interactions
    }

    created =
      PhoenixKitAuthSmartID.DemoHttp.post!(@base <> "/authentication/device-link/anonymous",
        json: body,
        receive_timeout: 70_000
      )

    200 = created.status
    session = created.body

    params = %Params{
      type: :qr,
      environment: :demo,
      device_link_base: session["deviceLinkBase"],
      session_token: session["sessionToken"],
      session_secret: session["sessionSecret"],
      rp_challenge: rp_challenge,
      rp_name: @rp_name,
      interactions: interactions,
      elapsed_seconds: 0
    }

    {:ok, link} = DeviceLink.build(params)

    mock =
      PhoenixKitAuthSmartID.DemoHttp.post!(@mock <> "/device-link",
        json: %{"documentNumber" => document_number, "deviceLink" => link},
        receive_timeout: 70_000
      )

    response = poll(session["sessionID"])

    %{
      mock_status: mock.status,
      response: response,
      expectation: %Expectation{
        environment: :demo,
        rp_challenge: rp_challenge,
        interactions: interactions,
        rp_name: @rp_name,
        hash_algorithm: hash,
        flow_types: ["QR"],
        allowed_countries: ["EE", "LV", "LT"]
      }
    }
  end

  defp poll(session_id) do
    resp =
      PhoenixKitAuthSmartID.DemoHttp.get!(@base <> "/session/#{session_id}",
        params: [timeoutMs: 20_000],
        receive_timeout: 70_000
      )

    # A hiccup of the demo itself must not read like a defect of the module.
    case resp do
      %{status: 200, body: %{"state" => "RUNNING"}} -> poll(session_id)
      %{status: 200, body: body} -> body
      %{status: status} -> raise "SK's demo answered HTTP #{status} to a session status request"
    end
  end
end
