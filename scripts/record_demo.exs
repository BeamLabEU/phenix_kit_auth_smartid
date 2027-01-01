# Records one real Smart-ID authentication (QR flow) against SK's PUBLIC demo
# environment and its mock service, and writes it as a test fixture.
#
#     mix run --no-start scripts/record_demo.exs <output.json> [hash] [document_number]
#
# `hash` is SHA-256, SHA-384 or SHA-512 (default SHA-512). `document_number`
# defaults to the public mock test account. The device link is built by
# PhoenixKitAuthSmartID.DeviceLink, so the recording also proves the demo
# environment accepts what the library produces.
#
# The output is compact JSON (the standard library encoder has no pretty
# printer); `python3 -m json.tool` can re-indent it.
#
# Only public demo values are used (the demo relyingPartyUUID and name are
# documentation values). The recorded sessionSecret belongs to a finished demo
# session and is useless afterwards; it is stored because the DeviceLink test
# recomputes the accepted link from it.

alias PhoenixKitAuthSmartID.DeviceLink
alias PhoenixKitAuthSmartID.DeviceLink.Params

[out | rest] = System.argv()
hash = Enum.at(rest, 0, "SHA-512")
document_number = Enum.at(rest, 1, "PNOEE-40404040009-MOCK-Q")

{:ok, _} = Application.ensure_all_started(:req)

# Every call goes to sid.demo.sk.ee over the same pinned TLS connection the
# Client uses, so the fixture's provenance is the pinned host.
{:ok, pins} = PhoenixKitAuthSmartID.Client.Pinning.pins(:demo, [])

pinned = [
  connect_options: [transport_opts: PhoenixKitAuthSmartID.Client.Pinning.transport_opts(pins)]
]

base = "https://sid.demo.sk.ee/smart-id-rp/v3"
mock = "https://sid.demo.sk.ee/mock"
rp_uuid = "00000000-0000-4000-8000-000000000000"
rp_name = "DEMO"

rp_challenge = Base.encode64(:crypto.strong_rand_bytes(64))

interactions =
  Base.encode64(~s([{"type":"displayTextAndPIN","displayText60":"Log in to demo.example"}]))

body = %{
  "relyingPartyUUID" => rp_uuid,
  "relyingPartyName" => rp_name,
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
  Req.post!(
    base <> "/authentication/device-link/anonymous",
    [json: body, receive_timeout: 70_000] ++ pinned
  )

if created.status != 200, do: raise("session creation failed: HTTP #{created.status}")

started_at = System.monotonic_time(:second)
session = created.body

params = %Params{
  type: :qr,
  environment: :demo,
  device_link_base: session["deviceLinkBase"],
  session_token: session["sessionToken"],
  session_secret: session["sessionSecret"],
  rp_challenge: rp_challenge,
  rp_name: rp_name,
  interactions: interactions,
  elapsed_seconds: System.monotonic_time(:second) - started_at
}

{:ok, link} = DeviceLink.build(params)

mock_resp =
  Req.post!(
    mock <> "/device-link",
    [json: %{"documentNumber" => document_number, "deviceLink" => link}, receive_timeout: 70_000] ++
      pinned
  )

IO.puts("mock status=#{mock_resp.status}")

poll = fn poll ->
  resp =
    Req.get!(
      base <> "/session/#{session["sessionID"]}",
      [params: [timeoutMs: 20_000], receive_timeout: 70_000] ++ pinned
    )

  case resp.body do
    %{"state" => "RUNNING"} -> poll.(poll)
    _ -> resp
  end
end

final = poll.(poll)

IO.puts(
  "session status=#{final.status} state=#{final.body["state"]} end=#{inspect(get_in(final.body, ["result", "endResult"]))}"
)

if get_in(final.body, ["result", "endResult"]) != "OK", do: System.halt(2)

fixture = %{
  "recorded_at" => DateTime.utc_now() |> DateTime.truncate(:second) |> DateTime.to_iso8601(),
  "note" =>
    "Recorded against sid.demo.sk.ee with its mock service by scripts/record_demo.exs. Public test identity; the sessionSecret is dead (finished demo session).",
  "environment" => "demo",
  "attempt" => %{
    "rp_challenge" => rp_challenge,
    "interactions" => interactions,
    "rp_name" => rp_name,
    "flow_types" => ["QR"],
    "callback_url" => nil
  },
  "link" => %{
    "device_link_base" => session["deviceLinkBase"],
    "session_token" => session["sessionToken"],
    "session_secret" => session["sessionSecret"],
    "elapsed_seconds" => params.elapsed_seconds,
    "accepted_link" => link
  },
  "response" => final.body
}

File.write!(out, JSON.encode!(fixture) <> "\n")
IO.puts("wrote #{out}")
