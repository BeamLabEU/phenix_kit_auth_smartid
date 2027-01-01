# Records the end-entity certificates of SK's public Mobile-ID demo test
# numbers. They are valid SK certificates that are NOT Smart-ID authentication
# certificates, which makes them the negative fixtures for the Smart-ID profile
# check. Public test numbers and codes only.
#
#     mix run --no-start scripts/record_mid_certs.exs <output.json>

{:ok, _} = Application.ensure_all_started(:req)

# tsp.demo.sk.ee has no bundled TLS pin (the pins are those of the Smart-ID RP
# API hosts), so this recording runs over plain system-store TLS. The recorded
# certificates are verified against the bundled anchors by the tests, not
# trusted because of where they were downloaded from.
base = "https://tsp.demo.sk.ee/mid-api"

# Public Mobile-ID demo test identities (SK documentation).
accounts = [
  {"+37200000766", "60001019906", "ecdsa"},
  {"+37200001566", "39901019992", "rsa"}
]

[out] = System.argv()

certs =
  for {phone, code, kind} <- accounts do
    start =
      Req.post!(base <> "/authentication",
        json: %{
          "relyingPartyUUID" => "00000000-0000-0000-0000-000000000000",
          "relyingPartyName" => "DEMO",
          "phoneNumber" => phone,
          "nationalIdentityNumber" => code,
          "hash" => Base.encode64(:crypto.strong_rand_bytes(32)),
          "hashType" => "SHA256",
          "language" => "ENG"
        },
        receive_timeout: 70_000
      )

    session_id = start.body["sessionID"]

    poll = fn poll ->
      resp =
        Req.get!(base <> "/authentication/session/#{session_id}",
          params: [timeoutMs: 20_000],
          receive_timeout: 70_000
        )

      case resp.body do
        %{"state" => "RUNNING"} -> poll.(poll)
        body -> body
      end
    end

    body = poll.(poll)
    IO.puts("#{kind}: state=#{body["state"]} result=#{inspect(body["result"])}")
    %{"kind" => kind, "cert" => body["cert"]}
  end

fixture = %{
  "recorded_at" => DateTime.utc_now() |> DateTime.truncate(:second) |> DateTime.to_iso8601(),
  "note" =>
    "End-entity certificates of the public Mobile-ID demo test numbers (tsp.demo.sk.ee). Valid SK certificates that are not Smart-ID authentication certificates.",
  "certs" => certs
}

File.write!(out, JSON.encode!(fixture) <> "\n")
IO.puts("wrote #{out}")
