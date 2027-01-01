defmodule PhoenixKitAuthSmartID.Client.MobileIdDemoTest do
  # Talks to SK's public Mobile-ID demo environment over the pinned connection
  # (public test numbers only). Excluded by default; run with `mix test --only demo`.
  use ExUnit.Case, async: false

  alias PhoenixKitAuthSmartID.Client.Config
  alias PhoenixKitAuthSmartID.Client.MobileId
  alias PhoenixKitAuthSmartID.Client.SessionStatus

  @moduletag :demo
  @moduletag timeout: 120_000

  @config %Config{
    environment: :demo,
    relying_party_uuid: "00000000-0000-0000-0000-000000000000",
    relying_party_name: "DEMO"
  }

  defp params(phone, code) do
    [
      phone_number: phone,
      national_identity_number: code,
      hash: :crypto.strong_rand_bytes(32),
      hash_type: :sha256,
      language: "ENG",
      display_text: "Log in to demo.example"
    ]
  end

  defp poll(session_id, tries \\ 20) do
    {:ok, %SessionStatus{} = status} = MobileId.get_session_status(@config, session_id, 10_000)

    case status do
      %{state: "RUNNING"} when tries > 0 -> poll(session_id, tries - 1)
      status -> status
    end
  end

  test "a session of a number that is no Mobile-ID client ends with NOT_MID_CLIENT" do
    {:ok, id} = MobileId.start_authentication(@config, params("+37200000266", "60001019939"))

    assert %SessionStatus{state: "COMPLETE", end_result: "NOT_MID_CLIENT"} = poll(id)
  end

  test "every negative demo number ends with its documented result" do
    for {phone, code, result} <- [
          {"+37207110066", "60001019947", "DELIVERY_ERROR"},
          {"+37201100266", "60001019950", "USER_CANCELLED"},
          {"+37201200266", "60001019972", "SIM_ERROR"},
          {"+37213100266", "60001019983", "PHONE_ABSENT"},
          {"+37266000266", "50001018908", "TIMEOUT"},
          {"+37060000266", "50001018832", "NOT_MID_CLIENT"}
        ] do
      {:ok, id} = MobileId.start_authentication(@config, params(phone, code))

      assert %SessionStatus{state: "COMPLETE", end_result: ^result} = poll(id), phone
    end
  end

  test "an unknown session is :not_found, an unknown relying party :unauthorized" do
    assert {:error, :not_found} =
             MobileId.get_session_status(@config, "00000000-0000-4000-8000-000000000099", 1_000)

    unknown = %{@config | relying_party_uuid: "00000000-0000-0000-0000-000000000001"}

    assert {:error, :unauthorized} =
             MobileId.start_authentication(unknown, params("+37200000766", "60001019906"))
  end

  test "the host presents exactly the bundled demo pin" do
    {:ok, [pin]} = PhoenixKitAuthSmartID.Trust.tls_pins(:demo, method: :mobile_id)

    {:ok, socket} =
      :ssl.connect(~c"tsp.demo.sk.ee", 443,
        verify: :verify_peer,
        cacerts: :public_key.cacerts_get(),
        server_name_indication: ~c"tsp.demo.sk.ee",
        customize_hostname_check: [match_fun: :public_key.pkix_verify_hostname_match_fun(:https)]
      )

    {:ok, presented} = :ssl.peercert(socket)
    :ssl.close(socket)

    assert presented == pin
  end
end
