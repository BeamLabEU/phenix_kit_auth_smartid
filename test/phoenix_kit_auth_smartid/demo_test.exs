defmodule PhoenixKitAuthSmartID.DemoTest do
  # Talks to SK's public demo environment and its mock service. Excluded by
  # default; run with `mix test --include demo`.
  use ExUnit.Case, async: false

  alias PhoenixKitAuthSmartID.DemoSession
  alias PhoenixKitAuthSmartID.Verifier

  @moduletag :demo
  @moduletag timeout: 180_000

  test "the demo environment accepts our device link and the verifier accepts its response" do
    run = DemoSession.run()

    assert run.mock_status == 200
    assert run.response["state"] == "COMPLETE"
    assert get_in(run.response, ["result", "endResult"]) == "OK"

    assert {:ok, identity} = Verifier.verify(run.response, run.expectation, DateTime.utc_now())
    assert identity.canonical == "PNOEE-40404040009"
  end

  test "a response for another attempt does not verify against this attempt's stored data" do
    first = DemoSession.run()
    second = DemoSession.run()

    assert {:ok, _} = Verifier.verify(first.response, first.expectation, DateTime.utc_now())

    assert {:error, :signature_invalid} =
             Verifier.verify(first.response, second.expectation, DateTime.utc_now())
  end

  test "each recorded country works live" do
    for {doc, canonical} <- [
          {"PNOLT-40404040009-MOCK-Q", "PNOLT-40404040009"},
          {"PNOLV-040404-10003-DEMO-Q", "PNOLV-040404-10003"}
        ] do
      run = DemoSession.run(doc, "SHA-384")

      assert {:ok, %{canonical: ^canonical}} =
               Verifier.verify(run.response, run.expectation, DateTime.utc_now())
    end
  end
end
