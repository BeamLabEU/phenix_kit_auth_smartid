defmodule PhoenixKitAuthSmartID.Fixtures do
  @moduledoc false
  # Loads the recordings in test/fixtures (made by scripts/record_demo.exs
  # against SK's public demo environment) as plain data for the tests.

  alias PhoenixKitAuthSmartID.DeviceLink.Params
  alias PhoenixKitAuthSmartID.Verifier.Expectation

  @dir Path.expand("../fixtures", __DIR__)

  @allowed ["EE", "LV", "LT"]

  def names do
    @dir
    |> Path.join("*.json")
    |> Path.wildcard()
    |> Enum.map(&Path.basename(&1, ".json"))
    |> Enum.sort()
  end

  def load(name) do
    raw = @dir |> Path.join(name <> ".json") |> File.read!() |> JSON.decode!()
    {:ok, recorded_at, 0} = DateTime.from_iso8601(raw["recorded_at"])

    %{
      name: name,
      recorded_at: recorded_at,
      response: raw["response"],
      expectation: expectation(raw),
      link: raw["link"],
      link_params: link_params(raw)
    }
  end

  def expectation(raw) do
    attempt = raw["attempt"]

    %Expectation{
      environment: environment(raw),
      rp_challenge: attempt["rp_challenge"],
      interactions: attempt["interactions"],
      rp_name: attempt["rp_name"],
      flow_types: attempt["flow_types"],
      callback_url: attempt["callback_url"],
      allowed_countries: @allowed
    }
  end

  defp environment(%{"environment" => "demo"}), do: :demo
  defp environment(%{"environment" => "prod"}), do: :prod

  defp link_params(raw) do
    link = raw["link"]
    attempt = raw["attempt"]

    %Params{
      type: :qr,
      environment: environment(raw),
      device_link_base: link["device_link_base"],
      session_token: link["session_token"],
      session_secret: link["session_secret"],
      rp_challenge: attempt["rp_challenge"],
      rp_name: attempt["rp_name"],
      interactions: attempt["interactions"],
      elapsed_seconds: link["elapsed_seconds"]
    }
  end
end
