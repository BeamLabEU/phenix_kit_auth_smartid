defmodule PhoenixKitAuthSmartID.Test.RefusingProbe do
  @moduledoc false
  # The default `:readiness_probe` of the suite (config/test.exs): production's
  # OCSP responder is never contacted by a test.

  @spec probe(atom()) :: {:error, :ocsp_unreachable}
  def probe(_method), do: {:error, :ocsp_unreachable}
end
