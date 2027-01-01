defmodule PhoenixKitAuthSmartID.Web.WatchTest do
  use PhoenixKitAuthSmartID.DataCase, async: false

  import ExUnit.CaptureLog

  alias Ecto.Adapters.SQL.Sandbox
  alias PhoenixKitAuthSmartID.Web.Watch

  # The pages ask for it on their failure path, which must not raise a second time.
  test "confirmed_token/2 has nothing to give when the database cannot be read" do
    Sandbox.mode(Repo, :manual)

    log =
      capture_log(fn ->
        assert Watch.confirmed_token(:crypto.hash(:sha256, "a browser"), :smart_id) == :none
      end)

    assert log =~ "a confirmed sign-in could not be looked up (DBConnection.OwnershipError)"
  end
end
