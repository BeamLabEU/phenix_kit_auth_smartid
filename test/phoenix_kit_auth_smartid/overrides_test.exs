defmodule PhoenixKitAuthSmartID.OverridesTest do
  use ExUnit.Case, async: true

  alias PhoenixKitAuthSmartID.Overrides

  test "only an explicit true switches the seams on" do
    assert Overrides.allowed?(true)

    for flag <- [false, nil, "true", 1, :yes, []], do: refute(Overrides.allowed?(flag))
  end

  test "this repository's test environment has them on" do
    assert Overrides.allowed?()
    assert Application.get_env(:phoenix_kit_auth_smartid, :allow_test_overrides) == true
  end

  # The flag is compiled in, so the "off" branch of the callers cannot be run in
  # this suite (it was run by hand against a MIX_ENV=dev build). This is a
  # structural backstop: the three seams still consult the gate.
  test "the verifier trust option and the client base_url/cacerts consult the gate" do
    lib = Path.expand("../../lib/phoenix_kit_auth_smartid", __DIR__)

    assert File.read!(Path.join(lib, "verifier.ex")) =~ ~r/if Overrides\.allowed\?\(\)/
    assert File.read!(Path.join(lib, "client/transport.ex")) =~ ~r/if\(Overrides\.allowed\?\(\)/
  end

  test "the readiness probe seam is closed unless the package was compiled with the flag" do
    # the suite's config puts a probe in the application environment; with the
    # flag off (as in every host) the seam must not hand it out
    assert is_function(Application.get_env(:phoenix_kit_auth_smartid, :readiness_probe), 1)
    assert is_function(Overrides.readiness_probe(true), 1)

    for flag <- [false, nil, "true", 1, :yes, []],
        do: assert(Overrides.readiness_probe(flag) == nil)
  end

  test "no other configuration file switches the flag on" do
    config = File.read!(Path.expand("../../config/config.exs", __DIR__))

    assert config =~ "if config_env() == :test do"
    assert length(Regex.scan(~r/allow_test_overrides/, config)) == 1
  end
end
