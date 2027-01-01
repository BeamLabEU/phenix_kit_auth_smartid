defmodule PhoenixKitAuthSmartID.IdentityHashTest do
  use ExUnit.Case, async: true

  alias PhoenixKitAuthSmartID.Identity
  alias PhoenixKitAuthSmartID.IdentityHash

  @key "0123456789abcdef0123456789abcdef"

  # Computed outside Elixir, twice (openssl and Python hmac):
  #   printf 'demo|PNOEE-40404040009' | openssl dgst -sha256 -hmac 0123456789abcdef0123456789abcdef
  @demo_vector "v1:cc2edf0160a004c8a7c412066d90361bb5aff46f060e2f1f280a616426e467db"
  @prod_vector "v1:d9d4fe81fc00e2562b4087c2b276db5daa18d46001777165911f1d0c0a4257ba"

  test "the format is v1: and lowercase hex of HMAC-SHA256 over env|canonical" do
    assert {:ok, "v1:" <> hex} = IdentityHash.compute(:demo, "PNOEE-40404040009", @key)
    assert hex =~ ~r/\A[0-9a-f]{64}\z/

    expected =
      :crypto.mac(:hmac, :sha256, @key, "demo|PNOEE-40404040009") |> Base.encode16(case: :lower)

    assert hex == expected
  end

  test "matches independently computed values" do
    assert {:ok, @demo_vector} = IdentityHash.compute(:demo, "PNOEE-40404040009", @key)
    assert {:ok, @prod_vector} = IdentityHash.compute(:prod, "PNOEE-40404040009", @key)
  end

  test "the environment is part of the input: demo and prod never collide" do
    {:ok, demo} = IdentityHash.compute(:demo, "PNOEE-40404040009", @key)
    {:ok, prod} = IdentityHash.compute(:prod, "PNOEE-40404040009", @key)
    refute demo == prod
  end

  test "another identity or another key gives another hash" do
    {:ok, base} = IdentityHash.compute(:demo, "PNOEE-40404040009", @key)
    {:ok, other_id} = IdentityHash.compute(:demo, "PNOEE-60001017869", @key)
    {:ok, other_key} = IdentityHash.compute(:demo, "PNOEE-40404040009", @key <> "x")
    assert Enum.uniq([base, other_id, other_key]) |> length() == 3
  end

  test "an identity struct hashes like its environment and canonical form" do
    identity = %Identity{
      canonical: "PNOLV-040404-10003",
      country: "LV",
      certificate_level: "QUALIFIED",
      environment: :prod
    }

    assert IdentityHash.compute(identity, @key) ==
             IdentityHash.compute(:prod, "PNOLV-040404-10003", @key)
  end

  test "a missing, empty or non-binary key is refused" do
    assert {:error, :bad_key} = IdentityHash.compute(:demo, "PNOEE-1", nil)
    assert {:error, :bad_key} = IdentityHash.compute(:demo, "PNOEE-1", "")
    assert {:error, :bad_key} = IdentityHash.compute(:demo, "PNOEE-1", "short")
    assert {:error, :bad_key} = IdentityHash.compute(:demo, "PNOEE-1", binary_part(@key, 0, 31))
    assert {:ok, _} = IdentityHash.compute(:demo, "PNOEE-1", @key)
    assert {:error, :bad_key} = IdentityHash.compute(:demo, "PNOEE-1", :secret)
  end

  test "unknown environments and non-binary identities are refused" do
    assert {:error, :bad_input} = IdentityHash.compute(:staging, "PNOEE-1", @key)
    assert {:error, :bad_input} = IdentityHash.compute(:demo, nil, @key)
  end
end
