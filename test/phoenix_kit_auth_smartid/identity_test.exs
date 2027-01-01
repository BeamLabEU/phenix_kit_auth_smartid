defmodule PhoenixKitAuthSmartID.IdentityTest do
  use ExUnit.Case, async: true

  alias PhoenixKitAuthSmartID.Identity
  alias PhoenixKitAuthSmartID.Schemas.LinkedIdentity

  @lib Path.expand("../../lib", __DIR__)

  test "inspect leaves out the canonical form (it contains the personal code)" do
    identity = %Identity{
      canonical: "PNOEE-40404040009",
      country: "EE",
      given_name: "OK",
      surname: "TEST",
      certificate_level: "QUALIFIED",
      environment: :demo
    }

    shown = inspect(identity)

    refute shown =~ "40404040009"
    refute shown =~ "PNOEE"
    refute shown =~ "canonical"
    assert shown =~ "environment: :demo"
  end

  test "the method defaults to Smart-ID and is shown (it is no secret)" do
    identity = %Identity{
      canonical: "PNOEE-40404040009",
      country: "EE",
      certificate_level: "QUALIFIED",
      environment: :demo
    }

    assert identity.method == :smart_id
    assert inspect(identity) =~ "method: :smart_id"
    assert inspect(%{identity | method: :mobile_id}) =~ "method: :mobile_id"
  end

  # A crash report of a process that holds an identity (the poller keeps the
  # verified one in its state) prints the state at :error level, whatever the
  # host's Logger level is.
  test "inspect leaves out the names and the country of the certificate" do
    identity = %Identity{
      canonical: "PNOEE-40404040009",
      country: "EE",
      given_name: "Zephyrinelle",
      surname: "Quillfeatherton",
      certificate_level: "QUALIFIED",
      environment: :demo
    }

    shown = inspect(identity, limit: :infinity)

    for value <- ["Zephyrinelle", "Quillfeatherton", "\"EE\"", "40404040009"] do
      refute shown =~ value, "#{value} is in #{shown}"
    end

    assert shown =~ "QUALIFIED"
  end

  test "inspect of a changeset of a linked identity leaves them out too" do
    changes = %{
      identity_hash: "v1:zzhash",
      given_name: "ZZGIVEN",
      surname: "ZZSURNAME",
      country: "ZZ"
    }

    shown = inspect(Ecto.Changeset.change(%LinkedIdentity{}, changes), limit: :infinity)

    assert shown =~ "redacted"
    for value <- Map.values(changes), do: refute(shown =~ value)
  end

  test "inspect of a linked identity leaves out the hash, the names and the country" do
    row = %LinkedIdentity{
      identity_hash: "v1:abcdef0123456789",
      environment: :demo,
      method: :smart_id,
      country: "EE",
      given_name: "Zephyrinelle",
      surname: "Quillfeatherton",
      certificate_level: "QUALIFIED"
    }

    shown = inspect(row, limit: :infinity)

    for value <- ["abcdef0123456789", "Zephyrinelle", "Quillfeatherton", "\"EE\""] do
      refute shown =~ value, "#{value} is in #{shown}"
    end

    assert shown =~ "QUALIFIED"
  end

  test "an identity cannot be built without a canonical form, country, level or environment" do
    assert_raise ArgumentError, fn -> struct!(Identity, country: "EE") end
  end

  # Ways to build or rewrite an %Identity{} outside the verifier: the struct
  # literal, an `as:` alias of the module (which hides the literal), struct and
  # struct!, __struct__, and updating or putting the verified fields of an
  # existing one. A source-level backstop, not a proof.
  @forbidden ~r/(%(PhoenixKitAuthSmartID\.)?Identity\s*\{|Identity,\s*as:|struct!?\(\s*(PhoenixKitAuthSmartID\.)?Identity|__struct__|\|\s*(canonical|country|certificate_level|environment):|Map\.(put|merge|replace!?|update!?)\([^)]*:(canonical|country|certificate_level))/

  test "only the verifier constructs identities (structural check on the sources)" do
    offenders =
      for path <- Path.wildcard(Path.join(@lib, "**/*.ex")),
          Path.basename(path) not in ["verifier.ex", "identity.ex"],
          source = File.read!(path),
          identity_related?(source),
          do: Path.relative_to(path, @lib)

    assert offenders == []
  end

  defp identity_related?(source), do: Regex.match?(@forbidden, source)

  test "the structural check does catch the usual ways around the verifier" do
    for bypass <- [
          "%PhoenixKitAuthSmartID.Identity{canonical: \"x\"}",
          "alias PhoenixKitAuthSmartID.Identity, as: I",
          "%{identity | canonical: \"PNOEE-1\"}",
          "struct!(Identity, canonical: x)",
          "Map.put(identity, :canonical, x)"
        ] do
      assert identity_related?(bypass), "not caught: #{bypass}"
    end

    refute identity_related?("alias PhoenixKitAuthSmartID.Identity\n def f(i), do: i.country")
  end

  test "the verifier is where it happens: it does construct the struct" do
    source = File.read!(Path.join(@lib, "phoenix_kit_auth_smartid/verifier.ex"))
    assert source =~ ~r/%Identity\s*\{/
  end
end
