defmodule PhoenixKitAuthSmartID.Verifier.SubjectTest do
  use ExUnit.Case, async: true

  alias PhoenixKitAuthSmartID.Verifier.Subject

  @allowed ["EE", "LV", "LT"]

  defp attrs(overrides \\ []) do
    Map.merge(
      %{serial: ["PNOEE-40404040009"], country: ["EE"], given_name: ["OK"], surname: ["TEST"]},
      Map.new(overrides)
    )
  end

  test "a prefixed serial number gives the canonical form" do
    assert {:ok,
            %{canonical: "PNOEE-40404040009", country: "EE", given_name: "OK", surname: "TEST"}} =
             Subject.identity(attrs(), @allowed)
  end

  test "Latvian codes keep their hyphen" do
    assert {:ok, %{canonical: "PNOLV-040404-10003"}} =
             Subject.identity(attrs(serial: ["PNOLV-040404-10003"], country: ["LV"]), @allowed)
  end

  test "a bare code is completed from C" do
    assert {:ok, %{canonical: "PNOLT-40404040009"}} =
             Subject.identity(attrs(serial: ["40404040009"], country: ["LT"]), @allowed)

    assert {:ok, %{canonical: "PNOLV-040404-10003"}} =
             Subject.identity(attrs(serial: ["040404-10003"], country: ["LV"]), @allowed)
  end

  test "only the PNO type is accepted" do
    for serial <- ["PASEE-AB123456", "IDCEE-40404040009", "TINEE-1234", "XYZEE-1"] do
      assert {:error, :identity_type_not_allowed} =
               Subject.identity(attrs(serial: [serial]), @allowed)
    end
  end

  test "the country in the code must equal C" do
    assert {:error, :country_mismatch} =
             Subject.identity(attrs(serial: ["PNOLV-040404-10003"], country: ["EE"]), @allowed)

    assert {:error, :country_mismatch} =
             Subject.identity(attrs(serial: ["PNOEE-40404040009"], country: ["LT"]), @allowed)
  end

  test "C must be in the allowed list" do
    assert {:error, :country_not_allowed} =
             Subject.identity(attrs(serial: ["PNOBE-04040400287"], country: ["BE"]), @allowed)

    assert {:error, :country_not_allowed} = Subject.identity(attrs(), [])

    assert {:ok, _} =
             Subject.identity(attrs(serial: ["PNOBE-04040400287"], country: ["BE"]), ["BE"])
  end

  test "malformed serial numbers" do
    for serial <- [
          "",
          "PNOEE-",
          "PNOEE-4040|4040",
          "pnoee-40404040009",
          "PNO-40404040009",
          "PNOEE40404040009",
          " PNOEE-1",
          "PNOEE-1\n",
          "abc"
        ] do
      assert {:error, :bad_identity} = Subject.identity(attrs(serial: [serial]), @allowed)
    end
  end

  test "malformed countries" do
    for country <- ["", "ee", "EEE", "E", "E1"] do
      assert {:error, :bad_identity} =
               Subject.identity(attrs(country: [country]), [country, "EE"])
    end
  end

  test "missing and duplicated attributes" do
    assert {:error, :bad_identity} = Subject.identity(attrs(serial: []), @allowed)
    assert {:error, :bad_identity} = Subject.identity(attrs(country: []), @allowed)

    assert {:error, :bad_identity} =
             Subject.identity(attrs(serial: ["PNOEE-1", "PNOEE-2"]), @allowed)

    assert {:error, :bad_identity} = Subject.identity(attrs(country: ["EE", "EE"]), @allowed)
    assert {:error, :bad_identity} = Subject.identity(attrs(given_name: ["A", "B"]), @allowed)
    assert {:error, :bad_identity} = Subject.identity(attrs(surname: ["A", "B"]), @allowed)
  end

  test "names are optional" do
    assert {:ok, %{given_name: nil, surname: nil}} =
             Subject.identity(attrs(given_name: [], surname: []), @allowed)
  end

  test "garbage input" do
    assert {:error, :bad_identity} = Subject.identity(%{}, @allowed)
    assert {:error, :bad_identity} = Subject.identity(nil, @allowed)
    assert {:error, :bad_identity} = Subject.identity(attrs(), nil)
  end

  test "require_pno: the prefix must be there, a bare code is not completed from C" do
    assert {:ok, %{canonical: "PNOEE-60001019906"}} =
             Subject.identity(attrs(serial: ["PNOEE-60001019906"]), @allowed, require_pno: true)

    assert {:error, :bad_identity} =
             Subject.identity(attrs(serial: ["60001019906"]), @allowed, require_pno: true)

    assert {:error, :identity_type_not_allowed} =
             Subject.identity(attrs(serial: ["PASEE-60001019906"]), @allowed, require_pno: true)

    # without the option nothing changes
    assert {:ok, %{canonical: "PNOEE-60001019906"}} =
             Subject.identity(attrs(serial: ["60001019906"]), @allowed)
  end
end
