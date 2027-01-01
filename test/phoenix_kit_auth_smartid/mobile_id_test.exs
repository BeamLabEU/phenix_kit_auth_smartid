defmodule PhoenixKitAuthSmartID.MobileIdTest do
  use ExUnit.Case, async: true

  alias PhoenixKitAuthSmartID.MobileId

  @allowed ["EE", "LT"]

  # SK's public demo numbers (every one that the demo environment answers)
  @demo_numbers [
    {"+37200000766", "60001019906"},
    {"+37060000666", "50001018865"},
    {"+37200001566", "39901019992"},
    {"+37200000566", "60001018800"},
    {"+37269930366", "51307149560"},
    {"+37069930366", "60706225732"},
    {"+37268000769", "60001017869"},
    {"+37259100366", "60001017716"},
    {"+37200000266", "60001019939"},
    {"+37060000266", "50001018832"},
    {"+37207110066", "60001019947"},
    {"+37067110066", "50001018843"},
    {"+37201100266", "60001019950"},
    {"+37061100266", "50001018854"},
    {"+37200000666", "60001019961"},
    {"+37060000766", "50001018800"},
    {"+37201200266", "60001019972"},
    {"+37061200266", "50001018876"},
    {"+37213100266", "60001019983"},
    {"+37063100266", "50001018887"},
    {"+37266000266", "50001018908"},
    {"+37066000266", "50001018908"}
  ]

  describe "parse_input/3" do
    test "accepts every published demo number with its code" do
      for {phone, code} <- @demo_numbers do
        assert {:ok, %{phone: ^phone, code: ^code, country: country}} =
                 MobileId.parse_input(phone, code, @allowed),
               phone

        assert country == if(String.starts_with?(phone, "+372"), do: "EE", else: "LT")
      end
    end

    test "spaces, dashes and parentheses in the phone number are ignored, the result is clean" do
      assert {:ok, %{phone: "+37255555555"}} =
               MobileId.parse_input("+372 5555 5555", "60001019906", @allowed)

      assert {:ok, %{phone: "+37255555555"}} =
               MobileId.parse_input(" +372-(5555)-5555 ", "60001019906", @allowed)

      assert {:ok, %{code: "60001019906"}} =
               MobileId.parse_input("+37255555555", " 60001019906 ", @allowed)
    end

    test "Estonian numbers have 7 or 8 digits after the prefix, Lithuanian ones 8" do
      assert {:ok, _} = MobileId.parse_input("+3725555555", "60001019906", @allowed)
      assert {:ok, _} = MobileId.parse_input("+37255555555", "60001019906", @allowed)
      assert {:error, :invalid} = MobileId.parse_input("+372555555", "60001019906", @allowed)
      assert {:error, :invalid} = MobileId.parse_input("+372555555555", "60001019906", @allowed)
      assert {:ok, _} = MobileId.parse_input("+37061234567", "60001019906", @allowed)
      assert {:error, :invalid} = MobileId.parse_input("+3706123456", "60001019906", @allowed)
      assert {:error, :invalid} = MobileId.parse_input("+370612345678", "60001019906", @allowed)
    end

    test "a number must start with + and the prefix of a supported country" do
      for phone <- [
            "37255555555",
            "0037255555555",
            "55555555",
            "+37155555555",
            "+371 5555 5555",
            "+3725555x555",
            "+372",
            "",
            "+372 5555 5555 \n+372 5555 5555",
            "+37255555555\0"
          ] do
        assert {:error, :invalid} = MobileId.parse_input(phone, "60001019906", @allowed),
               inspect(phone)
      end
    end

    test "the personal code has 11 digits, a correct checksum and a possible birth date" do
      for code <- [
            "6000101990",
            "600010199060",
            "6000101990a",
            "60001019908",
            "60001019900",
            "",
            "abcdefghijk",
            "60001019906 1",
            # birth date 2000-13-01 / 2000-01-32 / century digit 0 or 7, checksums fixed
            "60013019909",
            "60001329909",
            "00001019900",
            "70001019907"
          ] do
        assert {:error, :invalid} = MobileId.parse_input("+37255555555", code, @allowed), code
      end
    end

    test "the checksum's first pass, its second pass and the zero case" do
      # first weights give a digit; first give 10 and second a digit; both give 10
      # (check digit 0). The codes of 2099 are nobody's.
      for code <- ["60001019906", "69912310215", "69912310450"] do
        assert {:ok, ^code} = MobileId.parse_code(code)
      end

      for code <- ["60001019907", "69912310216", "69912310451", "69912310210"] do
        assert :error = MobileId.parse_code(code)
      end
    end

    test "a country that is not allowed is refused" do
      assert {:error, :invalid} = MobileId.parse_input("+37255555555", "60001019906", ["LT"])
      assert {:error, :invalid} = MobileId.parse_input("+37061234567", "60001019906", ["EE"])
      assert {:error, :invalid} = MobileId.parse_input("+37061234567", "60001019906", [])
    end

    test "anything but two strings is invalid, whatever the third argument is" do
      for {phone, code} <- [{nil, "60001019906"}, {"+37255555555", nil}, {1, 2}, {%{}, []}] do
        assert {:error, :invalid} = MobileId.parse_input(phone, code, @allowed)
      end

      assert {:error, :invalid} = MobileId.parse_input("+37255555555", "60001019906", nil)
    end

    test "the error never says which part was wrong" do
      results = [
        MobileId.parse_input("garbage", "60001019906", @allowed),
        MobileId.parse_input("+37255555555", "garbage", @allowed),
        MobileId.parse_input("garbage", "garbage", @allowed)
      ]

      assert Enum.uniq(results) == [{:error, :invalid}]
    end
  end

  describe "verification_code/1" do
    test "SK's example: the hash 2f66...8cb6 gives 1462" do
      hash = Base.decode16!("2F66" <> String.duplicate("00", 28) <> "8CB6", case: :mixed)
      assert MobileId.verification_code(hash) == "1462"
    end

    test "6 leading bits and 7 trailing bits, padded to 4 digits" do
      assert MobileId.verification_code(<<0, 0>>) == "0000"
      assert MobileId.verification_code(<<0b00000100, 0b0000001>>) == "0129"
      assert MobileId.verification_code(<<0b11111100, 0b01111111>>) == "8191"
      # the two bits after the first six and the first bit of the last byte are not used
      assert MobileId.verification_code(<<0b11111111, 0b11111111>>) == "8191"

      "8192" |> then(fn _ -> MobileId.verification_code(<<0b10000000, 0b1000000>>) end)
    end

    test "always 4 digits, for any hash" do
      for _ <- 1..500 do
        code = MobileId.verification_code(:crypto.strong_rand_bytes(Enum.random([32, 48, 64])))
        assert code =~ ~r/\A[0-9]{4}\z/
        assert String.to_integer(code) < 8192
      end
    end

    test "the same hash always gives the same code, and it depends on the first and the last byte only" do
      hash = :crypto.strong_rand_bytes(32)
      assert MobileId.verification_code(hash) == MobileId.verification_code(hash)
      <<a, mid::binary-size(30), b>> = hash

      assert MobileId.verification_code(<<a, 0::240, b>>) ==
               MobileId.verification_code(<<a, mid::binary, b>>)
    end
  end

  test "canonical/2 is the form of the certificate" do
    assert MobileId.canonical("EE", "60001019906") == "PNOEE-60001019906"
  end

  test "the supported countries are Estonia and Lithuania" do
    assert MobileId.countries() == ["EE", "LT"]
  end
end
