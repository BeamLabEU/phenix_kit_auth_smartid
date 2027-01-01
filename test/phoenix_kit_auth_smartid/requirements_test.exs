defmodule PhoenixKitAuthSmartID.RequirementsTest do
  use ExUnit.Case, async: true

  alias PhoenixKitAuthSmartID.Requirements

  test "OTP 28 and later are accepted, the running one included" do
    assert Requirements.check_otp!() == :ok
    assert Requirements.check_otp!("28") == :ok
    assert Requirements.check_otp!("29") == :ok
    assert Requirements.check_otp!("30-rc1") == :ok
  end

  test "an older release is told what is needed" do
    for release <- ["27", "26", "R16B03"] do
      error = assert_raise RuntimeError, fn -> Requirements.check_otp!(release) end
      assert error.message =~ "needs Erlang/OTP 28"
      assert error.message =~ "OTP #{release}"
    end
  end
end
