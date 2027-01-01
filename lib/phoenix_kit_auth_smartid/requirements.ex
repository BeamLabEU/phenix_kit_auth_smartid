defmodule PhoenixKitAuthSmartID.Requirements do
  @moduledoc false
  # What the module needs of the runtime, checked while it is compiled so that a
  # host on an older release reads why instead of failing in its first sign-in.

  @min_otp 28

  @doc """
  Raises unless `release` (default: the running one) is Erlang/OTP 28 or later.
  The TLS pin check is a `verify_fun` that takes the original bytes of the
  certificate, and the certificate records of `:public_key` are those of OTP 28.
  """
  @spec check_otp!(String.t()) :: :ok
  def check_otp!(release \\ System.otp_release()) do
    case Integer.parse(release) do
      {otp, _rest} when otp >= @min_otp ->
        :ok

      _ ->
        raise "phoenix_kit_auth_smartid needs Erlang/OTP #{@min_otp} or later, and this is " <>
                "OTP #{release}. Its TLS certificate pinning does not work on older releases."
    end
  end
end
