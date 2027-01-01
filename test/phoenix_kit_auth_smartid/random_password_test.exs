defmodule PhoenixKitAuthSmartID.RandomPasswordTest do
  # The password of an account made by a first sign-in is told to nobody, but core
  # judges it by the host's own policy: a policy it misses would refuse the sign-up.
  use PhoenixKitAuthSmartID.DataCase

  alias PhoenixKit.Users.Auth
  alias PhoenixKitAuthSmartID.SignUp

  @policies [
    [],
    [
      require_uppercase: true,
      require_lowercase: true,
      require_digit: true,
      require_special: true
    ],
    [max_length: 12, require_uppercase: true, require_digit: true, require_special: true],
    [min_length: 48, max_length: 64]
  ]

  setup do
    before = Application.get_env(:phoenix_kit, :password_requirements)

    on_exit(fn ->
      if before,
        do: Application.put_env(:phoenix_kit, :password_requirements, before),
        else: Application.delete_env(:phoenix_kit, :password_requirements)
    end)
  end

  test "core accepts it under every policy a host can set" do
    for policy <- @policies do
      Application.put_env(:phoenix_kit, :password_requirements, policy)

      for _ <- 1..5 do
        attrs = %{
          "email" => "policy-#{System.unique_integer([:positive])}@example.com",
          "password" => SignUp.random_password()
        }

        assert {:ok, _} = Auth.register_user(attrs, nil, first_owner: :deny), inspect(policy)
      end
    end
  end

  test "has the length the policy allows, and is never the same" do
    assert String.length(SignUp.random_password([])) == 32
    assert String.length(SignUp.random_password(max_length: 12)) == 12
    assert String.length(SignUp.random_password(min_length: 48)) == 48

    passwords = for _ <- 1..200, do: SignUp.random_password([])
    assert passwords |> Enum.uniq() |> length() == 200
  end
end
