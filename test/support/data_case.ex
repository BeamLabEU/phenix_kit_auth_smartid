defmodule PhoenixKitAuthSmartID.DataCase do
  @moduledoc """
  Tests that use the database: SQL sandbox per test, `:integration` tag
  (test_helper.exs fails the whole run when the database is unreachable, so the
  tag never excludes anything silently), and user fixtures.
  """

  use ExUnit.CaseTemplate

  alias Ecto.Adapters.SQL.Sandbox
  alias PhoenixKit.Users.Auth
  alias PhoenixKit.Users.Roles
  alias PhoenixKitAuthSmartID.Test.Repo

  using do
    quote do
      @moduletag :integration
      @moduletag :capture_log

      import Ecto.Query
      import PhoenixKitAuthSmartID.DataCase

      alias PhoenixKitAuthSmartID.Test.Repo
    end
  end

  setup tags do
    pid = Sandbox.start_owner!(Repo, shared: not tags[:async])

    on_exit(fn ->
      # a mail task of this test must not meet the connection of the next
      unless tags[:async], do: mails_sent()
      Sandbox.stop_owner(pid)
    end)

    # Settings are cached per node and the sandbox rolls the table back, so a
    # value from an earlier test would be served from the cache.
    PhoenixKit.Cache.clear(:settings)
    :ok
  end

  @doc """
  The production checklist on a day the bundled pins are valid, whatever today is. For a
  test, or as a setup.
  """
  def while_the_pins_are_valid(_context \\ %{}) do
    previous = Application.get_env(:phoenix_kit_auth_smartid, :test_flow)
    clock = fn -> ~U[2027-01-01 12:00:00Z] end
    Application.put_env(:phoenix_kit_auth_smartid, :test_flow, clock: clock)

    on_exit(fn ->
      if previous,
        do: Application.put_env(:phoenix_kit_auth_smartid, :test_flow, previous),
        else: Application.delete_env(:phoenix_kit_auth_smartid, :test_flow)
    end)
  end

  @doc """
  Waits until every task of the module that runs now has ended: a mail is sent by one
  (`PhoenixKitAuthSmartID.MailTask`), after the call or the request that caused it. Call it
  before looking for a mail, and above all before saying that there is none.
  """
  def mails_sent do
    refs =
      for pid <- Task.Supervisor.children(PhoenixKitAuthSmartID.TaskSupervisor),
          do: Process.monitor(pid)

    for ref <- refs do
      receive do
        {:DOWN, ^ref, :process, _pid, _reason} -> :ok
      after
        5_000 -> ExUnit.Assertions.flunk("a task of the module did not end")
      end
    end

    :ok
  end

  @doc """
  From here to the end of the test no setting can be read, while accounts and roles still
  can: what a caller does with a failed read is then seen, and not the failure of something
  before it. It is core's own switch for that (`:update_mode`), and it does what a failed
  read does: what is cached is still answered. `cached: false` empties the cache too.
  """
  def settings_unreadable(opts \\ []) do
    previous = Application.get_env(:phoenix_kit, :update_mode, false)
    ExUnit.Callbacks.on_exit(fn -> settings_readable(previous) end)
    Application.put_env(:phoenix_kit, :update_mode, true)
    unless Keyword.get(opts, :cached, true), do: PhoenixKit.Cache.clear(:settings)
    :ok
  end

  @doc "Ends `settings_unreadable/1`."
  def settings_readable(update_mode \\ false),
    do: Application.put_env(:phoenix_kit, :update_mode, update_mode)

  @prefix Application.compile_env(:phoenix_kit, :prefix) || "public"

  @doc "The Postgres schema of this run (`SMART_ID_TEST_PREFIX`, `public` by default)."
  def prefix, do: @prefix

  @doc """
  The qualified name of a table, for a test's own SQL. In a prefixed run the search path
  does not lead to this module's tables (`test_helper.exs`).
  """
  def table(name), do: "#{@prefix}.#{name}"

  @doc "A plain registered user (no Owner or Admin role)."
  def user_fixture do
    {:ok, user} =
      Auth.register_user(
        %{
          "email" => "smart-id-#{System.unique_integer([:positive])}@example.com",
          "password" => "password1234567"
        },
        nil,
        first_owner: :deny
      )

    user
  end

  @doc "A plain user whose e-mail address is confirmed (the pages behind sign-in need it)."
  def confirmed_user_fixture do
    {:ok, user} = Auth.admin_confirm_user(user_fixture())
    user
  end

  def admin_fixture do
    user = user_fixture()
    {:ok, _} = Roles.assign_role(user, "Admin")
    user
  end

  def owner_fixture do
    user = user_fixture()
    {:ok, _} = Roles.grant_owner(user)
    user
  end

  @doc """
  A verified-identity struct as the verifier would hand it over, with a personal
  code that is unique per call (synthetic, never a real one).
  """
  def identity_fixture(overrides \\ []) do
    code =
      "3#{System.unique_integer([:positive]) |> Integer.to_string() |> String.pad_leading(10, "0")}"

    base = %PhoenixKitAuthSmartID.Identity{
      canonical: "PNOEE-#{code}",
      country: "EE",
      given_name: "TESTA",
      surname: "SMART",
      certificate_level: "QUALIFIED",
      environment: :demo
    }

    struct!(base, overrides)
  end

  @doc """
  A Mobile-ID session as the flow hands it to `Attempts.create_mobile_id/2`: a
  fresh random hash, and the keyed identity hash of `canonical` (default: a
  unique synthetic one) in `environment`.
  """
  def mobile_id_session_fixture(overrides \\ []) do
    n = System.unique_integer([:positive])

    canonical =
      Keyword.get(overrides, :canonical, "PNOEE-6000#{String.pad_leading("#{n}", 7, "0")}")

    environment = Keyword.get(overrides, :environment, :demo)
    {:ok, key} = PhoenixKitAuthSmartID.Settings.identity_key()
    {:ok, expected} = PhoenixKitAuthSmartID.IdentityHash.compute(environment, canonical, key)

    base = %PhoenixKitAuthSmartID.Client.MobileIdSession{
      session_id: "mid-session-#{n}",
      hash: :crypto.strong_rand_bytes(32),
      hash_type: :sha256,
      expected_identity_hash: expected,
      rp_name: "DEMO"
    }

    struct!(base, Keyword.drop(overrides, [:canonical, :environment]))
  end

  @doc """
  A valid (checksummed) Estonian-format personal code, different on every call.
  Synthetic: the year of birth is 2099, so it is nobody's, and the serial number
  counts up.
  """
  def personal_code_fixture do
    n = System.unique_integer([:positive])
    month = rem(n, 12) + 1
    day = rem(div(n, 12), 28) + 1
    serial = rem(div(n, 336), 1000)

    base =
      "699" <>
        String.pad_leading("#{month}", 2, "0") <>
        String.pad_leading("#{day}", 2, "0") <> String.pad_leading("#{serial}", 3, "0")

    base <> check_digit(base)
  end

  defp check_digit(base) do
    digits = for <<c <- base>>, do: c - ?0

    sum = fn weights ->
      digits |> Enum.zip(weights) |> Enum.map(fn {d, w} -> d * w end) |> Enum.sum() |> rem(11)
    end

    case sum.([1, 2, 3, 4, 5, 6, 7, 8, 9, 1]) do
      10 ->
        case sum.([3, 4, 5, 6, 7, 8, 9, 1, 2, 3]) do
          10 -> "0"
          check -> Integer.to_string(check)
        end

      check ->
        Integer.to_string(check)
    end
  end

  @doc "A different Estonian-format mobile number on every call (synthetic)."
  def phone_fixture do
    "+3725" <> String.pad_leading("#{System.unique_integer([:positive])}", 7, "0")
  end

  @doc "A session as `PhoenixKitAuthSmartID.Client` returns it, with recognisable secrets."
  def session_fixture(overrides \\ []) do
    n = System.unique_integer([:positive])

    base = %PhoenixKitAuthSmartID.Client.Session{
      session_id: "sid-session-#{n}",
      session_token: "sid-token-#{n}",
      session_secret: Base.encode64("session-secret-#{n}-bytes"),
      device_link_base: "https://smart-id.com/device-link",
      rp_challenge: Base.encode64(:crypto.strong_rand_bytes(64)),
      interactions: Base.encode64(~s|[{"type":"displayTextAndPIN"}]|),
      rp_name: "DEMO",
      hash_algorithm: "SHA-512",
      created_at_ms: System.monotonic_time(:millisecond),
      created_at: DateTime.utc_now()
    }

    struct!(base, overrides)
  end
end
