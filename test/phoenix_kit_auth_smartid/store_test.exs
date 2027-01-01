defmodule PhoenixKitAuthSmartID.StoreTest do
  # `log: false` stops Ecto's Logger handler only. The query also goes out as a
  # telemetry event whose metadata carries the statement, its parameters and the
  # rows it returned, which a host's handler (an APM, an error tracker) may ship.
  # The store silences that event as well, for every call it makes.
  use PhoenixKitAuthSmartID.DataCase, async: false

  alias PhoenixKit.Users.Auth
  alias PhoenixKitAuthSmartID.Admin
  alias PhoenixKitAuthSmartID.Identities

  import PhoenixKitAuthSmartID.AdminFixtures

  @event [:phoenix_kit_auth_smartid, :test, :repo, :query]
  @module_tables ~w(
    phoenix_kit_auth_smartid_attempts
    phoenix_kit_auth_smartid_registrations
    phoenix_kit_auth_smartid_identities
    phoenix_kit_auth_smartid_counters
  )

  setup do
    {:ok, _} = start_supervised(PhoenixKit.ModuleRegistry)
    :ok
  end

  # From here on, every query event of the test repo is sent to the test.
  defp watch do
    parent = self()
    id = {__MODULE__, make_ref()}

    :ok =
      :telemetry.attach(
        id,
        @event,
        fn _event, _measurements, meta, _config -> send(parent, {:query, meta}) end,
        nil
      )

    on_exit(fn -> :telemetry.detach(id) end)
  end

  defp queries(acc \\ []) do
    receive do
      {:query, meta} -> queries([meta | acc])
    after
      0 -> Enum.reverse(acc)
    end
  end

  test "no query of the module reaches a telemetry handler, whatever table it reads or writes" do
    admin = admin_with_permission()
    user = confirmed_user_fixture()
    watch()

    {:ok, _link} = Identities.link(user, identity_fixture(), :demo)
    assert {:ok, [_]} = Admin.search_users(admin.uuid, local_part(user), impersonated: false)
    # the canary: core's own statement is seen
    assert %{} = Auth.get_user_by_email(user.email)

    seen = queries()

    assert Enum.any?(seen, &(&1.source == "phoenix_kit_users")),
           "no event of a core table was seen: the handler does not work"

    assert for(meta <- seen, meta.source in @module_tables, do: meta.source) == []

    # nor the module's statement on a core table, built around a typed value
    # (the search by a fragment of an address)
    assert for(meta <- seen, meta.query =~ "ilike", do: meta.source) == []
  end

  defp local_part(user), do: user.email |> String.split("@") |> hd()
end
