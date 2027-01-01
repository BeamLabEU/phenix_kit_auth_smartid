defmodule PhoenixKitAuthSmartID.Web.PageSurvivesTest do
  # What a page says when the database fails while it opens, or while an identity is
  # removed: a page that raises is an empty one, and nobody is told what is not known.
  use PhoenixKitAuthSmartID.WebCase

  import ExUnit.CaptureLog

  alias PhoenixKitAuthSmartID.Schemas.LinkedIdentity
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Test.FailingRead

  @attempts "phoenix_kit_auth_smartid_attempts"
  @identities "phoenix_kit_auth_smartid_identities"

  setup do
    {:ok, _} = start_supervised(PhoenixKit.ModuleRegistry)
    :ok = Settings.set_method_enabled(:mobile_id, true)
    :ok
  end

  # `name` cannot be read while `fun` runs.
  defp without(name, fun) do
    Repo.query!("ALTER TABLE #{table(name)} RENAME TO #{name}_away")
    result = with_log(fun)
    Repo.query!("ALTER TABLE #{table(name <> "_away")} RENAME TO #{name}")
    result
  end

  defp profile(user) do
    build_conn() |> log_in(user) |> with_peer() |> live(Routes.path("/profile/settings/smart-id"))
  end

  defp has_link?(view, link), do: has_element?(view, "#smart-id-link-#{link.uuid}")

  for {method, start, path, start_id} <- [
        {:smart_id, "/users/smart-id/start", "/users/smart-id/qr", "#smart-id-retry"},
        {:mobile_id, "/users/mobile-id/start", "/users/mobile-id/new", "#mobile-id-form"}
      ] do
    test "#{method}: the sign-in page opens when it cannot look for an open attempt" do
      browser = build_conn() |> get(smart_path(unquote(start))) |> recycle() |> with_peer()

      {{:ok, view, _html}, log} =
        without(@attempts, fn -> live(browser, smart_path(unquote(path))) end)

      name = if unquote(method) == :smart_id, do: "Smart-ID", else: "Mobile-ID"
      id = String.replace(to_string(unquote(method)), "_", "-")

      assert has_element?(
               view,
               "##{id}-reason",
               "#{name} is not available right now. Sign in another way."
             )

      assert has_element?(view, unquote(start_id))
      assert has_element?(view, "##{id}-another-way")
      assert log =~ "an open attempt could not be looked up (Postgrex.Error)"
    end
  end

  test "the profile page opens when it cannot look for an open attempt" do
    user = confirmed_user_fixture()
    {:ok, link} = Identities.link(user, identity_fixture(), :demo)

    {{:ok, view, _html}, log} = without(@attempts, fn -> profile(user) end)

    assert has_element?(view, "#smart-id-message", "Smart-ID is not available right now.")
    assert has_link?(view, link)
    assert has_element?(view, "#smart-id-connect")
    assert log =~ "an open attempt could not be looked up (Postgrex.Error)"
  end

  test "a profile page that cannot read the list does not say that nothing is connected" do
    user = confirmed_user_fixture()
    {:ok, link} = Identities.link(user, identity_fixture(), :demo)

    {{:ok, view, _html}, log} = without(@identities, fn -> profile(user) end)

    assert has_element?(view, "#smart-id-links.hidden")
    refute has_link?(view, link)
    assert has_element?(view, "#smart-id-refusal", "Smart-ID is not available right now.")
    refute has_element?(view, "#smart-id-connect")
    assert log =~ "the connected identities could not be read (Postgrex.Error)"

    # the list that can be read says so
    {:ok, view, _html} = profile(confirmed_user_fixture())
    refute has_element?(view, "#smart-id-links.hidden")
    assert has_element?(view, "#smart-id-links", "No Smart-ID or Mobile-ID is connected")
  end

  describe "a removal that raises" do
    setup do
      user = confirmed_user_fixture()
      {:ok, link} = Identities.link(user, identity_fixture(), :demo)
      {:ok, view, _html} = profile(user)
      render_click(view, "ask_unlink", %{"id" => link.uuid})
      {:ok, view: view, link: link}
    end

    # The delete is carried out by `how`, the first time it is asked for.
    defp confirm(view, how) do
      capture_log(fn ->
        FailingRead.lose(
          {:delete_all, LinkedIdentity},
          fn -> render_click(view, "confirm_unlink") end,
          how,
          view.pid
        )
      end)
    end

    for how <- [:raise, :exit] do
      test "before it is done (#{how}): the identity is there, and the page says so", %{
        view: view,
        link: link
      } do
        log = confirm(view, unquote(how))

        assert has_element?(view, "#smart-id-message.alert-error", "was not removed. Try again.")
        assert has_link?(view, link)
        assert log =~ ~r/link not removed \((exit|DBConnection.ConnectionError)\)/
      end
    end

    test "after it is done: the page says that it is removed", %{view: view, link: link} do
      confirm(view, fn ->
        Repo.delete_all(LinkedIdentity)
        raise "the answer was lost"
      end)

      assert has_element?(view, "#smart-id-message.alert-success", "Smart-ID removed.")
      refute has_link?(view, link)
    end

    test "with no list to look at: the page says that it does not know", %{view: view, link: link} do
      {_html, log} = without(@identities, fn -> render_click(view, "confirm_unlink") end)

      assert has_element?(view, "#smart-id-message.alert-error", "could not be checked")
      assert has_link?(view, link)
      assert log =~ "link not removed (Postgrex.Error)"
    end
  end
end
