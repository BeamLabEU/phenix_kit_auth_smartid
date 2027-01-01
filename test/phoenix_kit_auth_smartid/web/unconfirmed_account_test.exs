defmodule PhoenixKitAuthSmartID.Web.UnconfirmedAccountTest do
  # An account with an address that nobody has confirmed may have been made by somebody else
  # than the owner of the address. That one can take it over later by a link in a mail, and
  # core then drops everything the maker could sign in with, except what it does not know of:
  # an identity of this module. So none is connected before the address is confirmed, also
  # where the site lets unconfirmed accounts in.
  use PhoenixKitAuthSmartID.WebCase

  alias PhoenixKit.Settings, as: CoreSettings
  alias PhoenixKit.Users.Auth
  alias PhoenixKitAuthSmartID.Links
  alias PhoenixKitAuthSmartID.Schemas.LinkedIdentity
  alias PhoenixKitAuthSmartID.Settings

  setup do
    {:ok, _} = start_supervised(PhoenixKit.ModuleRegistry)
    {:ok, _} = CoreSettings.update_setting("require_email_confirmation", "false")
    user = user_fixture()
    assert is_nil(user.confirmed_at)

    {:ok, user: user, token: Auth.generate_user_session_token(user)}
  end

  defp page, do: Routes.path("/profile/settings/smart-id")

  defp rules(token), do: [host: "www.example.com", impersonated: false, session_token: token]

  defp verified_attempt(user, token) do
    {:ok, attempt} =
      Attempts.create(session_fixture(), %{
        binding_hash: Attempts.binding_hash(token),
        environment: :demo,
        intent: :link,
        user: user
      })

    :ok = Attempts.record_link_verified(attempt, identity_fixture())
    attempt.uuid
  end

  test "no request is started for either method, and SK is not asked", context do
    :ok = Settings.set_method_enabled(:mobile_id, true)

    for method <- [:smart_id, :mobile_id, :any] do
      assert {:error, :unconfirmed} =
               Links.check_may_add(context.user.uuid, [method: method] ++ rules(context.token))
    end

    assert StubClient.start_count() == 0
  end

  test "an answer that comes for such an account connects nothing", context do
    uuid = verified_attempt(context.user, context.token)

    assert {:error, :unconfirmed} = Links.complete(uuid, context.user.uuid, rules(context.token))
    assert Repo.all(LinkedIdentity) == []
  end

  test "nor does one that comes back through the app link", context do
    taken = Repo.get!(Attempt, verified_attempt(context.user, context.token))

    assert {:error, :unconfirmed} =
             Links.complete_taken(taken, context.user.uuid, rules(context.token))

    assert Repo.all(LinkedIdentity) == []
  end

  test "once the address is confirmed the same session connects", context do
    {:ok, user} = Auth.admin_confirm_user(context.user)

    assert {:ok, _} = Links.check_may_add(user.uuid, rules(context.token))
    uuid = verified_attempt(user, context.token)
    assert {:ok, :linked, _} = Links.complete(uuid, user.uuid, rules(context.token))
  end

  test "the page says what to do, with the way to it and back", context do
    conn = context.conn |> log_in(context.user) |> with_peer()
    {:ok, view, _html} = live(conn, page())

    refute has_element?(view, "#smart-id-connect")
    assert has_element?(view, "#smart-id-refusal", "Confirm your e-mail address first")

    confirm = Routes.path("/users/confirm") <> Routes.return_to_query(page())
    assert has_element?(view, ~s|#smart-id-confirm-address[href="#{confirm}"]|)
  end

  # confirmed when the page was opened, and not when the button is pressed
  test "a click on a page that still had the button is refused with the same words", context do
    {:ok, user} = Auth.admin_confirm_user(context.user)
    conn = context.conn |> log_in(user) |> with_peer()
    {:ok, view, _html} = live(conn, page())
    assert has_element?(view, "#smart-id-connect")

    {:ok, _} = Auth.admin_unconfirm_user(user)

    {_html, log} =
      PhoenixKitAuthSmartID.DebugLog.capture(fn ->
        view |> element("#smart-id-connect") |> render_click()
        settled(view)
      end)

    assert has_element?(view, "#smart-id-message", "Confirm your e-mail address first")
    assert log =~ "link start refused (unconfirmed)"
    assert StubClient.start_count() == 0
  end
end
