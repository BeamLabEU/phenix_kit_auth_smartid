defmodule PhoenixKitAuthSmartID.Web.MobileIdDemoFlowTest do
  # The whole Mobile-ID sign-in and link against SK's PUBLIC demo environment:
  # the page creates a real demo session through the pinned client with SK's
  # public test numbers (an auto-approving ECDSA account and an RSA one), the
  # real verifier checks the real certificate chain and signature, and finish
  # signs a pre-linked plain user in. Public demo values only. Excluded by
  # default; run with `mix test --include demo`.
  use PhoenixKitAuthSmartID.WebCase

  alias PhoenixKit.Users.Auth
  alias PhoenixKit.Users.Roles
  alias PhoenixKitAuthSmartID.Attempts
  alias PhoenixKitAuthSmartID.MobileId
  alias PhoenixKitAuthSmartID.Schemas.LinkedIdentity
  alias PhoenixKitAuthSmartID.Settings

  @moduletag :demo
  @moduletag timeout: 240_000

  @page "/users/mobile-id/new"
  @failed "Mobile-ID did not work. Check the phone number and the personal code, keep the phone on and in coverage, and enter PIN1 when it asks. If it keeps failing, wait ten minutes."

  # SK's public demo numbers: {phone, personal code}
  @ecdsa {"+37200000766", "60001019906"}
  @rsa {"+37200001566", "39901019992"}

  setup do
    # no stub: the real client, the real trust anchors, the real clock
    Application.delete_env(:phoenix_kit_auth_smartid, :test_flow)
    :ok = Settings.set_method_enabled(:mobile_id, true)
    :ok
  end

  defp open(conn) do
    start = get(conn, smart_path("/users/mobile-id/start"))
    assert redirected_to(start) =~ smart_path(@page)
    browser = start |> recycle() |> with_peer()
    {:ok, view, _html} = live(browser, smart_path(@page))
    %{view: view, browser: browser}
  end

  defp text_of(html), do: html |> LazyHTML.from_fragment() |> LazyHTML.text() |> String.trim()

  defp submit(view, {phone, code}) do
    view |> form("#mobile-id-form", %{phone: phone, code: code}) |> render_submit()
    eventually(fn -> not has_element?(view, "#mobile-id-starting") end, 20_000)
    render(view)
  end

  # nil while the page has no code yet (or has already gone: the demo approved)
  defp shown_code(view) do
    eventually(
      fn ->
        with true <- has_element?(view, "#mobile-id-verification-code"),
             text = view |> element("#mobile-id-verification-code") |> render() |> text_of(),
             true <- text =~ ~r/\A\d{4}\z/ do
          text
        else
          _ -> nil
        end
      end,
      15_000
    )
  end

  defp pre_linked_user({_phone, code}) do
    user = confirmed_user_fixture()
    {:ok, _} = Identities.link(user, identity_fixture(canonical: "PNOEE-" <> code), :demo)
    user
  end

  for {name, number} <- [ecdsa: @ecdsa, rsa: @rsa] do
    test "#{name}: a real demo session, the phone approves, finish signs the pre-linked user in",
         %{conn: conn} do
      number = unquote(Macro.escape(number))
      user = pre_linked_user(number)
      %{view: view, browser: browser} = open(conn)

      submit(view, number)

      attempt = Repo.one!(Attempt)
      assert attempt.method == :mobile_id
      assert attempt.environment == :demo

      {path, _flash} = assert_redirect(view, 90_000)
      assert String.starts_with?(path, smart_path("/users/mobile-id/finish?token="))

      finished = get(browser, path)
      token = get_session(finished, :user_token)
      assert token, "finish did not sign anybody in"
      assert Auth.get_user_by_session_token(token).uuid == user.uuid

      # nothing of the demo identity is left behind
      assert Repo.aggregate(Attempt, :count) == 0
    end
  end

  test "the verification code on the page is SK's formula over the hash that was sent",
       %{conn: conn} do
    number = @rsa
    _user = pre_linked_user(number)
    %{view: view} = open(conn)

    submit(view, number)
    shown = shown_code(view)

    # the hash is stored encrypted in the challenge; the Poller shows the code
    # computed from it, so recompute it from the stored row
    attempt = Repo.one!(Attempt)
    assert {:ok, %{hash: hash}} = Attempts.expectation(attempt)
    assert shown == MobileId.verification_code(hash)
  end

  test "a number that is no Mobile-ID client ends in the one message and no session",
       %{conn: conn} do
    %{view: view} = open(conn)
    tokens = Repo.aggregate(Auth.UserToken, :count)

    submit(view, {"+37200000266", "60001019939"})

    assert eventually(fn -> has_element?(view, "#mobile-id-error") end, 30_000)
    assert view |> element("#mobile-id-error") |> render() |> text_of() == @failed
    assert has_element?(view, "#mobile-id-form")
    assert Repo.aggregate(Auth.UserToken, :count) == tokens
    assert Repo.aggregate(Attempt, :count) == 0
  end

  test "every negative demo number ends in the same one message", %{conn: conn} do
    messages =
      for number <- [
            {"+37207110066", "60001019947"},
            {"+37201100266", "60001019950"},
            {"+37201200266", "60001019972"}
          ] do
        %{view: view} = open(build_conn())
        submit(view, number)
        assert eventually(fn -> has_element?(view, "#mobile-id-error") end, 30_000)
        view |> element("#mobile-id-error") |> render() |> text_of()
      end

    assert messages == [@failed, @failed, @failed]
    _ = conn
  end

  test "the right phone with a wrong personal code is the same message", %{conn: conn} do
    {phone, _code} = @ecdsa
    %{view: view} = open(conn)

    submit(view, {phone, "60001019939"})

    assert eventually(fn -> has_element?(view, "#mobile-id-error") end, 30_000)
    assert view |> element("#mobile-id-error") |> render() |> text_of() == @failed
  end

  test "an administrator's account is not signed in during the demo", %{conn: conn} do
    {_phone, code} = number = @ecdsa
    {:ok, _} = Roles.grant_owner(confirmed_user_fixture())

    # linked while still an ordinary account, then promoted
    admin = confirmed_user_fixture()
    {:ok, _} = Identities.link(admin, identity_fixture(canonical: "PNOEE-" <> code), :demo)
    {:ok, _} = Roles.assign_role(admin, "Admin")

    %{view: view, browser: browser} = open(conn)
    submit(view, number)

    # the page may already be gone when the phone has answered: take the
    # redirect from its exit
    ref = Process.monitor(view.pid)

    path =
      receive do
        {:DOWN, ^ref, :process, _pid, {:shutdown, {:redirect, %{to: to}}}} -> to
      after
        90_000 -> flunk("the page did not redirect")
      end

    finished = get(browser, path)

    refute get_session(finished, :user_token)
    # the answer of an identity that is connected to no account
    assert redirected_to(finished) == Routes.path("/users/smart-id/register")
    assert html_response(shown_page(finished), 200) =~ "smart-id-register-form"
  end

  test "linking from the profile with a real demo session", %{conn: conn} do
    {phone, code} = number = @rsa
    user = confirmed_user_fixture()
    {:ok, _} = start_supervised(PhoenixKit.ModuleRegistry)
    browser = conn |> log_in(user) |> with_peer()

    {:ok, view, _html} = live(browser, Routes.path("/profile/settings/smart-id"))

    view
    |> form("#mobile-id-connect-form", %{phone: elem(number, 0), code: elem(number, 1)})
    |> render_submit()

    eventually(fn -> has_element?(view, "#smart-id-message") end, 90_000)

    assert [%LinkedIdentity{method: :mobile_id, environment: :demo, country: "EE"}] =
             Repo.all(from(l in LinkedIdentity, where: l.user_uuid == ^user.uuid))

    refute render(view) =~ code
    refute render(view) =~ String.trim_leading(phone, "+")
    assert Repo.aggregate(Attempt, :count) == 0
  end
end
