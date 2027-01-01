defmodule PhoenixKitAuthSmartID.Web.LanguageTest do
  # A person who opened the sign-in page in one language stays in it: the button, the
  # page, the answers of the controllers, the form and the link in the mail.
  use PhoenixKitAuthSmartID.WebCase

  alias PhoenixKit.Modules.Languages
  alias PhoenixKit.SignInMethod
  alias PhoenixKitAuthSmartID.Settings, as: Smart
  alias PhoenixKitAuthSmartID.Test.StubMobileIdClient

  setup do
    {:ok, _} = start_supervised(PhoenixKit.ModuleRegistry)
    {:ok, _} = Languages.enable_system()
    {:ok, _} = Languages.add_language("de-DE")
    :ok = Smart.set_method_enabled(:mobile_id, true)
    owner_fixture()

    on_exit(fn ->
      Gettext.put_locale(PhoenixKitWeb.Gettext, "en")
      Gettext.put_locale("en")
    end)
  end

  defp german(path), do: Routes.url_prefix() <> "/de" <> path

  defp button(view, id) do
    view
    |> element("#sign-in-method-#{id}")
    |> render()
    |> LazyHTML.from_fragment()
    |> LazyHTML.attribute("href")
    |> hd()
  end

  test "the buttons of the German sign-in page lead to the German pages", %{conn: conn} do
    {:ok, view, _html} = live(with_session(conn), german("/users/log-in"))
    assert button(view, "smart-id") == german("/users/smart-id/start")
    assert button(view, "mobile-id") == german("/users/mobile-id/start")

    {:ok, view, _html} = live(with_session(build_conn()), smart_path("/users/log-in"))
    assert button(view, "smart-id") == smart_path("/users/smart-id/start")
  end

  test "the pages are German, on the socket too, and so are the ways out of them" do
    for {start, page, id, text} <- [
          {"/users/smart-id/start", "/users/smart-id/qr", "#smart-id-start", "QR-Code anzeigen"},
          {"/users/mobile-id/start", "/users/mobile-id/new", "#mobile-id-start", "Telefonnummer"}
        ] do
      started = get(build_conn(), german(start))
      assert redirected_to(started) == german(page)

      {:ok, view, html} = started |> recycle() |> with_peer() |> live(german(page))
      assert html =~ text
      assert has_element?(view, id, text)
      assert has_element?(view, ~s(a[href="#{german("/users/log-in")}"]))
    end
  end

  test "Mobile-ID: the finish it sends the browser to is the German one" do
    started = get(build_conn(), german("/users/mobile-id/start"))

    {:ok, view, _html} =
      started |> recycle() |> with_peer() |> live(german("/users/mobile-id/new"))

    view
    |> form("#mobile-id-form", %{phone: phone_fixture(), code: personal_code_fixture()})
    |> render_submit()

    settled(view)
    StubMobileIdClient.approve()
    {path, _flash} = assert_redirect(view, 3_000)
    assert path =~ german("/users/mobile-id/finish?token=")
  end

  test "Smart-ID: the callback the app is given is the German one" do
    started = get(build_conn(), german("/users/smart-id/start"))
    {:ok, view, _html} = started |> recycle() |> with_peer() |> live(german("/users/smart-id/qr"))
    view |> element("#smart-id-show-qr") |> render_click()
    settled(view)

    assert %{initial_callback_url: url} = Repo.one!(PhoenixKitAuthSmartID.Schemas.Attempt)
    assert URI.parse(url).path == german("/users/smart-id/callback")
  end

  test "the refusal, the form and the link of the mail are German" do
    refused = get(build_conn(), german("/users/smart-id/finish?token=none"))

    assert html_response(refused, 400) =~
             "Smart-ID hat nicht funktioniert. Versuchen Sie es erneut."

    started = get(build_conn(), german("/users/smart-id/start"))
    browser = started |> recycle() |> with_peer()

    identity =
      identity_fixture(canonical: "PNOEE-4#{System.unique_integer([:positive])}")

    token = started |> get_session("smart_id_binding") |> verified_token(identity)

    ended = get(browser, german("/users/smart-id/finish") <> "?token=" <> token)
    assert redirected_to(ended) == german("/users/smart-id/register")

    html = html_response(shown_page(ended), 200)
    assert html =~ "E-Mail"
    assert html =~ ~s(action="#{german("/users/smart-id/register")}")
    assert html =~ ~s(action="#{german("/users/smart-id/register/cancel")}")

    address = "german-#{System.unique_integer([:positive])}@example.com"
    post(browser, german("/users/smart-id/register"), %{"email" => address})
    mails_sent()
    assert_received {:email, mail}
    assert mail.subject =~ "Bestätigen Sie Ihre E-Mail-Adresse"
    assert mail.text_body =~ german("/users/smart-id/register/confirm?token=")
  end

  test "the path of a method is without the prefix, which core adds" do
    Gettext.put_locale(PhoenixKitWeb.Gettext, "de")
    context = %{page: :login, host: "localhost", return_to: nil}
    path = Enum.find(PhoenixKitAuthSmartID.sign_in_methods(), &(&1.id == "smart-id")).path
    assert path == "/de/users/smart-id/start"
    assert Enum.any?(SignInMethod.list(context), &(&1.path == path))
  end
end
