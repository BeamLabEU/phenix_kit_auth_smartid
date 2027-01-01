defmodule PhoenixKitAuthSmartID.Web.HaveAccountTest do
  # The page of an identity that is connected to no account, its first way ("I already have
  # an account") and what the pages of the e-mail step say to do next. Nothing is connected
  # by a sign-in, and nobody is told who holds an identity.
  use PhoenixKitAuthSmartID.WebCase

  import ExUnit.CaptureLog

  alias PhoenixKit.Modules.Languages
  alias PhoenixKit.Users.Auth
  alias PhoenixKit.Users.Roles
  alias PhoenixKitAuthSmartID.Schemas.LinkedIdentity
  alias PhoenixKitAuthSmartID.Schemas.Registration
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Test.FailingRead
  alias PhoenixKitAuthSmartID.Web.Reason

  @methods [:smart_id, :mobile_id]
  @register "/users/smart-id/register"
  @have_account "/users/smart-id/register/have-account"
  @cancel "/users/smart-id/register/cancel"
  @password "password1234567"

  setup do
    {:ok, _} = start_supervised(PhoenixKit.ModuleRegistry)
    :ok = Settings.set_method_enabled(:mobile_id, true)
    owner_fixture()
    :ok
  end

  defp slug(:smart_id), do: "smart-id"
  defp slug(:mobile_id), do: "mobile-id"

  defp tab, do: Routes.path("/profile/settings/smart-id")
  defp log_in(return_to), do: Routes.path("/users/log-in") <> Routes.return_to_query(return_to)

  defp new_identity(method) do
    n = System.unique_integer([:positive]) |> Integer.to_string() |> String.pad_leading(10, "0")
    identity_fixture(canonical: "PNOEE-3#{n}", method: method)
  end

  # A browser that ends a sign-in by `method`: the answer and the conn to go on with.
  defp finish(method, identity \\ nil, opts \\ []) do
    ip = unique_ip()
    {browser, binding, _to} = start_browser(build_conn(), "", ip)
    identity = identity || new_identity(method)
    token = verified_token(binding, identity, [method: method] ++ opts)
    ended = get(browser, smart_path("/users/#{slug(method)}/finish") <> "?token=" <> token)
    answer = shown_page(ended)

    %{
      ended: ended,
      answer: answer,
      conn: answer |> recycle() |> with_peer(ip),
      binding: binding,
      identity: identity
    }
  end

  defp registration(method, on?), do: :ok = Settings.set_registration_enabled(method, on?)

  defp kept(%{binding: binding}),
    do: Repo.get_by(Registration, binding_hash: Attempts.binding_hash(binding))

  defp query(answer, selector),
    do: answer.resp_body |> LazyHTML.from_document() |> LazyHTML.query(selector)

  defp has?(answer, selector), do: answer |> query(selector) |> Enum.any?()

  # What the button of the page sends.
  defp have_account(%{answer: answer, conn: conn}) do
    fields =
      for input <- query(answer, "#smart-id-have-account-form input"),
          [name] = LazyHTML.attribute(input, "name"),
          name != "_csrf_token",
          into: %{},
          do: {name, input |> LazyHTML.attribute("value") |> List.first()}

    post(conn, smart_path(@have_account), fields)
  end

  defp comparable(conn) do
    body =
      conn.resp_body
      |> String.replace(~r/csrf-token" content="[^"]*"/, "")
      |> String.replace(~r/<input name="_csrf_token"[^>]*>/, "")

    session = conn |> get_session() |> Map.new(fn {key, value} -> {key, is_nil(value)} end)
    headers = Enum.reject(conn.resp_headers, &(elem(&1, 0) == "set-cookie"))
    {conn.status, body, session, Enum.sort(headers), conn.assigns[:flash]}
  end

  # The identity of nobody, of a deactivated account and of an administrator.
  defp three_identities(method) do
    deactivated = new_identity(method)
    user = user_fixture()
    {:ok, _} = Identities.link(user, deactivated, :demo)
    Repo.update_all(from(u in Auth.User, where: u.uuid == ^user.uuid), set: [is_active: false])

    administrators = new_identity(method)
    admin = confirmed_user_fixture()
    {:ok, _} = Identities.link(admin, administrators, :demo)
    {:ok, _} = Roles.assign_role(admin, "Admin")

    [new_identity(method), deactivated, administrators]
  end

  for method <- @methods do
    describe "the page, #{method}" do
      @describetag method: method

      test "offers both ways, the form folded away until it is chosen", %{method: method} do
        %{answer: answer} = finish(method)

        assert answer.status == 200
        assert has?(answer, "form#smart-id-have-account-form[method=post]")

        assert has?(
                 answer,
                 "details#smart-id-new-account:not([open]) form#smart-id-register-form"
               )

        # the way of a person who has an account comes first and is not in the fold
        refute has?(answer, "#smart-id-new-account #smart-id-have-account-form")

        ids = answer |> query("#smart-id-have-account, #smart-id-register-submit")
        assert LazyHTML.attribute(ids, "id") == ~w(smart-id-have-account smart-id-register-submit)
        # a phone is enough for either method
        refute answer.resp_body =~ "computer"
      end

      test "is open with its error after a refused submit", %{method: method} do
        %{conn: conn} = finish(method)

        refused = post(conn, smart_path(@register), %{"email" => "no address"})
        assert refused.status == 422
        assert has?(refused, "details#smart-id-new-account[open] #smart-id-register-email")
      end

      test "has the first way only where the method makes no account", %{method: method} do
        registration(method, false)
        %{answer: answer} = finish(method)

        assert has?(answer, "#smart-id-have-account-form")
        refute has?(answer, "#smart-id-new-account")
        refute has?(answer, "#smart-id-register-form")
      end

      test "and where the site makes none", %{method: method} do
        {:ok, _} = PhoenixKit.Settings.update_setting("allow_registration", "false")
        %{answer: answer} = finish(method)

        assert has?(answer, "#smart-id-have-account-form")
        refute has?(answer, "#smart-id-register-form")
      end

      for registration? <- [true, false] do
        @tag registration?: registration?
        test "tells nobody who holds the identity, nor does the way out (registration: #{registration?})",
             %{method: method, registration?: registration?} do
          registration(method, registration?)
          states = for identity <- three_identities(method), do: finish(method, identity)

          assert [_one] = states |> Enum.map(&comparable(&1.ended)) |> Enum.uniq()
          assert [_one] = states |> Enum.map(&comparable(&1.answer)) |> Enum.uniq()
          assert [_one] = states |> Enum.map(&comparable(have_account(&1))) |> Enum.uniq()
        end
      end
    end

    describe "\"I already have an account\", #{method}" do
      @describetag method: method

      test "forgets the identity and goes to the log-in page, with the tab to return to", %{
        method: method
      } do
        state = finish(method, nil, return_to: "/checkout")
        assert kept(state)

        answer = have_account(state)

        refute kept(state)
        assert get_session(answer, "smart_id_binding") == nil
        assert get_resp_header(answer, "cache-control") == ["no-store"]

        assert redirected_to(answer) ==
                 Routes.path("/users/log-in") <> "?" <> URI.encode_query(%{"return_to" => tab()})

        # in the words of the method, whether or not something was kept
        registration(method, false)

        for flash <- [
              Phoenix.Flash.get(answer.assigns.flash, :info),
              Phoenix.Flash.get(have_account(finish(method)).assigns.flash, :info)
            ],
            do: assert(flash =~ if(method == :mobile_id, do: "Mobile-ID", else: "Smart-ID"))
      end

      test "the link that was mailed is worth nothing after it", %{method: method} do
        state = finish(method)
        address = "gone-#{System.unique_integer([:positive])}@example.com"
        sent = post(state.conn, smart_path(@register), %{"email" => address})
        assert has?(sent, "#smart-id-mailbox-have-account")
        mails_sent()
        assert_received {:email, mail}
        [_, token] = Regex.run(~r/confirm\?token=([A-Za-z0-9_-]+)/, mail.text_body)

        have_account(state)

        answer = get(state.conn, smart_path(@register <> "/confirm") <> "?token=" <> token)
        assert has?(answer, "#smart-id-link-refused")
        refute Auth.get_user_by_email(address)
      end

      # Core's own page and controller, with the address and the fields they give.
      test "a password sign-in lands on the tab and connects nothing", %{method: method} do
        person = confirmed_user_fixture()
        state = finish(method)
        answer = have_account(state)
        browser = answer |> recycle() |> with_peer()

        {:ok, view, html} = live(browser, redirected_to(answer))
        assert html =~ Plug.HTML.html_escape(Phoenix.Flash.get(answer.assigns.flash, :info))

        # the hidden field of core's own form is what carries the tab
        [return_to] =
          view
          |> element("#login_form")
          |> render()
          |> LazyHTML.from_fragment()
          |> LazyHTML.query("input[name='user[return_to]']")
          |> LazyHTML.attribute("value")

        signed_in =
          post(browser, Routes.path("/users/log-in"), %{
            "user" => %{
              "email_or_username" => person.email,
              "password" => @password,
              "return_to" => return_to
            }
          })

        assert redirected_to(signed_in) == tab()
        assert Repo.aggregate(LinkedIdentity, :count) == 0
        assert Repo.aggregate(Registration, :count) == 0

        # the tab offers to connect, and does nothing by itself
        {:ok, profile, _html} = signed_in |> recycle() |> with_peer() |> live(tab())
        assert has_element?(profile, "#smart-id-connect")
        refute render(profile) =~ "on a computer"
        refute has_element?(profile, "#smart-id-message")
        assert Repo.aggregate(LinkedIdentity, :count) == 0
        assert {StubClient.start_count(), StubMobileIdClient.start_count()} == {0, 0}
      end
    end
  end

  describe "the request" do
    test "without the token of its form is refused, and the identity stays" do
      state = finish(:smart_id)
      guarded = put_private(state.conn, :plug_skip_csrf_protection, false)

      assert_raise Plug.CSRFProtection.InvalidCSRFTokenError, fn ->
        post(guarded, smart_path(@have_account), %{"method" => "smart_id"})
      end

      assert kept(state)
    end

    test "of another browser forgets nothing of this one, and has the same answer" do
      state = finish(:smart_id)
      {other, _binding, _to} = start_browser(build_conn())

      answer = post(other, smart_path(@have_account), %{"method" => "smart_id"})
      assert kept(state)
      own = have_account(state)
      assert redirected_to(answer) == redirected_to(own)
      assert answer.assigns.flash == own.assigns.flash
    end

    test "with a method that is none has the words of Smart-ID" do
      for odd <- [%{}, %{"method" => "x"}, %{"method" => %{"a" => "b"}}] do
        answer = post(finish(:smart_id).conn, smart_path(@have_account), odd)
        assert Phoenix.Flash.get(answer.assigns.flash, :info) =~ "Connect Smart-ID"
      end
    end

    test "in German stays in German, and core takes the tab for a place to return to" do
      {:ok, _} = Languages.enable_system()
      {:ok, _} = Languages.add_language("de-DE")

      on_exit(fn ->
        Gettext.put_locale(PhoenixKitWeb.Gettext, "en")
        Gettext.put_locale("en")
      end)

      prefix = String.trim_trailing(Routes.url_prefix(), "/")
      state = finish(:smart_id)
      answer = post(state.conn, prefix <> "/de" <> @have_account, %{"method" => "smart_id"})

      uri = answer |> redirected_to() |> URI.parse()
      assert uri.path == prefix <> "/de/users/log-in"
      %{"return_to" => return_to} = URI.decode_query(uri.query)
      assert return_to == prefix <> "/de/profile/settings/smart-id"

      for path <- [return_to, tab()], do: assert(Routes.post_auth_path([path]) == path)
    end
  end

  describe "a refused step says what to do" do
    test "the form: not of a link that nobody has opened" do
      {browser, _binding, _to} = start_browser(build_conn())
      answer = post(browser, smart_path(@register), %{"email" => "late@example.com"})

      assert answer.status == 400
      assert has?(answer, "#smart-id-form-refused")
      refute has?(answer, "#smart-id-link-refused")

      assert has?(
               answer,
               "a#smart-id-refused-another-way[href='#{Routes.path("/users/log-in")}']"
             )
    end

    test "the link: where it works" do
      answer = get(build_conn(), smart_path(@register <> "/confirm") <> "?token=unknown")

      assert has?(answer, "#smart-id-link-refused")
      refute has?(answer, "#smart-id-form-refused")
      assert has?(answer, "a#smart-id-refused-another-way")
    end
  end

  describe "\"Try again\" after a sign-in that did not work" do
    defp retry(answer),
      do: answer |> query("#smart-id-failed-retry") |> LazyHTML.attribute("href")

    test "goes on to where the sign-in was to return, while the attempt is known" do
      for method <- @methods do
        start = Routes.path("/users/#{slug(method)}/start")

        # the site has changed its environment meanwhile
        failed = fn return_to ->
          {browser, binding, _to} = start_browser(build_conn())
          identity = new_identity(method)
          token = verified_token(binding, identity, method: method, return_to: return_to)
          Repo.update_all(Attempt, set: [result: %{"environment" => "prod"}])
          get(browser, smart_path("/users/#{slug(method)}/finish") <> "?token=" <> token)
        end

        assert retry(failed.("/checkout")) == [start <> "?return_to=%2Fcheckout"]

        for foreign <- ["https://evil.example/", "//evil.example", nil],
            do: assert(retry(failed.(foreign)) == [start])
      end
    end

    test "and when the token was brought to the page of the other method" do
      {browser, binding, _to} = start_browser(build_conn())

      token =
        verified_token(binding, new_identity(:mobile_id), method: :mobile_id, return_to: "/x")

      answer = get(browser, smart_path("/users/smart-id/finish") <> "?token=" <> token)

      assert retry(answer) == [Routes.path("/users/smart-id/start") <> "?return_to=%2Fx"]
    end

    test "without an attempt it starts plainly" do
      {browser, _binding, _to} = start_browser(build_conn())
      answer = get(browser, smart_path("/users/smart-id/finish") <> "?token=unknown")
      assert retry(answer) == [Routes.path("/users/smart-id/start")]
    end
  end

  test "a sign-in page without a start in this browser leads to the log-in page" do
    for {method, page} <- [smart_id: "/users/smart-id/qr", mobile_id: "/users/mobile-id/new"] do
      path = smart_path(page) <> "?return_to=%2Fcheckout"
      {:ok, view, _html} = build_conn() |> with_session() |> with_peer() |> live(path)

      assert has_element?(view, "##{slug(method)}-restart[href='#{log_in("/checkout")}']")
      assert has_element?(view, "##{slug(method)}-reason", Reason.text(:not_started, method))
      refute has_element?(view, "#mobile-id-form, #smart-id-show-qr, #smart-id-retry")
    end
  end

  describe "the way back to the log-in page keeps where the sign-in was to return" do
    test "on the pages of a sign-in that did not work or is connected to nobody" do
      for method <- @methods do
        registration(method, false)
        %{answer: answer} = finish(method, nil, return_to: "/checkout")

        assert has?(
                 answer,
                 "#smart-id-unknown-identity a#smart-id-back[href='#{log_in("/checkout")}']"
               )

        {browser, binding, _to} = start_browser(build_conn())
        opts = [method: method, return_to: "/checkout", environment: :prod]
        token = verified_token(binding, %{new_identity(method) | environment: :prod}, opts)
        failed = get(browser, smart_path("/users/#{slug(method)}/finish") <> "?token=" <> token)
        assert has?(failed, "a#smart-id-failed-another-way[href='#{log_in("/checkout")}']")
      end
    end

    test "on the page that says to look into the mailbox" do
      state = finish(:smart_id, nil, return_to: "/checkout")
      sent = post(state.conn, smart_path(@register), %{"email" => "way-back@example.com"})
      assert has?(sent, "#smart-id-check-mailbox a#smart-id-back[href='#{log_in("/checkout")}']")
    end

    test "on both sign-in pages, a local path only" do
      for {slug, page} <- [{"smart-id", "qr"}, {"mobile-id", "new"}],
          {return_to, kept} <- [{"/checkout", "/checkout"}, {"https://evil.example/", nil}] do
        query = "?" <> URI.encode_query(%{"return_to" => return_to})

        browser =
          build_conn() |> get(smart_path("/users/#{slug}/start")) |> recycle() |> with_peer()

        {:ok, view, _html} = live(browser, smart_path("/users/#{slug}/#{page}") <> query)
        assert has_element?(view, "a##{slug}-back[href='#{log_in(kept)}']")

        # no more sessions today
        :ok = Settings.set_daily_cap(0)
        {:ok, closed, _html} = live(browser, smart_path("/users/#{slug}/#{page}") <> query)
        assert has_element?(closed, "a##{slug}-another-way[href='#{log_in(kept)}']")
        :ok = Settings.set_daily_cap(100)
      end
    end
  end

  describe "the pages that keep an identity for the e-mail step" do
    test "the form is left by Cancel only, which forgets it" do
      state = finish(:smart_id)
      assert has?(state.answer, "#smart-id-register-cancel")
      refute has?(state.answer, "a[href^='#{Routes.path("/users/log-in")}']")

      refused = post(state.conn, smart_path(@register), %{"email" => "no address"})
      refute has?(refused, "a[href^='#{Routes.path("/users/log-in")}']")
    end

    test "the mailbox page has the button of a person with an account" do
      for method <- @methods do
        state = finish(method)
        sent = post(state.conn, smart_path(@register), %{"email" => "holder@example.com"})
        assert has?(sent, "#smart-id-check-mailbox #smart-id-have-account")

        answer = have_account(%{state | answer: sent, conn: sent |> recycle() |> with_peer()})
        assert redirected_to(answer) == log_in(tab())
        refute kept(state)
      end
    end
  end

  describe "a registration that cannot be deleted" do
    test "is worth nothing all the same: the browser forgets it, and the way goes on" do
      for {path, to} <- [{@have_account, log_in(tab())}, {@cancel, log_in(nil)}],
          {how, kind} <- [raise: "DBConnection.ConnectionError", exit: "exit"] do
        state = finish(:smart_id)
        ask = fn -> post(state.conn, smart_path(path), %{}) end

        {answer, log} =
          with_log(fn -> FailingRead.lose({:delete_all, Registration}, ask, how) end)

        assert redirected_to(answer) == to
        assert get_session(answer, "smart_id_binding") == nil
        assert Phoenix.Flash.get(answer.assigns.flash, :info)
        assert log =~ "a pending registration could not be deleted (#{kind})"
        assert kept(state)

        # no later request of the browser reaches it
        later = post(recycle(answer), smart_path(@register), %{"email" => "later@example.com"})
        assert has?(later, "#smart-id-form-refused")
      end
    end
  end

  test "a sign-in that ends at nobody forgets the browser though the old row stays" do
    registration(:smart_id, false)

    for {how, kind} <- [raise: "DBConnection.ConnectionError", exit: "exit"] do
      ask = fn -> finish(:smart_id) end

      {%{answer: answer}, log} =
        with_log(fn -> FailingRead.lose({:delete_all, Registration}, ask, how) end)

      assert has?(answer, "#smart-id-unknown-identity")
      assert get_session(answer, "smart_id_binding") == nil
      assert log =~ "a pending registration could not be deleted (#{kind})"
    end
  end

  describe "a browser that is signed in" do
    setup do
      {:ok, browser: build_conn() |> log_in(confirmed_user_fixture()) |> with_peer()}
    end

    test "is told so by the ends of a sign-in, whatever they bring", %{browser: browser} do
      addresses = [
        "/users/smart-id/finish?token=unknown",
        "/users/smart-id/finish",
        @register <> "/confirm?token=used",
        @register <> "/confirm"
      ]

      pages = for address <- addresses, do: get(browser, smart_path(address))
      submitted = post(browser, smart_path(@register), %{"email" => "again@example.com"})

      for page <- [submitted | pages] do
        assert page.status == 400

        assert page |> query("#smart-id-failed-reason") |> LazyHTML.text() =~
                 Reason.text(:signed_in, :smart_id)

        refute has?(page, "#smart-id-failed-retry")
      end

      # the mailed link and the form are of either method, so their page names none
      {finish, register} = Enum.split(pages, 2)
      titles = for page <- [hd(finish), submitted], do: page |> query("h1") |> LazyHTML.text()
      assert Enum.map(titles, &String.trim/1) == ["Continue with Smart-ID", "Sign in"]
      refute submitted.resp_body =~ "Smart-ID"

      for same <- [finish, [submitted | register]],
          do: assert([_one] = same |> Enum.map(&comparable/1) |> Enum.uniq())
    end

    # Whether the request was to sign in or to connect is not known there.
    test "is not told so by the return of the app, which has the one page for everybody", %{
      browser: browser
    } do
      for query <- ["", "?value=used"],
          conn <- [browser, with_session(build_conn())] do
        page = get(conn, smart_path("/users/smart-id/callback" <> query))
        assert has?(page, "#smart-id-other-browser")
        refute page.resp_body =~ Reason.text(:signed_in, :smart_id)
        assert has?(page, "a#smart-id-other-browser-continue")
      end
    end

    test "goes straight to the tab, and is not asked to sign in", %{browser: browser} do
      answer = post(browser, smart_path(@have_account), %{"method" => "smart_id"})
      assert redirected_to(answer) == tab()
      assert answer.assigns.flash == %{}
    end

    test "leaves the identity behind there too" do
      state = finish(:smart_id)
      token = Auth.generate_user_session_token(confirmed_user_fixture())

      answer =
        state.conn
        |> init_test_session(%{user_token: token})
        |> post(smart_path(@have_account), %{})

      assert redirected_to(answer) == tab()
      refute kept(state)
      assert get_session(answer, "smart_id_binding") == nil
    end
  end
end
