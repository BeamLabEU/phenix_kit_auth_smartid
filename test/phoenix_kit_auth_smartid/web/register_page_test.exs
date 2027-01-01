defmodule PhoenixKitAuthSmartID.Web.RegisterPageTest do
  # The e-mail step has an address of its own, `GET /users/smart-id/register`: the end of a
  # sign-in sends the browser there, so the form survives a reload, Back and a change of
  # language. Drawing it charges nothing and changes nothing.
  use PhoenixKitAuthSmartID.WebCase

  import ExUnit.CaptureLog

  alias PhoenixKit.Modules.Languages
  alias PhoenixKit.Settings, as: CoreSettings
  alias PhoenixKitAuthSmartID.Schemas.Registration
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Test.FailingRead

  @methods [:smart_id, :mobile_id]
  @register "/users/smart-id/register"
  @confirm "/users/smart-id/register/confirm"
  @form "#smart-id-register-form"

  setup do
    previous = Logger.level()
    Logger.configure(level: :debug)
    on_exit(fn -> Logger.configure(level: previous) end)

    :ok = Settings.set_method_enabled(:mobile_id, true)
    %{owner: owner_fixture()}
  end

  defp slug(:smart_id), do: "smart-id"
  defp slug(:mobile_id), do: "mobile-id"

  defp new_identity(method) do
    n = System.unique_integer([:positive]) |> Integer.to_string() |> String.pad_leading(10, "0")
    identity_fixture(canonical: "PNOEE-3#{n}", method: method)
  end

  defp email, do: "page-#{System.unique_integer([:positive])}@example.com"

  # The end of a sign-in of a person nobody knows: its answer, and the browser after it.
  defp finish(method \\ :smart_id, opts \\ []) do
    ip = unique_ip()
    {browser, binding, _to} = start_browser(build_conn(), "", ip)
    token = verified_token(binding, new_identity(method), [method: method] ++ opts)
    ended = get(browser, smart_path("/users/#{slug(method)}/finish") <> "?token=" <> token)

    %{ended: ended, conn: ended |> recycle() |> with_peer(ip), binding: binding, ip: ip}
  end

  defp draw(%{conn: conn}), do: get(conn, smart_path(@register))

  defp submit(%{conn: conn}, address) do
    reply = post(conn, smart_path(@register), %{"email" => address})
    mails_sent()
    reply
  end

  defp row(%{binding: binding}),
    do: Repo.get_by(Registration, binding_hash: Attempts.binding_hash(binding))

  defp has?(response, selector),
    do:
      response.resp_body
      |> LazyHTML.from_document()
      |> LazyHTML.query(selector)
      |> Enum.any?()

  # the page the POST gives a browser that has nothing pending
  defp refused?(response) do
    assert response.status == 400
    assert has?(response, "#smart-id-form-refused")
    assert has?(response, "a#smart-id-refused-another-way")
    refute has?(response, "#smart-id-failed")
    refute has?(response, @form)
    true
  end

  describe "the end of a sign-in that leads to the e-mail step" do
    test "redirects to the page of the form, and keeps the browser's binding" do
      for method <- @methods do
        state = finish(method)

        assert redirected_to(state.ended) == smart_path(@register)
        assert get_resp_header(state.ended, "cache-control") == ["no-store"]
        assert get_resp_header(state.ended, "referrer-policy") == ["no-referrer"]
        assert get_session(state.ended, "smart_id_binding") == state.binding
        assert row(state).method == method
      end
    end

    test "a site that makes no account answers with its page, as before" do
      {:ok, _} = CoreSettings.update_setting("allow_registration", "false")
      state = finish()

      assert state.ended.status == 200
      assert has?(state.ended, "#smart-id-unknown-identity")
    end
  end

  describe "the page of the form" do
    test "is private and is the form, as often as it is asked for" do
      for method <- @methods do
        state = finish(method)

        for _reload <- 1..3 do
          page = draw(state)

          assert page.status == 200
          assert has?(page, "#smart-id-register #{@form}")
          assert has?(page, "#smart-id-have-account")
          assert has?(page, "#smart-id-register-cancel")
          assert page.resp_body =~ if(method == :mobile_id, do: "Mobile-ID", else: "Smart-ID")
          assert get_resp_header(page, "cache-control") == ["no-store"]
          assert get_resp_header(page, "referrer-policy") == ["no-referrer"]
          assert get_session(page, "smart_id_binding") == state.binding
        end
      end
    end

    test "charges nothing and changes nothing: the POST keeps its limits" do
      state = finish()
      before = row(state)

      for _ <- 1..(PhoenixKitAuthSmartID.Registrations.max_submits() + 3),
          do: assert(draw(state).status == 200)

      assert row(state) == before
      assert has?(submit(state, email()), "#smart-id-check-mailbox")
      assert row(state).submit_count == 1
    end

    test "is what Back from \"Check your mailbox\" leads to" do
      state = finish()
      assert has?(submit(state, email()), "#smart-id-check-mailbox")

      assert has?(draw(state), @form)
    end

    test "takes nothing from the query" do
      state = finish()
      page = get(state.conn, smart_path(@register) <> "?email=typed%40example.com&method=x")

      assert page.status == 200
      refute page.resp_body =~ "typed@example.com"
      assert row(state).email == nil
    end
  end

  describe "the page of the form, when nothing is pending" do
    test "without a cookie, or in another browser, is the page of the POST" do
      state = finish()

      assert refused?(get(build_conn(), smart_path(@register)))
      {other, _binding, _to} = start_browser(build_conn())
      assert refused?(get(other, smart_path(@register)))
      assert row(state)
    end

    test "after it ran out is the same, and the row is left to the sweeper" do
      state = finish()
      past = DateTime.add(DateTime.utc_now(), -1, :second)
      Repo.update_all(Registration, set: [expires_at: past])

      assert {page, log} = with_log(fn -> draw(state) end)
      assert refused?(page)
      assert log =~ "register refused (unavailable)"
      assert row(state)
    end

    test "after \"Not you? Cancel\", and after the link was used, is the same" do
      cancelled = finish()
      post(cancelled.conn, smart_path(@register <> "/cancel"))
      assert refused?(draw(cancelled))

      used = finish()
      submit(used, email())
      assert_received {:email, mail}
      [_, token] = Regex.run(~r/confirm\?token=([A-Za-z0-9_-]+)/, mail.text_body)
      signed_in = get(used.conn, smart_path(@confirm) <> "?token=" <> token)
      assert get_session(signed_in, :user_token)

      # the browser that opened the link is signed in by now, and is told that
      page = get(recycle(signed_in), smart_path(@register))
      assert has?(page, "#smart-id-failed-continue")
      assert refused?(draw(used))
    end
  end

  describe "a signed-in browser" do
    test "is told that it is signed in, and keeps what is pending" do
      state = finish()
      person = confirmed_user_fixture()

      browser =
        state.conn
        |> log_in(person)
        |> put_session("smart_id_binding", state.binding)

      page = get(browser, smart_path(@register))

      assert has?(page, "#smart-id-failed-continue")
      refute has?(page, @form)
      assert row(state)
    end
  end

  describe "the offer is asked again when the page is drawn" do
    test "closed: the \"not connected\" page, and nothing of the person is kept" do
      for close <- [
            fn -> CoreSettings.update_setting("allow_registration", "false") end,
            fn -> Settings.set_registration_enabled(:smart_id, false) end
          ] do
        state = finish(:smart_id, return_to: "/checkout")
        close.()
        page = draw(state)

        assert page.status == 200
        assert has?(page, "#smart-id-unknown-identity")

        assert has?(
                 page,
                 "a#smart-id-back[href='#{Routes.path("/users/log-in")}?return_to=%2Fcheckout']"
               )

        refute row(state)
        assert get_session(page, "smart_id_binding") == nil

        {:ok, _} = CoreSettings.update_setting("allow_registration", "true")
        :ok = Settings.set_registration_enabled(:smart_id, true)
      end
    end

    test "unreadable: \"not now\", and nothing is deleted" do
      state = finish()
      PhoenixKit.Cache.clear(:settings)
      {_page, keys} = FailingRead.reads(fn -> draw(state) end)
      nth = Enum.find_index(keys, &(&1 == "allow_registration")) + 1

      PhoenixKit.Cache.clear(:settings)
      {page, log} = with_log(fn -> FailingRead.fail(nth, fn -> draw(state) end) end)

      assert page.status == 503
      assert has?(page, @form)
      assert page.resp_body =~ "Smart-ID is not available right now. Try again later."
      assert log =~ "register refused (settings_unreadable)"
      assert row(state)
      assert get_session(page, "smart_id_binding") == state.binding
      assert draw(state).status == 200
    end

    test "a registration that cannot be read deletes nothing" do
      state = finish()

      {page, log} =
        with_log(fn ->
          FailingRead.lose({:one, Registration}, fn -> draw(state) end, :raise)
        end)

      assert refused?(page)
      assert log =~ "register form failed (DBConnection.ConnectionError)"
      assert row(state)
    end

    test "the method that proved the identity is off: the refusal of the POST, and the row stays" do
      state = finish(:mobile_id)
      :ok = Settings.set_method_enabled(:mobile_id, false)

      assert {page, log} = with_log(fn -> draw(state) end)
      assert refused?(page)
      assert log =~ "register refused (method_closed)"
      assert row(state)
    end

    test "both methods off: 404" do
      state = finish()
      :ok = Settings.set_method_enabled(:mobile_id, false)
      :ok = Settings.set_method_enabled(:smart_id, false)

      assert draw(state).status == 404
      assert row(state)
    end
  end

  describe "a refused e-mail step" do
    test "keeps where to return to in \"Sign in another way\"" do
      :ok = Settings.set_method_enabled(:mobile_id, true)
      state = finish(:smart_id, return_to: "/checkout")
      :ok = Settings.set_method_enabled(:smart_id, false)

      for response <- [draw(state), submit(state, email())] do
        assert refused?(response)

        assert has?(
                 response,
                 "a#smart-id-refused-another-way[href$='return_to=%2Fcheckout']"
               )
      end
    end
  end

  describe "the language switcher" do
    setup do
      {:ok, _} = Languages.enable_system()
      {:ok, _} = Languages.add_language("de-DE")

      on_exit(fn ->
        Gettext.put_locale(PhoenixKitWeb.Gettext, "en")
        Gettext.put_locale("en")
      end)

      :ok
    end

    defp switch_links(response),
      do:
        response.resp_body
        |> LazyHTML.from_document()
        |> LazyHTML.query("#language-switcher-dropdown a[href]")
        |> LazyHTML.attribute("href")

    defp german_link(response),
      do: Enum.find(switch_links(response), &String.ends_with?(&1, "/de" <> @register))

    test "on the form keeps the form, whether it was drawn or posted" do
      state = finish()

      for page <- [draw(state), submit(state, "no address")] do
        german = german_link(page)
        assert german

        translated = get(state.conn, german)
        assert translated.status == 200
        assert has?(translated, @form)
        assert translated.resp_body =~ ~s(action="#{german}")
      end
    end

    test "is on no page that cannot be opened again" do
      state = finish()
      mailbox = submit(state, email())
      {:ok, _} = CoreSettings.update_setting("allow_registration", "false")
      unknown = finish().ended
      failed = get(build_conn(), smart_path("/users/smart-id/finish") <> "?token=none")
      callback = get(build_conn(), smart_path("/users/smart-id/callback") <> "?value=none")
      link = get(build_conn(), smart_path(@confirm) <> "?token=none")

      for {page, id} <- [
            {mailbox, "#smart-id-check-mailbox"},
            {unknown, "#smart-id-unknown-identity"},
            {failed, "#smart-id-failed"},
            {callback, "#smart-id-other-browser"},
            {link, "#smart-id-registration-refused"}
          ] do
        assert has?(page, id)
        refute has?(page, "#language-switcher-dropdown"), id
      end
    end
  end
end
