defmodule PhoenixKitAuthSmartID.Web.RegistrationSwitchTest do
  # Sign-in and registration are switched separately for each method: what the two pages of
  # core show, and what each step of a first sign-in answers. A registration belongs to the
  # method that proved it, so every step is tried with the switch of the other method too.
  use PhoenixKitAuthSmartID.WebCase

  alias PhoenixKit.Settings, as: CoreSettings
  alias PhoenixKit.SignInMethod
  alias PhoenixKit.Users.Auth
  alias PhoenixKit.Users.Roles
  alias PhoenixKit.Users.Setup
  alias PhoenixKitAuthSmartID.Schemas.Registration
  alias PhoenixKitAuthSmartID.SignUp
  alias PhoenixKitAuthSmartID.Test.FailingRead
  alias PhoenixKitAuthSmartID.Web.Gate

  @methods [:smart_id, :mobile_id]
  @register "/users/smart-id/register"
  @form "smart-id-register-form"
  @unknown "smart-id-unknown-identity"
  @mailbox "smart-id-check-mailbox"
  @refused "smart-id-registration-refused"

  setup do
    {:ok, _} = start_supervised(PhoenixKit.ModuleRegistry)
    for method <- @methods, do: sign_in(method, "true")
    %{owner: owner_fixture()}
  end

  defp store(key, value), do: {:ok, _} = CoreSettings.update_setting(key, value)
  defp sign_in(method, value), do: store("auth_smartid_method_#{method}_enabled", value)

  # `nil`: no such row, as on a site that has just been updated
  defp registration(method, nil) do
    key = "auth_smartid_method_#{method}_registration_enabled"
    Repo.delete_all(from(s in PhoenixKit.Settings.Setting, where: s.key == ^key))
    PhoenixKit.Cache.invalidate(:settings, key)
  end

  defp registration(method, value),
    do: store("auth_smartid_method_#{method}_registration_enabled", value)

  defp other(:smart_id), do: :mobile_id
  defp other(:mobile_id), do: :smart_id

  defp slug(:smart_id), do: "smart-id"
  defp slug(:mobile_id), do: "mobile-id"

  defp button(method), do: "#sign-in-method-#{slug(method)}"

  defp page(:login), do: Routes.path("/users/log-in")
  defp page(:register), do: Routes.path("/users/register")

  defp open(page, query \\ "") do
    {:ok, view, _html} = live(with_session(build_conn()), page(page) <> query)
    view
  end

  # What core asks for a page, without the page.
  defp offered(page) do
    context = %{page: page, host: "localhost", scope: nil}
    for %{module: PhoenixKitAuthSmartID, id: id} <- SignInMethod.list(context), do: id
  end

  defp new_identity(method) do
    n = System.unique_integer([:positive]) |> Integer.to_string() |> String.pad_leading(10, "0")
    identity_fixture(canonical: "PNOEE-3#{n}", method: method)
  end

  # A browser that ends a sign-in by `method`: the answer and the conn to go on with.
  defp finish(method, identity \\ nil, binding \\ Attempts.new_binding()) do
    ip = unique_ip()
    browser = build_conn() |> with_session(%{"smart_id_binding" => binding}) |> with_peer(ip)
    token = verified_token(binding, identity || new_identity(method), method: method)
    ended = get(browser, smart_path("/users/#{slug(method)}/finish") <> "?token=" <> token)
    answer = shown_page(ended)
    %{ended: ended, answer: answer, conn: answer |> recycle() |> with_peer(ip), binding: binding}
  end

  defp reach_form(method) do
    state = finish(method)
    assert html_response(state.answer, 200) =~ @form
    state
  end

  defp submit(%{conn: conn}, address \\ nil) do
    reply = post(conn, smart_path(@register), %{"email" => address || address()})
    mails_sent()
    reply
  end

  defp asked_for_link(state) do
    address = address()
    assert html_response(submit(state, address), 200) =~ @mailbox
    assert_received {:email, mail}
    [_, token] = Regex.run(~r/register\/confirm\?token=([A-Za-z0-9_-]+)/, mail.text_body)
    {token, address}
  end

  defp click(%{conn: conn}, token),
    do: get(conn, smart_path(@register <> "/confirm") <> "?token=" <> token)

  defp address, do: "switch-#{System.unique_integer([:positive])}@example.com"

  defp kept(%{binding: binding}),
    do: Repo.get_by(Registration, binding_hash: Attempts.binding_hash(binding))

  defp signed_in_as(conn) do
    token = get_session(conn, :user_token)
    token && Auth.get_user_by_session_token(token)
  end

  defp users, do: Repo.aggregate(Auth.User, :count)

  defp comparable(conn) do
    body =
      conn.resp_body
      |> String.replace(~r/csrf-token" content="[^"]*"/, "")
      |> String.replace(~r/<input name="_csrf_token"[^>]*>/, "")

    session =
      conn |> get_session() |> Map.new(fn {key, value} -> {key, is_nil(value)} end)

    headers = Enum.reject(conn.resp_headers, &(elem(&1, 0) == "set-cookie"))
    {conn.status, body, session, Enum.sort(headers)}
  end

  describe "the table of the switches" do
    for method <- @methods,
        {sign_in, registration, login?, register?, ending} <- [
          {"true", nil, true, true, @form},
          {"true", "true", true, true, @form},
          {"true", "false", true, false, @unknown},
          {"false", nil, false, false, 404},
          {"false", "true", false, false, 404},
          {"false", "false", false, false, 404}
        ] do
      test "#{method}: sign-in #{sign_in}, registration #{inspect(registration)}" do
        method = unquote(method)
        sign_in(method, unquote(sign_in))
        registration(method, unquote(registration))

        login = open(:login)
        register = open(:register)
        assert has_element?(login, button(method)) == unquote(login?)
        assert has_element?(register, button(method)) == unquote(register?)
        # the other method has switches of its own
        assert has_element?(login, button(other(method)))
        assert has_element?(register, button(other(method)))

        state = finish(method)

        case unquote(ending) do
          404 -> assert state.answer.status == 404
          page -> assert html_response(state.answer, 200) =~ page
        end

        assert is_nil(kept(state)) == (unquote(ending) != @form)
        assert html_response(finish(other(method)).answer, 200) =~ @form
      end
    end
  end

  describe "only the button on the registration page is gone" do
    test "where the site is closed for registration, whatever the switches say" do
      for method <- @methods, do: registration(method, "true")
      assert offered(:register) == ["smart-id", "mobile-id"]
      store("allow_registration", "false")
      assert offered(:register) == []
      assert offered(:login) == ["smart-id", "mobile-id"]
    end

    test "where the site wants organizations only" do
      store("enable_organization_accounts", "true")
      assert offered(:register) == ["smart-id", "mobile-id"]
      store("registration_account_type", "organization")
      assert offered(:register) == []
      refute has_element?(open(:register), button(:smart_id))
      assert offered(:login) == ["smart-id", "mobile-id"]
    end

    test "in the demo without an Owner; in production the claim to be the first is not known", %{
      owner: owner
    } do
      Repo.delete!(owner)
      assert offered(:register) == []
      refute has_element?(open(:register), button(:smart_id))
      assert offered(:login) == ["smart-id", "mobile-id"]

      store("auth_smartid_environment", "prod")
      assert offered(:register) == ["smart-id", "mobile-id"]
    end

    test "on a host that does not show the buttons" do
      store("auth_smartid_allowed_hosts", "other.example")
      assert offered(:register) == []
      assert offered(:login) == []
    end

    test "while any setting it depends on cannot be read" do
      for {page, keys} <- [
            login: ["auth_smartid_method_smart_id_enabled", "auth_smartid_allowed_hosts"],
            register: [
              "allow_registration",
              "auth_smartid_method_smart_id_registration_enabled",
              "enable_organization_accounts",
              "auth_smartid_method_smart_id_enabled",
              "auth_smartid_allowed_hosts",
              "auth_smartid_environment"
            ]
          ] do
        visible? = fn ->
          PhoenixKit.Cache.clear(:settings)
          Gate.visible?(%{page: page, host: "localhost", scope: nil})
        end

        {shown?, read} = FailingRead.reads(visible?)
        assert shown?
        assert keys -- read == []
        for nth <- 1..length(read), do: refute(FailingRead.fail(nth, visible?), inspect(nth))
      end
    end

    test "while the Owners cannot be counted, and no page falls for it" do
      roles = "phoenix_kit_user_role_assignments"
      Repo.query!("ALTER TABLE #{table(roles)} RENAME TO #{roles}_away")
      assert offered(:register) == []
      assert offered(:login) == ["smart-id", "mobile-id"]
      Repo.query!("ALTER TABLE #{table(roles <> "_away")} RENAME TO #{roles}")
      assert offered(:register) == ["smart-id", "mobile-id"]
    end
  end

  # It runs twice for every view of a public page.
  test "the button reads the database no more than it must" do
    reads = fn page ->
      ask = fn ->
        Gate.visible?(%{page: page, host: "localhost", scope: nil})
      end

      # the switches come from the cache of the node
      ask.()
      {_shown?, keys} = FailingRead.reads(ask)
      keys
    end

    assert reads.(:login) == ["auth_smartid_allowed_hosts"]
    # and one count of the Owners, in the demo only
    assert reads.(:register) == ["auth_smartid_allowed_hosts", "auth_smartid_environment"]

    registration(:smart_id, "false")
    assert reads.(:register) == []
    registration(:smart_id, "true")
    sign_in(:smart_id, "false")
    assert reads.(:register) == []
  end

  test "a button that is shown leads to a registration that is open" do
    claim = Setup.public_claim()

    for allow <- ["true", "false"],
        type <- ["person", "organization", "choice"],
        switch <- [nil, "true", "false"],
        method <- @methods do
      store("allow_registration", allow)
      store("enable_organization_accounts", "true")
      store("registration_account_type", type)
      registration(method, switch)

      assert {allow, type, switch, slug(method) in offered(:register)} ==
               {allow, type, switch, SignUp.open?(claim, :demo, method)}
    end
  end

  # `closed` is what is switched off after the step before was done.
  for method <- @methods do
    describe "#{method}: a step after the switch went off" do
      test "the submit refuses, keeps nothing of the person and sends no mail" do
        for close <- [
              fn -> registration(unquote(method), "false") end,
              fn -> store("allow_registration", "false") end
            ] do
          for each <- @methods, do: registration(each, "true")
          store("allow_registration", "true")
          state = reach_form(unquote(method))
          close.()

          reply = submit(state)
          assert html_response(reply, 200) =~ @unknown
          refute get_session(reply, "smart_id_binding")
          refute kept(state)
          refute_received {:email, _mail}
        end
      end

      test "the link that was mailed refuses and is spent" do
        for {close, open} <- [
              {fn -> registration(unquote(method), "false") end,
               fn -> registration(unquote(method), "true") end},
              {fn -> store("allow_registration", "false") end,
               fn -> store("allow_registration", "true") end}
            ] do
          state = reach_form(unquote(method))
          {token, address} = asked_for_link(state)
          before = users()
          close.()

          assert html_response(click(state, token), 400) =~ @refused
          refute kept(state)
          open.()
          assert html_response(click(state, token), 400) =~ @refused
          refute Auth.get_user_by_email(address)
          assert users() == before
        end
      end

      test "the other method's switch closes none of it" do
        registration(other(unquote(method)), "false")
        state = reach_form(unquote(method))
        {token, address} = asked_for_link(state)
        assert %{email: ^address} = signed_in_as(click(state, token))
      end
    end
  end

  # The browser forgets its binding there, so the link of a pending registration is dead.
  describe "a sign-in that ends where no account can be made" do
    for method <- @methods do
      test "#{method}: drops what the other method kept for this browser, whoever it is" do
        method = unquote(method)
        registration(method, "false")

        for identity <- holders(method) do
          state = reach_form(other(method))
          assert kept(state)

          answer = finish(method, identity, state.binding).answer
          assert html_response(answer, 200) =~ @unknown
          refute get_session(answer, "smart_id_binding")
          refute kept(state)
        end
      end
    end
  end

  # Who holds an identity learns nothing of the account behind it.
  describe "one answer for an identity of nobody, of a deactivated account and of an administrator" do
    defp holders(method) do
      deactivated = new_identity(method)
      user = user_fixture()
      {:ok, _} = Identities.link(user, deactivated, :demo)
      Repo.update_all(from(u in Auth.User, where: u.uuid == ^user.uuid), set: [is_active: false])

      admins = new_identity(method)
      admin = user_fixture()
      {:ok, _} = Identities.link(admin, admins, :demo)
      {:ok, _} = Roles.assign_role(admin, "Admin")

      [new_identity(method), deactivated, admins]
    end

    for method <- @methods,
        smart_id <- ["true", "false"],
        mobile_id <- ["true", "false"],
        allow <- ["true", "false"] do
      test "#{method}: registration by Smart-ID #{smart_id}, by Mobile-ID #{mobile_id}, on the site #{allow}" do
        registration(:smart_id, unquote(smart_id))
        registration(:mobile_id, unquote(mobile_id))
        store("allow_registration", unquote(allow))

        states = for identity <- holders(unquote(method)), do: finish(unquote(method), identity)
        # the answer of the sign-in, and the page the person reads
        assert [_one] = states |> Enum.map(&comparable(&1.ended)) |> Enum.uniq()
        assert [answer] = states |> Enum.map(&comparable(&1.answer)) |> Enum.uniq()

        open? =
          unquote(allow) == "true" and
            unquote([smart_id: smart_id, mobile_id: mobile_id][method]) == "true"

        assert elem(answer, 1) =~ if(open?, do: @form, else: @unknown)

        # the form: with the switches as they are, and closed since it was shown
        if open? do
          assert [_one] = states |> Enum.map(&comparable(submit(&1))) |> Enum.uniq()
          registration(unquote(method), "false")
          assert [closed] = states |> Enum.map(&comparable(submit(&1))) |> Enum.uniq()
          assert elem(closed, 1) =~ @unknown
        end
      end
    end
  end

  describe "from the registration page" do
    for method <- @methods do
      test "#{method}: the button carries return_to into the flow of the log-in page" do
        [login, register] =
          for page <- [:login, :register] do
            open(page, "?return_to=%2Fphoenix_kit%2Fdashboard")
            |> element(button(unquote(method)))
            |> render()
            |> LazyHTML.from_fragment()
            |> LazyHTML.attribute("href")
            |> List.first()
          end

        assert register == login
        started = get(build_conn(), register)
        assert %{path: path, query: query} = URI.parse(redirected_to(started))
        assert URI.decode_query(query) == %{"return_to" => "/phoenix_kit/dashboard"}

        {:ok, view, html} =
          started |> recycle() |> with_peer() |> live(path <> "?" <> query)

        words = if unquote(method) == :smart_id, do: "Smart-ID", else: "Mobile-ID"
        assert page_title(view) =~ "Continue with #{words}"
        assert has_element?(view, "h1", "Continue with #{words}")
        refute html =~ "Sign in with"
      end

      test "#{method}: a connected identity signs in to its own account, whatever the switches" do
        for registration <- ["true", "false"] do
          registration(unquote(method), registration)
          identity = new_identity(unquote(method))
          user = confirmed_user_fixture()
          {:ok, _} = Identities.link(user, identity, :demo)
          before = users()

          href =
            smart_path("/users/#{slug(unquote(method))}/start") <>
              "?return_to=%2Fphoenix_kit%2Fdashboard"

          started = get(build_conn(), href)
          binding = get_session(started, "smart_id_binding")

          token =
            verified_token(binding, identity,
              method: unquote(method),
              return_to: "/phoenix_kit/dashboard"
            )

          ended =
            started
            |> recycle()
            |> get(smart_path("/users/#{slug(unquote(method))}/finish") <> "?token=" <> token)

          assert signed_in_as(ended).uuid == user.uuid
          assert redirected_to(ended) == "/phoenix_kit/dashboard"
          assert users() == before
          assert Repo.all(Registration) == []
        end
      end
    end
  end
end
