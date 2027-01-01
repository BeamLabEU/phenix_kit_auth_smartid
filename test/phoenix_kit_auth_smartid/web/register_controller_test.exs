defmodule PhoenixKitAuthSmartID.Web.RegisterControllerTest do
  # The first sign-in of a person without an account: the e-mail form, the one reply,
  # the two mails, and the link that makes the account in the browser that asked.
  # Every refusal is one page and a logged CATEGORY;
  # the tests that name a refusal assert the category too, so that a refusal that
  # comes from an earlier check cannot stand in for the one named.
  use PhoenixKitAuthSmartID.WebCase

  import ExUnit.CaptureLog
  import Swoosh.TestAssertions

  alias PhoenixKit.PubSub.Manager, as: PubSubManager
  alias PhoenixKit.Settings
  alias PhoenixKit.Users.Auth
  alias PhoenixKit.Users.RateLimiter
  alias PhoenixKit.Users.Roles
  alias PhoenixKit.Users.Setup
  alias PhoenixKitAuthSmartID.Registrations
  alias PhoenixKitAuthSmartID.Schemas.LinkedIdentity
  alias PhoenixKitAuthSmartID.Schemas.Registration
  alias PhoenixKitAuthSmartID.Settings, as: Smart
  alias PhoenixKitAuthSmartID.SignUp
  alias PhoenixKitAuthSmartID.Web.RegisterController

  @finish "/users/smart-id/finish"
  @register "/users/smart-id/register"
  @confirm "/users/smart-id/register/confirm"
  @refused "smart-id-registration-refused"
  # the page of a browser that is signed in
  @signed_in "smart-id-failed-continue"
  @users_topic "phoenix_kit:admin:users"

  setup do
    previous = Logger.level()
    Logger.configure(level: :debug)
    on_exit(fn -> Logger.configure(level: previous) end)

    # an Owner exists: a public sign-up is allowed on a site that has one
    %{owner: owner_fixture()}
  end

  # A verified identity of nobody, with a personal code that is not one of the
  # others (the mails and the pages must not carry it).
  defp new_identity(overrides \\ []) do
    code =
      "3#{System.unique_integer([:positive]) |> Integer.to_string() |> String.pad_leading(10, "0")}"

    identity_fixture(
      Keyword.merge(
        [canonical: "PNOEE-#{code}", given_name: "TESTA", surname: "SMART"],
        overrides
      )
    )
  end

  defp code_of(identity), do: identity.canonical |> String.split("-") |> List.last()

  defp email(prefix \\ "newcomer"),
    do: "#{prefix}-#{System.unique_integer([:positive])}@example.com"

  # A browser that signed in with Smart-ID as an identity linked to nobody: the
  # conn to carry on with (cookie and peer address), its binding, and the page.
  defp reach_form(opts \\ []) do
    identity = Keyword.get_lazy(opts, :identity, &new_identity/0)
    ip = unique_ip()
    {browser, binding, _to} = start_browser(build_conn(), "", ip)
    token = verified_token(binding, identity, Keyword.take(opts, [:return_to]))

    ended = get(browser, smart_path(@finish) <> "?" <> URI.encode_query(%{"token" => token}))
    response = shown_page(ended)

    %{
      conn: response |> recycle() |> with_peer(ip),
      ended: ended,
      response: response,
      binding: binding,
      identity: identity,
      ip: ip
    }
  end

  # The reply, once the mail it caused (if any) has gone out.
  defp submit(conn, email, extra \\ %{}) do
    reply = post(conn, smart_path(@register), Map.put(extra, "email", email))
    mails_sent()
    reply
  end

  defp open_link(conn, token),
    do: get(conn, smart_path(@confirm) <> "?" <> URI.encode_query(%{"token" => token}))

  defp registration, do: Repo.one(Registration)

  defp registration_of(%{binding: binding}),
    do: Repo.get_by(Registration, binding_hash: Attempts.binding_hash(binding))

  defp mail do
    receive do
      {:email, email} -> email
    after
      0 -> nil
    end
  end

  defp link_token(email) do
    [_, token] = Regex.run(~r/register\/confirm\?token=([A-Za-z0-9_-]+)/, email.text_body)
    token
  end

  defp mailed_url(mail) do
    [url] = Regex.run(~r{https?://[^\s]+register/confirm\?token=[A-Za-z0-9_-]+}, mail.text_body)
    URI.parse(url)
  end

  # The browser asked for the link of `address`: its token, from the mail.
  defp asked_for_link(state, address \\ email()) do
    conn = submit(state.conn, address)
    assert html_response(conn, 200) =~ "smart-id-check-mailbox"
    mail = mail()
    assert mail
    {link_token(mail), address, mail}
  end

  defp signed_in_as(conn) do
    token = get_session(conn, :user_token)
    token && Auth.get_user_by_session_token(token)
  end

  defp comparable_body(conn) do
    conn.resp_body
    |> String.replace(~r/csrf-token" content="[^"]*"/, "")
    |> String.replace(~r/<input name="_csrf_token"[^>]*>/, "")
  end

  defp comparable_headers(conn),
    do: conn.resp_headers |> Enum.reject(&(elem(&1, 0) == "set-cookie")) |> Enum.sort()

  defp user_count, do: Repo.aggregate(Auth.User, :count)

  defp welcome_jobs,
    do: Repo.aggregate(from(j in Oban.Job, where: like(j.worker, "%WelcomeEmailWorker")), :count)

  defp put_limits(opts) do
    previous = Application.get_env(:phoenix_kit_auth_smartid, PhoenixKitAuthSmartID.Limits)
    Application.put_env(:phoenix_kit_auth_smartid, PhoenixKitAuthSmartID.Limits, opts)

    on_exit(fn ->
      if previous,
        do:
          Application.put_env(:phoenix_kit_auth_smartid, PhoenixKitAuthSmartID.Limits, previous),
        else: Application.delete_env(:phoenix_kit_auth_smartid, PhoenixKitAuthSmartID.Limits)
    end)
  end

  defp charged_once(address) do
    assert :ok = RateLimiter.check_registration_rate_limit(address)
    address
  end

  # Core's limits for this test. A limit on the install's hourly cap gets a
  # window of its own: its counter is one key for the whole test VM, which no
  # test may inherit from another.
  defp put_core_limits(opts) do
    previous = Application.get_env(:phoenix_kit, PhoenixKit.Users.RateLimiter, [])

    opts =
      if Keyword.has_key?(opts, :registration_global_limit),
        do:
          Keyword.put_new(
            opts,
            :registration_global_window_ms,
            10_000_000 + System.unique_integer([:positive]) * 1000
          ),
        else: opts

    Application.put_env(:phoenix_kit, PhoenixKit.Users.RateLimiter, Keyword.merge(previous, opts))

    on_exit(fn ->
      Application.put_env(:phoenix_kit, PhoenixKit.Users.RateLimiter, previous)
    end)
  end

  # What would make the registration usable again after the mail interval.
  defp let_the_interval_pass do
    past = DateTime.add(DateTime.utc_now(), -Registrations.mail_interval_seconds() - 1, :second)
    Repo.update_all(Registration, set: [mail_sent_at: past])
  end

  defp elements(response, selector) do
    response
    |> html_response(200)
    |> LazyHTML.from_fragment()
    |> LazyHTML.query(selector)
    |> Enum.to_list()
  end

  describe "\"Not you? Cancel\"" do
    test "deletes what was kept and the binding, on the form's page and after the mail" do
      for step <- [:form, :mailed] do
        state = reach_form()
        page = if step == :mailed, do: submit(state.conn, email()), else: state.response
        assert [_] = elements(page, "form#smart-id-register-cancel-form")
        assert registration_of(state)

        cancelled = post(state.conn, smart_path(@register <> "/cancel"))

        assert redirected_to(cancelled) == Routes.path("/users/log-in")
        assert get_session(cancelled, "smart_id_binding") == nil
        assert get_resp_header(cancelled, "cache-control") == ["no-store"]
        assert registration_of(state) == nil
      end
    end

    test "the link that was mailed is worth nothing after it" do
      state = reach_form()
      {token, address, _mail} = asked_for_link(state)
      post(state.conn, smart_path(@register <> "/cancel"))

      assert html_response(open_link(state.conn, token), 400) =~ @refused
      assert Auth.get_user_by_email(address) == nil
    end

    test "another browser's cancel deletes nothing" do
      state = reach_form()
      {other, _binding, _to} = start_browser(build_conn())
      assert redirected_to(post(other, smart_path(@register <> "/cancel")))
      assert registration_of(state)
    end
  end

  describe "the longest address" do
    # as many characters as core's own user changeset takes, no more and no fewer
    test "is core's" do
      max = RegisterController.email_max()
      address = &(String.duplicate("a", &1 - String.length("@example.com")) <> "@example.com")
      errors = &Auth.User.registration_changeset(%Auth.User{}, %{"email" => &1}).errors[:email]

      assert String.length(address.(max)) == max
      assert errors.(address.(max)) == nil
      assert {_text, options} = errors.(address.(max + 1))
      assert options[:validation] == :length
    end

    test "gets its mail, and one more character is refused at the form" do
      max = RegisterController.email_max()
      address = String.duplicate("a", max - String.length("@example.com")) <> "@example.com"

      state = reach_form()
      assert html_response(submit(state.conn, "a" <> address), 422) =~ "smart-id-register-form"
      assert mail() == nil

      {token, ^address, _mail} = asked_for_link(state, address)
      assert redirected_to(open_link(state.conn, token))
      assert Auth.get_user_by_email(address)
    end
  end

  describe "the offer: an identity connected to no account, on a site that lets one be made" do
    test "gets a form that asks for the address and nothing else" do
      %{response: response} = reach_form()

      assert html_response(response, 200) =~ "smart-id-register-form"
      assert [_one] = elements(response, "#smart-id-register-form input[name=email]")

      fields =
        response
        |> elements("#smart-id-register-form input")
        |> Enum.map(&(&1 |> LazyHTML.attribute("name") |> List.first()))
        |> Enum.sort()

      assert fields == ["_csrf_token", "email"]
      assert get_resp_header(response, "cache-control") == ["no-store"]
      assert get_resp_header(response, "referrer-policy") == ["no-referrer"]
    end

    test "keeps the verified identity on the server, tied to the browser, and nothing in the cookie" do
      %{response: response, binding: binding, identity: identity} = reach_form()

      assert %Registration{} = row = registration()
      assert row.binding_hash == Attempts.binding_hash(binding)
      assert row.given_name == "TESTA"
      assert row.surname == "SMART"
      assert row.environment == :demo
      assert row.email == nil
      assert row.token_hash == nil
      assert DateTime.diff(row.expires_at, DateTime.utc_now()) in 1700..1801

      # the identity HASH, never the personal code, in the row
      assert {:ok, hash} = Identities.hash(identity)
      assert row.identity_hash == hash
      refute inspect(Map.from_struct(row), limit: :infinity) =~ code_of(identity)

      # the cookie session holds the binding that was there and nothing of the person
      session = inspect(get_session(response), limit: :infinity)
      refute session =~ hash
      refute session =~ "TESTA"
      refute session =~ code_of(identity)
      assert get_session(response, "smart_id_binding") == binding
    end

    test "the page shows nothing of the identity" do
      %{response: response, identity: identity} = reach_form()

      body = html_response(response, 200)
      refute body =~ code_of(identity)
      refute body =~ "TESTA"
      refute body =~ "SMART"
      refute body =~ elem(Identities.hash(identity), 1)
    end

    test "the log of the module (info and above; debug carries the host's SQL) shows none of it" do
      state = reach_form()
      address = email()
      {:ok, hash} = Identities.hash(state.identity)

      log =
        capture_log([level: :info], fn ->
          submit(state.conn, address)
          submit(state.conn, "no-at-sign")
          token = link_token(mail())
          send(self(), {:token, token})
          open_link(state.conn, token)
          open_link(state.conn, token)
        end)

      assert_received {:token, token}
      assert log =~ "register confirmation refused"

      for secret <- [code_of(state.identity), state.binding, hash, token],
          do: refute(log =~ secret)

      # core's own lines name the new account's address ("assigned user role");
      # this module's lines never do
      own = log |> String.split("\n") |> Enum.filter(&(&1 =~ "PhoenixKitAuthSmartID"))
      assert own != []
      refute Enum.any?(own, &(&1 =~ address))
    end

    test "is not made when allow_registration is off: the \"not connected\" page, no row, no binding" do
      {:ok, _} = Settings.update_setting("allow_registration", "false")

      %{response: response} = reach_form()

      assert html_response(response, 200) =~ "smart-id-unknown-identity"
      refute html_response(response, 200) =~ "smart-id-register-form"
      assert registration() == nil
      refute get_session(response, "smart_id_binding")
    end

    test "is not made on a site that wants organization accounts only: the account made here is a person" do
      {:ok, _} = Settings.update_setting("enable_organization_accounts", "true")
      {:ok, _} = Settings.update_setting("registration_account_type", "organization")
      assert Auth.registration_account_type() == "organization"

      %{response: response} = reach_form()

      assert html_response(response, 200) =~ "smart-id-unknown-identity"
      assert registration() == nil
    end

    test "is not made while the site has no Owner: the \"not connected\" page", %{owner: owner} do
      Repo.delete!(owner)

      %{response: response} = reach_form()

      assert html_response(response, 200) =~ "smart-id-unknown-identity"
      assert registration() == nil
    end

    test "replaces the pending registration of the same browser, and keeps it single" do
      %{conn: conn, binding: binding} = state = reach_form()
      first = registration()

      token = verified_token(binding, new_identity(given_name: "OTHER"))

      get(conn, smart_path(@finish) <> "?" <> URI.encode_query(%{"token" => token}))

      assert %Registration{given_name: "OTHER"} = second = registration()
      refute second.uuid == first.uuid
      assert Repo.aggregate(Registration, :count) == 1
      _ = state
    end

    test "gives an identity linked to an account core does not let in the page of an unknown one" do
      for fields <- [
            [is_active: false],
            [api_only: true],
            [managed_by_members: true, account_type: "organization"]
          ] do
        identity = new_identity()
        user = user_fixture()
        {:ok, _} = Identities.link(user, identity, :demo)

        Repo.update_all(from(u in Auth.User, where: u.uuid == ^user.uuid),
          set: fields
        )

        linked = reach_form(identity: identity)
        unknown = reach_form()

        for answer <- [:ended, :response] do
          assert linked[answer].status == unknown[answer].status
          assert comparable_body(linked[answer]) == comparable_body(unknown[answer])
          assert comparable_headers(linked[answer]) == comparable_headers(unknown[answer])
        end

        assert html_response(linked.response, 200) =~ "smart-id-register-form"
        refute signed_in_as(linked.response)
      end
    end

    test "gives an identity linked to an Admin or an Owner in the demo the page of an unknown one, and the link then refuses" do
      for grant <- [&Roles.assign_role(&1, "Admin"), &Roles.grant_owner/1] do
        identity = new_identity()
        user = user_fixture()
        {:ok, _} = Identities.link(user, identity, :demo)
        {:ok, _} = grant.(user)

        linked = reach_form(identity: identity)
        unknown = reach_form()

        assert redirected_to(linked.ended) == redirected_to(unknown.ended)
        assert comparable_headers(linked.ended) == comparable_headers(unknown.ended)
        assert comparable_body(linked.response) == comparable_body(unknown.response)
        assert html_response(linked.response, 200) =~ "smart-id-register-form"

        # the holder of the public test data is told nothing by the form; at the
        # link, the identity is found to be linked, and nothing is made
        {token, address, _mail} = asked_for_link(linked)

        {conn, log} = with_log(fn -> open_link(linked.conn, token) end)
        assert html_response(conn, 400) =~ @refused
        assert log =~ "register confirmation refused (identity_linked)"
        assert Auth.get_user_by_email(address) == nil
        refute signed_in_as(conn)
      end
    end
  end

  describe "the address: one reply, whether it is free or taken" do
    test "a free and a taken address get the same page, status, headers and session" do
      taken_user = confirmed_user_fixture()

      free = reach_form()
      taken = reach_form()

      free_reply = submit(free.conn, email())
      taken_reply = submit(taken.conn, taken_user.email)

      assert html_response(free_reply, 200) =~ "smart-id-check-mailbox"
      assert free_reply.status == taken_reply.status
      assert comparable_body(free_reply) == comparable_body(taken_reply)
      assert comparable_headers(free_reply) == comparable_headers(taken_reply)

      assert is_nil(get_session(free_reply, "smart_id_binding")) ==
               is_nil(get_session(taken_reply, "smart_id_binding"))

      # what differs is the mail, and only the reader of the mailbox sees it
      assert get_resp_header(free_reply, "cache-control") == ["no-store"]
    end

    test "a free address is sent a link: its token is stored hashed, the mail has no personal code" do
      state = reach_form()
      {token, address, mail} = asked_for_link(state)

      assert mail.to == [{"", address}]
      assert mail.text_body =~ "register/confirm?token="
      refute mail.text_body =~ code_of(state.identity)
      refute (mail.html_body || "") =~ code_of(state.identity)
      refute mail.text_body =~ "TESTA"

      row = registration()
      assert row.email == address
      assert is_binary(row.token_hash)
      refute row.token_hash == token
      refute inspect(Map.from_struct(row), limit: :infinity) =~ token
      assert row.mail_sent_at
      assert user_count() == 1
    end

    test "a taken address is sent a notice with the names of the certificate; nothing is made or linked" do
      holder = confirmed_user_fixture()
      state = reach_form()

      reply = submit(state.conn, holder.email)
      assert html_response(reply, 200) =~ "smart-id-check-mailbox"

      assert_email_sent(fn mail ->
        assert mail.to == [{"", holder.email}]
        assert mail.text_body =~ "TESTA SMART"
        assert mail.text_body =~ "connect Smart-ID in your profile"
        refute mail.text_body =~ "register/confirm"
        refute mail.text_body =~ code_of(state.identity)
        refute (mail.html_body || "") =~ code_of(state.identity)
        true
      end)

      assert Repo.aggregate(LinkedIdentity, :count) == 0
      assert user_count() == 2
      assert registration().token_hash == nil

      # nothing to open: the link does not exist
      assert {:ok, nil} = Identities.find_user(state.identity)
    end

    test "a taken address is told nothing where unsolicited mail is not allowed" do
      {:ok, _} = Settings.update_setting("require_email_confirmation", "true")
      unconfirmed = user_fixture()
      refute Auth.unsolicited_mail_allowed?(unconfirmed)
      state = reach_form()

      reply = submit(state.conn, unconfirmed.email)

      assert html_response(reply, 200) =~ "smart-id-check-mailbox"
      refute_email_sent()
      assert Repo.aggregate(LinkedIdentity, :count) == 0
    end

    test "a notice that was not sent holds the interval too, so a later address cannot tell it from a sent one" do
      {:ok, _} = Settings.update_setting("require_email_confirmation", "true")
      unconfirmed = user_fixture()
      refute Auth.unsolicited_mail_allowed?(unconfirmed)
      state = reach_form()

      first = submit(state.conn, unconfirmed.email)
      refute_email_sent()

      # the same person asks again, at once, with an address of their own
      second = submit(state.conn, email())

      assert comparable_body(second) == comparable_body(first)
      refute_email_sent()
      assert registration().token_hash == nil
    end

    test "the notice is in the language of the account that holds the address" do
      holder = confirmed_user_fixture()
      {:ok, holder} = Auth.update_user_locale_preference(holder, "de-DE")
      state = reach_form()

      submit(state.conn, holder.email)

      assert_email_sent(fn mail ->
        assert mail.subject =~ "Smart-ID"
        refute mail.subject == "Someone tried to sign up with your address using Smart-ID"
        assert mail.text_body =~ "TESTA SMART"
        true
      end)
    end

    test "a malformed address is refused on the form, the same for everyone, and sends nothing" do
      state = reach_form()

      for bad <- [
            "",
            "plain",
            "a b@example.com",
            "@example.com",
            String.duplicate("a", 300) <> "@example.com"
          ] do
        conn = submit(state.conn, bad)

        assert conn.status == 422
        assert html_response(conn, 422) =~ "smart-id-register-form"
      end

      refute_email_sent()
      assert registration().submit_count == 5
    end

    test "an address that is not text is refused too" do
      state = reach_form()

      for params <- [%{}, %{"email" => ["a@b.co"]}, %{"email" => %{"a" => "b"}}] do
        conn = post(state.conn, smart_path(@register), params)
        assert conn.status == 422
      end

      mails_sent()
      refute_email_sent()
    end

    test "the account takes its names from the identity, never from what the form carries" do
      state = reach_form()
      address = email()

      conn =
        submit(state.conn, address, %{
          "first_name" => "EVIL",
          "last_name" => "ADMIN",
          "username" => "evil",
          "account_type" => "organization",
          "organization_name" => "Evil Ltd",
          "password" => "password1234567",
          "role" => "Owner",
          "confirmed_at" => "2020-01-01T00:00:00Z"
        })

      assert html_response(conn, 200) =~ "smart-id-check-mailbox"
      token = link_token(mail())

      opened = open_link(conn |> recycle() |> with_peer(state.ip), token)
      assert redirected_to(opened)

      user = Auth.get_user_by_email(address)
      assert user.first_name == "TESTA"
      assert user.last_name == "SMART"
      assert user.account_type == "person"
      refute user.username == "evil"
      assert user.organization_name in [nil, ""]
    end

    test "nobody gets a second mail within the interval, whatever the address" do
      state = reach_form()
      holder = confirmed_user_fixture()

      first = submit(state.conn, email())
      assert html_response(first, 200) =~ "smart-id-check-mailbox"
      assert mail()

      # a second address, a taken one, the same address: the same reply, no mail
      for address <- [email(), holder.email] do
        reply = submit(state.conn, address)
        assert comparable_body(reply) == comparable_body(first)
      end

      refute_email_sent()

      let_the_interval_pass()
      submit(state.conn, holder.email)
      assert_email_sent(fn mail -> mail.to == [{"", holder.email}] end)

      # the notice was a mail too: it throttles the next one
      submit(state.conn, email())
      refute_email_sent()
    end

    test "a notice to a taken address drops the token of an earlier free one" do
      state = reach_form()
      holder = confirmed_user_fixture()
      {token, _address, _mail} = asked_for_link(state)

      let_the_interval_pass()
      submit(state.conn, holder.email)

      conn = open_link(state.conn, token)
      assert html_response(conn, 400) =~ @refused
      assert user_count() == 2
    end

    test "a mailer that cannot send leaves the registration free to ask again, with the same reply" do
      state = reach_form()
      previous = Application.get_env(:phoenix_kit, PhoenixKit.Mailer)
      Application.put_env(:phoenix_kit, PhoenixKit.Mailer, [])

      on_exit(fn -> Application.put_env(:phoenix_kit, PhoenixKit.Mailer, previous) end)

      reply = submit(state.conn, email())
      assert html_response(reply, 200) =~ "smart-id-check-mailbox"
      assert registration().mail_sent_at == nil
      assert registration().token_hash == nil
    end

    test "is refused when no registration of this browser is pending" do
      {conn, _binding, _to} = start_browser(build_conn())
      {reply, log} = with_log(fn -> submit(conn, email()) end)

      assert html_response(reply, 400) =~ @refused
      assert log =~ "register refused (unavailable)"
      refute_email_sent()
    end

    test "is refused when the pending registration is over" do
      state = reach_form()
      Repo.update_all(Registration, set: [expires_at: ~U[2020-01-01 00:00:00.000000Z]])

      {reply, log} = with_log(fn -> submit(state.conn, email()) end)

      assert html_response(reply, 400) =~ @refused
      assert log =~ "register refused (unavailable)"
      refute_email_sent()
    end

    test "a password sign-in after the form was offered links nothing, and the pending registration cannot be used afterwards" do
      # an Owner exists, so the identity got the form and a link was mailed
      state = reach_form()
      {token, address, _mail} = asked_for_link(state)
      assert registration()

      person = confirmed_user_fixture()

      # the browser signs in the ordinary way, through core's own route
      signed_in =
        post(state.conn, Routes.path("/users/log-in"), %{
          "user" => %{"email" => person.email, "password" => "password1234567"}
        })

      assert signed_in_as(signed_in).uuid == person.uuid
      # core renews the session at a sign-in: the binding does not survive it
      refute get_session(signed_in, "smart_id_binding")
      assert Identities.list_for_user(person) == []
      assert {:ok, nil} = Identities.find_user(state.identity)

      # still signed in: neither the form nor the link does anything
      here = signed_in |> recycle() |> with_peer(state.ip)

      {_reply, log} =
        with_log(fn -> assert html_response(submit(here, email()), 400) =~ @signed_in end)

      assert log =~ "register refused (already_signed_in)"

      {reply, log} = with_log(fn -> open_link(here, token) end)
      assert html_response(reply, 400) =~ @signed_in
      assert log =~ "register confirmation refused (already_signed_in)"

      # signed out again: the browser holds no binding of the old one
      # nor does it survive a log-out of a browser nobody is signed in on
      bare = delete(state.conn, Routes.path("/users/log-out"))
      refute get_session(bare, "smart_id_binding")

      logged_out = delete(here, Routes.path("/users/log-out"))
      refute get_session(logged_out, "smart_id_binding")
      out = logged_out |> recycle() |> with_peer(state.ip)

      {reply, log} = with_log(fn -> open_link(out, token) end)
      assert html_response(reply, 400) =~ @refused
      assert log =~ "register confirmation refused (unknown_registration)"

      {reply, log} = with_log(fn -> submit(out, email()) end)
      assert html_response(reply, 400) =~ @refused
      assert log =~ "register refused (unavailable)"

      refute_email_sent()
      assert Auth.get_user_by_email(address) == nil
      assert Repo.aggregate(LinkedIdentity, :count) == 0
      # the Owner and the person who signed in, nobody else
      assert user_count() == 2
    end

    test "is refused for a browser that is signed in" do
      state = reach_form()
      user = user_fixture()

      {reply, log} = with_log(fn -> state.conn |> log_in(user) |> submit(email()) end)

      assert html_response(reply, 400) =~ @signed_in
      assert log =~ "register refused (already_signed_in)"
      refute_email_sent()
    end

    test "answers the \"not connected\" page when registration was switched off after the form" do
      state = reach_form()
      {:ok, _} = Settings.update_setting("allow_registration", "false")

      {reply, log} = with_log(fn -> submit(state.conn, email()) end)

      assert html_response(reply, 200) =~ "smart-id-unknown-identity"
      assert log =~ "register refused (registration_closed)"
      refute_email_sent()

      # a closed site keeps nothing of the person, here as at the finish
      assert registration() == nil
      refute get_session(reply, "smart_id_binding")
    end

    test "a module or a method that was switched off answers 404 and charges nothing" do
      state = reach_form()
      :ok = PhoenixKitAuthSmartID.Settings.set_method_enabled(:smart_id, false)

      reply = submit(state.conn, email())

      assert reply.status == 404
      assert registration().submit_count == 0
      refute_email_sent()
    end
  end

  describe "the target address is limited at the form, as core's own sign-up does" do
    test "an address gets a few mails an hour whoever asks, and the refusal is the same for a free and a taken one" do
      # making an account is charged to its address: the holder's was, and a
      # free address is charged once the same way
      holder = confirmed_user_fixture()
      free = charged_once(email())
      put_core_limits(registration_limit: 2)

      for target <- [free, holder.email] do
        first = reach_form()
        other = reach_form()

        assert html_response(submit(first.conn, target), 200) =~ "smart-id-check-mailbox"
        assert mail()

        {limited, log} = with_log(fn -> submit(other.conn, target) end)
        assert limited.status == 429
        # core's own line names the address, this package's does not
        assert log =~ ~r/PhoenixKitAuthSmartID: register refused \(rate_limited\)$/m
        assert html_response(limited, 429) =~ "smart-id-register-form"
        assert limited.resp_body =~ target
        assert registration_of(other).token_hash == nil
        refute_email_sent()
      end
    end

    test "refuses a taken and a free address alike once the limit is reached" do
      holder = confirmed_user_fixture()
      free = charged_once(email())
      put_core_limits(registration_limit: 2)

      for target <- [free, holder.email] do
        assert html_response(submit(reach_form().conn, target), 200) =~ "smart-id-check-mailbox"
      end

      free_reply = submit(reach_form().conn, free)
      taken_reply = submit(reach_form().conn, holder.email)

      assert free_reply.status == 429
      assert taken_reply.status == 429

      strip = fn conn -> comparable_body(conn) |> String.replace(~r/value="[^"]*"/, "") end
      assert strip.(free_reply) == strip.(taken_reply)
      assert comparable_headers(free_reply) == comparable_headers(taken_reply)
    end

    test "is charged to the install's hourly sign-up cap too" do
      put_core_limits(registration_global_limit: 1)

      assert html_response(submit(reach_form().conn, email()), 200) =~ "smart-id-check-mailbox"

      limited = submit(reach_form().conn, email())
      assert limited.status == 429
      assert html_response(limited, 429) =~ "smart-id-register-form"
    end

    test "a malformed address is not charged to it" do
      put_core_limits(registration_limit: 1, registration_global_limit: 1)
      state = reach_form()

      for _ <- 1..3, do: assert(submit(state.conn, "no-at-sign").status == 422)

      assert html_response(submit(reach_form().conn, email()), 200) =~ "smart-id-check-mailbox"
    end

    test "the link does not charge it again: an address that was allowed one mail can be confirmed" do
      put_core_limits(registration_limit: 1)
      state = reach_form()
      {token, address, _mail} = asked_for_link(state)

      conn = open_link(state.conn, token)

      assert redirected_to(conn)
      assert signed_in_as(conn).uuid == Auth.get_user_by_email(address).uuid
    end
  end

  describe "the host of the confirmation link" do
    test "is the host the visitor signed in on, when the site is served on it" do
      :ok = Smart.set_allowed_hosts(["www.example.com", "second.example.com"])
      state = reach_form()

      conn = submit(%{state.conn | host: "second.example.com"}, email())

      assert html_response(conn, 200) =~ "smart-id-check-mailbox"
      url = mailed_url(mail())
      assert url.host == "second.example.com"
      assert url.scheme == "https"
      assert url.path == smart_path(@confirm)
    end

    test "is the site's own host for the site's own host" do
      state = reach_form()

      submit(state.conn, email())

      assert mailed_url(mail()).host == "www.example.com"
    end

    test "is never a host the site is not served on: it is the site's own" do
      # no list of hosts: every host shows the button, and only the ones the
      # site is served on may be named in a link
      state = reach_form()

      conn = submit(%{state.conn | host: "evil.example.net"}, email())

      assert html_response(conn, 200) =~ "smart-id-check-mailbox"
      mail = mail()
      assert mailed_url(mail).host == "www.example.com"
      refute mail.text_body =~ "evil.example.net"
    end

    test "carries a token that opens in the browser of that host" do
      :ok = Smart.set_allowed_hosts(["www.example.com", "second.example.com"])
      state = reach_form()
      second = %{state.conn | host: "second.example.com"}

      submit(second, email())
      token = link_token(mail())

      assert redirected_to(open_link(second, token))
    end
  end

  describe "forgery protection" do
    # ConnTest skips CSRF checks; these tests switch them on again. The
    # protection is what keeps another site from planting ITS address on the
    # pending registration of a person's browser.
    defp with_csrf(conn), do: Plug.Conn.put_private(conn, :plug_skip_csrf_protection, false)

    defp form_token(response) do
      response
      |> elements("#smart-id-register-form input[name=_csrf_token]")
      |> List.first()
      |> LazyHTML.attribute("value")
      |> List.first()
    end

    test "a submit without the form's token is refused and charges nothing" do
      state = reach_form()

      assert_raise Plug.CSRFProtection.InvalidCSRFTokenError, fn ->
        submit(with_csrf(state.conn), email())
      end

      assert registration().submit_count == 0
      assert registration().email == nil
      refute_email_sent()
    end

    test "a submit with a token of another session is refused too" do
      state = reach_form()
      other = reach_form()

      assert_raise Plug.CSRFProtection.InvalidCSRFTokenError, fn ->
        submit(with_csrf(state.conn), email(), %{"_csrf_token" => form_token(other.response)})
      end

      refute_email_sent()
    end

    test "a submit with the token of its own form goes through (the control of the two above)" do
      state = reach_form()

      conn =
        submit(with_csrf(state.conn), email(), %{"_csrf_token" => form_token(state.response)})

      assert html_response(conn, 200) =~ "smart-id-check-mailbox"
      assert mail()
    end
  end

  describe "limits" do
    test "the form may be submitted a few times per pending registration, then it is over" do
      state = reach_form()
      max = Registrations.max_submits()

      for _ <- 1..max, do: assert(submit(state.conn, "no-at-sign").status == 422)

      {reply, log} = with_log(fn -> submit(state.conn, email()) end)

      assert html_response(reply, 400) =~ @refused
      assert log =~ "register refused (unavailable)"
      refute_email_sent()
      assert registration().submit_count == max
    end

    test "an address is limited per network, with the form kept" do
      put_limits(ip_limit: 2)
      one = reach_form()
      other = reach_form()

      # one network: the same peer for both browsers
      conn_one = with_peer(one.conn, {203, 0, 113, 7})
      conn_other = with_peer(other.conn, {203, 0, 113, 7})

      {refused, log} = with_log(fn -> submit(conn_one, "bad") end)
      assert refused.status == 422
      assert log =~ "register refused (invalid_email)"
      assert submit(conn_other, "bad").status == 422
      {limited, log} = with_log(fn -> submit(conn_one, "bad") end)

      assert limited.status == 429
      assert log =~ "register refused (rate_limited)"
      assert html_response(limited, 429) =~ "smart-id-register-form"
      refute_email_sent()
    end

    test "visitors without a known address share one strict bucket" do
      put_limits(unknown_ip_limit: 1)
      ip = unique_ip()
      {browser, binding, _to} = start_browser(build_conn(), "", ip)
      token = verified_token(binding, new_identity())
      response = get(browser, smart_path(@finish) <> "?" <> URI.encode_query(%{"token" => token}))

      # the loopback address of the test conn is a proxy address: no visitor address
      unknown = %{recycle(response) | remote_ip: {127, 0, 0, 1}}

      assert submit(unknown, "bad").status == 422
      assert submit(unknown, "bad").status == 429
    end
  end

  describe "the link: the account is made in the browser that asked, once" do
    test "creates a confirmed account with the names of the identity, links it and signs in" do
      state = reach_form(return_to: "/phoenix_kit/dashboard")
      {token, address, _mail} = asked_for_link(state)

      conn = open_link(state.conn, token)

      assert redirected_to(conn) == "/phoenix_kit/dashboard"
      assert get_resp_header(conn, "cache-control") == ["no-store"]
      assert get_resp_header(conn, "referrer-policy") == ["no-referrer"]

      user = Auth.get_user_by_email(address)
      assert user.confirmed_at
      assert user.first_name == "TESTA"
      assert user.last_name == "SMART"
      assert signed_in_as(conn).uuid == user.uuid

      assert %{uuid: uuid} = Identities.find_user_by_hash(registration_hash(state))
      assert uuid == user.uuid

      assert [%LinkedIdentity{given_name: "TESTA", surname: "SMART"}] =
               Identities.list_for_user(user)

      assert registration() == nil
      refute get_session(conn, "smart_id_binding")

      # an account that the person never set a password for has a hash anyway
      assert user.hashed_password
    end

    # `confirmed_at` alone is what an administrator sets too, and core does not take it for a
    # proof: whoever asks `Auth.email_proven?/2` would turn these accounts away.
    test "the click is core's proof of the address, as in its magic-link registration" do
      state = reach_form()
      {token, address, _mail} = asked_for_link(state)

      open_link(state.conn, token)

      user = Auth.get_user_by_email(address)
      assert Auth.email_proven?(user)

      assert %{method: "magic_link_registration", exclusive: true} = Auth.email_proof(user)
    end

    test "does it in the default case with no return_to" do
      state = reach_form()
      {token, address, _mail} = asked_for_link(state)

      conn = open_link(state.conn, token)

      assert redirected_to(conn)
      assert signed_in_as(conn).uuid == Auth.get_user_by_email(address).uuid
    end

    test "is refused in another browser, and creates nothing" do
      state = reach_form()
      {token, address, _mail} = asked_for_link(state)

      # no cookie at all (a mail scanner, another device), and another binding
      other_binding = Attempts.new_binding()

      for conn <- [
            build_conn() |> with_peer(),
            build_conn() |> with_session(%{"smart_id_binding" => other_binding}) |> with_peer()
          ] do
        {reply, log} = with_log(fn -> open_link(conn, token) end)

        assert html_response(reply, 400) =~ @refused
        assert log =~ "register confirmation refused (unknown_registration)"
        refute signed_in_as(reply)
      end

      assert Auth.get_user_by_email(address) == nil
      assert user_count() == 1

      # nothing was spent: the browser that asked can still use the link
      conn = open_link(state.conn, token)
      assert redirected_to(conn)
      assert Auth.get_user_by_email(address)
    end

    test "works once: a replay is refused and makes nothing" do
      state = reach_form()
      {token, address, _mail} = asked_for_link(state)

      first = open_link(state.conn, token)
      assert redirected_to(first)

      # the same browser, signed out again (the old cookie, as a replay has it)
      {replay, log} = with_log(fn -> open_link(state.conn, token) end)

      assert html_response(replay, 400) =~ @refused
      assert log =~ "register confirmation refused (unknown_registration)"
      assert user_count() == 2
      assert Auth.get_user_by_email(address)
      assert Repo.aggregate(LinkedIdentity, :count) == 1
    end

    test "two requests that take the registration at once get it once" do
      state = reach_form()
      {token, _address, _mail} = asked_for_link(state)

      results =
        1..2
        |> Task.async_stream(fn _ -> Registrations.take(token, state.binding) end,
          timeout: :infinity
        )
        |> Enum.map(fn {:ok, result} -> result end)

      assert Enum.count(results, &match?({:ok, _}, &1)) == 1
    end

    test "is refused when the registration is over" do
      state = reach_form()
      {token, address, _mail} = asked_for_link(state)
      Repo.update_all(Registration, set: [expires_at: ~U[2020-01-01 00:00:00.000000Z]])

      {conn, log} = with_log(fn -> open_link(state.conn, token) end)

      assert html_response(conn, 400) =~ @refused
      assert log =~ "register confirmation refused (unknown_registration)"
      assert Auth.get_user_by_email(address) == nil
    end

    test "is refused when registration was switched off after the address was sent" do
      state = reach_form()
      {token, address, _mail} = asked_for_link(state)
      {:ok, _} = Settings.update_setting("allow_registration", "false")

      {conn, log} = with_log(fn -> open_link(state.conn, token) end)

      assert html_response(conn, 400) =~ @refused
      assert log =~ "register confirmation refused (registration_closed)"
      assert Auth.get_user_by_email(address) == nil
      assert Repo.aggregate(LinkedIdentity, :count) == 0
      refute signed_in_as(conn)
    end

    test "is refused when the module was switched off, and spends nothing" do
      state = reach_form()
      {token, address, _mail} = asked_for_link(state)
      :ok = PhoenixKitAuthSmartID.Settings.set_method_enabled(:smart_id, false)

      assert open_link(state.conn, token).status == 404

      :ok = PhoenixKitAuthSmartID.Settings.set_method_enabled(:smart_id, true)
      assert redirected_to(open_link(state.conn, token))
      assert Auth.get_user_by_email(address)
    end

    test "is refused when the address was taken between the submit and the click" do
      state = reach_form()
      {token, address, _mail} = asked_for_link(state)

      {:ok, rival} =
        Auth.register_user(%{"email" => address, "password" => "password1234567"}, nil,
          first_owner: :deny
        )

      {conn, log} = with_log(fn -> open_link(state.conn, token) end)

      assert html_response(conn, 400) =~ @refused
      assert log =~ "register confirmation refused (email_taken)"
      assert Repo.aggregate(LinkedIdentity, :count) == 0
      assert Auth.get_user_by_email(address).uuid == rival.uuid
      refute signed_in_as(conn)
    end

    test "is refused when the identity got linked meanwhile, and creates nothing" do
      state = reach_form()
      {token, address, _mail} = asked_for_link(state)
      {:ok, _} = Identities.link(user_fixture(), state.identity, :demo)

      {conn, log} = with_log(fn -> open_link(state.conn, token) end)

      assert html_response(conn, 400) =~ @refused
      assert log =~ "register confirmation refused (identity_linked)"
      assert Auth.get_user_by_email(address) == nil
      refute signed_in_as(conn)
    end

    test "creates nothing when the link of the identity fails after the account was made" do
      state = reach_form()
      {token, address, _mail} = asked_for_link(state)

      # between the checks and the transaction: the identity gets linked
      # (what `SignUp.check_free/2` cannot see any more)
      {:ok, registration} = Registrations.take(token, state.binding)
      {:ok, _} = Identities.link(user_fixture(), state.identity, :demo)

      before = user_count()

      assert {:error, :linked_to_other_user} =
               SignUp.create_account(
                 registration,
                 address,
                 claim(),
                 "198.51.100.9"
               )

      assert user_count() == before
      assert Auth.get_user_by_email(address) == nil
    end

    test "queues the welcome mail only for an account that was made, not for one rolled back" do
      start_supervised!(
        {Oban,
         repo: PhoenixKitAuthSmartID.Test.Repo,
         prefix: PhoenixKitAuthSmartID.DataCase.prefix(),
         testing: :manual,
         queues: false,
         plugins: false}
      )

      {:ok, _} = Settings.update_setting("email_welcome_enabled", "true")

      # the control: the welcome mail of an account that was made is queued here
      made = reach_form()
      {made_token, made_address, _mail} = asked_for_link(made)
      assert redirected_to(open_link(made.conn, made_token))
      assert Auth.get_user_by_email(made_address)
      assert welcome_jobs() == 1

      # a creation that is rolled back after the confirmation queued it
      state = reach_form()
      {token, address, _mail} = asked_for_link(state)
      {:ok, registration} = Registrations.take(token, state.binding)
      {:ok, _} = Identities.link(user_fixture(), state.identity, :demo)

      assert {:error, :linked_to_other_user} =
               SignUp.create_account(registration, address, claim(), "198.51.100.9")

      assert Auth.get_user_by_email(address) == nil
      assert welcome_jobs() == 1
    end

    test "is refused for a browser that is already signed in, and spends nothing" do
      state = reach_form()
      {token, address, _mail} = asked_for_link(state)
      user = user_fixture()

      {conn, log} = with_log(fn -> state.conn |> log_in(user) |> open_link(token) end)

      assert html_response(conn, 400) =~ @signed_in
      assert log =~ "register confirmation refused (already_signed_in)"
      assert signed_in_as(conn).uuid == user.uuid
      assert Auth.get_user_by_email(address) == nil

      assert redirected_to(open_link(state.conn, token))
    end

    test "answers every request with no usable token with the one page" do
      state = reach_form()

      for query <- ["", "?token[]=x", "?token[a]=b", "?other=1", "?token=short", "?token="] do
        conn = get(state.conn, smart_path(@confirm) <> query)

        assert html_response(conn, 400) =~ @refused, "#{query} was not refused"
        assert get_resp_header(conn, "cache-control") == ["no-store"]
      end
    end

    test "an account whose identity has no given name is made with the surname alone" do
      state = reach_form(identity: new_identity(given_name: nil))
      {token, address, _mail} = asked_for_link(state)

      assert redirected_to(open_link(state.conn, token))

      user = Auth.get_user_by_email(address)
      assert user.first_name in [nil, ""]
      assert user.last_name == "SMART"
    end

    test "the log carries neither the token, the binding nor the personal code" do
      state = reach_form()
      {token, _address, _mail} = asked_for_link(state)

      {_conn, log} =
        with_log(fn ->
          open_link(state.conn, token)
          open_link(state.conn, token)
        end)

      refute log =~ token
      refute log =~ code_of(state.identity)
      refute log =~ state.binding
    end
  end

  describe "a site with no Owner, and the demo" do
    test "creates nothing while there is no Owner, whatever core's policy says elsewhere", %{
      owner: owner
    } do
      state = reach_form()
      {token, address, _mail} = asked_for_link(state)
      Repo.delete!(owner)

      {conn, log} = with_log(fn -> open_link(state.conn, token) end)

      assert html_response(conn, 400) =~ @refused
      assert log =~ "register confirmation refused (registration_closed)"
      assert Auth.get_user_by_email(address) == nil
    end

    test "never makes the first Owner in the demo, even where core would allow it", %{
      owner: owner
    } do
      previous = Application.get_env(:phoenix_kit, :first_owner)
      Application.put_env(:phoenix_kit, :first_owner, :open)

      on_exit(fn ->
        if previous,
          do: Application.put_env(:phoenix_kit, :first_owner, previous),
          else: Application.delete_env(:phoenix_kit, :first_owner)
      end)

      state = reach_form()
      {token, address, _mail} = asked_for_link(state)

      # the Owner is gone: under `first_owner: :open` the first registrant would be
      # the Owner now, and the demo identities are public
      Repo.delete!(owner)
      assert Roles.count_active_owners() == 0
      PubSubManager.subscribe(@users_topic)

      {conn, log} = with_log(fn -> open_link(state.conn, token) end)

      assert html_response(conn, 400) =~ @refused
      assert log =~ "register confirmation refused (registration_closed)"
      assert Auth.get_user_by_email(address) == nil
      assert Repo.aggregate(LinkedIdentity, :count) == 0
      refute signed_in_as(conn)
      # refused BEFORE anything was made: no account was ever created and rolled back
      refute_received {:user_created, _}
    end

    test "the form is not offered while there is no Owner, in the demo, under that policy either",
         %{owner: owner} do
      previous = Application.get_env(:phoenix_kit, :first_owner)
      Application.put_env(:phoenix_kit, :first_owner, :open)

      on_exit(fn ->
        if previous,
          do: Application.put_env(:phoenix_kit, :first_owner, previous),
          else: Application.delete_env(:phoenix_kit, :first_owner)
      end)

      Repo.delete!(owner)

      %{response: response} = reach_form()

      assert html_response(response, 200) =~ "smart-id-unknown-identity"
      assert registration() == nil
    end
  end

  defp claim, do: Setup.public_claim()

  defp registration_hash(%{identity: identity}) do
    {:ok, hash} = Identities.hash(identity)
    hash
  end
end
