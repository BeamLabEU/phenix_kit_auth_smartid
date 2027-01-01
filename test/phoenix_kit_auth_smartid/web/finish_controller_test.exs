defmodule PhoenixKitAuthSmartID.Web.FinishControllerTest do
  # The end of a sign-in: the token, the browser, the switches, the demo rule and what
  # an unknown identity is told.
  use PhoenixKitAuthSmartID.WebCase

  alias PhoenixKit.Users.Auth
  alias PhoenixKit.Users.Roles
  alias PhoenixKitAuthSmartID.Schemas.LinkedIdentity
  alias PhoenixKitAuthSmartID.Settings

  @finish "/users/smart-id/finish"
  @failed "Smart-ID did not work. Try again."

  defp identity,
    do: identity_fixture(canonical: "PNOEE-40404040009", given_name: "OK", surname: "TEST")

  defp linked_user(identity \\ identity()) do
    user = user_fixture()
    {:ok, _} = Identities.link(user, identity, :demo)
    user
  end

  defp finish(conn, token),
    do: get(conn, smart_path(@finish) <> "?" <> URI.encode_query(%{"token" => token}))

  defp comparable_body(conn) do
    conn.resp_body
    |> String.replace(~r/csrf-token" content="[^"]*"/, "")
    |> String.replace(~r/<input name="_csrf_token"[^>]*>/, "")
  end

  defp comparable_headers(conn),
    do: conn.resp_headers |> Enum.reject(&(elem(&1, 0) == "set-cookie")) |> Enum.sort()

  defp not_signable do
    [
      [is_active: false],
      [api_only: true],
      [managed_by_members: true, account_type: "organization"]
    ]
  end

  # An identity linked to an account whose row is changed by `fields`, finished
  # once; and, as the reference, the answer to an identity linked to nobody.
  defp refused_with(fields) do
    identity = identity_fixture(canonical: "PNOEE-3#{System.unique_integer([:positive])}")
    user = user_fixture()
    {:ok, _} = Identities.link(user, identity, :demo)

    Repo.update_all(from(u in PhoenixKit.Users.Auth.User, where: u.uuid == ^user.uuid),
      set: fields
    )

    binding = Attempts.new_binding()
    conn = binding |> browser() |> finish(verified_token(binding, identity))

    unknown_binding = Attempts.new_binding()

    unknown =
      unknown_binding
      |> browser()
      |> finish(
        verified_token(
          unknown_binding,
          identity_fixture(canonical: "PNOEE-3#{System.unique_integer([:positive])}")
        )
      )

    {conn, unknown}
  end

  defp browser(binding), do: build_conn() |> with_session(%{"smart_id_binding" => binding})

  defp signed_in_as(conn) do
    token = get_session(conn, :user_token)
    token && Auth.get_user_by_session_token(token)
  end

  describe "the log" do
    test "the finish token is in no log line, though the endpoint logs the request" do
      linked_user()
      binding = Attempts.new_binding()
      token = verified_token(binding, identity())

      previous = Logger.level()
      Logger.configure(level: :debug)
      on_exit(fn -> Logger.configure(level: previous) end)

      log =
        ExUnit.CaptureLog.capture_log(fn ->
          binding |> browser() |> finish(token)
        end)

      # the canary: the endpoint's own request line (Plug.Telemetry, "[info] GET
      # <path>") is there, with the path; core's [RequestTimer] lines have
      # "END GET" and would not satisfy it
      assert log =~ "[info] GET " <> smart_path("/users/smart-id/finish")
      refute log =~ token
    end
  end

  describe "a request with no usable token" do
    test "gets the one message, never cached and with no referrer" do
      for query <- ["", "?token[]=x", "?token[a]=b", "?other=1"] do
        conn = get(build_conn(), smart_path(@finish) <> query)

        assert html_response(conn, 400) =~ @failed, "#{query} was not refused"
        assert get_resp_header(conn, "cache-control") == ["no-store"], "#{query}: cache-control"
        assert get_resp_header(conn, "referrer-policy") == ["no-referrer"], "#{query}: referrer"
      end
    end
  end

  describe "a linked identity" do
    test "signs in through log_in_user, no-store and no-referrer" do
      user = linked_user()
      binding = Attempts.new_binding()
      token = verified_token(binding, identity(), return_to: "/phoenix_kit/dashboard")

      conn = binding |> browser() |> finish(token)

      assert redirected_to(conn) == "/phoenix_kit/dashboard"
      assert %{uuid: uuid} = signed_in_as(conn)
      assert uuid == user.uuid
      assert get_resp_header(conn, "cache-control") == ["no-store"]
      assert get_resp_header(conn, "referrer-policy") == ["no-referrer"]
    end

    test "the session is renewed: the binding is gone, only core's keys remain" do
      linked_user()
      binding = Attempts.new_binding()
      conn = binding |> browser() |> finish(verified_token(binding, identity()))

      assert signed_in_as(conn)
      refute get_session(conn, "smart_id_binding")
    end

    test "the sign-in is recorded on the link" do
      user = linked_user()
      [link] = Identities.list_for_user(user)
      Repo.update_all(LinkedIdentity, set: [last_used_at: ~U[2020-01-01 00:00:00Z]])

      binding = Attempts.new_binding()
      binding |> browser() |> finish(verified_token(binding, identity()))

      [touched] = Identities.list_for_user(user)
      assert DateTime.compare(touched.last_used_at, ~U[2021-01-01 00:00:00Z]) == :gt
      assert touched.uuid == link.uuid
    end

    test "a sign-in that was verified before core ended every way in signs nobody in" do
      user = linked_user()
      binding = Attempts.new_binding()
      token = verified_token(binding, identity())

      assert PhoenixKitAuthSmartID.sign_in_credentials(user.uuid, :end) == 1

      conn = binding |> browser() |> finish(token)
      refute signed_in_as(conn)
      assert html_response(conn, 200) =~ "smart-id-unknown-identity"
    end

    test "a sign-in that core refuses (a deactivated account) is not recorded as a use" do
      user = linked_user()
      Repo.update_all(LinkedIdentity, set: [last_used_at: ~U[2020-01-01 00:00:00Z]])

      Repo.update_all(from(u in PhoenixKit.Users.Auth.User, where: u.uuid == ^user.uuid),
        set: [is_active: false]
      )

      binding = Attempts.new_binding()
      conn = binding |> browser() |> finish(verified_token(binding, identity()))

      refute signed_in_as(conn)
      assert html_response(conn, 200) =~ "smart-id-unknown-identity"

      [link] = Identities.list_for_user(user)
      assert link.last_used_at == ~U[2020-01-01 00:00:00.000000Z]
    end

    test "the sign-in notice is shown on success only, never next to a refusal" do
      linked_user()
      binding = Attempts.new_binding()
      ok = binding |> browser() |> finish(verified_token(binding, identity()))
      assert Phoenix.Flash.get(ok.assigns.flash, :info) == "Signed in with Smart-ID."

      for fields <- not_signable() do
        {conn, _unknown} = refused_with(fields)

        refute signed_in_as(conn)
        refute Phoenix.Flash.get(conn.assigns.flash, :info), "#{inspect(fields)} saw the notice"
      end
    end

    test "an account core does not let in answers like an identity connected to no account" do
      for fields <- not_signable() do
        {conn, unknown} = refused_with(fields)

        # a deactivated, a service and a managed account: not for anyone holding
        # a public test identity to tell from the answer that it is linked to one
        assert conn.status == unknown.status
        assert html_response(conn, 200) =~ "smart-id-unknown-identity"
        assert comparable_body(conn) == comparable_body(unknown)
        assert comparable_headers(conn) == comparable_headers(unknown)
        assert get_session(conn, "smart_id_binding") == get_session(unknown, "smart_id_binding")
        refute signed_in_as(conn)
        assert Phoenix.Flash.get(conn.assigns.flash, :error) == nil
      end
    end

    test "a return_to that leaves the site is not followed" do
      linked_user()

      for evil <- ["https://evil.example/steal", "//evil.example/x"] do
        binding = Attempts.new_binding()

        conn =
          binding |> browser() |> finish(verified_token(binding, identity(), return_to: evil))

        assert signed_in_as(conn)
        refute redirected_to(conn) =~ "evil.example"
      end
    end

    test "the token is spent by the first use: a replay signs nobody in" do
      linked_user()
      binding = Attempts.new_binding()
      token = verified_token(binding, identity())
      same_browser = browser(binding)

      assert signed_in_as(finish(same_browser, token))

      replay = finish(same_browser, token)
      assert replay.status == 400
      refute signed_in_as(replay)
      assert html_response(replay, 400) =~ @failed
    end

    test "an expired token signs nobody in" do
      linked_user()
      binding = Attempts.new_binding()

      token =
        verified_token(binding, identity(),
          now: DateTime.add(DateTime.utc_now(), -3_600, :second)
        )

      conn = binding |> browser() |> finish(token)
      assert html_response(conn, 400) =~ @failed
      refute signed_in_as(conn)
    end

    test "an attempt for linking never signs anyone in" do
      user = linked_user()
      binding = Attempts.new_binding()
      token = verified_token(binding, identity(), intent: :link, user: user)

      conn = binding |> browser() |> finish(token)
      assert conn.status == 400
      refute signed_in_as(conn)
    end

    test "a result of another environment than the site's signs nobody in" do
      linked_user()
      binding = Attempts.new_binding()

      token =
        verified_token(
          binding,
          identity_fixture(canonical: "PNOEE-40404040009", environment: :prod),
          environment: :prod
        )

      previous = Logger.level()
      Logger.configure(level: :info)
      on_exit(fn -> Logger.configure(level: previous) end)

      log =
        ExUnit.CaptureLog.capture_log(fn ->
          send(self(), {:conn, binding |> browser() |> finish(token)})
        end)

      assert_received {:conn, conn}
      assert conn.status == 400
      # `SignIn.environment/1` is the check that refused it (the callback shares it
      # and has its own test of it)
      assert log =~ "finish refused (environment_changed)"
      refute signed_in_as(conn)
    end
  end

  describe "a browser that is already signed in" do
    test "is not switched to another account; the token is spent and the page says so" do
      current = user_fixture()
      target = linked_user()
      binding = Attempts.new_binding()
      token = verified_token(binding, identity())

      signed_in = build_conn() |> log_in(current) |> put_session("smart_id_binding", binding)
      conn = finish(signed_in, token)

      assert html_response(conn, 400) =~ "You are signed in already."
      # the session of this browser is the one it had: nobody was swapped in
      assert signed_in_as(conn).uuid == current.uuid
      refute signed_in_as(conn).uuid == target.uuid
      # the token is gone
      assert {:error, :unknown_token} = Attempts.consume_finish_token(token, binding)
    end
  end

  describe "another browser" do
    test "a browser without the binding is refused, and the token is gone for the right one too" do
      linked_user()
      binding = Attempts.new_binding()
      token = verified_token(binding, identity())

      stranger = build_conn() |> with_session() |> finish(token)
      assert stranger.status == 400
      refute signed_in_as(stranger)

      # spent first, compared after: the token is gone
      owner = binding |> browser() |> finish(token)
      assert owner.status == 400
      refute signed_in_as(owner)
    end

    test "a browser with another binding is refused with the same message" do
      linked_user()
      binding = Attempts.new_binding()
      token = verified_token(binding, identity())

      conn = Attempts.new_binding() |> browser() |> finish(token)
      assert html_response(conn, 400) =~ @failed
      refute signed_in_as(conn)
    end

    test "every refusal is the same page: unknown, malformed, replayed, expired, expired in another browser, wrong browser, other environment, link attempt" do
      user = linked_user()

      fresh = fn opts ->
        binding = Attempts.new_binding()
        {binding, verified_token(binding, identity(), opts)}
      end

      {binding, good} = fresh.([])
      {replay_binding, replayed} = fresh.([])
      {:ok, _} = Attempts.consume_finish_token(replayed, replay_binding)
      {link_binding, link} = fresh.(intent: :link, user: user)

      other_env_binding = Attempts.new_binding()

      other_env =
        verified_token(
          other_env_binding,
          identity_fixture(canonical: "PNOEE-40404040009", environment: :prod),
          environment: :prod
        )

      late = [now: DateTime.add(DateTime.utc_now(), -3_600, :second)]
      {expired_binding, expired} = fresh.(late)
      {_binding, elsewhere} = fresh.(late)

      refusals = [
        {"unknown", binding |> browser() |> finish("not-a-token")},
        {"malformed", binding |> browser() |> finish(String.duplicate("A", 43))},
        {"wrong browser", build_conn() |> with_session() |> finish(good)},
        {"replayed", replay_binding |> browser() |> finish(replayed)},
        {"other environment", other_env_binding |> browser() |> finish(other_env)},
        {"link attempt", link_binding |> browser() |> finish(link)},
        {"expired", expired_binding |> browser() |> finish(expired)},
        {"expired, another browser", build_conn() |> with_session() |> finish(elsewhere)}
      ]

      bodies =
        for {kind, conn} <- refusals do
          assert conn.status == 400, "#{kind} was not refused"
          conn |> html_response(400) |> String.replace(~r/csrf-token" content="[^"]*"/, "")
        end

      assert length(Enum.uniq(bodies)) == 1
      assert length(bodies) == 8
      assert hd(bodies) =~ @failed
    end

    # It would tell which tokens exist if it depended on the one that is brought.
    test "a browser that is signed in is told that, whatever it brings" do
      current = user_fixture()
      linked_user()

      tokens = [
        good: fn binding -> verified_token(binding, identity()) end,
        expired: fn binding ->
          verified_token(binding, identity(),
            now: DateTime.add(DateTime.utc_now(), -3_600, :second)
          )
        end,
        another_browser: fn _binding -> verified_token(Attempts.new_binding(), identity()) end,
        unknown: fn _binding -> "not-a-token" end
      ]

      bodies =
        for {kind, token} <- tokens do
          binding = Attempts.new_binding()
          signed_in = build_conn() |> log_in(current) |> put_session("smart_id_binding", binding)
          token = token.(binding)
          conn = finish(signed_in, token)

          assert signed_in_as(conn).uuid == current.uuid, "#{kind} changed the session"
          # it is spent all the same
          assert {:error, :unknown_token} = Attempts.consume_finish_token(token, binding)
          conn |> html_response(400) |> String.replace(~r/csrf-token" content="[^"]*"/, "")
        end

      assert [body] = Enum.uniq(bodies)
      assert body =~ "You are signed in already."
      assert body =~ "smart-id-failed-continue"
      refute body =~ "smart-id-failed-another-way"
      refute body =~ "smart-id-failed-retry"
    end
  end

  describe "an identity that is connected to no account" do
    test "shows the page, signs nobody in and keeps nothing" do
      binding = Attempts.new_binding()
      token = verified_token(binding, identity())

      conn = binding |> browser() |> finish(token)

      assert html_response(conn, 200) =~ "smart-id-unknown-identity"
      refute signed_in_as(conn)
      refute get_session(conn, "smart_id_binding")
      assert get_resp_header(conn, "cache-control") == ["no-store"]

      # nothing of the verified identity is in the session, the page or the database
      {:ok, hash} = Identities.hash(identity())
      leaked = inspect(get_session(conn), limit: :infinity) <> html_response(conn, 200)

      for needle <- ["PNOEE", "40404040009", hash, "identity_hash"] do
        refute String.contains?(leaked, needle), "#{needle} carried over"
      end

      assert Repo.aggregate(Attempt, :count) == 0
    end

    test "the browser holds no state a later sign-in could link from, and a later sign-in links nothing" do
      binding = Attempts.new_binding()
      conn = binding |> browser() |> finish(verified_token(binding, identity()))
      assert html_response(conn, 200) =~ "smart-id-unknown-identity"

      # what the browser carries on with: no key of this module in the session
      # (this module has no code on the password path to be tested; what it can
      # do is leave nothing behind)
      session_keys = conn |> get_session() |> Map.keys()
      refute Enum.any?(session_keys, &String.contains?(to_string(&1), "smart"))

      # the browser goes on to sign in another way
      user = user_fixture()
      next = conn |> recycle() |> log_in(user) |> get(Routes.path("/users/log-in"))

      assert next.status in [200, 302]
      assert Identities.list_for_user(user) == []
      assert Repo.aggregate(LinkedIdentity, :count) == 0
      assert {:ok, nil} = Identities.find_user(identity())
    end
  end

  describe "the demo rule at the door" do
    test "an identity linked to an Admin or an Owner does not sign in during the demo, and the answer is that of an identity connected to no account" do
      for grant <- [&Roles.assign_role(&1, "Admin"), &Roles.grant_owner/1] do
        identity = identity_fixture(canonical: "PNOEE-3#{System.unique_integer([:positive])}")
        user = user_fixture()
        {:ok, _} = Identities.link(user, identity, :demo)
        {:ok, _} = grant.(user)

        # the reference, in the state the site is in now (once an Owner exists
        # the page of an unconnected identity is the e-mail form): a valid token
        # of an identity nobody has connected
        unknown_binding = Attempts.new_binding()

        unknown_end =
          unknown_binding
          |> browser()
          |> finish(
            verified_token(
              unknown_binding,
              identity_fixture(canonical: "PNOEE-3#{System.unique_integer([:positive])}")
            )
          )

        unknown = shown_page(unknown_end)
        assert unknown.status == 200

        binding = Attempts.new_binding()
        ended = binding |> browser() |> finish(verified_token(binding, identity))
        conn = shown_page(ended)

        # whether a public test identity is linked to a privileged account is
        # not for anyone with the public test data to learn: same status, same
        # body, same headers and the same session as "not connected"
        assert ended.status == unknown_end.status
        assert comparable_body(ended) == comparable_body(unknown_end)
        assert comparable_headers(ended) == comparable_headers(unknown_end)
        assert conn.status == unknown.status
        assert comparable_body(conn) == comparable_body(unknown)
        assert comparable_headers(conn) == comparable_headers(unknown)

        assert is_nil(get_session(conn, "smart_id_binding")) ==
                 is_nil(get_session(unknown, "smart_id_binding"))

        refute html_response(conn, 200) =~ "administrator"
        refute signed_in_as(conn)
      end
    end

    test "the unconnected identity's page says \"not connected\" while the site has no Owner" do
      binding = Attempts.new_binding()
      conn = binding |> browser() |> finish(verified_token(binding, identity_fixture()))

      assert html_response(conn, 200) =~ "smart-id-unknown-identity"
      refute get_session(conn, "smart_id_binding")
    end

    test "a plain user of the demo signs in" do
      linked_user()
      binding = Attempts.new_binding()
      conn = binding |> browser() |> finish(verified_token(binding, identity()))
      assert signed_in_as(conn)
    end
  end

  describe "the switches" do
    test "the route answers 404 with the module off, and the token stays unspent" do
      linked_user()
      binding = Attempts.new_binding()
      token = verified_token(binding, identity())

      {:ok, _} = PhoenixKitAuthSmartID.disable_system()
      off = binding |> browser() |> finish(token)
      assert off.status == 404
      # the URL carries a token that is still unspent: no cache, no referrer
      assert get_resp_header(off, "cache-control") == ["no-store"]
      assert get_resp_header(off, "referrer-policy") == ["no-referrer"]

      {:ok, _} = PhoenixKitAuthSmartID.enable_system()
      assert signed_in_as(binding |> browser() |> finish(token))
    end

    test "the method switched off after the QR was shown stops the sign-in" do
      linked_user()
      binding = Attempts.new_binding()
      token = verified_token(binding, identity())

      :ok = Settings.set_method_enabled(:smart_id, false)
      conn = binding |> browser() |> finish(token)

      assert conn.status == 404
      refute signed_in_as(conn)
    end
  end
end
