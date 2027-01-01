defmodule PhoenixKitAuthSmartID.Web.Routes do
  @moduledoc """
  The routes of the module, spliced into the host router by
  `phoenix_kit_routes()` (`c:PhoenixKit.Module.route_module/0`).

  Each is there twice, as core's own sign-in pages are: under the URL prefix for the
  site's primary language, and under `/:locale` for every other, so that a person who
  opened the German sign-in page stays in German to the end. Which language a URL
  is, is decided by core (`:phoenix_kit_locale_validation`), the language a host
  name stands for included.

  Smart-ID:

    * `GET /users/smart-id/start` - creates the browser binding, goes to the page;
    * `GET /users/smart-id/qr` - the sign-in page (LiveView);
    * `GET /users/smart-id/callback?value=...` - where the Smart-ID app returns the
      browser after the app link was used, to sign in or to connect in the profile (SK
      adds `sessionSecretDigest` and `userChallengeVerifier`). Same pipelines as `finish`, same log protection:
      its query carries credentials;
    * `GET /users/smart-id/finish?token=...` - exchanges the one-time token for a
      session. The token is a credential and travels in the QUERY, not in the
      path: the request line the endpoint logs (`Plug.Telemetry`, whatever the
      route says) and core's `[RequestTimer]` line carry the path only, and
      `log: false` silences the line that would print the parameters.

  Mobile-ID: `GET /users/mobile-id/start`, the page `GET /users/mobile-id/new` and
  `GET /users/mobile-id/finish` (the same `FinishController`, with the method of the
  route).

  The e-mail step of a first sign-in, which both methods share
  (`PhoenixKitAuthSmartID.Web.RegisterController`):

    * `GET /users/smart-id/register` - the page of the form, where the end of a sign-in
      leads (drawn from the pending registration of this browser; it reads no parameter);
    * `POST /users/smart-id/register` - the address (`log: false`: it is personal
      data and is not logged);
    * `POST /users/smart-id/register/cancel` - "Not you? Cancel";
    * `POST /users/smart-id/register/have-account` - "I already have an account": forgets
      the identity and goes to the log-in page;
    * `GET /users/smart-id/register/confirm?token=...` - the link of the mail that
      makes the account, in the same browser (a credential in the query, as in
      `finish`; `log: false`).

  Pipelines (all defined by core, but the gates): `:browser`, then the module's
  own gate of the route's method, `:phoenix_kit_auth_smartid_gate` or
  `:phoenix_kit_mobile_id_gate` (404 when the module, that method or the host
  is off) or `:phoenix_kit_sign_in_gate` for the e-mail step (open while either
  method is; the step checks the method of the registration itself),
  `:phoenix_kit_auto_setup` (loads the current user), the locale plug, and
  - for `start` and the page only - `:phoenix_kit_redirect_if_authenticated`: a
  signed-in visitor does not start a sign-in, which would reset their stack of
  accounts when it finished.
  """

  @gate PhoenixKitAuthSmartID.Web.Gate

  @doc "Called with the URL prefix of the host router by core's route generator."
  def generate(url_prefix) do
    # `/users/...` before `/:locale/users/...`, as core orders its own
    shapes = [{url_prefix, ""}, {localized(url_prefix), "_locale"}]

    quote do
      pipeline :phoenix_kit_auth_smartid_gate do
        plug(unquote(@gate), :smart_id)
      end

      pipeline :phoenix_kit_mobile_id_gate do
        plug(unquote(@gate), :mobile_id)
      end

      pipeline :phoenix_kit_sign_in_gate do
        plug(unquote(@gate), :any)
      end

      unquote_splicing(pages(shapes))
      unquote_splicing(Enum.map(shapes, &controllers/1))
    end
  end

  defp localized(prefix) when prefix in ["/", ""], do: "/:locale"
  defp localized(prefix), do: prefix <> "/:locale"

  # One live_session for both shapes of a page: a change of language stays on the
  # socket.
  defp pages(shapes) do
    [
      page(shapes, :phoenix_kit_auth_smartid, :phoenix_kit_auth_smartid_gate, :gate, fn suffix ->
        quote do
          live("/users/smart-id/qr", PhoenixKitAuthSmartID.Web.SignInLive, :new,
            as: unquote(:"smart_id_sign_in#{suffix}")
          )
        end
      end),
      page(
        shapes,
        :phoenix_kit_mobile_id,
        :phoenix_kit_mobile_id_gate,
        :gate_mobile_id,
        fn suffix ->
          quote do
            live("/users/mobile-id/new", PhoenixKitAuthSmartID.Web.MobileIdSignInLive, :new,
              as: unquote(:"mobile_id_sign_in#{suffix}")
            )
          end
        end
      )
    ]
  end

  defp page(shapes, name, pipeline, gate, route) do
    scopes =
      for {path, suffix} <- shapes do
        quote do
          scope unquote(path) do
            pipe_through([
              :browser,
              unquote(pipeline),
              :phoenix_kit_auto_setup,
              :phoenix_kit_locale_validation,
              :phoenix_kit_redirect_if_authenticated
            ])

            unquote(route.(suffix))
          end
        end
      end

    quote do
      live_session unquote(name), unquote(Macro.escape(session_opts(gate))) do
        (unquote_splicing(scopes))
      end
    end
  end

  defp session_opts(gate) do
    extra_on_mount = Application.get_env(:phoenix_kit, :extra_live_session_on_mount, [])

    [
      session: {PhoenixKitWeb.CSP, :live_session, []},
      on_mount:
        [PhoenixKitWeb.CSP | extra_on_mount] ++
          [
            {@gate, gate},
            {PhoenixKitWeb.Users.Auth, :phoenix_kit_redirect_if_authenticated_scope}
          ]
    ]
  end

  defp controllers({path, _suffix}) do
    quote do
      scope unquote(path) do
        pipe_through([
          :browser,
          :phoenix_kit_auth_smartid_gate,
          :phoenix_kit_auto_setup,
          :phoenix_kit_locale_validation,
          :phoenix_kit_redirect_if_authenticated
        ])

        get("/users/smart-id/start", PhoenixKitAuthSmartID.Web.StartController, :start)
      end

      scope unquote(path) do
        pipe_through([
          :browser,
          :phoenix_kit_mobile_id_gate,
          :phoenix_kit_auto_setup,
          :phoenix_kit_locale_validation,
          :phoenix_kit_redirect_if_authenticated
        ])

        get("/users/mobile-id/start", PhoenixKitAuthSmartID.Web.StartController, :start,
          private: %{phoenix_kit_auth_smartid_method: :mobile_id}
        )
      end

      scope unquote(path) do
        pipe_through([
          :browser,
          :phoenix_kit_auth_smartid_gate,
          :phoenix_kit_auto_setup,
          :phoenix_kit_locale_validation
        ])

        get("/users/smart-id/finish", PhoenixKitAuthSmartID.Web.FinishController, :finish,
          log: false,
          private: %{phoenix_kit_auth_smartid_method: :smart_id}
        )

        get("/users/smart-id/callback", PhoenixKitAuthSmartID.Web.CallbackController, :callback,
          log: false,
          private: %{phoenix_kit_auth_smartid_method: :smart_id}
        )
      end

      scope unquote(path) do
        pipe_through([
          :browser,
          :phoenix_kit_mobile_id_gate,
          :phoenix_kit_auto_setup,
          :phoenix_kit_locale_validation
        ])

        get("/users/mobile-id/finish", PhoenixKitAuthSmartID.Web.FinishController, :finish,
          log: false,
          private: %{phoenix_kit_auth_smartid_method: :mobile_id}
        )
      end

      scope unquote(path) do
        pipe_through([
          :browser,
          :phoenix_kit_sign_in_gate,
          :phoenix_kit_auto_setup,
          :phoenix_kit_locale_validation
        ])

        get("/users/smart-id/register", PhoenixKitAuthSmartID.Web.RegisterController, :form,
          log: false
        )

        post("/users/smart-id/register", PhoenixKitAuthSmartID.Web.RegisterController, :submit,
          log: false
        )

        post(
          "/users/smart-id/register/cancel",
          PhoenixKitAuthSmartID.Web.RegisterController,
          :cancel
        )

        post(
          "/users/smart-id/register/have-account",
          PhoenixKitAuthSmartID.Web.RegisterController,
          :have_account
        )

        get(
          "/users/smart-id/register/confirm",
          PhoenixKitAuthSmartID.Web.RegisterController,
          :confirm,
          log: false
        )
      end
    end
  end
end
