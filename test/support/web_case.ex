defmodule PhoenixKitAuthSmartID.WebCase do
  @moduledoc """
  Tests of the web part: a database sandbox (`PhoenixKitAuthSmartID.DataCase`), the
  test endpoint with the module's real routes, the stub client, and a module
  that is switched on in the demo environment. Not async: the pollers run in
  their own processes and share the one sandbox connection.
  """

  use ExUnit.CaseTemplate

  import Phoenix.ConnTest

  alias PhoenixKit.Modules.Languages
  alias PhoenixKit.Users.Auth
  alias PhoenixKit.Utils.Routes
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Test.StubClient
  alias PhoenixKitAuthSmartID.Test.StubMobileIdClient

  @endpoint PhoenixKitAuthSmartID.Test.Endpoint

  using do
    quote do
      use PhoenixKitAuthSmartID.DataCase, async: false

      import Plug.Conn
      import Phoenix.ConnTest
      import Phoenix.LiveViewTest
      import PhoenixKitAuthSmartID.WebCase

      alias PhoenixKit.Utils.Routes
      alias PhoenixKitAuthSmartID.Attempts
      alias PhoenixKitAuthSmartID.Identities
      alias PhoenixKitAuthSmartID.Schemas.Attempt
      alias PhoenixKitAuthSmartID.Test.StubClient
      alias PhoenixKitAuthSmartID.Test.StubMobileIdClient

      @endpoint PhoenixKitAuthSmartID.Test.Endpoint

      setup_all do
        PhoenixKitAuthSmartID.WebCase.prepare_all()
      end

      # after the sandbox setup of DataCase, which `use` above registered first
      setup do
        PhoenixKitAuthSmartID.WebCase.prepare()
      end
    end
  end

  @doc false
  def prepare_all do
    {:ok, _} =
      ExUnit.Callbacks.start_supervised(%{
        id: :stub,
        start: {StubClient, :start_link, [%{keys: PhoenixKitAuthSmartID.TestPki.keys()}]}
      })

    {:ok, _} =
      ExUnit.Callbacks.start_supervised(%{
        id: :stub_mobile_id,
        start: {StubMobileIdClient, :start_link, [%{keys: PhoenixKitAuthSmartID.TestPki.keys()}]}
      })

    :ok
  end

  @doc false
  def prepare do
    StubClient.reset()
    StubMobileIdClient.reset()
    :ok = PhoenixKitAuthSmartID.enable_system() |> ok()
    :ok = Settings.set_method_enabled(:smart_id, true)
    :ok = Settings.set_environment(:demo)

    # The host the site is served on: the Smart-ID app is told this name, and a
    # host that is not this one (or in the list of hosts) cannot be put in the text.
    {:ok, _} = PhoenixKit.Settings.update_setting("site_url", "https://www.example.com")

    previous = Application.get_env(:phoenix_kit_auth_smartid, :test_flow)

    Application.put_env(
      :phoenix_kit_auth_smartid,
      :test_flow,
      StubClient.flow_config(StubMobileIdClient.flow_config())
    )

    ExUnit.Callbacks.on_exit(fn ->
      stop_pollers()

      if previous,
        do: Application.put_env(:phoenix_kit_auth_smartid, :test_flow, previous),
        else: Application.delete_env(:phoenix_kit_auth_smartid, :test_flow)
    end)

    {:ok, conn: Phoenix.ConnTest.build_conn()}
  end

  defp ok({:ok, _}), do: :ok
  defp ok(other), do: other

  @doc "Stops every poller, so none outlives the sandbox connection of its test."
  def stop_pollers do
    for {_, pid, _, _} <- DynamicSupervisor.which_children(PhoenixKitAuthSmartID.PollerSupervisor) do
      DynamicSupervisor.terminate_child(PhoenixKitAuthSmartID.PollerSupervisor, pid)
    end

    :ok
  end

  @doc """
  The page after the task that asks SK for a session has answered (the page says it is
  starting until then).
  """
  def settled(view) do
    eventually(fn ->
      not Phoenix.LiveViewTest.has_element?(view, "#mobile-id-starting, #smart-id-starting")
    end)

    Phoenix.LiveViewTest.render(view)
  end

  @doc """
  The poller of the one attempt there is, standing still with SK's answer in its mailbox,
  as it does for real while it asks whether the certificate is revoked: whoever subscribes
  or cancels now is heard after it. `:sys.resume/1` lets it go on. `stub` is the stub client
  of the attempt's method, `answer` makes it answer (default: the person approves).
  """
  def poller_with_unread_answer(stub, answer \\ nil) do
    [%{uuid: uuid}] = PhoenixKitAuthSmartID.Store.all(PhoenixKitAuthSmartID.Schemas.Attempt)
    [{poller, _}] = Registry.lookup(PhoenixKitAuthSmartID.PollerRegistry, uuid)
    stub.hold(:poll, self())
    ExUnit.Assertions.assert_receive({:stub_waiting, :poll, task}, 3_000)
    :sys.suspend(poller)
    stub.unhold(:poll)
    if answer, do: answer.(), else: stub.approve()
    send(task, :release)

    eventually(fn ->
      {:messages, messages} = Process.info(poller, :messages)
      Enum.any?(messages, &match?({ref, {_result, _took}} when is_reference(ref), &1))
    end)

    poller
  end

  @doc "The random `value` of a callback URL (or of the attempt that carries it)."
  def callback_value(%{initial_callback_url: url}), do: callback_value(url)

  def callback_value(url) when is_binary(url),
    do: url |> URI.parse() |> Map.fetch!(:query) |> URI.decode_query() |> Map.fetch!("value")

  # the example value of SK's "Callback URLs" page
  @user_challenge_verifier "XtPfaGa8JnGtYrJjboooUf0KfY9sMEHrWFpSQrsUv9c"

  @doc "The person confirms through the app link. `opts` of `StubClient.approve/1`."
  def approve_in_app(opts \\ []) do
    challenge =
      :sha256 |> :crypto.hash(@user_challenge_verifier) |> Base.url_encode64(padding: false)

    StubClient.approve(Keyword.merge([flow_type: "Web2App", user_challenge: challenge], opts))
  end

  @doc "The address the app then opens, with the two parameters it adds."
  def app_return(attempt, overrides \\ %{}) do
    digest =
      :sha256
      |> :crypto.hash(Base.decode64!(attempt.session_secret))
      |> Base.url_encode64(padding: false)

    params = %{
      "value" => callback_value(attempt),
      "sessionSecretDigest" => digest,
      "userChallengeVerifier" => @user_challenge_verifier
    }

    URI.parse(attempt.initial_callback_url).path <>
      "?" <> URI.encode_query(Map.merge(params, overrides))
  end

  @doc """
  What the person reads after `finish` or the app link's return. Where the e-mail step
  follows, that answer is a redirect to the page of the form, which the browser then asks
  for with the same cookie; any other answer is the page itself.
  """
  def shown_page(%Plug.Conn{status: 302} = answer) do
    to = Phoenix.ConnTest.redirected_to(answer)
    ExUnit.Assertions.assert(to =~ ~r{/users/smart-id/register$})

    answer |> Phoenix.ConnTest.recycle() |> get(to)
  end

  def shown_page(answer), do: answer

  @doc """
  Sends a form, or an event, of the settings page and answers what the page shows once it has
  dealt with it: what was typed is taken from a message the page sends to itself, so the
  reply of the event alone shows nothing yet.
  """
  def submit_typed(view, form) do
    Phoenix.LiveViewTest.render_submit(form)
    Phoenix.LiveViewTest.render(view)
  end

  def hook_typed(view, event, params) do
    Phoenix.LiveViewTest.render_hook(view, event, params)
    Phoenix.LiveViewTest.render(view)
  end

  @doc "Makes German a second language of the site, and puts the process back afterwards."
  def with_german do
    {:ok, _} = Languages.enable_system()
    {:ok, _} = Languages.add_language("de-DE")

    ExUnit.Callbacks.on_exit(fn ->
      Gettext.put_locale(PhoenixKitWeb.Gettext, "en")
      Gettext.put_locale("en")
    end)
  end

  @doc "Where the language switcher of a LiveView leads for German."
  def german_links(view) do
    view
    |> Phoenix.LiveViewTest.render()
    |> LazyHTML.from_fragment()
    |> LazyHTML.query("#language-switcher-dropdown a[href]")
    |> LazyHTML.attribute("href")
    |> Enum.filter(&(&1 =~ "/de/"))
  end

  @doc "A path of the module, as the button builds it (prefix, no locale)."
  def smart_path(path), do: Routes.path(path, locale: :none)

  @doc "The conn of a browser that already holds a session (and so a cookie)."
  def with_session(conn, session \\ %{}), do: Phoenix.ConnTest.init_test_session(conn, session)

  @doc """
  A conn whose peer address is this one (one per test, so that the per-address
  limit of one test does not meet another's). The test adapter reports the
  loopback address as the peer of every request, so the connect info of the
  LiveView is given by hand, the way an endpoint with `:peer_data` would.
  """
  def with_peer(conn, ip \\ unique_ip()) do
    conn
    |> Map.put(:remote_ip, ip)
    |> Plug.Conn.put_private(:live_view_connect_info, %{
      peer_data: %{address: ip, port: 40_000, ssl_cert: nil},
      x_headers: []
    })
  end

  def unique_ip do
    n = System.unique_integer([:positive])
    {198, 51, rem(n, 250) + 1, rem(div(n, 250), 250) + 1}
  end

  @doc """
  A browser that has been through `GET /users/smart-id/start`: the conn to
  carry on with (cookie included, with its own peer address), the binding in
  its session and the page the start redirected to.
  """
  def start_browser(conn, query \\ "", ip \\ unique_ip()) do
    conn = get(conn, smart_path("/users/smart-id/start") <> query)

    {conn |> Phoenix.ConnTest.recycle() |> with_peer(ip),
     Plug.Conn.get_session(conn, "smart_id_binding"), redirected_to(conn)}
  end

  @doc "Polls `fun` until it returns a truthy value (a separate process does the work)."
  def eventually(fun, timeout \\ 3_000) do
    deadline = System.monotonic_time(:millisecond) + timeout
    do_eventually(fun, deadline)
  end

  defp do_eventually(fun, deadline) do
    case fun.() do
      value when value not in [nil, false] ->
        value

      _ ->
        if System.monotonic_time(:millisecond) > deadline do
          ExUnit.Assertions.flunk("condition not met in time")
        else
          receive do
          after
            20 -> do_eventually(fun, deadline)
          end
        end
    end
  end

  @doc """
  A verified attempt of this browser binding, as the poller leaves it, and its
  one-time finish token. The identity is hashed with the suite's key.
  """
  def verified_token(binding, identity, opts \\ []) do
    alias PhoenixKitAuthSmartID.Attempts
    alias PhoenixKitAuthSmartID.DataCase

    attrs =
      Map.merge(
        %{binding: binding, environment: Keyword.get(opts, :environment, :demo)},
        Map.new(Keyword.take(opts, [:intent, :user, :return_to, :now]))
      )

    {:ok, attempt} =
      case Keyword.get(opts, :method, :smart_id) do
        :smart_id -> Attempts.create(DataCase.session_fixture(), attrs)
        :mobile_id -> Attempts.create_mobile_id(DataCase.mobile_id_session_fixture(), attrs)
      end

    {:ok, token} = Attempts.record_verified(attempt, identity, Keyword.take(opts, [:now]))
    token
  end

  @doc "Signs a user in on this conn the way core's tests do."
  def log_in(conn, user) do
    token = Auth.generate_user_session_token(user)

    conn
    |> Phoenix.ConnTest.init_test_session(%{})
    |> Plug.Conn.put_session(:user_token, token)
    |> Plug.Conn.put_session(:live_socket_id, "phoenix_kit_sessions:#{Base.url_encode64(token)}")
  end
end
