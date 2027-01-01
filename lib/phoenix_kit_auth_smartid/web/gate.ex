defmodule PhoenixKitAuthSmartID.Web.Gate do
  @moduledoc """
  The switch in front of every route of the module: the module
  and the method of the route (Smart-ID or Mobile-ID) are on, and the host of
  the request is in the list of allowed hosts (an empty list allows every host).
  The routes both methods share (the e-mail step of a first sign-in) are open
  while EITHER method is (`:any`); what such a route does for one attempt or
  registration is checked again for the method that attempt belongs to.

    * as a plug it answers `404` on the controller routes and on the first
      render of the sign-in page;
    * as an `on_mount` hook (`:gate`) it sends a connected page that lost its
      permission to the sign-in page. The host there comes from the URL the
      client sent, so the hook is a convenience, not a boundary: the plug and
      the `finish` controller are;
    * `visible?/1` is the `:visible` function of the sign-in method, which
      decides only whether the button is drawn: on the log-in page where the method is
      open, on the registration page where it can make an account as well
      (`PhoenixKitAuthSmartID.SignUp`). It runs twice for every view of a public page, so the
      switches, which the node keeps in its cache, are asked first. What is left is one
      read of the hosts and, for a button on the registration page, one of the environment
      and, in the demo, one count of the Owners.

  Reading the settings must not take a page down: a setting that cannot be
  read counts as "closed".
  """

  @behaviour Plug

  import Plug.Conn

  alias PhoenixKit.Utils.Routes
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.SignUp

  @type method :: :smart_id | :mobile_id | :any

  @doc """
  Whether the module may serve a request for `host` in the way of `method`
  (default Smart-ID; `:any` is open while either method is).
  """
  @spec open?(String.t() | nil, method()) :: boolean()
  def open?(host, method \\ :smart_id)
  def open?(host, :any), do: open?(host, :smart_id) or open?(host, :mobile_id)
  def open?(host, method), do: check(host, method) == :ok

  @doc """
  `open?/2` for one method, with the reason: `{:error, :method_closed}` when the site has it
  closed, `{:error, :settings_unreadable}` when that cannot be read, for whoever would throw
  something away because it is closed.
  """
  @spec check(String.t() | nil, :smart_id | :mobile_id) ::
          :ok | {:error, :method_closed | :settings_unreadable}
  def check(host, method) when method in [:smart_id, :mobile_id] do
    with {:closed, _by} <- decision(host, method), do: {:error, :method_closed}
  end

  # The one place that asks the switches and the hosts, in this order.
  defp decision(host, method, ask \\ &ask/1) do
    with :ok <- ask.({:switches, method}),
         do: on(Settings.host_allowed(host, ask.(:hosts)), :host_not_listed)
  end

  defp switches(method) do
    with :ok <- on(Settings.switch(:module), :module_off),
         do: on(Settings.switch(method), :method_off)
  end

  defp on({:ok, true}, _closed_by), do: :ok
  defp on({:ok, false}, closed_by), do: {:closed, closed_by}
  defp on({:error, :settings_unreadable} = unreadable, _closed_by), do: unreadable

  @doc "`:visible` of the Smart-ID sign-in method: the context carries the page and the host."
  @spec visible?(map()) :: boolean()
  def visible?(context), do: shown(context, :smart_id) == :ok

  @doc "`:visible` of the Mobile-ID sign-in method."
  @spec visible_mobile_id?(map()) :: boolean()
  def visible_mobile_id?(context), do: shown(context, :mobile_id) == :ok

  @doc """
  Whether the button of `method` is on a page, with what keeps it away: `visible?/1` for the
  settings page, which tells the owner (`PhoenixKitAuthSmartID.Web.Status`). What a visitor is
  told is not this.

  `ask` answers what does not depend on the host, by default `ask/1` when it comes to it.
  Whoever asks about several hosts gives a function that has the answers already.
  """
  @spec shown(map(), :smart_id | :mobile_id, (question() -> term())) ::
          :ok
          | {:closed,
             :module_off
             | :method_off
             | :host_not_listed
             | :sign_ups_closed
             | :registration_off
             | :organizations_only
             | :demo_without_owner}
          | {:error, :settings_unreadable}
  def shown(context, method, ask \\ &ask/1)

  def shown(%{page: :register} = context, method, ask) do
    with :ok <- ask.({:site_rules, method}),
         :ok <- decision(Map.get(context, :host), method, ask),
         do: ask.(:demo_rule)
  end

  def shown(context, method, ask), do: decision(Map.get(context, :host), method, ask)

  @type question ::
          {:switches | :site_rules, :smart_id | :mobile_id} | :hosts | :demo_rule

  @doc "What `shown/3` asks of the settings, whatever the host."
  @spec ask(question()) :: term()
  def ask({:switches, method}), do: switches(method)
  def ask({:site_rules, method}), do: SignUp.site_rules(method)
  def ask(:hosts), do: Settings.allowed_hosts()
  def ask(:demo_rule), do: SignUp.demo_rule()

  @doc "The plug option is the method the route belongs to (default Smart-ID)."
  @impl Plug
  def init(method) when method in [:smart_id, :mobile_id, :any], do: method
  def init(_opts), do: :smart_id

  @impl Plug
  def call(conn, method) when method in [:smart_id, :mobile_id, :any] do
    if open?(conn.host, method), do: conn, else: not_found(conn)
  end

  def call(conn, _opts), do: call(conn, :smart_id)

  @doc """
  Answers `404` and halts. The answer is never cached and sends no referrer:
  the finish URL that reaches it carries a token that is still unspent.
  """
  @spec not_found(Plug.Conn.t()) :: Plug.Conn.t()
  def not_found(conn) do
    conn
    |> put_resp_header("cache-control", "no-store")
    |> put_resp_header("referrer-policy", "no-referrer")
    |> put_resp_content_type("text/plain")
    |> send_resp(404, "Not Found")
    |> halt()
  end

  @doc false
  def on_mount(:gate, _params, _session, socket), do: on_mount_method(socket, :smart_id)

  def on_mount(:gate_mobile_id, _params, _session, socket),
    do: on_mount_method(socket, :mobile_id)

  defp on_mount_method(socket, method) do
    if open?(host(socket), method) do
      {:cont, socket}
    else
      {:halt, Phoenix.LiveView.redirect(socket, to: Routes.path("/users/log-in"))}
    end
  end

  @doc "The host a LiveView was opened on, as the sign-in methods of core read it."
  @spec host(Phoenix.LiveView.Socket.t()) :: String.t() | nil
  def host(%Phoenix.LiveView.Socket{host_uri: %URI{host: host}}) when is_binary(host), do: host
  def host(_socket), do: nil
end
