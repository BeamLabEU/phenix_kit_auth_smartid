defmodule PhoenixKitAuthSmartID.Web.Respond do
  @moduledoc """
  The answers of the controllers that end a sign-in (`FinishController`,
  `CallbackController`) and of the e-mail step after it (`RegisterController`):
  never cached, no referrer (their URLs carry a credential that is still
  unspent, or has just been), and the pages of `PhoenixKitAuthSmartID.Web.Pages`.
  """

  import Phoenix.Controller, only: [put_layout: 2, put_view: 2, render: 3]
  import Plug.Conn

  alias PhoenixKitAuthSmartID.Web.Reason

  @doc "Marks the response private: `cache-control: no-store`, `referrer-policy: no-referrer`."
  @spec private(Plug.Conn.t()) :: Plug.Conn.t()
  def private(conn) do
    conn
    |> put_resp_header("cache-control", "no-store")
    |> put_resp_header("referrer-policy", "no-referrer")
  end

  @doc """
  The page of a sign-in that did not work, with what the person is told of `category`
  (`PhoenixKitAuthSmartID.Web.Reason`). Options: `:method` (else the route's),
  `:environment` and `:return_to` of the attempt, where there is one: a request whose token
  or value was refused, or one that failed with an exception, has none.
  """
  @spec failed(Plug.Conn.t(), term(), keyword()) :: Plug.Conn.t()
  def failed(conn, category, opts \\ []) do
    method = Keyword.get(opts, :method) || route_method(conn) || :smart_id
    reason = Reason.of(method, category, Keyword.get(opts, :environment, :prod))

    refuse(conn, :failed, :bad_request,
      method: method,
      reason: reason,
      return_to: Keyword.get(opts, :return_to)
    )
  end

  @doc """
  Renders the page `page` of `PhoenixKitAuthSmartID.Web.Pages` with `status` (and
  the `assigns` the page takes, if any). A page that names the method gets it as
  `:method` from the caller, else from the route, else it is Smart-ID.

  A browser that is signed in is told that instead, whatever the page: an address that is
  opened a second time has done its work. This depends on its session only, and not on the
  token it brought. The return of the app link comes here only when its value was that of a
  sign-in of this browser: before that is known, `not_here/1` and `failed_unasked/2` answer,
  which never say it.
  """
  @spec refuse(Plug.Conn.t(), atom(), Plug.Conn.status(), keyword()) :: Plug.Conn.t()
  def refuse(conn, page, status, assigns \\ []) do
    if signed_in?(conn) do
      # the mailed link serves both methods: its route knows none, and nor does the title
      answer(conn, :failed, :bad_request, reason: :signed_in, method: route_method(conn))
    else
      answer(conn, page, status, assigns)
    end
  end

  @doc """
  The one page of an app link's return that belongs to nobody here: an unknown value, one of
  another browser, session or account. It is the same for a browser that is signed in, unlike
  `refuse/4`: whether the request was to sign in or to connect is not told, and "signed in
  already" would be wrong for the second.
  """
  @spec not_here(Plug.Conn.t()) :: Plug.Conn.t()
  def not_here(conn), do: answer(conn, :other_browser, :bad_request, [])

  @doc """
  `failed/3` for the return of the app link while it is not known whether the request was to
  sign in or to connect: a browser that is signed in is told the reason, and not that.
  """
  @spec failed_unasked(Plug.Conn.t(), atom()) :: Plug.Conn.t()
  def failed_unasked(conn, category) do
    if signed_in?(conn) do
      reason = Reason.of(:smart_id, category)
      answer(conn, :failed, :bad_request, reason: reason, place: :elsewhere)
    else
      failed(conn, category)
    end
  end

  defp answer(conn, page, status, assigns) do
    conn
    |> put_status(status)
    |> put_view(html: PhoenixKitAuthSmartID.Web.Pages)
    |> put_layout(false)
    |> render(
      page,
      Keyword.merge(
        [flash: conn.assigns[:flash] || %{}, method: route_method(conn) || :smart_id],
        assigns
      )
    )
  end

  defp signed_in?(conn), do: match?(%{phoenix_kit_current_user: %{}}, conn.assigns)

  defp route_method(conn), do: conn.private[:phoenix_kit_auth_smartid_method]
end
