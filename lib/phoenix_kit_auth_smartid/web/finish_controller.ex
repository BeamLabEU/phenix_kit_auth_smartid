defmodule PhoenixKitAuthSmartID.Web.FinishController do
  @moduledoc """
  `GET /users/smart-id/finish?token=...` and `GET /users/mobile-id/finish?token=...`:
  the end of a sign-in, in the shape of core's `PasskeyLoginComplete`. The
  route says which method it is for; the attempt that the token belongs to must
  be of that method.

  In order:

    1. the module, the method of the route and the host are checked again (the
       router's gate ran first; this is the check the token is not spent
       without), and so is that the settings the rest decides by can be read
       (`PhoenixKitAuthSmartID.Web.SignIn.site/2`): the address works again
       when they can;
    2. the token is consumed, once (`PhoenixKitAuthSmartID.Attempts.consume_finish_token/3`);
       it is spent even when the browser's binding does not match, and a replay, an
       unknown token, a late one and another browser's all end in the same page. A
       browser that is already signed in is never switched to another account; it is told
       that it is signed in, whatever token it brought (`PhoenixKitAuthSmartID.Web.Respond`);
    3. the attempt must be a login of the current environment;
    4. the rest (the account by identity hash, an unknown identity's page or the
       redirect to the e-mail step, the demo rule, `log_in_user/4`) is `PhoenixKitAuthSmartID.Web.SignIn`, which the
       Web2App callback shares.

  The response is never cached and sends no referrer.
  """

  use Phoenix.Controller, formats: [:html]

  require Logger

  alias PhoenixKitAuthSmartID.Attempts
  alias PhoenixKitAuthSmartID.Web.Binding
  alias PhoenixKitAuthSmartID.Web.Gate
  alias PhoenixKitAuthSmartID.Web.Respond
  alias PhoenixKitAuthSmartID.Web.SignIn

  def finish(conn, %{"token" => token}) when is_binary(token) do
    conn = Respond.private(conn)

    if Gate.open?(conn.host, method(conn)) do
      complete(conn, token)
    else
      Gate.not_found(conn)
    end
  end

  # No token, or one that is not a string: an unknown one, and as private a
  # response as any other of this route.
  def finish(conn, _params),
    do: conn |> Respond.private() |> Respond.failed(:unknown_token)

  defp complete(conn, token) do
    with {:ok, site} <- SignIn.site(conn, method(conn)),
         {:ok, %{method: method} = attempt} <-
           Attempts.consume_finish_token(token, Binding.fetch(conn)) do
      if method == method(conn) do
        SignIn.conclude(conn, attempt, site, "finish")
      else
        refused(conn, :wrong_method, return_to: attempt.return_to)
      end
    else
      {:error, category} -> refused(conn, category)
    end
  rescue
    error ->
      log_failure(error)
      Respond.failed(conn, :raised)
  catch
    :exit, _reason ->
      Logger.warning("PhoenixKitAuthSmartID: finish failed (exit)")
      Respond.failed(conn, :raised)
  end

  defp refused(conn, category, opts \\ []) do
    Logger.info("PhoenixKitAuthSmartID: finish refused (#{category})")
    Respond.failed(conn, category, opts)
  end

  defp method(%{private: %{phoenix_kit_auth_smartid_method: method}}), do: method
  defp method(_conn), do: :smart_id

  # The kind of the exception only: its message can carry data.
  defp log_failure(%module{}),
    do: Logger.warning("PhoenixKitAuthSmartID: finish failed (#{inspect(module)})")
end
