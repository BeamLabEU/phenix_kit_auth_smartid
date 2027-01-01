defmodule PhoenixKitAuthSmartID.Web.MethodWordsTest do
  # A person who came with Mobile-ID reads about Mobile-ID, on the pages and in the
  # mails; and the holder of an account hears of the first sign-in by the method the
  # connection was not made with.
  use PhoenixKitAuthSmartID.WebCase

  alias PhoenixKit.Activity.Entry
  alias PhoenixKit.Users.Auth
  alias PhoenixKitAuthSmartID.Settings, as: Smart

  @register "/users/smart-id/register"

  setup do
    :ok = Smart.set_method_enabled(:mobile_id, true)
    owner_fixture()
    :ok
  end

  defp path_of(:smart_id), do: "/users/smart-id/finish"
  defp path_of(:mobile_id), do: "/users/mobile-id/finish"

  # A browser that finishes a sign-in by `method`; the response and the conn to go on with.
  defp finish(method, identity) do
    ip = unique_ip()
    {browser, binding, _to} = start_browser(build_conn(), "", ip)
    token = verified_token(binding, %{identity | method: method}, method: method)

    response = get(browser, smart_path(path_of(method)) <> "?token=" <> token)
    {response, response |> recycle() |> with_peer(ip)}
  end

  defp identity, do: identity_fixture(canonical: "PNOEE-4#{System.unique_integer([:positive])}")

  # The text of the page's own box, without core's head and assets.
  defp words(response),
    do:
      response.resp_body |> LazyHTML.from_document() |> LazyHTML.query("body") |> LazyHTML.text()

  defp mail do
    mails_sent()

    receive do
      {:email, mail} -> mail
    after
      0 -> nil
    end
  end

  defp assert_only(text, :mobile_id) do
    assert text =~ "Mobile-ID"
    refute text =~ "Smart-ID"
  end

  defp assert_only(text, :smart_id) do
    assert text =~ "Smart-ID"
    refute text =~ "Mobile-ID"
  end

  test "the form, the page after it, and the mail to the holder of the address" do
    for method <- [:mobile_id, :smart_id] do
      {ended, browser} = finish(method, identity())
      response = shown_page(ended)
      assert html_response(response, 200) =~ "smart-id-register-form"
      response |> words() |> assert_only(method)

      holder = confirmed_user_fixture()
      sent = post(browser, smart_path(@register), %{"email" => holder.email})
      assert html_response(sent, 200) =~ "smart-id-check-mailbox"

      notice = mail()
      assert_only(notice.subject <> notice.text_body, method)
    end
  end

  test "the refusal of a finish without a usable token" do
    for method <- [:mobile_id, :smart_id] do
      response = get(build_conn(), smart_path(path_of(method)) <> "?token=none")
      assert html_response(response, 400)
      response |> words() |> assert_only(method)
    end
  end

  describe "the first sign-in by the other method" do
    test "is told once: in the activity log and by mail, naming that method" do
      person = identity()
      user = confirmed_user_fixture()
      {:ok, _link} = Identities.link(user, person, :demo)

      sign_in = fn method ->
        {response, _browser} = finish(method, person)
        token = get_session(response, :user_token)
        assert Auth.get_user_by_session_token(token).uuid == user.uuid
        mail()
      end

      # the method the connection was made with says nothing
      assert sign_in.(:smart_id) == nil

      notice = sign_in.(:mobile_id)
      assert [{_name, address}] = notice.to
      assert address == user.email
      assert notice.subject =~ "Mobile-ID"

      assert [entry] = Repo.all(from(e in Entry, where: e.action == "auth_smartid.first_use"))
      assert entry.target_uuid == user.uuid

      # and never again
      assert sign_in.(:mobile_id) == nil
      assert sign_in.(:smart_id) == nil

      assert Repo.aggregate(from(e in Entry, where: e.action == "auth_smartid.first_use"), :count) ==
               1
    end

    test "nothing of the identity is in what is told" do
      person = identity()
      {:ok, _link} = Identities.link(confirmed_user_fixture(), person, :demo)
      finish(:mobile_id, person)

      code = person.canonical |> String.split("-") |> List.last()
      refute inspect(mail()) =~ code

      [entry] = Repo.all(from(e in Entry, where: e.action == "auth_smartid.first_use"))
      refute inspect(entry) =~ code
    end
  end
end
