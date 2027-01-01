defmodule PhoenixKitAuthSmartID.Web.CallbackLinkCommittedTest do
  # The return of the app link as it runs on a site: no sandbox, every request has a
  # connection of its own, and what is written is committed. Every row is removed again.
  use ExUnit.Case, async: false

  import Ecto.Query
  import Phoenix.ConnTest
  import PhoenixKitAuthSmartID.DataCase
  import PhoenixKitAuthSmartID.WebCase

  alias Ecto.Adapters.SQL.Sandbox
  alias PhoenixKit.Activity.Entry
  alias PhoenixKit.Settings.Setting
  alias PhoenixKit.Users.Auth
  alias PhoenixKitAuthSmartID.Links
  alias PhoenixKitAuthSmartID.Schemas.Attempt
  alias PhoenixKitAuthSmartID.Schemas.Counter
  alias PhoenixKitAuthSmartID.Schemas.LinkedIdentity
  alias PhoenixKitAuthSmartID.Test.Repo
  alias PhoenixKitAuthSmartID.Web.LinkWords
  alias PhoenixKitAuthSmartID.WebCase

  @endpoint PhoenixKitAuthSmartID.Test.Endpoint
  @moduletag :integration
  @moduletag :capture_log
  @contenders 8

  setup_all do
    WebCase.prepare_all()
  end

  setup do
    Sandbox.mode(Repo, :auto)
    today = Date.utc_today()
    kept = for schema <- [Auth.User, Entry, Attempt], do: {schema, uuids(schema)}
    counted = Repo.all(from(c in Counter, where: c.day == ^today))
    settings = Repo.all(from(s in Setting, select: {s.key, s.value}))

    on_exit(fn ->
      mails_sent()
      Sandbox.mode(Repo, :auto)

      for {schema, rows} <- kept,
          do: Repo.delete_all(from(r in schema, where: r.uuid not in ^rows))

      if counted == [], do: Repo.delete_all(from(c in Counter, where: c.day == ^today))
      Repo.delete_all(from(s in Setting, where: s.key not in ^Enum.map(settings, &elem(&1, 0))))

      for {key, value} <- settings,
          do: Repo.update_all(from(s in Setting, where: s.key == ^key), set: [value: value])

      PhoenixKit.Cache.clear(:settings)
      Sandbox.mode(Repo, :manual)
    end)

    PhoenixKit.Cache.clear(:settings)
    WebCase.prepare()
    refute Repo.in_transaction?()
    user = confirmed_user_fixture()
    %{user: user, browser: build_conn() |> log_in(user) |> with_peer()}
  end

  defp uuids(schema), do: Repo.all(from(r in schema, select: r.uuid))

  defp started(browser, user) do
    {:ok, uuid} =
      Links.start(user.uuid,
        host: "www.example.com",
        ip: "198.51.100.81",
        impersonated: false,
        session_token: Plug.Conn.get_session(browser, :user_token)
      )

    stop_pollers()
    Repo.get!(Attempt, uuid)
  end

  defp outcome(conn), do: conn.assigns.flash[LinkWords.flash_key()]
  defp links(user), do: Repo.all(from(l in LinkedIdentity, where: l.user_uuid == ^user.uuid))

  test "connects, refreshes and refuses what belongs to somebody else", context do
    %{user: user, browser: browser} = context
    other = confirmed_user_fixture()
    others = build_conn() |> log_in(other) |> with_peer()
    approve_in_app()

    for {conn, person, outcome} <- [
          {browser, user, "linked"},
          {browser, user, "refreshed"},
          {others, other, "linked_to_other_user"}
        ] do
      answer = get(conn, app_return(started(conn, person)))
      assert redirected_to(answer) =~ "/profile/settings/smart-id"
      assert outcome(answer) == outcome
    end

    assert [_link] = links(user)
    assert links(other) == []
    assert uuids(Attempt) == []
  end

  test "of many returns at once exactly one connects, and the others are the one page", context do
    %{user: user, browser: browser} = context
    attempt = started(browser, user)
    approve_in_app()
    address = app_return(attempt)
    parent = self()

    tasks =
      for _ <- 1..@contenders do
        Task.async(fn ->
          send(parent, {:ready, self()})

          receive do
            :go -> get(browser, address)
          end
        end)
      end

    for _ <- tasks, do: assert_receive({:ready, _}, 5_000)
    for task <- tasks, do: send(task.pid, :go)
    answers = Enum.map(tasks, &Task.await(&1, 15_000))

    assert [connected] = Enum.filter(answers, &(&1.status == 302))
    assert outcome(connected) == "linked"

    for refused <- answers -- [connected],
        do: assert(html_response(refused, 400) =~ "smart-id-other-browser")

    assert [_link] = links(user)
  end

  test "a stranger's return and the right one at once never connect to the stranger", context do
    %{user: user, browser: browser} = context
    stranger = confirmed_user_fixture()
    strangers = build_conn() |> log_in(stranger) |> with_peer()
    approve_in_app()

    for _ <- 1..5 do
      Repo.delete_all(from(l in LinkedIdentity, where: l.user_uuid == ^user.uuid))
      address = app_return(started(browser, user))

      [right, wrong] =
        [browser, strangers]
        |> Enum.map(fn conn -> Task.async(fn -> get(conn, address) end) end)
        |> Task.await_many(15_000)

      assert wrong.status == 400
      assert links(stranger) == []
      # whoever was first has spent it
      assert length(links(user)) == if(right.status == 302, do: 1, else: 0)
      assert uuids(Attempt) == []
    end
  end
end
