defmodule PhoenixKitAuthSmartID.TranslationsTest do
  # Every string the extractor found has a text in each language, in both domains, so
  # a new string cannot ship half-translated. `mix gettext.merge` fills in WRONG texts
  # as fuzzy matches, so nothing fuzzy may stay.
  use PhoenixKitAuthSmartID.DataCase, async: false

  import Swoosh.TestAssertions

  alias PhoenixKit.Modules.Languages
  alias PhoenixKit.Notifications.Notification
  alias PhoenixKit.Users.Auth
  alias PhoenixKitAuthSmartID.LinkNotices

  @priv Path.expand("../../priv/gettext", __DIR__)
  # Every shipped language but English, whose catalogues repeat the msgid.
  @locales ~w(de et fr ru lv lt)
  @domains ~w(default admin)

  # Words that are the same in some languages, and names.
  @same_as_english [
    "Mobile-ID",
    "Smart-ID",
    "Smart-ID / Mobile-ID",
    "SHA-256",
    "Production",
    "production",
    "demo",
    "Certificate countries",
    # German has the same word
    "Status",
    # core has no Latvian or Lithuanian catalogue: its menu is in English there
    "Settings → Users"
  ]

  defp messages(path) do
    {:ok, %Expo.Messages{messages: messages}} = Expo.PO.parse_file(path)

    for %Expo.Message.Singular{} = message <- messages, into: %{} do
      {IO.iodata_to_binary(message.msgid),
       %{msgstr: IO.iodata_to_binary(message.msgstr), flags: List.flatten(message.flags)}}
    end
  end

  defp placeholders(text),
    do:
      ~r/%\{(\w+)\}/ |> Regex.scan(text, capture: :all_but_first) |> List.flatten() |> Enum.sort()

  # The methods a text names. Mobile-ID is "Mobiil-ID" in Estonian.
  defp methods(text) do
    ~r/Smart-ID|Mobi(?:le|il)-ID/
    |> Regex.scan(text)
    |> List.flatten()
    |> Enum.map(&String.replace(&1, "Mobiil", "Mobile"))
    |> Enum.uniq()
    |> Enum.sort()
  end

  defp template(domain), do: @priv |> Path.join("#{domain}.pot") |> messages() |> Map.delete("")

  defp catalogue(locale, domain) do
    @priv |> Path.join("#{locale}/LC_MESSAGES/#{domain}.po") |> messages() |> Map.delete("")
  end

  test "the templates have the strings of the module" do
    assert Map.has_key?(template("default"), "Connect Smart-ID")
    assert Map.has_key?(template("admin"), "Production readiness")
  end

  for domain <- @domains do
    test "the English #{domain} catalogue repeats every msgid" do
      catalogue = catalogue("en", unquote(domain))

      assert catalogue |> Map.keys() |> Enum.sort() ==
               unquote(domain) |> template() |> Map.keys() |> Enum.sort()

      assert Enum.reject(catalogue, fn {msgid, %{msgstr: msgstr}} -> msgid == msgstr end) == []
    end
  end

  for locale <- @locales, domain <- @domains do
    describe "catalogue #{locale}, #{domain}" do
      @describetag locale: locale, domain: domain

      test "has every msgid of the template, translated, with the same placeholders", %{
        locale: locale,
        domain: domain
      } do
        catalogue = catalogue(locale, domain)

        assert catalogue |> Map.keys() |> Enum.sort() ==
                 domain |> template() |> Map.keys() |> Enum.sort()

        for {msgid, %{msgstr: msgstr}} <- catalogue do
          assert msgstr != "", "#{locale}: empty translation of #{inspect(msgid)}"

          assert placeholders(msgstr) == placeholders(msgid),
                 "#{locale}: placeholders differ in #{inspect(msgid)}"

          assert msgstr != msgid or msgid in @same_as_english,
                 "#{locale}: still in English: #{inspect(msgid)}"

          # a text about one method never tells the reader about the other one
          assert methods(msgstr) == methods(msgid),
                 "#{locale}: another method is named in #{inspect(msgid)}"
        end
      end

      test "has no fuzzy entry and no entry equal to a stranger's text", %{
        locale: locale,
        domain: domain
      } do
        catalogue = catalogue(locale, domain)

        assert Enum.filter(catalogue, fn {_id, %{flags: flags}} -> "fuzzy" in flags end) == []

        # one text for one source: two different sources never share a translation
        # (a fuzzy merge copies one entry's text onto its neighbours)
        texts = for {id, %{msgstr: msgstr}} <- catalogue, id != "Smart-ID", do: msgstr

        assert length(texts) == length(Enum.uniq(texts))
      end
    end
  end

  for locale <- @locales do
    describe "language #{locale}" do
      @describetag locale: locale

      test "is served by the module's backend in that locale", %{locale: locale} do
        remove = %{
          "de" => "Entfernen",
          "et" => "Eemalda",
          "fr" => "Supprimer",
          "ru" => "Удалить",
          "lv" => "Noņemt",
          "lt" => "Pašalinti"
        }

        assert Gettext.with_locale(PhoenixKitAuthSmartID.Gettext, locale, fn ->
                 Gettext.gettext(PhoenixKitAuthSmartID.Gettext, "Remove")
               end) == remove[locale]
      end
    end
  end

  test ~s(the administrator's strings say "connected" and "log-in page") do
    ids = "priv/gettext/admin.pot" |> File.read!() |> String.split("\n")
    ids = Enum.filter(ids, &String.starts_with?(&1, "msgid "))

    assert length(ids) > 50
    assert Enum.filter(ids, &(&1 =~ ~r/\blinked\b|sign-in page/i)) == []
  end

  test "the backend knows the six locales" do
    assert Enum.all?(@locales, &(&1 in Gettext.known_locales(PhoenixKitAuthSmartID.Gettext)))
  end

  test "an e-mail to a person who chose a language is written in it" do
    user = user_fixture()
    {:ok, user} = Auth.admin_confirm_user(user)
    {:ok, user} = Auth.update_user_locale_preference(user, "de-DE")

    LinkNotices.linked(user, :demo)

    mails_sent()

    assert_email_sent(fn email ->
      assert email.subject == "Smart-ID wurde mit Ihrem Konto verbunden"
      assert email.text_body =~ "wurde am"
      true
    end)
  end

  test "an e-mail about Mobile-ID is in the person's language and names Mobile-ID" do
    {:ok, user} = Auth.admin_confirm_user(user_fixture())
    {:ok, user} = Auth.update_user_locale_preference(user, "de-DE")

    LinkNotices.linked(user, :demo, :mobile_id)

    mails_sent()

    assert_email_sent(fn email ->
      assert email.subject == "Mobile-ID wurde mit Ihrem Konto verbunden"
      assert email.text_body =~ "Mobile-ID wurde am"
      true
    end)
  end

  for locale <- @locales do
    test "the Mobile-ID sign-in strings are translated in #{locale}" do
      for msgid <- [
            "Continue with Mobile-ID",
            "Check your phone. Confirm the request only if it shows this verification code:",
            "Signed in with Mobile-ID."
          ] do
        translated =
          Gettext.with_locale(PhoenixKitAuthSmartID.Gettext, unquote(locale), fn ->
            Gettext.gettext(PhoenixKitAuthSmartID.Gettext, msgid)
          end)

        assert translated != msgid
      end
    end
  end

  test "what an administrator's removal tells a person who chose a language is in it" do
    {:ok, user} = Auth.admin_confirm_user(user_fixture())
    {:ok, user} = Auth.update_user_locale_preference(user, "de-DE")
    {:ok, admin} = Auth.admin_confirm_user(admin_fixture())

    LinkNotices.unlinked_by_admin(user, :demo, admin)

    mails_sent()

    assert_email_sent(fn email ->
      assert email.subject == "Ein Administrator hat Smart-ID von Ihrem Konto entfernt"
      assert email.text_body =~ "Administratoren der Website"
      true
    end)
  end

  describe "an administrator's removal, made from a page in the administrator's language" do
    # Core installs the signed-in person's language as the global locale of every
    # LiveView, so the process that runs the removal reads the ADMINISTRATOR's.
    setup do
      previous = Gettext.get_locale()
      previous_backend = Gettext.get_locale(PhoenixKitAuthSmartID.Gettext)
      Gettext.put_locale("ru")
      Gettext.put_locale(PhoenixKitAuthSmartID.Gettext, "ru")

      on_exit(fn ->
        Gettext.put_locale(previous)
        Gettext.put_locale(PhoenixKitAuthSmartID.Gettext, previous_backend)
      end)
    end

    test "links the person to the page in their own language" do
      {:ok, _} = Languages.enable_system()
      {:ok, _} = Languages.add_language("de-DE")
      {:ok, _} = Languages.add_language("ru")
      {:ok, user} = Auth.admin_confirm_user(user_fixture())
      {:ok, user} = Auth.update_user_locale_preference(user, "de-DE")
      {:ok, admin} = Auth.admin_confirm_user(admin_fixture())

      LinkNotices.unlinked_by_admin(user, :demo, admin)
      LinkNotices.first_use(user, :demo, :mobile_id)

      links =
        Repo.all(from(n in Notification, where: n.recipient_uuid == ^user.uuid))
        |> Enum.map(& &1.metadata["notification_link"])

      assert [_, _] = links
      for link <- links, do: assert(link =~ "/de/profile/settings/smart-id")
      mails_sent()
    end

    test "tells the person in the app in their own language, as it does by e-mail" do
      {:ok, user} = Auth.admin_confirm_user(user_fixture())
      {:ok, user} = Auth.update_user_locale_preference(user, "de-DE")
      {:ok, admin} = Auth.admin_confirm_user(admin_fixture())

      LinkNotices.unlinked_by_admin(user, :demo, admin)

      assert [text] =
               Repo.all(from(n in Notification, where: n.recipient_uuid == ^user.uuid))
               |> Enum.map(& &1.metadata["notification_text"])

      assert text =~ "Ein Administrator hat Smart-ID von Ihrem Konto entfernt"

      mails_sent()

      assert_email_sent(fn email ->
        assert email.subject == "Ein Administrator hat Smart-ID von Ihrem Konto entfernt"
        true
      end)
    end
  end
end
