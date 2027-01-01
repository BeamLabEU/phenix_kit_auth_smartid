defmodule PhoenixKitAuthSmartID.MailTemplatesTest do
  # The mails as core and a host see them: the names, the variables a host's own
  # file gets, and the entries of core's preview.
  use PhoenixKitAuthSmartID.DataCase, async: false

  alias PhoenixKit.Email.Catalog
  alias PhoenixKit.Templates.Overrides, as: TemplateFiles
  alias PhoenixKit.Users.Auth
  alias PhoenixKitAuthSmartID.LinkNotices
  alias PhoenixKitAuthSmartID.MailTask
  alias PhoenixKitAuthSmartID.MailTemplates
  alias PhoenixKitAuthSmartID.RegistrationMails

  @names ~w(
    auth_smartid_register_confirm auth_smartid_register_notice
    smart_id_linked smart_id_unlinked smart_id_unlinked_by_admin smart_id_first_use
    mobile_id_linked mobile_id_unlinked mobile_id_unlinked_by_admin mobile_id_first_use
  )

  # A host's directory of templates, with `text` as the text of `name`.
  defp host_file(name, text) do
    root =
      Path.join(System.tmp_dir!(), "smart_id_templates_#{System.unique_integer([:positive])}")

    File.mkdir_p!(Path.join(root, name))
    File.write!(Path.join([root, name, "text.txt"]), text)

    previous = Application.get_env(:phoenix_kit, :template_paths)
    Application.put_env(:phoenix_kit, :template_paths, [root])
    TemplateFiles.reset_cache()

    on_exit(fn ->
      if previous,
        do: Application.put_env(:phoenix_kit, :template_paths, previous),
        else: Application.delete_env(:phoenix_kit, :template_paths)

      TemplateFiles.reset_cache()
      File.rm_rf!(root)
    end)
  end

  defp holder do
    {:ok, user} = Auth.admin_confirm_user(user_fixture())
    user
  end

  defp send_mail(mail), do: MailTask.start("a mail of a test", mail)

  @url "https://shop.example.com/users/smart-id/register/confirm"

  defp sent_text do
    mails_sent()
    assert_received {:email, email}
    assert email.html_body =~ "http"
    email.text_body
  end

  describe "a file of the host gets the variables of the mail" do
    test "auth_smartid_register_confirm: the link" do
      host_file("auth_smartid_register_confirm", "OURS {{url}}")

      send_mail(RegistrationMails.confirmation("new@example.com", "tok-1", @url, nil))
      assert sent_text() =~ ~r{^OURS #{@url}\?token=tok-1$}
    end

    test "auth_smartid_register_notice: the name, the method and the link" do
      host_file("auth_smartid_register_notice", "OURS {{name}} / {{method}} / {{url}}")
      user = holder()

      send_mail(RegistrationMails.taken_notice(user, "MARI", "{{url}}", :mobile_id))

      # a name that looks like a placeholder is a name
      assert sent_text() =~ ~r"^OURS MARI \{\{url\}\} / Mobile-ID / https?://\S+/smart-id$"
    end

    for method <- [:smart_id, :mobile_id], event <- [:linked, :unlinked, :first_use] do
      test "#{method}_#{event}: the time and the link" do
        host_file("#{unquote(method)}_#{unquote(event)}", "OURS {{time}} / {{url}}")

        apply(LinkNotices, unquote(event), [holder(), :demo, unquote(method)])

        assert sent_text() =~
                 ~r"^OURS \d{4}-\d\d-\d\d \d\d:\d\d UTC / https?://\S+/profile/settings/smart-id$"
      end
    end

    for method <- [:smart_id, :mobile_id] do
      test "#{method}_unlinked_by_admin: the time and the link" do
        host_file("#{unquote(method)}_unlinked_by_admin", "OURS {{time}} / {{url}}")

        LinkNotices.unlinked_by_admin(holder(), :demo, holder(), unquote(method))

        assert sent_text() =~
                 ~r"^OURS \d{4}-\d\d-\d\d \d\d:\d\d UTC / https?://\S+/profile/settings/smart-id$"
      end
    end
  end

  test "a name is one line of the mail, whatever the certificate has" do
    host_file("auth_smartid_register_notice", "{{name}} {{url}}")
    user = holder()

    send_mail(RegistrationMails.taken_notice(user, "MARI\r\nBcc: x", " \n", :smart_id))
    assert sent_text() =~ ~r"^MARI Bcc: x https?://"

    send_mail(RegistrationMails.taken_notice(user, " ", nil, :smart_id))
    assert sent_text() =~ "an unnamed person"
  end

  test "the built-in texts leave no placeholder in a mail" do
    user = holder()
    send_mail(RegistrationMails.confirmation("new@example.com", "tok-1", @url, nil))
    send_mail(RegistrationMails.taken_notice(user, "MARI", "MÄNNIK", :smart_id))
    send_mail(RegistrationMails.taken_notice(user, nil, nil, :mobile_id))

    for method <- [:smart_id, :mobile_id] do
      LinkNotices.linked(user, :demo, method)
      LinkNotices.unlinked(user, :demo, method)
      LinkNotices.unlinked_by_admin(user, :demo, holder(), method)
      LinkNotices.first_use(user, :demo, method)
    end

    mails_sent()

    for _ <- 1..11 do
      assert_received {:email, email}
      assert email.text_body =~ ~r{https?://}
      for part <- [email.subject, email.text_body, email.html_body], do: refute(part =~ "{{")
    end

    refute_received {:email, _}
  end

  describe "core's preview" do
    test "the module lists every mail it sends, under the name it sends it by" do
      assert Enum.map(PhoenixKitAuthSmartID.email_templates(), & &1.name) == @names
    end

    test "a template name in the code is one of the list" do
      sent =
        for path <- Path.wildcard("lib/**/*.ex"),
            [_, name] <- Regex.scan(~r/ mail\(\s*"(\w+)"/, File.read!(path)),
            do: name

      assert Enum.sort(sent) == ~w(auth_smartid_register_confirm auth_smartid_register_notice)

      assert for(
               method <- [:smart_id, :mobile_id],
               event <- [:linked, :unlinked, :unlinked_by_admin, :first_use],
               do: LinkNotices.mail_template(event, method)
             ) == Enum.drop(@names, 2)
    end

    test "each entry renders in every language, with no variable missing" do
      for entry <- MailTemplates.entries(), locale <- ~w(en de et fr lt lv ru) do
        assert {:ok, preview} = Catalog.preview(entry, locale, paths: [])
        assert preview.missing == %{}, "#{entry.name} (#{locale}): #{inspect(preview.missing)}"
        assert preview.content.subject not in [nil, ""]
        assert preview.content.text =~ ~r{https?://}
      end
    end

    test "the preview is in the language it was asked for" do
      entry = Enum.find(MailTemplates.entries(), &(&1.name == "smart_id_linked"))

      assert {:ok, preview} = Catalog.preview(entry, "de", paths: [])
      assert preview.content.subject == "Smart-ID wurde mit Ihrem Konto verbunden"
    end
  end

  test "the README lists the templates and the variables of each" do
    readme = File.read!("README.md")

    for %{name: name, variables: variables} <- MailTemplates.entries() do
      [row] =
        for line <- String.split(readme, "\n"), line =~ ~r/^\|.*`#{name}`.*\|/, do: line

      for {variable, _} <- variables.(),
          do: assert(row =~ "`#{variable}`", "#{name}: #{variable}")
    end
  end
end
