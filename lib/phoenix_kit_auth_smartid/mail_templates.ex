defmodule PhoenixKitAuthSmartID.MailTemplates do
  @moduledoc """
  The mails this module sends: the names of their templates, the variables each
  one has, and what core's preview (Admin → Settings → Email sending) shows of them.

  Every mail goes through `PhoenixKit.Mailer.send_from_template/4`, so a host
  replaces a text with files of its own, `<name>/subject.txt`, `<name>/text.txt`
  or `<name>/markdown.md` (and `text.de.txt` for one language), in
  `priv/phoenix_kit_templates` (`PhoenixKit.Email.Content`):

  | Template | Variables |
  |---|---|
  | `auth_smartid_register_confirm` | `url` |
  | `auth_smartid_register_notice` | `name`, `method`, `url` |
  | `smart_id_linked`, `mobile_id_linked` | `time`, `url` |
  | `smart_id_unlinked`, `mobile_id_unlinked` | `time`, `url` |
  | `smart_id_unlinked_by_admin`, `mobile_id_unlinked_by_admin` | `time`, `url` |
  | `smart_id_first_use`, `mobile_id_first_use` | `time`, `url` |

  A file of `auth_smartid_register_confirm` must contain `{{url}}`: it is the only
  way to the account. A file of `auth_smartid_register_notice` replaces the text of both
  methods, so it should name the method by `{{method}}`; the preview shows the built-in
  text of Smart-ID.
  """

  use Gettext, backend: PhoenixKitAuthSmartID.Gettext

  alias PhoenixKit.Utils.Routes
  alias PhoenixKitAuthSmartID.LinkNotices
  alias PhoenixKitAuthSmartID.RegistrationMails

  @events [:linked, :unlinked, :unlinked_by_admin, :first_use]
  @methods [:smart_id, :mobile_id]
  @sample_time "2026-01-15 09:30 UTC"

  @doc """
  The entries of `c:PhoenixKit.Module.email_templates/0`. `defaults` are the
  functions the sends use, so the preview shows what a person gets.
  """
  @spec entries() :: [PhoenixKit.Email.Catalog.entry()]
  def entries do
    [
      entry("auth_smartid_register_confirm", &RegistrationMails.confirmation_defaults/0, fn ->
        %{"url" => Routes.url("/users/smart-id/register/confirm") <> "?token=example"}
      end),
      entry(
        "auth_smartid_register_notice",
        fn -> RegistrationMails.notice_defaults(:smart_id) end,
        fn -> RegistrationMails.notice_variables(:smart_id, "Mari-Liis Männik") end
      )
      | for method <- @methods, event <- @events do
          entry(
            LinkNotices.mail_template(event, method),
            fn -> LinkNotices.mail_defaults(event, method) end,
            fn -> LinkNotices.mail_variables(@sample_time) end
          )
        end
    ]
  end

  # The subject is what the mail is known by, so it is its name in the list too.
  defp entry(name, defaults, variables) do
    %{
      name: name,
      label: defaults.().subject,
      defaults: defaults,
      variables: variables
    }
  end
end
