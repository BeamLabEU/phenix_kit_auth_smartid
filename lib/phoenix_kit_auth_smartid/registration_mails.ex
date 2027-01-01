defmodule PhoenixKitAuthSmartID.RegistrationMails do
  @moduledoc """
  The two mails of the e-mail step, made here in the request and sent by
  `PhoenixKitAuthSmartID.MailTask` through core's mailer
  (`PhoenixKit.Mailer.send_from_template/4`) with this module's own text as the
  default. A host replaces it with files of its own in the directories
  `auth_smartid_register_confirm` and `auth_smartid_register_notice`
  (`PhoenixKitAuthSmartID.MailTemplates` has the names and the variables):

    * `confirmation/4` goes to an address that belongs to no account: the link
      that makes the account, in the language of the page that asked for it
      (`PhoenixKit.Utils.RecipientLocale.for_mail/2`);
    * `taken_notice/4` goes to the holder of an address that belongs to an
      account: somebody who verified as `<given name> <surname>` tried to sign
      up with that address, and nothing was created or connected. It says what
      to do if it was them (sign in and connect the identity in the profile), in the
      language of the account, and only where
      `PhoenixKit.Users.Auth.unsolicited_mail_allowed?/1` says it may go.

  Neither carries the personal code (this module never has it); the notice
  carries the names of the certificate, which is the point of it.
  """

  use Gettext, backend: PhoenixKitAuthSmartID.Gettext

  alias PhoenixKit.Users.Auth
  alias PhoenixKit.Users.Auth.User
  alias PhoenixKit.Utils.RecipientLocale
  alias PhoenixKit.Utils.Routes
  alias PhoenixKitAuthSmartID.LinkNotices
  alias PhoenixKitAuthSmartID.MailTask
  alias PhoenixKitAuthSmartID.Settings

  @confirm_path "/users/smart-id/register/confirm"
  @profile_path "/profile/settings/smart-id"

  @doc """
  The address of the confirmation link, without its token. `page_locale` is the language
  of the page that asked and `host` the host it was served on. The link is on that host
  when it is one the site is served on
  (`PhoenixKitAuthSmartID.Settings.trusted_host?/1`), because the browser binding the link
  needs is in a cookie of that host; for any other host, which a request can name as it
  pleases, it is on the site's own. The page it opens is in the language of the page that
  asked.
  """
  @spec confirm_url(String.t() | nil, String.t() | nil) :: String.t()
  def confirm_url(page_locale, host) do
    site = Routes.url(@confirm_path, locale: page_locale || :none)

    if Settings.trusted_host?(host),
      do: site |> URI.parse() |> Map.put(:host, Settings.normalize_host(host)) |> URI.to_string(),
      else: site
  end

  @doc "The mail to `email` with the link of `token`: `url` is `confirm_url/2`."
  @spec confirmation(String.t(), String.t(), String.t(), String.t() | nil) :: MailTask.mail()
  def confirmation(email, token, url, page_locale) do
    mail(
      "auth_smartid_register_confirm",
      email,
      %{"url" => url <> "?" <> URI.encode_query(%{"token" => token})},
      RecipientLocale.for_mail(email, page_locale),
      &confirmation_defaults/0
    )
  end

  @doc """
  The notice to the holder `user` of a taken address. `nil` where the
  mailbox may not be written to unasked.
  """
  @spec taken_notice(User.t(), String.t() | nil, String.t() | nil, :smart_id | :mobile_id) ::
          MailTask.mail() | nil
  def taken_notice(%User{} = user, given_name, surname, method \\ :smart_id) do
    address = User.delivery_email(user)

    if is_binary(address) and Auth.unsolicited_mail_allowed?(user) do
      locale = RecipientLocale.for_rendering(user)

      mail(
        "auth_smartid_register_notice",
        address,
        LinkNotices.in_language(locale, fn ->
          notice_variables(method, display_name(given_name, surname))
        end),
        locale,
        fn -> notice_defaults(method) end,
        user_uuid: user.uuid
      )
    end
  end

  defp mail(template, address, variables, locale, defaults, options \\ []) do
    {template, address, variables,
     [
       campaign_id: "authentication",
       locale: locale,
       defaults: LinkNotices.in_language(locale, defaults)
     ] ++ options}
  end

  # The texts carry the variables as the placeholders of core's templates
  # (`{{url}}`), so a file of the host gets the same ones as the built-in text.
  @doc false
  @spec confirmation_defaults() :: %{subject: String.t(), text: String.t()}
  def confirmation_defaults do
    %{
      subject: gettext("Confirm your e-mail address to create your account"),
      text:
        gettext(
          "Open this link in the browser where you started to create your account:\n%{url}\n\nThe link works once, and only in that browser. If you did not ask for it, ignore this message: nothing was created.",
          url: "{{url}}"
        )
    }
  end

  @doc false
  @spec notice_variables(:smart_id | :mobile_id, String.t()) :: %{String.t() => String.t()}
  def notice_variables(method, name) do
    %{
      "name" => name,
      "method" => LinkNotices.method_name(method),
      "url" => Routes.url(@profile_path)
    }
  end

  @doc false
  @spec notice_defaults(:smart_id | :mobile_id) :: %{subject: String.t(), text: String.t()}
  def notice_defaults(:mobile_id) do
    %{
      subject: gettext("Someone tried to sign up with your address using Mobile-ID"),
      text:
        gettext(
          "Someone who verified as %{name} with Mobile-ID tried to use this address to sign up. No account was created and nothing was connected.\n\nIf that was you, sign in and connect Mobile-ID in your profile:\n%{url}\n\nIf it was not you, you can ignore this message.",
          name: "{{name}}",
          url: "{{url}}"
        )
    }
  end

  def notice_defaults(_smart_id) do
    %{
      subject: gettext("Someone tried to sign up with your address using Smart-ID"),
      text:
        gettext(
          "Someone who verified as %{name} with Smart-ID tried to use this address to sign up. No account was created and nothing was connected.\n\nIf that was you, sign in and connect Smart-ID in your profile:\n%{url}\n\nIf it was not you, you can ignore this message.",
          name: "{{name}}",
          url: "{{url}}"
        )
    }
  end

  # One line, whatever the certificate has.
  defp display_name(given_name, surname) do
    case [given_name, surname] |> Enum.filter(&is_binary/1) |> Enum.join(" ") |> String.split() do
      [] -> gettext("an unnamed person")
      words -> Enum.join(words, " ")
    end
  end
end
