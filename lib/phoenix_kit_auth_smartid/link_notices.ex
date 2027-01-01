defmodule PhoenixKitAuthSmartID.LinkNotices do
  @moduledoc """
  Telling a person that a Smart-ID or Mobile-ID identity was connected to, or
  removed from, their account, the way core tells them about a
  passkey, in the words of the method the link was made with: an entry in
  the activity log, a notice on the site and an e-mail.

  Core's own `announce_*` functions of passkeys are private, so this uses the
  public facilities they are built on: `PhoenixKit.Activity.log/3`,
  `PhoenixKit.Notifications.create/1` and `PhoenixKit.Mailer.send_from_template/4`
  (the mailer of core, with this module's own text as `:defaults`, which a host
  replaces with files of its own, `PhoenixKitAuthSmartID.MailTemplates`). The e-mail
  goes only where
  `PhoenixKit.Users.Auth.unsolicited_mail_allowed?/1` says it may.

  The texts name the method and the time. They never carry the personal code
  (this module does not store it), the name on the certificate or anything of
  the identity: the activity entry holds the method and the environment only.

  The entry and the notice are written in the calling process, whose language the
  notice of a person's own action has. The e-mail is made there too and sent by a task
  (`PhoenixKitAuthSmartID.MailTask`): the caller is a page or a sign-in, which must not wait
  for the relay.

  A failure to tell must never undo what was done, so every step is wrapped and
  logged as a category.
  """

  use Gettext, backend: PhoenixKitAuthSmartID.Gettext

  require Logger

  alias PhoenixKit.Activity
  alias PhoenixKit.Notifications
  alias PhoenixKit.Users.Auth
  alias PhoenixKit.Users.Auth.User
  alias PhoenixKit.Utils.RecipientLocale
  alias PhoenixKit.Utils.Routes
  alias PhoenixKitAuthSmartID.MailTask

  @tab_path "/profile/settings/smart-id"

  @type method :: :smart_id | :mobile_id
  @type event :: :linked | :unlinked | :unlinked_by_admin | :first_use

  @doc "An identity was connected (by `method`, default Smart-ID). Always `:ok`."
  @spec linked(User.t(), :demo | :prod, method()) :: :ok
  def linked(%User{} = user, environment, method \\ :smart_id),
    do: tell(:linked, user, environment, nil, method)

  @doc "A link was removed by its owner. Always `:ok`."
  @spec unlinked(User.t(), :demo | :prod, method()) :: :ok
  def unlinked(%User{} = user, environment, method \\ :smart_id),
    do: tell(:unlinked, user, environment, nil, method)

  @doc """
  A Smart-ID was removed by an administrator (`actor`). The person is told in
  every way the owner is, in words that say an administrator did it. The
  activity entry is the actor's (`auth_smartid.unlinked_by_admin`, the affected
  account as its resource); it carries no `target_uuid` on purpose: core would
  fan an entry with a target out to the target's inbox by itself, in its own
  words and by the person's own preferences, on top of the notice made here.
  Always `:ok`.
  """
  @spec unlinked_by_admin(User.t(), :demo | :prod, User.t(), method()) :: :ok
  def unlinked_by_admin(%User{} = user, environment, %User{} = actor, method \\ :smart_id),
    do: tell(:unlinked_by_admin, user, environment, actor, method)

  @doc """
  The account was signed in to by `method` for the first time, while the identity
  was connected by the other one. One identity opens the account by either
  method, so its holder is told once that the second way in was used. In the
  holder's own language, whatever the page of the sign-in was in. Always `:ok`.
  """
  @spec first_use(User.t(), :demo | :prod, method()) :: :ok
  def first_use(%User{} = user, environment, method),
    do: tell(:first_use, user, environment, nil, method)

  defp tell(event, user, environment, actor, method) do
    now = DateTime.utc_now()
    time = Calendar.strftime(now, "%Y-%m-%d %H:%M UTC")

    safely(:activity, fn -> log_activity(event, user, environment, actor, method) end)
    safely(:notification, fn -> notify(event, user, method, time) end)
    safely(:email, fn -> send_mail(event, user, method, time) end)
    :ok
  end

  defp log_activity(:unlinked_by_admin, user, environment, %User{} = actor, method) do
    Activity.log("auth_smartid", "auth_smartid.unlinked_by_admin",
      mode: "manual",
      actor_uuid: actor.uuid,
      resource_type: "user",
      resource_uuid: user.uuid,
      metadata: %{
        "method" => Atom.to_string(method),
        "environment" => Atom.to_string(environment)
      }
    )
  end

  defp log_activity(event, user, environment, _actor, method) do
    Activity.log("auth_smartid", "auth_smartid.#{event}",
      mode: "manual",
      actor_uuid: user.uuid,
      target_uuid: user.uuid,
      resource_type: "user",
      resource_uuid: user.uuid,
      metadata: %{
        "method" => Atom.to_string(method),
        "environment" => Atom.to_string(environment)
      }
    )
  end

  defp notify(event, user, method, time) do
    Notifications.create(%{
      recipient_uuid: user.uuid,
      type: "security",
      icon: "hero-identification",
      link: in_language_of(event, user, fn -> Routes.path(@tab_path) end),
      text: in_language_of(event, user, fn -> notice_text(event, method, time) end)
    })
  end

  defp notice_text(:linked, :smart_id, time),
    do: gettext("Smart-ID was connected to your account (%{time}).", time: time)

  defp notice_text(:unlinked, :smart_id, time),
    do: gettext("Smart-ID was removed from your account (%{time}).", time: time)

  defp notice_text(:unlinked_by_admin, :smart_id, time),
    do: gettext("An administrator removed Smart-ID from your account (%{time}).", time: time)

  defp notice_text(:linked, :mobile_id, time),
    do: gettext("Mobile-ID was connected to your account (%{time}).", time: time)

  defp notice_text(:unlinked, :mobile_id, time),
    do: gettext("Mobile-ID was removed from your account (%{time}).", time: time)

  defp notice_text(:unlinked_by_admin, :mobile_id, time),
    do: gettext("An administrator removed Mobile-ID from your account (%{time}).", time: time)

  defp notice_text(:first_use, :smart_id, time),
    do:
      gettext("Smart-ID was used to sign in to your account for the first time (%{time}).",
        time: time
      )

  defp notice_text(:first_use, :mobile_id, time),
    do:
      gettext("Mobile-ID was used to sign in to your account for the first time (%{time}).",
        time: time
      )

  defp send_mail(event, user, method, time) do
    address = User.delivery_email(user)

    if is_binary(address) and Auth.unsolicited_mail_allowed?(user) do
      locale = RecipientLocale.for_rendering(user)

      MailTask.start("the mail of a link notice", {
        mail_template(event, method),
        address,
        RecipientLocale.in_locale(locale, fn -> mail_variables(time) end),
        [
          user_uuid: user.uuid,
          campaign_id: "authentication",
          locale: locale,
          defaults: in_language(locale, fn -> mail_defaults(event, method) end)
        ]
      })
    end
  end

  @doc false
  @spec mail_template(event(), method()) :: String.t()
  def mail_template(event, method), do: "#{method}_#{event}"

  @doc false
  @spec mail_variables(String.t()) :: %{String.t() => String.t()}
  def mail_variables(time), do: %{"time" => time, "url" => Routes.url(@tab_path)}

  # The texts carry the variables as the placeholders of core's templates
  # (`{{time}}`), so a file of the host gets the same ones as the built-in text.
  @doc false
  @spec mail_defaults(event(), method()) :: %{subject: String.t(), text: String.t()}
  def mail_defaults(event, method)

  def mail_defaults(:linked, :mobile_id) do
    %{
      subject: gettext("Mobile-ID was connected to your account"),
      text:
        gettext(
          "Mobile-ID was connected to your account at %{time}.\n\nIf this was not you, sign in, remove it here and change your password:\n%{url}",
          time: "{{time}}",
          url: "{{url}}"
        )
    }
  end

  def mail_defaults(:unlinked, :mobile_id) do
    %{
      subject: gettext("Mobile-ID was removed from your account"),
      text:
        gettext(
          "Mobile-ID was removed from your account at %{time}.\n\nIf this was not you, sign in and change your password:\n%{url}",
          time: "{{time}}",
          url: "{{url}}"
        )
    }
  end

  def mail_defaults(:unlinked_by_admin, :mobile_id) do
    %{
      subject: gettext("An administrator removed Mobile-ID from your account"),
      text:
        gettext(
          "An administrator removed Mobile-ID from your account at %{time}.\n\nIf you did not expect this, contact the administrators of the site. You can connect Mobile-ID again here:\n%{url}",
          time: "{{time}}",
          url: "{{url}}"
        )
    }
  end

  def mail_defaults(:linked, :smart_id) do
    %{
      subject: gettext("Smart-ID was connected to your account"),
      text:
        gettext(
          "Smart-ID was connected to your account at %{time}.\n\nIf this was not you, sign in, remove it here and change your password:\n%{url}",
          time: "{{time}}",
          url: "{{url}}"
        )
    }
  end

  def mail_defaults(:unlinked, :smart_id) do
    %{
      subject: gettext("Smart-ID was removed from your account"),
      text:
        gettext(
          "Smart-ID was removed from your account at %{time}.\n\nIf this was not you, sign in and change your password:\n%{url}",
          time: "{{time}}",
          url: "{{url}}"
        )
    }
  end

  def mail_defaults(:unlinked_by_admin, :smart_id) do
    %{
      subject: gettext("An administrator removed Smart-ID from your account"),
      text:
        gettext(
          "An administrator removed Smart-ID from your account at %{time}.\n\nIf you did not expect this, contact the administrators of the site. You can connect Smart-ID again here:\n%{url}",
          time: "{{time}}",
          url: "{{url}}"
        )
    }
  end

  def mail_defaults(:first_use, :mobile_id) do
    %{
      subject: gettext("Mobile-ID was used to sign in to your account"),
      text:
        gettext(
          "Mobile-ID was used to sign in to your account for the first time, at %{time}. The account is connected to the identity of your Smart-ID, and Mobile-ID proves the same identity.\n\nIf this was not you, sign in, remove the identity here and change your password:\n%{url}",
          time: "{{time}}",
          url: "{{url}}"
        )
    }
  end

  def mail_defaults(:first_use, :smart_id) do
    %{
      subject: gettext("Smart-ID was used to sign in to your account"),
      text:
        gettext(
          "Smart-ID was used to sign in to your account for the first time, at %{time}. The account is connected to the identity of your Mobile-ID, and Smart-ID proves the same identity.\n\nIf this was not you, sign in, remove the identity here and change your password:\n%{url}",
          time: "{{time}}",
          url: "{{url}}"
        )
    }
  end

  # What an administrator's removal says is read by the PERSON, but the process
  # that runs it carries the administrator's language (core installs it on every
  # LiveView). So the words are chosen in the recipient's language, also over a
  # locale this module's backend already has on the process. The person's own
  # link and removal run in the person's own page, and the notice on the site keeps
  # its language; the mail is always in the language of the account.
  # Who signs in by the other method may not be the holder, so that notice is in
  # the holder's language too.
  defp in_language_of(event, user, fun) when event in [:unlinked_by_admin, :first_use],
    do: in_language(RecipientLocale.for_rendering(user), fun)

  defp in_language_of(_event, _user, fun), do: fun.()

  @doc "The name of `method`, in the language of the process."
  @spec method_name(method()) :: String.t()
  def method_name(:mobile_id), do: gettext("Mobile-ID")
  def method_name(_smart_id), do: gettext("Smart-ID")

  @doc """
  Runs `fun` with `locale` (a dialect such as `"de-DE"`, as
  `PhoenixKit.Utils.RecipientLocale` gives them) installed for core's backend and
  for this module's own, restoring both afterwards: the words of a message for
  a person other than the one whose request is running.
  """
  @spec in_language(String.t(), (-> result)) :: result when result: term()
  def in_language(locale, fun) when is_binary(locale) do
    RecipientLocale.in_locale(locale, fn ->
      Gettext.with_locale(
        PhoenixKitAuthSmartID.Gettext,
        RecipientLocale.global_locale(locale),
        fun
      )
    end)
  end

  defp safely(what, fun) do
    fun.()
    :ok
  rescue
    error -> failed(what, error)
  catch
    :exit, _ -> failed(what, "exit")
  end

  # The kind of the failure only: its message can carry data.
  defp failed(what, %module{}), do: failed(what, inspect(module))

  defp failed(what, kind) do
    Logger.warning("PhoenixKitAuthSmartID: could not record a link notice (#{what}: #{kind})")
    :ok
  end
end
