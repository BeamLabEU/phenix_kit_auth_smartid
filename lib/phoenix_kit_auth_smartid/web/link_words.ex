defmodule PhoenixKitAuthSmartID.Web.LinkWords do
  @moduledoc """
  What a person is told of an attempt to connect an identity in the profile: by the page
  itself, and by the callback of the app link (`PhoenixKitAuthSmartID.Web.CallbackLink`), which
  sends the person there. The reasons of a refusal by SK or by the site are
  `PhoenixKitAuthSmartID.Web.Reason`'s.
  """

  use Gettext, backend: PhoenixKitAuthSmartID.Gettext

  alias PhoenixKitAuthSmartID.Links
  alias PhoenixKitAuthSmartID.Web.Reason

  @type method :: :smart_id | :mobile_id

  @typedoc "A text, or a reason that `PhoenixKitAuthSmartID.Web.Reason` puts in words."
  @type message :: {:info | :error, String.t()} | {:failed, Reason.t(), method()}

  @refusals [
    :disabled,
    :not_allowed,
    :impersonated,
    :stale_session,
    :privileged_in_demo,
    :unconfirmed
  ]
  @flash_key "smart_id_link"

  @doc "The refusals that `refusal/2` has words for (`t:PhoenixKitAuthSmartID.Links.refusal/0`)."
  @spec refusals() :: [Links.refusal()]
  def refusals, do: @refusals

  @doc """
  The message for what `PhoenixKitAuthSmartID.Links.complete/3` answers.
  """
  @spec message(term(), method()) :: message()
  def message({:ok, :linked, _shown}, method), do: {:info, connected(method)}
  def message({:ok, :refreshed, _shown}, method), do: {:info, refreshed(method)}

  # One text for every case: the page does not say who holds it.
  def message({:error, :linked_to_other_user}, method), do: {:error, other_user(method)}

  def message({:error, reason}, method) when reason in @refusals,
    do: {:error, refusal(reason, method)}

  def message({:error, reason}, method), do: {:failed, Reason.of(method, reason), method}

  @doc """
  The flash that `outcome/2` travels in, from the callback to the tab. Core's layout does not
  show it: its own flashes go away by themselves after some seconds.
  """
  @spec flash_key() :: String.t()
  def flash_key, do: @flash_key

  @doc """
  The name of the message for `result`, for `told/1`: what `message/2` takes, of a Smart-ID
  attempt that the app link has completed, or `:not_known` when it cannot be told whether the
  identity was connected. `environment` is the one of the attempt
  (`PhoenixKitAuthSmartID.Web.Reason.of/3`). A name and not the text, so that the page shows nothing but words
  of this module, and in its own language.
  """
  @spec outcome(term(), :demo | :prod) :: String.t()
  def outcome(:not_known, _environment), do: "not_known"
  def outcome({:ok, kind, _shown}, _environment), do: Atom.to_string(kind)
  def outcome({:error, :linked_to_other_user}, _environment), do: "linked_to_other_user"

  def outcome({:error, reason}, _environment) when reason in @refusals,
    do: Atom.to_string(reason)

  def outcome({:error, reason}, environment),
    do: :smart_id |> Reason.of(reason, environment) |> Atom.to_string()

  @doc "The message that `outcome/2` has named. `nil` for anything else."
  @spec told(term()) :: message() | nil
  def told("not_known"), do: {:error, unsure(:smart_id)}
  def told("linked"), do: {:info, connected(:smart_id)}
  def told("refreshed"), do: {:info, refreshed(:smart_id)}
  def told("linked_to_other_user"), do: {:error, other_user(:smart_id)}

  def told(name) do
    case Enum.find(@refusals ++ Reason.all(), &(Atom.to_string(&1) == name)) do
      nil -> nil
      refusal when refusal in @refusals -> {:error, refusal(refusal, :smart_id)}
      reason -> {:failed, reason, :smart_id}
    end
  end

  @doc "A new link."
  @spec connected(method()) :: String.t()
  def connected(:mobile_id), do: gettext("Mobile-ID connected to your account.")
  def connected(_smart_id), do: gettext("Smart-ID connected to your account.")

  @doc "The user held the identity already."
  @spec refreshed(method()) :: String.t()
  def refreshed(:mobile_id),
    do: gettext("This Mobile-ID is already connected to your account. Its details were updated.")

  def refreshed(_smart_id),
    do: gettext("This Smart-ID is already connected to your account. Its details were updated.")

  @doc "Another account holds the identity: the text does not say who."
  @spec other_user(method()) :: String.t()
  def other_user(:mobile_id),
    do:
      gettext(
        "This Mobile-ID cannot be connected to your account. It may be connected to another account of yours: sign in there and remove it, or contact the site's administrator."
      )

  def other_user(_smart_id),
    do:
      gettext(
        "This Smart-ID cannot be connected to your account. It may be connected to another account of yours: sign in there and remove it, or contact the site's administrator."
      )

  @doc "The page cannot tell whether the identity was connected."
  @spec unsure(method()) :: String.t()
  def unsure(:mobile_id),
    do:
      gettext(
        "It could not be checked whether Mobile-ID was connected. Reload the page and look at the list."
      )

  def unsure(_smart_id),
    do:
      gettext(
        "It could not be checked whether Smart-ID was connected. Reload the page and look at the list."
      )

  @doc "The rules of linking (`PhoenixKitAuthSmartID.Links.check_may_add/2`) refuse."
  @spec refusal(Links.refusal(), method()) :: String.t()
  def refusal(:impersonated, :mobile_id),
    do: gettext("Mobile-ID cannot be changed while you are signed in as someone else.")

  def refusal(:impersonated, _smart_id),
    do: gettext("Smart-ID cannot be changed while you are signed in as someone else.")

  def refusal(:stale_session, :mobile_id) do
    gettext(
      "To connect Mobile-ID, sign out and sign in again, then come back here within %{minutes} minutes. This keeps someone who finds your device unlocked from connecting an identity of their own.",
      minutes: Links.fresh_session_minutes()
    )
  end

  def refusal(:stale_session, _smart_id) do
    gettext(
      "To connect Smart-ID, sign out and sign in again, then come back here within %{minutes} minutes. This keeps someone who finds your device unlocked from connecting an identity of their own.",
      minutes: Links.fresh_session_minutes()
    )
  end

  def refusal(:privileged_in_demo, :mobile_id),
    do:
      gettext(
        "In demo mode, accounts that can open the admin area cannot connect Mobile-ID. Use an ordinary account to try it."
      )

  def refusal(:privileged_in_demo, _smart_id),
    do:
      gettext(
        "In demo mode, accounts that can open the admin area cannot connect Smart-ID. Use an ordinary account to try it."
      )

  # Meant for both methods at once: the tab shows it in place of both buttons.
  def refusal(:unconfirmed, _method),
    do:
      gettext("Confirm your e-mail address first. Then come back here to connect your identity.")

  # Switched off since the page was opened, or not readable just now.
  def refusal(:disabled, method), do: Reason.text(:closed, method, :elsewhere)

  def refusal(_other, :mobile_id),
    do: gettext("Mobile-ID cannot be connected to this account.")

  def refusal(_other, _smart_id),
    do: gettext("Smart-ID cannot be connected to this account.")
end
