defmodule PhoenixKitAuthSmartID.SignUp do
  @moduledoc """
  Creating an account for a Smart-ID identity that has none:
  whether the site offers it, and the creation itself. The e-mail step and the
  link are `PhoenixKitAuthSmartID.Web.RegisterController`; this module is the part
  with no request in it.

  ## Whether it is offered (`open?/3`)

  All of these, and it is asked again at every later step, for the method that proved the
  identity. What cannot be read counts as "closed", not as its default, which is "open";
  `check/3` tells it from a decision of the site, for whoever would throw the verified
  identity away because of one:

    * `allow_registration` is on, the switch of core's registration page, of its
      magic-link registration and of OAuth sign-up;
    * registration by the method is on (`PhoenixKitAuthSmartID.Settings.registration_switch/2`).
      That the method itself is on is asked before, by `PhoenixKitAuthSmartID.Web.Gate`;
    * the site does not want organization accounts only
      (`PhoenixKit.Users.Auth.registration_account_type/0`): the account made
      here is a person, as the e-mail step has no organization name to ask for;
    * the registration is not refused for want of an Owner
      (`PhoenixKit.Users.Setup.check_registration/1`, with the claim of the
      request): core lets nobody sign up on a site without an Owner, except
      with its setup link, on a developer's local server or under the policy
      `first_owner: :open`;
    * in the demo environment, the site has an Owner (below).

  The button on the registration page is shown by the same conditions
  (`PhoenixKitAuthSmartID.Web.Gate`), except the claim to be the first Owner, which belongs to
  the request that ends the sign-in. Nor does the button ask whether the environment can be
  used: like the one on the log-in page it is shown while the selected production is not
  usable, and while the stored environment is not a known value (which the rule of the demo
  reads as the demo there).

  ## What happens on a site with no Owner

  Nothing is created. Core's own registration page, magic-link registration and
  OAuth refuse a public sign-up while no Owner exists, and so does this door:
  the person gets the "not connected" page (sign in another way and connect
  Smart-ID in the profile), and a link that was mailed before the Owner
  went away refuses. The operator makes the first Owner with core's setup link
  or `mix phoenix_kit.create_owner`; only then may anyone register with Smart-ID.
  The one exception is core's own: under `config :phoenix_kit, first_owner:
  :open`, and on a developer's local server, the first registrant becomes the
  Owner, in production environment only (next paragraph).

  ## The demo environment never makes a privileged account

  Demo identities are public test data: SK's simulator completes a session for
  any test account without a phone. So in the demo environment an account made
  through Smart-ID must never be the first Owner, which would otherwise be what
  `first_owner: :open` or a local developer server grants to the first
  registrant. `check/3` refuses the registration there while no Owner
  exists, whatever the claim of the request says, and
  `PhoenixKitAuthSmartID.Identities.link_verified/3` (the demo rule of
  `PhoenixKitAuthSmartID.Policy`) is the second line behind it.

  ## Creating the account (`create_account/4`)

  One transaction: `PhoenixKit.Users.Auth.register_user/3` with `site_wide: true` and
  the `first_owner` claim of the request, as core's registration page calls it, but
  without its `check_email_domain: true`: the form has asked DNS about the address,
  the click proves the mailbox, and a lookup here would hold the lock on the link's row
  (`PhoenixKitAuthSmartID.Registrations.redeem/4`). And with
  `rate_limit: false`, which core documents for the completion of a mailed link:
  the request was charged when the link was asked for
  (`PhoenixKitAuthSmartID.Web.RegisterController`), and charging it again would let
  a legitimate click be refused and spend the registration. The password is
  random and nobody is told it; the given name and surname are those of the
  VERIFIED identity (never anything a form sent); then the address is confirmed the way
  core's magic-link registration does it (`Auth.confirm_magic_link_registration/1` and the
  welcome mail), since the person has just opened a link in that mailbox, then
  the identity is linked. That confirmation is also core's proof of the address
  (`PhoenixKit.Users.Auth.email_proven?/2`), and an exclusive one: nobody but the holder of
  the mailbox has had a way into the account. `Auth.admin_confirm_user/1` would record none.
  Any refusal rolls all of it back: nothing is created.
  The link that led here is used up in the same transaction
  (`PhoenixKitAuthSmartID.Registrations.redeem/4`), so an error leaves it usable.
  Signing in is the caller's, after the commit
  (`PhoenixKitAuthSmartID.Web.SignIn`, so `log_in_user/4` and, for invite-only
  sites, core's referral gate applies as for any other sign-in).
  """

  alias PhoenixKit.Settings, as: CoreSettings
  alias PhoenixKit.Users.Auth
  alias PhoenixKit.Users.Roles
  alias PhoenixKit.Users.Setup
  alias PhoenixKit.Users.WelcomeEmail
  alias PhoenixKitAuthSmartID.Identities
  alias PhoenixKitAuthSmartID.Schemas.Registration
  alias PhoenixKitAuthSmartID.Settings
  alias PhoenixKitAuthSmartID.Store

  @door [site_wide: true, rate_limit: false]

  @doc "Whether the site offers an account to an identity that has none (see the moduledoc)."
  @spec open?(Setup.claim(), :demo | :prod, Settings.method()) :: boolean()
  def open?(claim, environment, method), do: check(claim, environment, method) == :ok

  @doc """
  `open?/3` with the reason: `{:error, :registration_closed}` is a decision of the site,
  `{:error, :settings_unreadable}` means that one of the settings, or whether the site has
  an Owner, could not be read. The first answer that is not "open" counts, so a decision
  that was read is not hidden by a later failure.
  """
  @spec check(Setup.claim(), :demo | :prod, Settings.method()) ::
          :ok | {:error, :registration_closed | :settings_unreadable}
  def check(claim, environment, method) do
    rules = fn -> Setup.check_registration(claim) == :ok and demo_rule?(environment) end

    with :ok <- check_settings(method),
         {:ok, true} <- owners(rules) do
      :ok
    else
      answer -> refusal(answer)
    end
  end

  @doc """
  The part of `check/3` that the switches of the site decide. It reads them through the cache
  of the node only.
  """
  @spec check_settings(Settings.method()) ::
          :ok | {:error, :registration_closed | :settings_unreadable}
  def check_settings(method) do
    with {:closed, _switch} <- site_rules(method), do: {:error, :registration_closed}
  end

  @doc """
  `check_settings/1` that says which switch has it closed, for the settings page: the
  site's own, that of the method, or that the site wants organization accounts only.
  """
  @spec site_rules(Settings.method()) ::
          :ok
          | {:closed, :sign_ups_closed | :registration_off | :organizations_only}
          | {:error, :settings_unreadable}
  def site_rules(method) do
    with {:site, {:ok, true}} <- {:site, registration_allowed()},
         {:method, {:ok, true}} <- {:method, Settings.registration_switch(method)},
         {:type, {:ok, type}} when type != "organization" <- {:type, account_type()} do
      :ok
    else
      {_which, {:error, :settings_unreadable} = unreadable} -> unreadable
      {:site, _off} -> {:closed, :sign_ups_closed}
      {:method, _off} -> {:closed, :registration_off}
      {:type, _organization} -> {:closed, :organizations_only}
    end
  end

  @doc """
  Whether the rule of the demo (the moduledoc) leaves registration open, for a page that has
  no claim to judge. One read of the environment, and in the demo one count of the Owners.
  """
  @spec demo_rule() :: :ok | {:closed, :demo_without_owner} | {:error, :settings_unreadable}
  def demo_rule do
    with {:ok, environment} <- Settings.selected_environment(),
         {:ok, true} <- owners(fn -> demo_rule?(environment) end) do
      :ok
    else
      {:ok, false} -> {:closed, :demo_without_owner}
      {:error, :settings_unreadable} = unreadable -> unreadable
    end
  end

  defp refusal({:ok, _closed}), do: {:error, :registration_closed}
  defp refusal({:error, _reason} = refused), do: refused

  # On unless a "false" is stored, as for core.
  defp registration_allowed do
    with {:ok, value} <- Settings.fetch_cached("allow_registration"), do: {:ok, value != "false"}
  end

  @doc false
  # Mirrors `Auth.registration_account_type/0`, which answers "person", the open side, for
  # a setting it cannot read. A test compares the two for every stored value.
  @spec account_type() :: {:ok, String.t()} | {:error, :settings_unreadable}
  def account_type do
    with {:ok, "true"} <- Settings.fetch_cached("enable_organization_accounts"),
         {:ok, stored} <- Settings.fetch_cached("registration_account_type") do
      if stored in CoreSettings.registration_account_types(),
        do: {:ok, stored},
        else: {:ok, CoreSettings.default_registration_account_type()}
    else
      {:ok, _off} -> {:ok, "person"}
      {:error, :settings_unreadable} = unreadable -> unreadable
    end
  end

  defp demo_rule?(environment), do: environment != :demo or Roles.count_active_owners() > 0

  # The rules count the Owners (and look a setup link up), and raise when they cannot.
  defp owners(rules) do
    {:ok, rules.()}
  rescue
    error -> Settings.not_read("whether the site has an Owner", kind(error))
  catch
    :exit, _reason -> Settings.not_read("whether the site has an Owner", "exit")
  end

  defp kind(%module{}), do: inspect(module)

  @doc """
  Whether `email` belongs to an account already, and whether the identity of
  `registration` is linked to one, as `{:error, :email_taken | :identity_linked}`;
  `:ok` when neither.
  """
  @spec check_free(Registration.t(), String.t()) ::
          :ok | {:error, :email_taken | :identity_linked}
  def check_free(%Registration{identity_hash: hash}, email) do
    cond do
      Auth.get_user_by_email(email) -> {:error, :email_taken}
      Identities.find_user_by_hash(hash) -> {:error, :identity_linked}
      true -> :ok
    end
  end

  @doc """
  Creates the account of `registration` for `email` (the address the link was
  mailed to), in one transaction (see the moduledoc). `claim` is the
  first-Owner claim of the request, `ip` its address (handed to `register_user/3`
  as every caller does; with `rate_limit: false` it is not used to limit anything
  here, the form charged the network). `{:ok, user}`, or
  `{:error, category}`, an atom that is for the log and nothing else.
  """
  @spec create_account(Registration.t(), String.t(), Setup.claim(), String.t() | nil) ::
          {:ok, PhoenixKit.Users.Auth.User.t()} | {:error, atom()}
  def create_account(%Registration{} = registration, email, claim, ip) do
    result =
      Store.transaction(fn ->
        with {:ok, user} <- register(registration, email, claim, ip),
             {:ok, user} <- confirm(user),
             {:ok, _kind, _link} <-
               Identities.link_verified(user, link_result(registration), registration.environment) do
          user
        else
          {:error, reason} -> Store.rollback(category(reason))
        end
      end)

    case result do
      {:ok, user} -> {:ok, user}
      {:error, category} when is_atom(category) -> {:error, category}
    end
  end

  # The names are the verified identity's. Nothing of a request goes in.
  defp register(registration, email, claim, ip) do
    attrs =
      %{"email" => email, "password" => random_password()}
      |> put_name("first_name", registration.given_name)
      |> put_name("last_name", registration.surname)
      |> Auth.enforce_registration_account_type("person")

    Auth.register_user(attrs, ip, [{:first_owner, claim} | @door])
  end

  defp put_name(attrs, key, name) when is_binary(name) and name != "",
    do: Map.put(attrs, key, name)

  defp put_name(attrs, _key, _name), do: attrs

  # As core's magic-link registration does: the click proved the mailbox, and is recorded as
  # that proof. An administrator's confirmation is none (core's `guides/email-proof.md`).
  defp confirm(user) do
    with {:ok, confirmed} <- Auth.confirm_magic_link_registration(user) do
      WelcomeEmail.after_confirmation(confirmed)
      {:ok, confirmed}
    end
  end

  # What `Identities.link_verified/3` reads: the shape of a verified attempt's result.
  defp link_result(registration) do
    %{
      "identity_hash" => registration.identity_hash,
      "country" => registration.country,
      "given_name" => registration.given_name,
      "surname" => registration.surname,
      "certificate_level" => registration.certificate_level,
      "environment" => Atom.to_string(registration.environment),
      "method" => Atom.to_string(registration.method)
    }
  end

  defp category(%Ecto.Changeset{}), do: :registration_refused
  defp category(reason) when is_atom(reason), do: reason
  defp category(_reason), do: :failed

  @password_length 32
  @lowercase Enum.to_list(?a..?z)
  @uppercase Enum.to_list(?A..?Z)
  @digits Enum.to_list(?0..?9)
  @special ~c"!?@#$%^&*_"

  @doc """
  A random password that nobody is told, for an account that signs in without one.
  It satisfies any `config :phoenix_kit, :password_requirements`: one character of
  each class core can ask for, and a length within the host's own limits.
  """
  @spec random_password(keyword()) :: String.t()
  def random_password(requirements \\ PhoenixKit.Config.get_list(:password_requirements, [])) do
    length =
      @password_length
      |> max(Keyword.get(requirements, :min_length, 8))
      |> min(Keyword.get(requirements, :max_length, 72))

    required = Enum.map([@lowercase, @uppercase, @digits, @special], &pick/1)
    letters = @lowercase ++ @uppercase ++ @digits
    rest = for _ <- 1..(length - Kernel.length(required))//1, do: pick(letters)

    # shuffled, so that the place of a character says nothing about its class
    (required ++ rest)
    |> Enum.sort_by(fn _ -> :crypto.strong_rand_bytes(8) end)
    |> List.to_string()
  end

  defp pick(characters) do
    <<random::64>> = :crypto.strong_rand_bytes(8)
    Enum.at(characters, rem(random, length(characters)))
  end
end
