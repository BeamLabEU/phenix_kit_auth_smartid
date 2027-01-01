# PhoenixKitAuthSmartID

[![Elixir](https://img.shields.io/badge/Elixir-~%3E_1.18-4B275F)](https://elixir-lang.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Sign-in with [Smart-ID](https://www.smart-id.com) and
[Mobile-ID](https://github.com/SK-EID/MID), the electronic identities of the
Baltic countries run by SK ID Solutions, for
[PhoenixKit](https://github.com/BeamLabEU/phoenix_kit).

> **Not yet used with SK's production service.** Everything here is tested against
> SK's public demo environment. Production needs a contract with SK for each method,
> and the first production sign-in is the first real test: read
> [Operations](guides/operations.md) before it.

## Features

- **Smart-ID by QR code or app link.** One page shows both: scan the code with a
  phone, or open the app on the same device. The code is redrawn every second and
  the sign-in is bound to the browser that started it.
- **Mobile-ID by phone number and personal code** (Estonia and Lithuania), with
  the verification code on the page.
- **Two buttons on PhoenixKit's log-in and registration pages.** Sign-in and
  registration are switched separately for each method.
- **Linking in the profile.** A person connects and removes the identity in
  Profile Settings, on a computer or on the phone alone, and is told by mail and by a
  notice on the site when an identity is connected, or removed there or by an administrator,
  where the site has them on and the person has not turned them off. An identity that is
  connected to nobody is led there after an ordinary sign-in, never connected by it.
- **A first sign-in can make an account.** The person gives an e-mail address and
  confirms it by a link. It follows the site's own registration policy, and can be
  switched off for a method.
- **An admin page**: switches, environment, the production checklist, limits, the
  certificates and when they expire, connected identities of an account.
- **Every answer of SK is verified in full**: the signature, the certificate
  chain to bundled anchors, the certificate profile, the identity and revocation
  (OCSP for the person's certificate, the CRL for the issuing CA). The connection to
  SK is pinned to its server certificates.
- **No personal code or phone number is stored.** An identity is kept as a keyed
  hash with the person's name.
- **Demo by default**: a fresh install talks to SK's demo environment, where only
  test identities exist and no account that can open the admin area can sign in with one.
- **Seven languages**: English, Estonian, Latvian, Lithuanian, German, French and
  Russian.

## Requirements

| Dependency | Version |
|---|---|
| Erlang/OTP | 28 or later (certificate pinning uses its `:ssl`; an older one is refused when the package is compiled) |
| Elixir | `~> 1.18` |
| PhoenixKit | `>= 3.15.0 and < 4.0.0` |
| Phoenix LiveView | `~> 1.1` |
| Oban | the host's, through PhoenixKit (queue `default`) |
| Mail delivery | for the first sign-in of a person without an account |
| A contract with SK ID Solutions | for production only, one for each method |

## Installation

Add the package to the host's `mix.exs`:

```elixir
{:phoenix_kit_auth_smartid, "~> 0.1.0"}
```

Run `mix deps.get`, then:

1. **Set the identity key.** It is what an identity is recognised by.

   ```bash
   mix phx.gen.secret 64   # put it in SMART_ID_IDENTITY_KEY
   ```

   > Keep a backup of this key and never change it. With another key every linked
   > identity stops being recognised, and nothing can restore the links.

   The secrets of open sessions and the production UUIDs are encrypted by PhoenixKit,
   with the key it already has for integrations. There is nothing to set up for that.
   (On a site that runs, change that key only with
   `mix phoenix_kit.integrations.rotate_key`. The task does not know this package:
   after the restart with the new key, store the production UUIDs again. Until then
   the sign-in in production is closed.)

2. **Let the LiveView socket carry the visitor's address**, in the endpoint.
   Without it all visitors share one small limit, and the settings page says so.

   ```elixir
   socket "/live", Phoenix.LiveView.Socket,
     websocket: [connect_info: [:peer_data, :x_headers, session: @session_options]],
     longpoll: [connect_info: [:peer_data, :x_headers, session: @session_options]]
   ```

   Behind a proxy, name it in PhoenixKit's `trusted_proxies` as well.

3. **Keep the session cookie `SameSite=Lax`** (Phoenix's default). With `Strict` the
   browser that comes back from the Smart-ID app has no session.

4. **Create the tables:** `mix phoenix_kit.update`. It writes a migration
   (`<timestamp>_smart_id_update_v00_to_v01.exs`), runs it, and adds two entries to
   the host's Oban crontab (see "Background jobs"). Commit the migration.

5. **Rebuild the assets**, so that the stylesheet has the classes of the new pages,
   and **restart the application**.

6. **Switch it on**: the module in Admin → Modules, then a method in Settings →
   Smart-ID / Mobile-ID. The card "Status" there says for each host whether sign-in and
   registration work, and if not, why.

The buttons are now on the log-in page, and on the registration page once a visitor can
get an account by them: registration is open on the site and by the method, and in the
demo the site has an Owner.

### The first sign-in, in the demo

A fresh install talks to SK's demo environment. The settings page has the main steps too,
under "Try it". Open the log-in page in a private window: a signed-in visitor does not
see the buttons. Use an ordinary account or make a new one, and confirm its e-mail address:
nothing can be connected to an account without that. An account that can open the admin area
(the Owner, an Admin, any role with a permission) cannot connect an identity or sign in with
one in the demo, because SK's test identities are public.

- **Mobile-ID is the quickest.** Phone number `+37200000766`, personal code
  `60001019906`, one of
  [SK's test numbers](https://github.com/SK-EID/MID/wiki/Test-number-for-automated-testing-in-DEMO).
  It confirms by itself after a few seconds.
- **Smart-ID needs the demo app**, and the phone it is on is enough: open the site there and
  press "Open Smart-ID app" under the code. SK's
  [test accounts](https://sk-eid.github.io/smart-id-documentation/test_accounts.html)
  are for automated tests and cannot scan a QR code. Install the Smart-ID demo app and
  register an account in it
  ([SK's instructions](https://sk-eid.github.io/smart-id-documentation/demo.html)).
  SK's demo service does not know the certificate of such an account, and every sign-in is
  refused (`ocsp_not_issued` in the log; the page says what to do) until you upload it.
  Download it at [sid.demo.sk.ee](https://sid.demo.sk.ee/portal/login): the
  authentication certificate, not the signature one, as both files have the same name.
  Upload it at [demo.sk.ee/upload_cert](https://demo.sk.ee/upload_cert/) and see "Good".
  An account that is registered anew needs its own upload. Only when that does not help, set
  the revocation check of the demo to "Off" on the settings page.
- **What comes after it.** An identity that is new to the site is asked for an e-mail
  address and gets a link by mail, which makes the account. It works for 30 minutes unless
  the site set another time for PhoenixKit's registration links
  (`magic_link_for_registration_expiry_minutes`), and only in the same browser. On a
  development machine PhoenixKit prints the mail to the log instead of sending it. Where
  registration is not possible (it is switched off, or the site has no Owner), the way ends
  at "not connected": choose "I already have an account" there, sign in, and connect the
  identity in the profile.
- **"Open Smart-ID app" returns to `https://<host>`**, without a port. On a
  development machine at `localhost:4000` use the QR code.

### Background jobs

`mix phoenix_kit.update` adds both. By hand:

```elixir
{Oban.Plugins.Cron,
 crontab: [
   {"*/10 * * * *", PhoenixKitAuthSmartID.Workers.SweepAttempts},
   {"17 5 * * *", PhoenixKitAuthSmartID.Workers.CheckExpiry}
 ]}
```

`SweepAttempts` deletes expired attempts and registrations. `CheckExpiry` tells the
Owner when a bundled certificate is about to expire.

## Configuration

In the host's configuration:

| Key | What |
|---|---|
| `SMART_ID_IDENTITY_KEY` (environment), or `config :phoenix_kit_auth_smartid, identity_key:` | the identity key, at least 32 bytes; required in every environment |
| `config :phoenix_kit_auth_smartid, extra_tls_pins:` | the next server certificate of SK, before a release of this package brings it (`PhoenixKitAuthSmartID.ExtraPins`) |

On the settings page (`/admin/settings/smart-id`):

| Setting | Default |
|---|---|
| Sign-in with Smart-ID, with Mobile-ID | both off |
| Registration with Smart-ID, with Mobile-ID | both on; counts only while sign-in by the method is on and the site is open for registration |
| Environment | demo |
| Relying party name in the demo | `DEMO`, the name SK's demo service knows |
| Hosts that show the button | all; the host is still named to SK only when it is one of the site's |
| Certificate countries | EE, LV, LT |
| Sessions a day, counted for each method | 200 |
| Revocation checking in the demo | enforced; production always enforces |
| Name and UUID of each production contract | none; the UUID is stored encrypted and never shown |

The limits per address are 10 sessions in 10 minutes and 50 a day for each method. In
10 minutes a phone number can be asked 3 times and a personal code 5 times. A site whose
visitors share an address (an office, a mobile network) can raise them:

```elixir
config :phoenix_kit_auth_smartid, PhoenixKitAuthSmartID.Limits, ip_limit: 20, ip_day_limit: 150
```

### Mail

The package sends its mail through PhoenixKit's mailer, in the language of the
reader. PhoenixKit's own preview (`/admin/settings/email-sending/preview`) shows them
all while the module is on. To replace one, put `subject.txt` and `text.txt` (or
`text.de.txt` for one language) into `priv/phoenix_kit_templates/<template>/` of the
host:

| Template | Sent | Variables |
|---|---|---|
| `auth_smartid_register_confirm` | the link that makes an account | `url` |
| `auth_smartid_register_notice` | to the holder of an address somebody tried to sign up with | `name`, `method`, `url` |
| `smart_id_linked`, `mobile_id_linked` | an identity was connected | `time`, `url` |
| `smart_id_unlinked`, `mobile_id_unlinked` | the person removed it | `time`, `url` |
| `smart_id_unlinked_by_admin`, `mobile_id_unlinked_by_admin` | an administrator removed it | `time`, `url` |
| `smart_id_first_use`, `mobile_id_first_use` | the first sign-in by the method the identity was not connected with | `time`, `url` |

Write a variable as `{{url}}`. A text of your own for `auth_smartid_register_confirm` must
contain it: the link is the only way to the account. `auth_smartid_register_notice` is sent
for both methods, so name the one that was used with `{{method}}`.

## Routes and permissions

All under PhoenixKit's URL prefix, and under `/:locale` for every language but the
primary one.

| Path | What |
|---|---|
| `/users/smart-id/start`, `/users/mobile-id/start` | where the buttons lead |
| `/users/smart-id/qr`, `/users/mobile-id/new` | the sign-in pages |
| `/users/smart-id/callback` | the return from the Smart-ID app |
| `/users/smart-id/finish`, `/users/mobile-id/finish` | the end of a sign-in |
| `/users/smart-id/register` | the e-mail step of a first sign-in |
| `/profile/settings/smart-id` | a person's own identity |
| `/admin/settings/smart-id` | the settings, behind the `auth_smartid` permission |

Its holder sees the page and changes the settings. Removing the identity of another
account takes the rank for it as well, by PhoenixKit's own rule: an Admin may do it for
people who are neither Admin nor Owner, an Owner for everybody. Only the Owner switches
the environment and, while production is selected, changes the contracts or switches a
method, or registration by it, on.

The pages ship no JavaScript of their own and no inline script or style, so they work
under a nonce-only Content-Security-Policy.

## One identity, two methods

Smart-ID and Mobile-ID prove the same person, by the same personal code. An identity
connected with one method therefore signs in by the other as well, while that method is
switched on, and removing it ends both. The account holder is sent a notice about the
first sign-in by the other method, where the site and their account allow it. If you do
not want this, leave Mobile-ID off.

## Going to production

1. Sign a contract with SK for each method. SK gives a relying party name and UUID
   and registers the IP addresses of your servers.
2. Store the names and UUIDs on the settings page.
3. As the Owner, run the checklist there. It checks the contracts, the keys, the
   certificates and a real exchange with SK's revocation service.
4. Switch the environment, as the Owner too.
5. Sign in once with a real account of each kind.

Links made in the demo must be removed first: demo identities are public test data.
Adapt [the privacy notice](guides/privacy-notice.md) for your site.

### SK's certificates expire: update in time

The connection to SK is accepted only with a server certificate this package knows.
When SK changes it, **sign-in stops** until the site has the new one.

| Method | Last bundled certificate expires |
|---|---|
| Mobile-ID | 2027-02-06 |
| Smart-ID | 2027-03-21 |

Normally a release of this package brings the next certificate. Update before the
date; the Owner gets a notice 30 days ahead. A site that cannot wait for a release adds
the certificate itself: see [Operations](guides/operations.md).

## Upgrading

`mix deps.update phoenix_kit_auth_smartid`, then `mix phoenix_kit.update` for the schema.
Run the migration before the new code takes traffic, and restart the application.

Rolling back the first migration of the package (`mix ecto.rollback`) drops its tables
and **every linked identity** with them. To go back to an older release, change the
version and leave the migrations alone.

## Removing

In this order, because Oban does not start with a crontab that names a missing
module:

1. Switch the module off in Admin → Modules.
2. Comment the two entries of "Background jobs" out of the host's Oban crontab.
   Commented out they stay out; entries that are deleted, `mix phoenix_kit.update`
   writes again.
3. Drop the tables in a migration of the host. **This deletes every linked identity.**
   Do not run `mix phoenix_kit.update` between this step and the next one: it would
   create the tables again.

   ```elixir
   # the prefix of your PhoenixKit tables: "public" unless you chose another one
   def up, do: PhoenixKitAuthSmartID.Migrations.down(prefix: "public", version: 0)
   ```

4. When it has run everywhere, delete it together with the migrations
   `mix phoenix_kit.update` wrote for the package (`*_smart_id_update_*.exs`; they call
   its code), then remove the dependency, its configuration and the two commented lines.

Accounts that were made by a first sign-in stay. Their owners use "forgot password".
The settings of the module stay in PhoenixKit's settings table, in rows whose key begins
with `auth_smartid_`, the encrypted production UUIDs among them. Delete those rows if you will
not come back.

## Known limits

- **No certificate of a production user has been verified yet.** The production anchors
  and issuing CAs are SK's published ones, and the five issuing CAs are in the Estonian
  Trusted List. That they are the ones behind the accounts of real people today is taken
  from SK's documentation, not seen (`priv/certs/SOURCES.md`).
- **A request on the phone does not say who sent it.** Anybody who knows a phone number and
  a personal code can send a Mobile-ID request to that phone, and a QR code can be passed on
  to somebody else. Whoever confirms signs in the SENDER, or has the identity connected to
  the sender's account, or lets the sender make an account in their name. No server can see
  this. The text on the phone (for which site and, unless the name of the site is long,
  what is asked) and the code that Mobile-ID shows are the person's defence: confirm only
  what you have started yourself.
  [Operations](guides/operations.md#somebody-confirmed-a-request-that-was-not-theirs) says
  what to do afterwards.
- **Mobile-ID tells who is a client.** A phone number and code that belong to nobody
  fail in seconds, a real pair waits for the person. SK answers every site that way.
  The limits per phone number, code and address are what slows guessing down.
- **Mobile-ID tells that a number was used here within the last ten minutes.** Its limit
  refuses at once and without a code on the page. The words are those of any other failure,
  the time is not.
- **Anybody who knows a phone number can use up its limit**, 3 requests in 10 minutes,
  and can make that phone ring as often.
- **No fallback when SK's revocation service is down.** Production refuses the sign-in.
- **Limits per address, phone number and code are counted on each node**; the daily cap
  of the site is in the database. Somebody with many addresses can use the cap up, and the
  method is then closed until midnight UTC. The Owner is told when that happens.
- **About 50 people at a time can wait for Mobile-ID on one node**, and more for Smart-ID,
  whose questions to SK are shorter: each holds one of the 50 connections to SK's host. Above
  that, a sign-in may fail as "not available right now".
- **Connecting an identity in the profile needs a session younger than 15 minutes**,
  as adding a passkey does. An older one is asked to sign in again.
- **A new password does not remove an identity.** Whoever resets the password of an
  account that somebody else has used ends the sessions; the identities stay connected, like
  the passkeys. Look at the list in the profile and remove what you do not know. Where
  PhoenixKit itself ends every way into an account, for the holder of its address, it has
  this module remove the identities as well, with no mail and no notice about them. One that
  is being connected at that very moment, in a session that has not ended yet, can stay, and
  so can all of them where the removal fails: look at the list after that too.

## Documentation

- [How it works](guides/how-it-works.md): the flows and the reasons behind them.
- [Operations](guides/operations.md): production, certificates, logs.
- [Privacy notice](guides/privacy-notice.md): what is processed, for you to adapt.

## Development

```bash
mix deps.get
mix test.setup               # once: creates the test database (PostgreSQL; PGHOST, PGUSER, PGPASSWORD)
mix test
mix test --include demo      # also talks to SK's demo environment
mix precommit
```

See [AGENTS.md](https://github.com/BeamLabEU/phoenix_kit_auth_smartid/blob/main/AGENTS.md).

## License

MIT, see [LICENSE](LICENSE). The certificates in `priv/certs` are SK ID Solutions'
public certificates; `priv/certs/SOURCES.md` says where each comes from. Smart-ID
is a trademark of SK ID Solutions AS. This package is not made or endorsed by SK.
