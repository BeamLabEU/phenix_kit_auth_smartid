# AGENTS.md

Guidance for AI agents working on `phoenix_kit_auth_smartid`.

## Overview

Sign-in with Smart-ID and Mobile-ID of SK ID Solutions for PhoenixKit: two buttons on
core's log-in and registration pages, a tab in Profile Settings that connects an identity
to an account, a first sign-in that makes an account, and a settings page.

- **Depends on:**
  - `phoenix_kit` `>= 3.15.0 and < 4.0.0` (Hex): the first core with `PhoenixKit.Migrations.ModuleChain`;
  - `req` `~> 0.7` (SK's API, OCSP and CRL; no vendor SDK);
  - `eqrcode` `~> 0.2` (the matrix of the QR code, the SVG is `Web.Qr`);
  - `phoenix`, `phoenix_live_view`, `ecto_sql`, `oban`, `gettext`.

  There are no sibling `phoenix_kit_*` deps. Erlang/OTP 28 is required
  (`Requirements.check_otp!/0` stops the compilation below it).
- **Consumed by:** no package depends on it. Core discovers it through the
  `PhoenixKit.Module` callbacks: `sign_in_methods/0`, the settings and profile tabs, the
  permission, the route module, `children/0`, the Oban crons, the migration chain,
  `expected_schema/0` and `css_sources/0`.
- **Public pages**, under the URL prefix and under `/:locale`: `/users/smart-id/*` and
  `/users/mobile-id/*` (`Web.Routes` lists them).
- **Person surface:** the profile tab `/profile/settings/smart-id`.
- **Admin surface:** `/admin/settings/smart-id`, tab `:admin_settings_auth_smartid`,
  priority 913 (right below core's Authorization), behind the `auth_smartid` permission.

## What this module does NOT do

- **No signing of documents.** Authentication only, for both methods.
- **No Smart-ID by personal code.** Only the device-link flows (QR and app link): a
  notification sent to a typed code can be started by anybody.
- **No sessions of its own.** `UserAuth.log_in_user/4` is the only way a person is signed
  in, and `structure_test.exs` fails on any other.
- **No pins in the settings page.** A TLS pin decides which server is SK. It comes with a
  release, or from the host's configuration (`ExtraPins`).
- **No CRL fallback for a person's certificate.** When OCSP is down, production refuses.
- **No refresh of names from a sign-in.** Only connecting again updates them.

## Commands

```bash
mix deps.get
mix test.setup               # once: creates phoenix_kit_auth_smartid_test (mix test.reset drops and recreates it)
mix test                     # aborts if the database is unreachable
mix test --include demo      # also talks to SK's public demo environment, about two minutes
mix precommit                # format, compile --warnings-as-errors, gettext up to date, unused deps, hex.audit, credo --strict, dialyzer, docs --warnings-as-errors
```

Repo-local aliases:

- `mix quality`: `format` + `credo --strict` + `dialyzer` (applies formatting).
- `mix quality.ci`: the same with `format --check-formatted`.

`test_helper.exs` builds the schema on every run: core's chain through
`PhoenixKit.Migration.ensure_current/2`, then this module's. Connection settings come from
`PGHOST`, `PGUSER`, `PGPASSWORD` and `PGPOOL`. The database is `SMART_ID_TEST_DATABASE`, or
the default name with `MIX_TEST_PARTITION` appended. `PGDATABASE` is not read: the suite
migrates what it is pointed at, and refuses a name without `smartid_test`. Connect to
Postgres directly, not through a pooler.

The suite in parts, each with a database of its own:

```bash
for i in 1 2 3 4; do MIX_TEST_PARTITION=$i PGPOOL=12 mix test --partitions 4 & done; wait
```

The suite as on a host installed with `--prefix` (the prefix is compile-time, hence the
build of its own). There the search path does not lead to this module's tables, so a query
of one of them that lacks the prefix fails as it would on such a host. A query of a table of
core does not: core has some of its own without a prefix, so the path leads to views of its
tables. The run needs a database of its own and refuses one that a plain run has used:

```bash
export SMART_ID_TEST_PREFIX=pksid SMART_ID_TEST_DATABASE=smartid_test_prefix MIX_BUILD_PATH=_build/prefix
mix test.setup && mix test
```

`phoenix_kit` resolves from Hex. To run against a local checkout, export
`PHOENIX_KIT_PATH=../phoenix_kit`: `pk_dep/3` in `mix.exs` swaps in a `path:` dep at resolve
time. Never commit a hand-edited `path:` tuple.

`mix.lock` pins core at the **floor**, so the suite proves the code against the oldest
core it admits. A plain `mix deps.update --all` moves core off it. Use
`PHOENIX_KIT_FLOOR=1 mix deps.update --all` instead; `core_pin_conformance_test.exs` fails
on a lock that is off the floor.

## Conventions

- **Module key** `"auth_smartid"` is the same in `module_key/0`, the permission, the tab and the
  settings prefix (`auth_smartid_*`). Mobile-ID is a method inside it, not a module.
  `smart_id` without the `auth_` is the METHOD (beside `mobile_id`): in the `method` columns,
  the paths, the DOM ids and the mails of one method (`smart_id_linked`).
- **The core floor is what the code may use.** Anything newer means raising the floor in
  the same change (`mix.exs`, the README, this file, the CHANGELOG and
  `core_pin_conformance_test.exs`, then `PHOENIX_KIT_FLOOR=1 mix deps.get`).
- **A version that cannot be read is never 0.** `mix phoenix_kit.update` answers a 0 with a
  migration whose rollback drops the identities. `Migrations` reads it through core's
  `ModuleChain`, which raises; a page that only wants to say why it is empty asks
  `Migrations.due?/1`.
- **Database calls go through `Store`**, which sets `log: false` and
  `telemetry_event: nil`. `structure_test.exs` fails on a repo call elsewhere.
- **Settings** are read and written only through `PhoenixKitAuthSmartID.Settings`; what an
  administrator does goes through `PhoenixKitAuthSmartID.Admin`, which reads the actor again.
- **A setting that cannot be read closes.** Core's `get_setting/1` and
  `get_boolean_setting/2` answer the default for a failed read too, and every default here
  is the open side. Use the readers of `Settings`; where "off" or "demo" is the weaker
  side, the ones that return `{:error, :settings_unreadable}`. `structure_test.exs` fails
  on core's.
- **Links carry the language.** `Routes.path/1` without `locale: :none`: every page has a
  `/:locale` route. Only `sign_in_methods/0` strips the URL prefix, because core adds it.
- **Words follow the method.** Every page and mail takes the method the person used; a
  Mobile-ID user never reads "Smart-ID".
- **A check added to a start** goes into `Web.Preflight`, or into `Gate`, `SignUp` or
  `Limits`, where the settings page asks it too. `Web.Status` decides nothing, and
  `status_test.exs` holds its answers against real starts. The owner's words for a reason
  live in `Web.StatusCard`, the visitor's in `Web.Reason`.
- **Test seams** go through `Overrides`, compiled in only when the host's build says so,
  so production cannot be pointed at a stub.
- **daisyUI 5 only** (`input`, `select`, no `*-bordered`, `form-control` or `label-text`).
- **Content-Security-Policy.** No inline `<script>`, `<style>`, `style="…"` or event handler,
  no JavaScript shipped; `csp_inline_tags_test.exs` keeps it so.
- **Gettext.** The backend is `PhoenixKitAuthSmartID.Gettext`, with two domains: `default` for
  what people see, `admin` for the settings page. Languages: `en` (its `msgstr` repeats the
  msgid), `de`, `et`, `fr`, `lt`, `lv`, `ru`.
  - After changing a string: `mix gettext.extract`, then add or change the entry in every
    catalogue. If you use `--merge`, clear every `#, fuzzy`: it fills in the text of
    another string.
  - Moving code changes the `#:` references, so extract again after any edit to a file with
    strings; `precommit` fails on an out-of-date `.pot`.
  - `translations_test.exs` fails on a missing, empty, fuzzy or obsolete entry and on a
    `%{placeholder}` that differs from the English text.

### Personal data

- The personal code and the phone number are never stored, logged or put in an assign.
  An identity is `IdentityHash`: an HMAC with `SMART_ID_IDENTITY_KEY`.
- Structs that hold a person's data derive `Inspect` without it, and schema fields are
  `redact: true`: a crash report prints the last message and the arguments of a failed call,
  at the debug level the state of the process too.
- Logs carry categories (atoms) and exception **modules**, never a message or a reason.
- Activity metadata carries no personal data: the method, the environment, the old and new
  value of a setting that is neither a secret nor a UUID, the files and dates of certificates.
- `log_silence_test.exs` and `mobile_id_log_silence_test.exs` run every flow at `:debug` and
  search the log for each value. A new flow goes there too.

### Landmines

- **`SMART_ID_IDENTITY_KEY` cannot be rotated.** Changing how the hash is made
  (`IdentityHash`) loses every link on every site.
- **A one-time value is spent before it is judged.** `finish` and `callback` take the row
  out with one `DELETE … RETURNING` and compare the browser binding afterwards. Comparing
  first would let a relayed link be used later. The mailed confirmation link is the
  opposite on purpose: the binding is in the condition, so a mail scanner does not spend it.
  It is taken in one transaction with the account it makes (`Registrations.redeem/4`): a
  refusal by rule spends it, an error of the database does not.
- **Nobody waits for the mail server.** `MailTask` sends every mail from a task, which has
  none of the page's language: the mail is complete before it starts. A failure gives back
  its own claim only (`Registrations.release_mail/1`). In a test, call `mails_sent/0`
  before looking for a mail, or for the absence of one.
- **The LiveView event that carries the phone and the code may do nothing.** OTP prints the
  last message of a process that crashes, and LiveView renders after an event that changed
  something. `Web.MobileIdSubmit` hands the values to a task and sends the page a message of
  its own; `crash_report_test.exs` holds it. The same for the token in the app link: it
  travels as a `Web.AppLink`, and only the `href` takes the address out.
- **SK is never asked in a page's own process.** `Web.StartTask` runs the start of either
  method. A task has none of the page's language, so it hands over what `gettext` and
  `Routes.path/1` read. A start that is cancelled is not killed (SK may have the request
  already): its attempt is discarded when it comes, and the next start waits for that.
- **A confirmed answer may have no page.** The poller tells the page it knows and ends. A
  page that mounts, or whose poller ends or fails, looks for the verified row too
  (`Web.Watch.confirmed_token/2`, `Links.open_attempt/2`), and `expires_at` is never moved.
  In the profile a row that is gone was taken by another page of the session: no failure.
- **A cancel deletes the row itself** (`Web.Watch.cancel/2`), whatever its status: the
  poller may be verifying the answer, and reads the cancel after it has recorded it. Then
  the poller is told, stops, and sends `:cancelled` to every page of the attempt.
  Where the row could not be deleted it answers `:error`, and the page must not look
  cancelled: the phone can still complete the attempt.
- **Every message of a poller carries the uuid of its attempt**, and a page matches it
  against the one it shows: a message of a cancelled attempt may still be in its mailbox.
- **An identity is connected by the button in the profile only.** "I already have an
  account" (`RegisterController.have_account/2`) forgets the identity before the person signs
  in; nothing about it may travel to the profile.
- **Limits are charged before SK is asked**, because each session costs money, and a page
  load must never create one.
- **One completion, one owner.** The poller verifies QR answers only, the callback app-link
  answers only (`flowType`). Letting either take the other's signs a person in twice.
- **The return of the app is a GET with the session cookie.** Anybody can make a browser
  open an address, so for an attempt to connect (`Web.CallbackLink`) nothing of the row is
  believed: the token of the active session, the account and the rules of linking are read
  from that request. The stored intent chooses between that module and `SignIn`; give them
  no shared branch. What does not match gets one page (`Respond.not_here/1`), whoever is
  signed in. `callback_link_test.exs` has an attack for each rule.
- **The token of the session is read in `Web.ActiveSession` only.** Core has no reader for a
  request; `structure_test.exs` allows this one file.
- **One answer for every refusal.** An unknown identity, a deactivated account and, in the
  demo, an account that can open the admin area get the same status, body and session. A
  more helpful text tells a stranger whose identity it is.
- **What a page says of a refusal is decided in `Web.Reason` only.** A new category needs a
  row in the table of `reason_test.exs`. For Mobile-ID everything SK answers, and the limits
  of the number and of the code, are one text: it must not tell who is a client.
- **The demo must never reach a privileged account.** Its identities are public. `Policy`
  decides at the link, at the sign-in and at the sign-up.
- **The host name shown in the app is a defence, not a label.** It comes from
  `Settings.trusted_host?/1`, never from the request alone.
- **An unknown shape in SK's data refuses.** A CRL entry the parser does not know makes the
  whole list unusable: a skipped one could be the CA in question.
- **The connection fails closed on an unknown server certificate.** `priv/certs/tls` has
  dates; see "The next TLS certificate" under Feature notes.

## Architecture

```
lib/phoenix_kit_auth_smartid.ex       the PhoenixKit.Module callbacks
lib/phoenix_kit_auth_smartid/
  client.ex, client/              Smart-ID RP API v3, Mobile-ID REST, transport and TLS pinning
  device_link.ex                  the QR and app-link addresses with their authCode
  mobile_id.ex                    phone numbers, personal codes, the verification code
  verifier.ex, verifier/          the answer of SK: shape, chain, profile, signature, subject
  trust.ex, extra_pins.ex         bundled anchors, issuers and pins / the host's own pins
  revocation.ex, ocsp.ex, crl.ex  the person's certificate / the issuing CA
  identity.ex, identity_hash.ex   a verified identity / its stored key
  attempts.ex                     sign-in and link attempts, one-time tokens
  identities.ex, links.ex         one identity, one account / the profile tab's rules
  registrations.ex, sign_up.ex    a person without an account: the pending row / the account
  policy.ex, limits.ex            the demo rule / the paid sessions
  settings.ex, admin.ex           the settings / who may change them
  readiness.ex, expiry.ex         the production checklist / certificates that run out
  link_notices.ex, registration_mails.ex, signals.ex   what the person / the Owner is told
  mail_task.ex                    a mail, sent without anybody waiting for it
  mail_templates.ex               the names and variables of the mails, for core's preview
  store.ex, overrides.ex, requirements.ex              silent repo calls / test seams / OTP
  migrations.ex, expected_schema.ex                    the chain / its generated manifest
  schemas/                        LinkedIdentity, Attempt, Registration, Counter
  workers/                        SweepAttempts (*/10), CheckExpiry (daily)
  web/                            the pages, controllers, Poller, Flow, Gate, SignIn, Routes
priv/certs/                       anchors, issuers and pins; SOURCES.md says where from
```

- **A sign-in:** `StartController` → `SignInLive` or `MobileIdSignInLive` → `Flow` /
  `MobileIdFlow` (limits, SK, attempt) → `Poller` → `Verification` → `FinishController` or
  `CallbackController` → `SignIn`.
- **Connecting in the profile:** `ProfileLive` → `Links.start/2` → `Flow` / `MobileIdFlow` →
  `Poller` → `Links`; by the app link `CallbackController` → `CallbackLink` → `Links`. Both
  take their words from `LinkWords`; the callback hands the profile the NAME of the outcome in
  a flash of its own (`LinkWords.flash_key/0`), never a text.
- **Processes:** a `Poller` per attempt under `PollerSupervisor`, found by attempt uuid in
  `PollerRegistry`; it is rebuilt from the row after a restart.
- **Queue:** `default`. Crons: `SweepAttempts` `*/10 * * * *`, `CheckExpiry` `17 5 * * *`.
- **Activity actions** (module `"auth_smartid"`): `auth_smartid.linked`, `.unlinked`,
  `.unlinked_by_admin`, `.first_use`, `.daily_cap_reached`, `.certificates_expiring`,
  `.environment_changed`, `.method_enabled_in_production`,
  `.registration_enabled_in_production`, `.ocsp_mode_changed`,
  `.rp_uuid_changed`, `.mobile_id_rp_uuid_changed`, `.rp_name_changed`,
  `.mobile_id_rp_name_changed`.

### Data model

| Table | Holds | Keys and constraints |
|---|---|---|
| `phoenix_kit_auth_smartid_identities` | a connected identity: `identity_hash`, `method` (the one it was made with), `environment`, `country`, names, level, `last_used_at`, `other_method_used_at` | `user_uuid` → `phoenix_kit_users`, `ON DELETE CASCADE`; unique `identity_hash` |
| `phoenix_kit_auth_smartid_attempts` | a sign-in or link that is open: encrypted SK session data, hashes of the binding (for a link: of the session's token) and the tokens, the verified result, `return_to`, `expires_at` | unique hashes; `user_uuid` for a link |
| `phoenix_kit_auth_smartid_registrations` | a verified identity without an account: its hash and names, the typed address, the hash of the mailed token, a count of submits | unique hash of the browser binding |
| `phoenix_kit_auth_smartid_counters` | sessions made on a day | unique day, environment and method |

All use UUIDv7 primary keys named `uuid` and `utc_datetime_usec` timestamps.

### Settings keys

`auth_smartid_enabled`, `auth_smartid_method_smart_id_enabled`,
`auth_smartid_method_mobile_id_enabled`, `auth_smartid_method_smart_id_registration_enabled`,
`auth_smartid_method_mobile_id_registration_enabled`, `auth_smartid_environment`,
`auth_smartid_allowed_hosts`,
`auth_smartid_allowed_countries`, `auth_smartid_daily_cap`, `auth_smartid_rp_name`,
`auth_smartid_prod_rp_name`, `auth_smartid_prod_rp_uuid`, `auth_smartid_mobile_id_prod_rp_name`,
`auth_smartid_mobile_id_prod_rp_uuid`, `auth_smartid_ocsp_mode`, `auth_smartid_expiry_warning_days` and
`auth_smartid_expiry_last_signal`. The moduledoc of `Settings` has their meaning and defaults.

### Permissions

One key, `"auth_smartid"`: the settings page and every action on it. Changing the environment
and, in production, changing a contract or switching a method, or registration by it, on
need the Owner role too (`Admin.owner_only/0`).
Whose identity may be removed is core's rank rule.

## Database & migrations

- Four tables, created by the module's **own** chain, `PhoenixKitAuthSmartID.Migrations` (V1).
  Nothing about them is in core's chain.
- **Version marker:** `COMMENT ON TABLE phoenix_kit_auth_smartid_identities IS
  'auth_smartid_schema:<N>'`.
- **Prefix:** every statement is qualified with the validated prefix, and the schemas `use
  PhoenixKit.SchemaPrefix` (`schema_prefix_conformance_test.exs`, and the prefixed run).
- **Idempotent:** every statement guards itself.
- **`down/1` to 0 drops the four tables with their data.**
- **`expected_schema/0`** returns `PhoenixKitAuthSmartID.ExpectedSchema`, generated from the
  chain for `mix phoenix_kit.doctor` / `repair`. Regenerate it after any change to the chain
  (the command is in its header); `expected_schema_test.exs` fails while it is stale.

### Adding a version

Add guarded statements at the end of `up_statements/1`, their reverse in
`down_statements/2`, raise `@current_version`, regenerate the manifest and extend
`migrations_test.exs`. A published version is never edited. Hosts pick it up with
`mix phoenix_kit.update`.

## Testing

- **SK is never asked** unless `--include demo` is given: `StubClient` and
  `StubMobileIdClient` stand in for the services, and the revocation check has a stub of its
  own. Production is asked by no test at all.
- **Support** (`test/support/`): `DataCase` and `WebCase` (fixtures, a browser with a
  binding, `settled/1` after a click that asks SK), `Test.Mailer` (a relay that blocks or
  fails), `TestPki` (certificates, OCSP and CRL answers made on the spot), `DebugLog`.
- **Recorded answers** in `test/fixtures` come from SK's demo environment. Its identities and
  phone numbers are the ones SK publishes for testing. `scripts/record_demo.exs` and
  `scripts/record_mid_certs.exs` record them again.
- **Personal codes in tests** are synthetic or SK's published ones, never a real person's.
- **A fix comes with a test that fails without it.**
- **Guards:** `core_pin_conformance_test.exs`, `schema_prefix_conformance_test.exs`,
  `csp_inline_tags_test.exs`, `translations_test.exs`, `expected_schema_test.exs`,
  `structure_test.exs` and the two log-silence tests.

## Feature notes

- **The next TLS certificate.** The bundled pins run out on the dates in the README. A
  release with SK's next certificate must be out before them: the steps are in
  [Operations](guides/operations.md), "For the maintainers".
- **The flows and their reasons** are in [How it works](guides/how-it-works.md). Read it
  before changing the order of any step.
- **[The privacy notice](guides/privacy-notice.md)** states facts of the code. A change of what
  is stored, sent or logged changes it too.

## Versioning & releases

SemVer. The version is single-sourced in `mix.exs` (`@version`); `version/0`
reads it at compile time and the behaviour test asserts against
`Mix.Project.config()[:version]`, so nothing else needs bumping.

Release procedure (the steps the maintainer runs):

1. Bump `@version` in `mix.exs`; add a `CHANGELOG.md` entry headed `## x.y.z - YYYY-MM-DD`.
2. `mix precommit` clean.
3. Commit (`"Bump version to x.y.z"`) and push; verify the push landed.
4. `mix hex.publish`.
5. Tag, matching the form of the newest existing tag (`git tag --sort=-creatordate | head -1` shows it), and push the tag.
6. GitHub release via `gh release create` if the repo does those (`gh release list` shows whether it does).

Tags are immutable pointers: never tag before the commit is pushed and the
publish has succeeded.

## Pull requests & commits

- Commit messages start with an action verb (`Add`, `Update`, `Fix`, `Remove`, `Merge`).
- Version bumps and CHANGELOG entries land with the release commit on upstream, not in feature PRs.
- Use `BUG - CRITICAL/HIGH/MEDIUM`, `IMPROVEMENT - HIGH/MEDIUM` or `NITPICK` for findings.

## TODOs

- No production certificate of either method has been verified yet. The allowed issuers and
  the profile checks follow SK's documentation.
- `EID-SK 2016` and the EE root can leave the Smart-ID set in 2028, and the `clientAuth`
  profile with them (`priv/certs/SOURCES.md`).
- The checklist probes one issuing CA per method (`Readiness`), not each bundled one.
- The Mobile-ID profile check ignores the extended key usage: SK's certificates carry none.
- Phone and code limits have no window longer than ten minutes.
- Translations into Latvian and Lithuanian have had no review by a native speaker.
