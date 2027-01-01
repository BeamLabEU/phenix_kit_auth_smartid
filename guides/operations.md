# Operations

For whoever runs a site with this package: production, certificates, logs and
what to do when sign-in stops.

## Production

The environment is `demo` until the Owner switches it. The settings page shows the
checklist (`PhoenixKitAuthSmartID.Readiness`), and the switch runs it once more, so a
result that was shown earlier never decides. For every method that is on:

| Item | What must hold |
|---|---|
| Contracts | the production name and UUID are stored, and the UUID can be decrypted; the name `DEMO` does not count |
| Keys | PhoenixKit's encryption key works, the identity key is set |
| Certificates | a TLS pin, a trust anchor and an issuing CA are valid today, and `extra_tls_pins` is usable |
| Revocation | one real exchange with SK's production OCSP responder, and the CRL of the root |

Good to know:

- **Only the Owner** runs the checklist and switches to production. While production is
  selected, only the Owner switches a method, or registration by it, on or changes a
  contract. Each of these changes is written to the activity log; running the checklist
  is not.
- **Going back to demo** is never held up by the checklist.
- **Identities of the other environment block the switch** in both directions.
  Remove them first (Settings → Smart-ID / Mobile-ID → Connected identities).
- **A stored `prod` is checked on every read.** When a UUID or the encryption key is
  lost, the module is not ready and says why. It never falls back to demo.
- **The revocation item asks about one issuing CA for each method.** A certificate of
  another one can still fail its own check at sign-in. Before real use, sign in once
  with an account of every kind you expect: no certificate of a production user has been
  seen while this package was made.
- SK knows a site by the UUID **and the IP address** the request comes from. After
  moving to another server, tell SK first: the answer to an unknown address is 401.

## SK's certificates

Three kinds of certificates are bundled in `priv/certs`:

- **TLS pins**: the server certificates of SK's services. SK replaces them; those
  bundled now are valid for 6 months (Smart-ID) and 13 months (Mobile-ID).
- **Trust anchors** and **issuing CAs**: what a person's certificate is verified
  against. They last for years.

`PhoenixKitAuthSmartID.Workers.CheckExpiry` looks at them once a day. When one of a method
that is on expires within 30 days, the Owner gets an activity entry
and a notice on the site, again after seven days, and at once when something new is due.
Another number of days is set in the console of the application:
`PhoenixKitAuthSmartID.Settings.set_expiry_warning_days(45)`.
The settings page lists every certificate with its date.

### When a TLS pin is about to expire

The usual way is to update the package: a release brings the next certificate beside the
current one, so the day SK switches needs no action.

When there is no release yet:

1. SK publishes the next certificate beforehand:

   - Smart-ID (`rp-api.smart-id.com`): on
     [its pinning page](https://sk-eid.github.io/smart-id-documentation/https_pinning.html);
   - Mobile-ID (`mid.sk.ee`): among
     [SK's other important certificates](https://www.skidsolutions.eu/en/Repository/certs/other-important-certificates).

   Download it from there over HTTPS and look at its name, its dates and its SHA-256:

   ```bash
   openssl x509 -in next.pem -noout -subject -dates -fingerprint -sha256
   ```

2. Name it in the configuration of the site:

   ```elixir
   # config/runtime.exs
   config :phoenix_kit_auth_smartid,
     extra_tls_pins: [
       smart_id: [prod: [File.read!("/etc/my_app/rp-api.smart-id.com.pem")]],
       mobile_id: [prod: [File.read!("/etc/my_app/mid.sk.ee.pem")]]
     ]
   ```

3. Restart, and see it in the list on the settings page (`config:` and the start of its
   fingerprint). The notice about the old certificate ends.
4. Take it out again after updating to a release that has it.

An entry that is not a server certificate of the right host makes the whole list
unusable: sign-in by that method is refused, and the settings page and the checklist say
so. That is on purpose: a mistake shows on the day it is made.

Who can change this configuration decides which server is taken for SK. That is why it is
not a setting on the page.

### For the maintainers: a release with the next certificate

1. Save it as one PEM in `priv/certs/tls/<environment>/` (Mobile-ID:
   `priv/certs/tls/mobile_id/<environment>/`) next to the current one.
2. Add `{"<file>.pem", "<sha-256>"}` to the `tls_pins` of `PhoenixKitAuthSmartID.Trust`.
3. Record the source in `priv/certs/SOURCES.md` and the date in the README.
4. Remove the old one in a later release.

## The log

The module writes the category of a failure (`ocsp_unreachable`,
`binding_mismatch`, ...) and never a name, code, phone number, serial number, token
or session id. This holds at every log level, and tests search the whole debug log of
every flow for each value it handled. There is nothing to add to Phoenix's
`:filter_parameters` for it: the module's routes and pages that carry any of this do not log
their parameters, and PhoenixKit puts a list of its own there at every start, in place of the site's.

What the module cannot silence is the rest of the site:

- **Run production at `:info` or above.** At `:debug` Ecto prints the parameters
  of PhoenixKit's own queries: addresses, names, session tokens. The module's own
  queries are not logged and send no telemetry event, so they are also missing from
  query metrics.
- PhoenixKit's line about a new account carries the address at `:info`.
- **Keep query strings out of proxy logs, analytics and error trackers** for
  `/users/smart-id/finish`, `/users/mobile-id/finish`, `/users/smart-id/callback` and
  `/users/smart-id/register/confirm`: they carry one-time credentials. Those work
  once, for a short time, and only in the browser that started the sign-in (in the session,
  where an identity is being connected).
- **Do not use a mail adapter that logs** (Swoosh's `Logger`) where people without an
  account may sign up: it prints the confirmation link.
- **Never set `SSLKEYLOGFILE`** where people sign in: Finch writes the keys of the
  connection to SK there. Attach no handler to Finch's telemetry that records requests: the
  one that starts a Mobile-ID session has the phone number and the personal code in it.
- **A site without a mail service prints its mails to the log**, at `:warning` and in every
  environment: PhoenixKit does so while the mailer's adapter is Swoosh's `Local` (what a new
  Phoenix application has) and no send integration is set up. The confirmation link, the
  address and the name in a notice are in it. Set up the mail before people register.

## When sign-in stops

Look at the card "Status" on the settings page first. It says for each method and host of
the site whether sign-in and registration work, and if every attempt is refused, why. It
asks what a start asks, so it knows nothing of what only SK or the visitor decides. SK is
not asked: the production checklist asks its revocation service for production, and
nothing asks beforehand whether SK's demo answers or whether SK accepts the contract. The
countries beside each method are those in "Certificate countries": the card does not know
whether anybody of them has the method. It shows the switches as the node that serves the
page has them, and another node can be 5 to 5.5 minutes behind (below).

The log has the exact category of every refusal. The page tells the person less:

- **Smart-ID** says what the person can act on: cancelled in the app, the time ran out, the
  account cannot be used, its country is not accepted, the certificate is revoked or not
  confirmed, or "not available right now", which is the site, its contract, one of its
  limits or SK's service. Anything else is "did not work".
- **Mobile-ID** says one thing for everything SK answers about a request and for the limits
  of the phone number and of the personal code. Anybody can type somebody else's number,
  and must not learn whether it belongs to a Mobile-ID client. What the person tells you is
  therefore no help: look at the log.
- An identity that is connected to nobody, to a deactivated account or, in the demo, to an
  account that can open the admin area gets the same page.

A name of an error or `(exit)` in brackets, after what was being done ("a cancel could not be
carried out", "link not completed", "the settings page could not be read"), is nearly always
the database: it did not answer, and the person was told so or can try again.

After `poll_failed:` stands the last error of asking SK how a request went. A category that
is not in this table (`unknown` and `failed` too) is a fault of the module: report it.

| Category | Meaning, and what to do |
|---|---|
| `TLS pin mismatch` (an error of its own, with the fingerprint), then `transport` | SK's server certificate is not pinned. Compare the fingerprint with SK's pages, then update the package or add the certificate (above). The line does not name the method: SK has a page for each (above), compare with both |
| `transport` without that line, `maintenance`, `server_error`, `bad_request`, `not_found`, `unexpected_response`, `session_not_complete`, `poll_crashed` | SK's service did not answer, or not as expected. One is chance; when they repeat, look at the connection from the server to SK, then ask SK |
| `invalid_extra_pins` | `extra_tls_pins` has a wrong entry |
| `pins_expired` | no pinned certificate of SK's server is valid today, bundled or your own: update the package or add the new certificate to `extra_tls_pins` (above) |
| `trust_unavailable` | a bundled certificate of SK that persons' certificates are checked against (an anchor or an issuing CA) is missing or was changed: install the package again. In the lines about the certificates it is `trust_file:` with the reason, or the reason alone |
| `pins_unavailable`, `invalid_config` | the bundled list of SK's server certificates cannot be used: install the package again |
| `no_country` | Mobile-ID is on, and "Certificate countries" on the settings page has neither EE nor LT, the two it exists for: add one |
| `display_text` | the host name is too long for the text on the phone, or not a plain host name |
| `unauthorized`, `forbidden` | SK does not know this UUID from this IP address, or does not let it use the service |
| `client_too_old` | SK does not take this release any more: update the package |
| `user_refused`, `user_refused_interaction`, `user_refused_cert_choice`, `user_cancelled` | the person cancelled on the phone |
| `session_timeout`, `expired` | nobody confirmed in time |
| `abandoned` | the page was closed before the person confirmed |
| `not_pending`, `no_attempt` | the request was cancelled, or finished by another node, while this one worked on it |
| `the poller of an attempt stopped`, or `of a link attempt` (lines of their own) | the process that asks SK ended before the request did. One is chance; when they repeat, look for an error beside them |
| `document_unusable`, `account_unusable` | SK does not let this Smart-ID account be used: the person looks in the app or asks SK |
| `not_mid_client`, `phone_absent`, `delivery_error`, `sim_error`, `signature_hash_mismatch` | how SK ended a Mobile-ID request: the number and the code are no client of Mobile-ID, or the phone or its SIM card did not answer. The page does not tell them apart |
| `wrong_vc` | the person chose another code in the app than the page showed |
| `required_interaction_not_supported` | the person's app cannot show the request: they update it |
| `protocol_failure`, `expected_linked_session`, `sk_server_error` | SK or the app ended the session for a fault of its own. One is chance; when they repeat, tell SK |
| `end_result_not_ok` | SK ended the session for a reason this release does not know |
| `certificate_level_not_qualified`, `certificate_expired` | the person's certificate does not sign in here: it is not of the qualified level, or has expired. They renew the account with SK |
| `policy_mismatch`, `key_usage_mismatch`, `extended_key_usage_mismatch`, `leaf_is_ca`, `unsupported_key_type`, `identity_type_not_allowed`, `country_mismatch`, `bad_subject`, `bad_identity`, `ocsp_no_responder` | the person's certificate is not of a kind this release accepts. When it is more than one person's, look for an update of the package |
| `country_not_allowed` | the certificate is of a country that is not in "Certificate countries" on the settings page |
| `result_not_stored`, and a warning that names the kind of the error | the person had confirmed, and the database did not store the answer or did not say so: look at the database. The profile page looks whether it was connected all the same |
| `confirmation_expired` | the person had confirmed, and the browser came for the sign-in later than 60 seconds after that |
| `ocsp_revoked` | SK says the certificate is revoked: the person must renew the account with SK |
| `ocsp_not_issued` | SK has no record of the certificate, which it answers as a revocation. In the demo it is the usual answer for an account of the demo app, and the page explains what to do: upload its certificate at [demo.sk.ee/upload_cert](https://demo.sk.ee/upload_cert). In production the page says "revoked", and it should not happen |
| `ocsp_unknown`, `ocsp_not_successful` | SK's responder could not say whether the certificate is revoked. The person tries again later |
| `crl_revoked` | SK has revoked the CA that issued the person's certificate |
| `rate_limited` | the limit of 10 minutes for an address. Many of them at once: look whether the site sees the visitors' addresses (the settings page says so), and for `rate limiter unavailable`, an error of its own: then every start is refused |
| `phone_limit`, `code_limit` | the limit of 10 minutes for a phone number or for a personal code |
| `ip_day_limit` | one address used up its 50 sessions of the day. When it is every visitor's, the site takes its proxy for the visitor: set PhoenixKit's `trusted_proxies` |
| `crl_older` (a warning of its own), then perhaps `crl_stale` | SK's server gives a list of revoked CAs made before the one this node holds. The held list is used while it is valid; a restart drops it |
| `issuer_expired` | a CA certificate of SK in this package has expired, or the server's clock is wrong: nobody whose certificate it issued signs in. Update the package |
| `certificate_not_yet_valid`, `ocsp_not_yet_valid`, `ocsp_stale`, `crl_not_yet_valid` | a date in the certificate, or in SK's answer about it, does not fit the server's clock: look at the clock first |
| `ocsp_critical_extension` | SK's answer, or the certificate of the server that signed it, carries something that this release does not know and that SK marks as not to be ignored: update the package |
| `crl_malformed`, `crl_bad_signature`, `crl_unsupported`, `crl_no_anchor`, `crl_no_distribution_point`, `ocsp_malformed`, `ocsp_bad_signature`, `ocsp_bad_responder`, `ocsp_bad_certificate`, `ocsp_cert_id_mismatch`, `ocsp_nonce_mismatch` | an answer about revocation did not pass the checks. Both services are asked over plain HTTP: look for a proxy that changes the answers, then for an update of the package |
| `malformed_response`, `bad_signature_protocol`, `flow_type_not_offered`, `interaction_not_offered`, `hash_algorithm_mismatch`, `hash_not_allowed`, `signature_algorithm_not_allowed`, `signature_algorithm_mismatch`, `mgf_not_allowed`, `salt_length_not_allowed`, `trailer_not_allowed`, `signature_invalid`, `bad_signature`, `bad_certificate`, `untrusted_chain`, `callback_missing`, `identity_mismatch` | SK's answer did not pass the checks, and nobody was signed in. For everybody at once: look for an update of the package, SK may have changed something |
| `user_challenge_mismatch`, `session_secret_digest_mismatch` | the return from the app does not belong to the request that was confirmed. Many are a sign of an attack |
| `ocsp_unreachable`, `crl_unreachable` | SK's revocation service does not answer. Production waits for it; there is no switch. When it never answers, look whether the server may make plain HTTP connections (below) |
| `revocation not checked` (a line of its own, the demo only) | the check of the demo is set to "Best effort" and could not be made: the sign-in went on without it |
| `daily_cap_reached` | the site's own limit of sessions a day. Raise it on the settings page. Attempts that SK did not answer count too, so after an outage of SK's service the cap can be used up while nobody signed in: raise it for the day |
| `binding_mismatch` | the link was opened in another browser, or, where an identity was being connected, in another session. One is normal, many are a sign of phishing |
| `unknown_token`, `unknown_callback`, `unknown_registration`, `unavailable`, `no_token`, `wrong_method` | an address or a form was used a second time, too late or without a request of its own |
| `no_binding`, `already_signed_in`, `other_method_pending`, `invalid_input` | the page was not opened from the log-in page, the browser is signed in already or has another request open, or the number or code was typed wrongly. The page says so |
| `closed`, `method_closed`, `disabled`, `registration_closed` | the module, the method or registration was switched off, or the host is not in the list, after the page was opened. The card "Status" says which |
| `inactive`, `not_independent`, `privileged_in_demo` | the identity belongs to an account that is deactivated, that may not sign in by itself (a service account, or one managed by others) or that can open the admin area in the demo. An identity that is connected to nobody leaves no line |
| `linked_to_other_user`, `stale_session`, `impersonated`, `not_allowed`, `unconfirmed` | an identity was not connected: another account has it, the person signed in too long ago, an administrator was signed in as the person, the account may not sign in, or its e-mail address is not confirmed. The page says so, and for an unconfirmed address leads to PhoenixKit's page that sends the mail again |
| `invalid_email`, `no_mail_host` | the e-mail step: what was typed is no address, or its domain takes no mail. The page says so |
| `email_taken`, `identity_linked`, `registration_refused`, `rate_limit_exceeded` | the mailed link made no account: the address or the identity got one meanwhile, or PhoenixKit refused it by its rules or its limits |
| `the registration mail not sent`, `the mail of a link notice not sent` | the mail did not leave: `delivery_failed` is the mail service's refusal, and PhoenixKit has a line of its own about it. A person who waits for the link can ask again at once, or after three minutes where `clean-up failed` stands beside it |
| `expiry check failed (not_told)` | certificates are about to expire, and neither the entry nor the notice about it could be written. The next day's run tries again |
| `rolled_back` | the database did not store the new account. The mailed link still works; look at the database |
| `wrong_account` | the app came back to the session that was connecting an identity, but the session had ended meanwhile or its account was deactivated. Nothing was connected |
| `attempt answered, its row is gone` (a line of its own) | SK answered after the attempt was cancelled or removed. Nobody was signed in or connected by it |
| `untrusted_host` | the page was opened on a host that is not the site's own: not the one of its URL, nor of one of its languages. A site on several domains lists all of them, the main one too, in "Hosts that show the button" |
| `prod_not_available`, `rp_name_missing`, `rp_uuid_missing` | a production UUID, name or key is missing, or a stored UUID cannot be decrypted |
| `settings_unreadable`, and a warning that names the setting | the database did not answer for a setting. Everything that depends on it is closed until it does (below); look at the database |
| `environment_unavailable` | whether the site runs in the demo or in production could not be read, or production cannot be used, at the end of a sign-in: look for `settings_unreadable` or `prod_not_available` beside it |
| `invalid_environment` | the stored environment is neither the demo nor production: choose one on the settings page |
| `environment_changed`, `environment_mismatch` | the environment was switched while the person was signing in, connecting or registering. They start again |
| `identity_key_missing` | `SMART_ID_IDENTITY_KEY` is not set |
| `encryption_unavailable`, `attempt_unreadable` | PhoenixKit's encryption key does not work, or was changed while a request was open (see "Keys") |
| `attempt_not_stored`, `raised`, `unexpected`, `busy` | a fault on the side of the site, mostly the database; for `raised`, a warning beside it names the kind of the error. `busy`: an earlier click in the same browser was not through after a minute |

While SK's OCSP responder does not answer, a sign-in waits for it up to about 13 seconds
before it is refused. An unreachable list of revoked CAs is asked for once a minute.

## What the server must reach

| For | Hosts | Port |
|---|---|---|
| Smart-ID | `rp-api.smart-id.com` (demo: `sid.demo.sk.ee`) | 443 |
| Mobile-ID | `mid.sk.ee` (demo: `tsp.demo.sk.ee`) | 443 |
| Whether a certificate is revoked | `aia.sk.ee`, `ocsp.sk.ee` (demo: `aia.demo.sk.ee`, `demo.sk.ee`): the one the certificate names | 80 |
| Whether an issuing CA is revoked | `c.sk.ee`, `www.sk.ee` | 80 |

Port 80 is what SK publishes for the last two; the answers are signed. A firewall that lets
only 443 out shows late in the demo: the person has confirmed, and is then refused with
`crl_unreachable`. Before production is selected, `aia.sk.ee` and `c.sk.ee` are asked, and
the switch is refused when they do not answer. `www.sk.ee`, which certificates issued by the
older CAs need, is not asked then: try it from the server yourself.

## The job that deletes

Attempts and unfinished registrations are deleted by a job every 10 minutes. Nothing on the
settings page says whether it runs. It does when this query, a while after the module was
first used, counts nothing in both tables (add the schema of an installation with
`--prefix`):

```sql
SELECT count(*) FROM phoenix_kit_auth_smartid_attempts WHERE expires_at < now() - interval '1 hour'
UNION ALL
SELECT count(*) FROM phoenix_kit_auth_smartid_registrations WHERE expires_at < now() - interval '1 hour';
```

If it counts something, look at the crontab of Oban for
`PhoenixKitAuthSmartID.Workers.SweepAttempts`, and whether the queue `default` runs.

## Somebody confirmed a request that was not theirs

Nobody but the person can know this (see "Known limits" in the README). They notice by a
request on the phone that they did not start, or by "this identity is connected to another
account" when they connect their own.

- **They were asked to sign in.** The sender has a session in their account, and a new
  session can add a way in of the sender's own, which stays when the session ends. So remove
  what the person does not know: connected identities (the settings page, "Connected
  identities"), passkeys (the page of the account) and, if the account may make them, API
  keys (Settings → API). Then end the sessions of the account in PhoenixKit's admin area, and
  look at the three lists once more. The person's own identity is not at risk, and need not
  be renewed.
- **They were asked to connect.** Their identity is now connected to the sender's account.
  The activity log has the entry with the time and the account; find that account by its
  address on the settings page and remove the identity there: until then their own sign-in
  leads into it. They can then connect it to their own.
- **They had no account here.** The sender may have made one in their name, with an address of
  the sender's own. Look in the list of accounts for one with their name, made at that time.

## Settings: when a change counts, and when they cannot be read

- The switches (the module; sign-in and registration for each method) and PhoenixKit's own
  "allow registration" are kept in the memory of each node. The node on which one is
  changed follows at once.
  Every other node follows when its copy expires, 5 to 5.5 minutes after it was read,
  whether or not the nodes are connected: PhoenixKit drops the copy of its own node only.
  To stop new sign-ins on every node at once, set the daily cap to 0 as well.
  The settings page and what is decided there read the switches from the database.
- The environment, the hosts, the countries, the daily cap, the names and the revocation
  check are read from the database each time, so a change counts on every node at once.
- A setting that cannot be read closes, it never falls back to its default: the button is
  gone and the pages answer 404, no session is asked of SK, no account is made. The
  settings page says so and offers no change, and a change that depends on the environment
  is refused. When the module's own switch cannot be read either, PhoenixKit does not open
  that page: it leads to the Modules page, where the module looks switched off although
  nobody has switched it off. The end of a sign-in, the e-mail form and the mailed link keep
  what the person needs to do the same step again (the return from the app does so until SK
  has answered). The daily check of the certificates tells nobody and logs the category.

## Limits

| What | Limit |
|---|---|
| Sessions by one visitor | 10 in 10 minutes, and 50 in a day (UTC), for each method; an IPv6 address counts by its /64 |
| Visitors without a known address | 10 in 10 minutes for all of them together; not counted for the day |
| Requests to one phone number | 3 in 10 minutes |
| Requests with one personal code | 5 in 10 minutes |
| Sessions a day | 200 for each method, a setting |
| Asks for the confirmation mail | 5 for one sign-in, one mail in 3 minutes, and PhoenixKit's own limits on registrations |

The first four can be changed in the configuration, with the window of 10 minutes. They
are kept in the memory of each node, the sessions of the site a day in the database.

A page that is reloaded while SK is being asked for a session leaves behind one that is
paid for and never used, and the next click pays for another: both count here, so the
limits bound that too.

```elixir
config :phoenix_kit_auth_smartid, PhoenixKitAuthSmartID.Limits,
  ip_limit: 10, ip_day_limit: 50, unknown_ip_limit: 10, phone_limit: 3, code_limit: 5,
  window_ms: 600_000
```

## Keys

- **`SMART_ID_IDENTITY_KEY`** must never change. Every identity is stored as a hash made
  with it. Back it up apart from the database, and use another one on every site.
- **PhoenixKit's encryption key** protects sessions that are open and the production
  UUIDs. After changing it, store the UUIDs again.
