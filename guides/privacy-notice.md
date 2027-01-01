# Privacy notice: sign-in with Smart-ID and Mobile-ID

This text describes what the `phoenix_kit_auth_smartid` module does with personal
data, so that the site that uses it can write its own notice. It states facts of
the code and nothing else. It is not legal advice, it does not say what your
legal basis is or whether you need one, and it leaves out everything that
depends on how you run the site. Anything in `[square brackets]` is for you to
fill in or delete. Check it against the version of the module you run: this file
describes the code it ships with.

## Who does what

* **The site** (`[your company name, address, contact]`) decides why and how the
  data below is used. The module runs inside the site's own application and
  database.
* **SK ID Solutions AS** (Estonia) runs Smart-ID and Mobile-ID. It receives the
  requests listed below and returns the signed result. SK is a separate service
  provider with its own notice and its own contract with the site.

## What is processed

When a person signs in or links Smart-ID or Mobile-ID, the certificate that SK
returns contains these facts about the person, and the module reads them:

* the given name and the surname;
* the country (one of the site's allowed countries: EE, LV and LT by default);
* the personal identification code, which is part of the certificate;
* the certificate level (for Smart-ID only QUALIFIED is accepted; Mobile-ID
  reports no level, and the module records it as `MOBILE_ID`).

For Mobile-ID the person also types their **phone number** and **personal
identification code** into the site's page, and the module sends both to SK to
start the session.

What is **stored** is smaller than what is processed:

| What | Where | Content |
|------|-------|---------|
| Linked identity | `phoenix_kit_auth_smartid_identities` | the account it belongs to, an identity hash, the method (Smart-ID or Mobile-ID), the environment, the country, the given name, the surname, the certificate level, when it was connected, when it was last used and when the other method was first used |
| Sign-in attempt | `phoenix_kit_auth_smartid_attempts` | for a few minutes: the method and the environment; the SK session id and token; the session secret, the values the phone signs and the return address, encrypted; hashes of the browser binding and of one-time tokens; for Mobile-ID, the identity hash of the personal code that was typed; for a link, the account it is for and, in place of the browser binding, a hash of the token of the session that started it; the verified result (identity hash, names, country, certificate level) while the finish token is valid, the page to return to |
| Pending registration | `phoenix_kit_auth_smartid_registrations` | for a person who has no account yet: the method and the environment, the identity hash, names, country, certificate level, the e-mail address the person typed, hashes of the browser binding and of the confirmation link, a count of submits, the time the last mail was sent, the page to return to |
| Daily counters | `phoenix_kit_auth_smartid_counters` | how many sessions were started on a day, for each environment and method; no person |
| Activity log and notices | core's activity log and in-app notifications | see "Records kept about changes" below |

* The **personal identification code is never stored.** It is used in memory to
  build the identity hash and is then dropped. The **phone number is never
  stored** either.
* The **identity hash** is a keyed hash (HMAC-SHA-256) of the environment, the country
  and the personal code, made with a secret key that only the site holds. It is how the
  site recognises the same person on the next sign-in. It is still personal
  data: whoever holds the key and a personal code can recompute it.
* The given name and the surname are stored in clear text, because the profile
  page shows the person which Smart-ID or Mobile-ID is linked.
* The e-mail address typed by a person without an account is stored in the
  pending registration, in clear text, until the registration is finished or
  expires. When the person finishes, the address becomes the account's e-mail
  address in the site's own user table, which is outside this module. PhoenixKit
  notes there too that the person proved the address by the link, and when.
* The session secrets and the Web2App return address of an attempt are stored
  encrypted with the site's integrations encryption key.
* A **browser binding**, a random value without meaning, is kept in the person's
  session cookie while a sign-in is open. The module stores only its hash.
* An identity is connected in the session that asked for it only. For the minutes such
  an attempt lives, the module keeps a **hash of the site's session token**; the token
  itself cannot be read from it.

## Why

* To let a person sign in to an account, or create one, with a Smart-ID or
  Mobile-ID identity instead of a password.
* To let a person link and unlink that identity in their profile.
* To limit abuse: a daily cap of sessions for the whole site, and limits per
  network address, per phone number and per personal code on how often a session
  can be started. The limits are kept in the application's memory and not in the
  database. A phone number or code is used there only as a keyed hash; an
  address is used by its network (an IPv6 address by its first 64 bits).
* To tell the account holder and the site's Owner what happened (see below).
* To protect an existing account: when a person who has no account types an
  address that already belongs to one, the holder of that address is told that
  someone tried to sign up with it, and by what name (see "Who receives it").

`[Your legal basis for each purpose, and your own additional purposes.]`

## Who receives it

* **SK ID Solutions.** For Smart-ID the module sends the relying party name and
  identifier of the site (the contract), a hash that the person's phone signs,
  and the text shown in the app (a short sentence with the site's host name).
  For Mobile-ID it sends the same and, in addition, the phone number and the
  personal identification code the person typed, and the language of the text. For the app
  link of Smart-ID it also sends the address the app returns to: an address of the site with
  a random value that is good for one use. "Open Smart-ID app" opens an address of SK in the
  person's own browser. SK returns the signed result
  and the certificate. These connections use TLS and are pinned to SK's
  published server certificates.
* **SK's certificate status service (OCSP).** Before it completes a sign-in the module asks
  SK's OCSP responder whether the person's certificate has been revoked. The
  request contains the **serial number of the person's certificate** (and the
  issuing authority). The addresses SK publishes for this free service use plain
  HTTP, so this request is not encrypted in transit. A certificate serial number
  is not a name or a personal code, but SK can relate it to the certificate
  holder. Nothing else about the person is sent.
* **SK's certificate revocation lists (CRL).** About once a day, and again after
  a restart or a failed download, each node of the application downloads the
  lists of revoked CA certificates of SK's roots from `c.sk.ee` or `www.sk.ee`,
  over plain HTTP, to check that the authority that issued a person's
  certificate is still valid. The request is a plain download of a public file:
  it contains nothing about any person, only the application's network address,
  as every request to SK does.
* **The site's mail service,** for the confirmation mail to the address a new
  person typed, and for the notice to an account holder that an identity was
  linked, that they or an administrator removed one, or that the other method was
  used for the first time. The notice names the method and the time; neither mail
  names the personal code.
* **The holder of an address that is already registered.** When a person who
  verified with Smart-ID or Mobile-ID but has no account types an e-mail
  address that already belongs to an account, no account is created and nothing
  is connected. The holder of that address (not the person who typed it) gets a
  mail saying that someone who verified as **the given name and surname from the
  person's certificate** tried to use the address to sign up. So the verified
  given name and surname of one person go to a third party, the address holder,
  who may be someone else. The mail names no personal code and no phone number,
  and is not sent where the site's rules do not allow mail of this kind to that
  account.
* The module has no analytics, no advertising and no other recipient.

`[Your own processors: hosting, mail provider, backups.]`

## How long

| Data | Kept |
|------|------|
| Sign-in attempt | 5 minutes; after verification, 60 seconds for the one-time finish token. A job that runs every 10 minutes removes expired rows. |
| Pending registration | one confirmation period of the site (core's sign-up link lifetime, 30 minutes by default) from the last mail, and at most about six periods from its start (3 hours by default). The same job removes it. It is deleted at once when the person finishes, cancels or says that they have an account already, and when another sign-in in the same browser ends with no account to sign in to or to make. |
| Linked identity | until the person or an administrator unlinks it, PhoenixKit ends every way into the account for the holder of its address, or the account is deleted (the rows are deleted with the account). |
| Daily counters | not deleted by the module; they contain no personal data. `[Your retention.]` |
| Rate-limit counters | in memory: phone numbers and personal codes (as a keyed hash) for 10 minutes by default, network addresses for 10 minutes and, for the limit of a day, until the end of the UTC day. Gone when the application restarts. PhoenixKit's own limit on registrations keeps the e-mail address that was typed, in memory as well, for one hour by default. |
| Mail | the module keeps none. With the module `phoenix_kit_emails` the site keeps a log of what it sent: the address, the subject and the beginning of the text (all of it where its setting `email_save_body` is on), so also the name in the notice to the holder of an address. `[How long.]` |

Backups of the database follow `[your backup retention]`.

## Records kept about changes

The module writes these facts to core's activity log, which is under the site's
own retention rules:

* a person linked or unlinked an identity: the method, the environment and the
  account (no name, no personal code);
* a person signed in for the first time by the method the identity was not
  connected with (Smart-ID or Mobile-ID): the method, the environment and the
  account;
* an administrator removed a person's link: who did it and to whom;
* PhoenixKit ended every way into an account for the holder of its address:
  PhoenixKit's own entry, with the number of ways in that its modules removed, the
  identities among them. The person gets no mail or notification about these;
* the daily cap was reached; the site's Owner is notified;
* somebody changed a setting that matters: the environment, the revocation check
  of the demo, a method, or registration by it, switched on while production is
  selected, the relying party names, and that a relying party UUID was changed (never its value);
* certificates bundled with the module are about to expire (file names and
  dates only).

An in-app notification and an e-mail tell the account holder when an identity is
linked to their account, when they or an administrator remove one, and at the
first sign-in by the other method: the notification where the site has notifications on
and the person has not turned off those about security, the e-mail where the site's rules
allow mail of this kind to that account.

## Logs

The module logs the category of a failure (for example `ocsp_unreachable` or
`attempt refused`) and nothing about the person: no name, no personal code, no
phone number, no certificate serial number, no session id, no token and no
address of the responder. This holds at every log level, and tests check it. One line
names an account, by its id in the database: that its identities were removed because
PhoenixKit ended every way into it.

The rest of the site logs more, and this module cannot change that:

* PhoenixKit writes a line with the **e-mail address** when an account is made,
  and when too many registrations with one address are tried.
* A site that has no mail service set up prints its mails to the log instead: the address, the
  confirmation link, and the name in a notice.
* A site that runs its log at the `debug` level records the parameters of
  PhoenixKit's database queries: e-mail addresses, names, session tokens.
* The web server and any proxy in front of the site record network addresses and
  the addresses of pages. Those that end a sign-in, connect an identity or confirm a registration
  carry a one-time credential for a short time (`finish`, `callback` and
  `register/confirm`).

`[Your log level, and how long logs are kept.]`

## People's rights

Access, correction, deletion and the other rights a person has are handled by
the site, `[how a person asks, and who answers]`. What the module can do for
that: a person can see which Smart-ID or Mobile-ID is linked to their account
and remove it themselves in their profile, which deletes the stored names,
country, level and identity hash of that link; an administrator can find an
account by its e-mail address and remove a link; deleting an account deletes its
links. Both pages are closed while the module is switched off, and the one in the profile
also while both methods are: what is stored stays, so switch it on again for such a request,
or delete the rows of the account in the database. A pending registration cannot be looked up by a person, because the
module stores only hashes that find it from the person's own browser; it
disappears by itself within the time above.

## What this file does not cover

* The site's own accounts, e-mail, orders and everything else outside this
  module.
* Demo mode. In the demo environment the module talks to SK's public test
  service and works with test identities only; do not use it with real people.
* What SK does with the data it receives. See SK's own notice for Smart-ID and
  Mobile-ID.
