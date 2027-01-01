# How it works

What happens in a sign-in, and why it is built this way. How to install and run the
package is in the README and in [Operations](operations.md).

## Smart-ID

1. The button leads to `/users/smart-id/start`. It puts a random value, the
   **browser binding**, in the session cookie; the database gets only its hash.
2. The page asks SK for nothing until the person clicks "Show QR code": a session costs
   money. The click passes the limits, creates one session at SK and stores the
   attempt for five minutes, its secrets encrypted.
3. One process per attempt (`PhoenixKitAuthSmartID.Web.Poller`) draws a new code every second
   and waits for SK's answer. The session secret stays in that process and never reaches
   the page. A reload or a second tab goes on with the same attempt.
4. The answer goes through `PhoenixKitAuthSmartID.Verifier`. If it holds, the page is sent to
   `finish` with a token that works once, within a minute, in this browser only. When the
   page was gone at that moment (a phone that slept, a change of network), the page that
   comes back within that minute gets a new token, which ends the old one.
5. `finish` finds the account by the identity and signs the person in through
   PhoenixKit's own `log_in_user/4`. The package never makes a session itself.

### The app link

The page shows "Open Smart-ID app" under the code, on every device, since a tablet may
want either. Both belong to one session, and whoever finishes it first ends it.

After the app the browser comes back to `/users/smart-id/callback` with a value that is
also good once. The **first** request that presents it uses it up, even from a wrong
browser: a link that was passed to a victim is worth nothing to the person who passed it.
Then the binding is compared, SK is asked for the answer, and the two digests SK adds to
the address are checked with everything else. A used or unknown value, a wrong browser and a
wrong account get one and the same page. The app link in the profile comes back to the same
address, under stricter rules: see "Connecting in the profile".

The page that shows the code verifies code completions only, and the callback app link
completions only, so one session is never completed twice.

### A code passed on to somebody else

Somebody can show their own code to a victim in real time. No server can see this. The
app shows the site's name ("Sign in to shop.example") before the person confirms, and that
is the whole defence. This is why the name is never taken from the request: only a host
of the site is ever sent to SK, and any other is refused before a session is made.

The same holds for a request to connect ("Connect ... to shop.example"), and for Mobile-ID,
where nobody needs to be shown anything: a phone number and a personal code are enough to
make the phone ask. There the code on the page, which the victim does not see, is a second
sign. An identity that is connected to nobody can also be used by the sender to make an
account in the victim's name, where registration is on.

## Mobile-ID

Mobile-ID is a separate service with its own contract, certificates and switch. There is no
code to scan: the person types a phone number and a personal code, sees four digits on the
page, and confirms on the phone if it shows the same. From there it is the path above.

- **What is typed is not kept.** The number goes to SK and nowhere else. The code stays
  only as a keyed hash on the attempt: the certificate that comes back must be of exactly
  that person.
- **The typed values do not reach a crash report.** The event that carries them only hands
  them to a task (`PhoenixKitAuthSmartID.Web.MobileIdSubmit`).
- **A failure is shown no earlier than three seconds after the start**, because SK answers
  "not a client" in milliseconds. This hides the reason, not the fact: a real person is
  waited for much longer. No site can hide that, as SK answers all of them the same way.
- **The page says one thing for everything SK answers about a request**, and for the limits
  of the number and of the code (`PhoenixKitAuthSmartID.Web.Reason`), so its words do not tell
  whether a number belongs to a client, nor which limit was met. How soon it answers does
  tell something: a limit refuses at once and shows no code, so whoever tries a number can
  tell that it was used here within the last ten minutes. This is accepted. Smart-ID starts
  from the person's own app and tells its reasons apart.
- **Starting Mobile-ID ends a Smart-ID attempt of the same browser**, and the other way
  round. A browser has one attempt.

## Cancelling a request

"Cancel" on a page that waits, or that is still asking SK, ends the attempt for every page of
that browser: its row is deleted, the process that asks SK stops, and an answer that comes
later signs in and connects nobody. SK has no call to withdraw a request, so the phone may
show it until it runs out. Where the row could not be deleted, the page says that it did not
work: the request is still open then.

The return of the app link takes the row before it asks SK for the answer. From then on
"Cancel" can stop nothing, and the page of the code, which is told at once, has no such
button any more.

A session has one open request in the profile. If the other method is asked meanwhile, the
page says that a request is still open on another device or tab and offers to cancel it.

## What is verified

For Smart-ID, in this order:

1. The session is complete and `OK`, by a method this attempt offered.
2. The certificate level is `QUALIFIED`.
3. The certificate chains to the bundled anchors of this environment through an allowed
   CA, and every certificate is valid now.
4. It is a Smart-ID authentication certificate: policies, key usage and purpose. Both
   profiles that are valid today are accepted: SK changed the purpose in April 2025, and a
   certificate lasts three years.
5. The signature is over the data of the stored attempt. Nothing from the answer is
   trusted for that.
6. The identity comes from the certificate only, and its country is allowed.
7. The certificate is not revoked.

Mobile-ID goes through the same with the profile of its own certificates. The demo's
anchors are never accepted in production, nor production's in the demo.

### Revocation

- **The person's certificate**: one OCSP request for each sign-in, with a fresh nonce,
  to SK's hosts only. The answer must be signed by the CA or by a responder of that CA,
  be at most ten minutes old, and say `good`. It is never cached.
- **The issuing CA**: the list of its root, verified and kept in memory for a day.
- **Production refuses when SK's service cannot be reached.** SK suggests the CA's full
  list as a fallback; this package does not download it.
- Both use plain HTTP, as SK publishes them. The signature protects them. The serial
  number of the certificate is visible on the way: the privacy notice says so.

## Accounts

### One identity

An identity is a keyed hash of the environment, the country and the personal code
(`PhoenixKitAuthSmartID.IdentityHash`), so a demo identity never matches a production one.
It belongs to one account at most: a unique index decides, so two simultaneous attempts
cannot both win.

Smart-ID and Mobile-ID give the same hash, because they prove the same person. An
identity connected with one signs in by the other, and removing it ends both. The holder of
the account is sent a notice about the first sign-in by the other method, where the site and
their account allow it.

### A person without an account

The page says that the identity is not connected to an account here, and offers two ways:
"I already have an account" and, if the site lets visitors sign up, a new account.

**"I already have an account"** forgets the identity, with it a confirmation link that was
mailed before, and opens the log-in page. After a sign-in by password or in another way the
person lands on the Smart-ID tab of the profile and connects the identity there. Nothing is
connected by that sign-in: whoever holds the phone at that moment need not be the holder of
the account. The page and what follows are the same whether the identity belongs to nobody,
to a deactivated account or, in the demo, to an account that can open the admin area. Where
the sign-in was to return to is lost on this way.

**For a new account** the verified identity is kept on the server for PhoenixKit's
confirmation period (30 minutes), and the person gives an e-mail address.

The end of the sign-in does not show the form itself: its token is spent, so that page could
not be opened again. It sends the browser to `/users/smart-id/register`, which draws the
form from what is kept for this browser. A reload, a phone browser that drops the tab while
the person is in the mail app, Back from "Check your mailbox" and a change of language show
the form again. Drawing it reads no parameter and charges nothing, and it changes nothing
unless the site has closed registration meanwhile (below); with nothing kept (run out,
cancelled, used, another browser) it is the page of a refused submit.
A corrected address gets its mail once three minutes have passed since the previous one;
sooner than that the reply is the same and nothing is sent.

- **The reply is the same for every address.** A free one gets a link. One that belongs
  to an account gets a notice that somebody with this name tried to sign up; nothing is
  created or connected. The mail goes out after the reply, so a slow mail server does not
  tell the two apart by the time the page takes.
- **The link works once, in the browser that asked.** Another browser, or a mail scanner,
  does not use it up, and neither does a database error while the account is made.
- **The name comes from the certificate**, whatever the form sends.
- **The account is made by PhoenixKit's own registration**, with its switch, policy and
  limits, and a random password nobody knows.
- **"Not you? Cancel"** on that page deletes the identity at once, for a shared computer.

A site that is closed for registration, or has switched registration by this method off,
shows the first way only and keeps nothing: what an earlier sign-in had left
waiting in that browser is deleted too. That is asked again when the form is
drawn or sent and when the link is opened, so a link that was mailed before does not work
after the switch went off, and is used up.

The button is on the registration page only where this can succeed, with one exception it
shares with the log-in page: it is shown also while the selected production is not usable,
or the stored environment is not a known value, when no sign-in gets through. A person whose
identity is connected already is signed in from there too, and no second account is made.

### Connecting in the profile

The rules are those of adding a passkey: a session younger than 15 minutes, not a
borrowed one, and an account that may sign in. One more is this package's own: the e-mail
address of the account is confirmed, also on a site that does not ask for it. Somebody else
may have made the account on an address that is not theirs, and an identity they connected
would stay theirs after the owner of the address has taken the account over by mail.
(PhoenixKit has it removed where the address is confirmed by a sign-in link or a sign-in
with another service, or where the site asks for a full reset; not where only the password
is reset.) The rules are checked at the click and again before the identity is stored, the
session a last time in the transaction that stores it. The rule of the demo (below) is asked before the age of the session, so an account that
can open the admin area is not sent to sign in again for nothing. An identity of another
account is refused, with no word on whose it is.

An attempt belongs to the session that started it (the row keeps the hash of the session's
token). A page of that session that comes back goes on with it, or completes it when the
phone has answered meanwhile. So a Smart-ID request that is confirmed after the page was
closed is taken up when the profile is opened again in the same session, within the five
minutes the request is open; a Mobile-ID one ends a minute after its last page is gone. When
the old page had completed it before the person was back, the new one shows its normal
start: an identity that was connected is in the list, and after a refusal there is no
message, only the category in the log. Of two pages that wait, the slower one reads from the
list how it ended, so an identity of the same method that another session connected during
the wait (up to 5 minutes) counts as well; the list shows what is really there. The page
that waits behind the app reads the list too, for half a minute, and takes any change of it
in that time for the end of its own request. Another session of the same person neither sees
nor completes the attempt: "Connect" there starts one of its own.

A phone alone is enough: the profile has the "Open Smart-ID app" button too, only in the
session that started the attempt. Its return is an address that anybody can make a browser
open, so nothing of the attempt is believed. Otherwise somebody could start an attempt of
their own, confirm it, have a signed-in victim open the address, and own a way into the
victim's account. After the value is used up, the request itself must have:

1. the same active session as the page that started the attempt. An account that is only kept
   to switch to does not count, nor does a new session of the same person;
2. the same account signed in;
3. the right to connect an identity now: the rules above, asked before SK is and once more
   before the identity is stored.

Without the first two the answer is the one page, and nothing changes. After them the person
always gets back to the profile, which says how it ended. The page that waits behind the app
says that it goes on in the other tab, and for half a minute looks whether the identity is
connected and says so; "Connect" there starts a new attempt.

The other direction needs the person's own care: whoever confirms the request that I started
in my profile, by scanning my QR code, is connected to MY account and can sign in to it. The
notice about a new connection and the name in the list show it. So nobody else should scan
that code.

There is no lock on removing the last way to sign in: every account has a password that
can be reset by mail.

### The admin area and the demo

SK's test identities are public: anybody can sign in with one. In the demo environment an
account that can open the admin area is therefore neither connected nor signed in, and no
account is made while the site has no Owner, since it would become the Owner.

An account that may not sign in gets the same page as an unknown identity. Otherwise the
answer would tell whose identity it is.

## The admin page

Every action reads the actor from the database again, so a permission that was taken away
ends the actions of an open page. A borrowed session can do nothing. Removing somebody's
identity follows PhoenixKit's ranks: an account the actor may not act on does not appear in
the search at all.

The production UUID can be written, not read.

## Accepted risks

- **A planted cookie.** Whoever can set their own session cookie in a victim's browser
  (from another subdomain, say) shares its binding, and can receive the sign-in the victim
  confirms. Use host-only cookies, and no subdomains you do not trust.
- **A shared computer.** Until a first sign-in is confirmed, cancelled or expired, the
  next person at the same browser can finish it with an address of their own. And when a
  page was gone as the phone confirmed, anybody who opens the sign-in page in that browser
  within 60 seconds is signed in as the person who confirmed.
- **Timing at the e-mail step.** The mail is sent after the reply. What differs before it
  is the making of the mail: a little work in memory that an account which accepts no such
  mail does without, and one query more (the site's address, for the link in the notice)
  for a taken, confirmed address. That is less than one reply differs from the next anyway.
- **A lost mail.** A mail is sent by a task in memory, not by a stored job, which would
  keep the link and the address in the database (`phoenix_kit_emails` with its queue for
  mails about accounts switched on, which is off by default, does make it a stored job). A restart of the server loses a mail that
  was on its way. The person who waits for a link can ask again after three minutes; a
  notice of a change to an account is lost, while the entry in the activity log and the
  notice on the site are there.
- **Several nodes.** Two clicks of one browser that reach two nodes at the same moment can
  create two sessions. When one attempt is open on two nodes, the first to get SK's answer
  records it, and either page can finish it, once. The page that comes too late says that
  it did not work, was cancelled or ran out of time, although the browser is signed in or
  the identity connected. A page that moved to another node and back, or a second page of
  the same attempt that was closed, can make the first one say the same when the person
  takes longer than a minute to confirm; trying again works. "Cancel" stops the process of
  its own node only: a page on another node keeps its code, then says that it did not work,
  and nobody is signed in. Nor is a page on another node told that the app link has returned:
  a "Cancel" pressed there in those seconds stops neither the sign-in nor the connecting.
  Sticky sessions avoid all of it.
