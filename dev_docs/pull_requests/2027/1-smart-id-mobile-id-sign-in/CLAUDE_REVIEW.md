# PR #1 — Smart-ID and Mobile-ID sign-in: the module, 0.1.0

**Author:** timujinne · **Reviewer:** Claude · **Verdict:** approve; the MEDIUM below is fixed

Reviewed at `f1d27e5` (one commit, 311 files) against core 3.15.0, the floor the lock pins.

## Findings

### BUG - MEDIUM — An account made by the mailed link had no proof of its e-mail address (fixed)
`SignUp.confirm/1` confirmed the new account with `Auth.admin_confirm_user/1`, and the moduledoc said
that core's magic-link registration does the same. In 3.15.0 it does not: it calls
`Auth.confirm_magic_link_registration/1`, which also writes `users.email_proof`
(`"magic_link_registration"`, exclusive). An administrator's confirmation is listed in core's
`guides/email-proof.md` under "Never a proof".

So the person had just opened a one-time link in their mailbox, and `Auth.email_proven?/2` still answered
`false`. Whatever a host hands over on that answer (earlier guest orders, for one) was refused to everybody
who registered with Smart-ID or Mobile-ID. A later magic-link sign-in does not repair it: on a confirmed
account it records a proof without the `exclusive` mark, which the default call requires. What does is a
reset of every credential, and that removes the connected identity too.

**Fix:** the same core function as magic-link registration. The exclusive mark is right here: the account
is created, confirmed and linked in one transaction, in the browser that verified the identity and by the
holder of the mailbox, and its password is random and told to nobody.

**Test:** `register_controller_test.exs`, "the click is core's proof of the address, as in its magic-link
registration". It fails on `f1d27e5`.

**Side effects, both followed up:** core's `UPDATE phoenix_kit_users` now carries the address, so it shows in
core's own query log at `:debug`, as the `INSERT` already did. `log_silence_test.exs` pins those statements
and has the new one. The privacy notice names the proof.

**Limit:** the function is public but `@doc false` in core, so it is not a promised API. The documented
one, `confirm_user_from_external_proof/2`, does not fit: it runs every module's `sign_in_credentials/2`
on a second connection while this transaction is open. A documented function in core for "a module has
just registered this address by a mailed link" would be better.

### Release risk — the bundled Mobile-ID certificates expire on 2027-02-06 (not fixed, needs SK)
Not a defect: the README and the settings page say it, and the module fails closed by design. But it is
five weeks from this review. After that date every Mobile-ID sign-in stops, in the demo and in production,
on each site that has neither a newer release nor `extra_tls_pins`. Smart-ID follows on 2027-03-21.

On 2027-01-01 all four hosts still present exactly the pinned certificates. SK's Smart-ID pinning page
lists no successor, and none was found for Mobile-ID under the file names SK has used so far. Whoever
releases 0.1.0 should plan the next release for January.

### NITPICK — the sign-in pages read settings and the counter in `mount/3` (not changed)
`SignInLive`, `MobileIdSignInLive` and `ProfileLive` ask for the environment and the daily cap in `mount/3`,
so once for the static page and once for the connected one. These are a few indexed reads, the static page
needs the answer (it decides whether the button is drawn), and nothing is paid for or written there.

### NITPICK — no index on `attempts.user_uuid` (not changed)
It is a foreign key with `ON DELETE CASCADE` and is searched when core ends the ways into an account. The
table holds minutes of open attempts and is swept every ten, so a scan costs nothing.

## Checked and sound

- **Verification.** Level, chain to the bundled anchors through an allowed CA, profile, signature over the
  stored attempt only, identity from the certificate only, country, revocation. Production enforces OCSP
  whatever is stored, and an unknown CRL entry makes the list unusable.
- **One-time values.** `finish` and `callback` delete the row first and compare the binding after. The mailed
  link has the binding in the condition, and is spent in the transaction that makes the account.
- **QR and app link cannot both complete.** The poller accepts `QR`, the callback `Web2App`.
- **Connecting by the app link** believes nothing of the row: active session, account and rules are read from
  the request, before SK is asked and again before the identity is stored.
- **Limits are charged before SK is asked**, and the daily cap is one atomic upsert, so exactly one session
  is told that it used the cap up.
- **`sign_in_credentials/2`** keeps core's contract: `:count` changes nothing, `:end` cancels open attempts
  first, and both answer 0 where the tables do not exist.
- **Same rules as core's passkeys:** a fresh session to add, none to remove, and `log_in_user/4` as the only
  way in. Core has no second factor that this could go around.
- **Settings that cannot be read close.** `structure_test.exs` holds the readers and the repo calls to one
  module each.
- **Permissions.** The actor is read again through the session for each action; the environment and live
  contracts are the Owner's.

## Not checked

- Nothing was run against SK's demo (`--include demo`) or production. No production certificate has been
  verified by anybody yet, as the README says.
- The translations were not read for language.
- The tests and the markup of the settings page were read in part only, the generated `expected_schema.ex` not
  at all (its own test holds it against the chain).

## Gate

With the fix, on the final tree:

- `mix precommit`: passes (credo clean; dialyzer with the two documented skips only; docs without warnings).
- `mix test`, in four partitions: 2097 tests, 0 failures, 44 excluded (`demo`). `f1d27e5` had 2096 and 0.
- The same suite in a named schema (`SMART_ID_TEST_PREFIX=pksid`): 2097 tests, 0 failures.
