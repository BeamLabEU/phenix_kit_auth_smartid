# Changelog

## 0.1.0 - Unreleased

First release. Needs PhoenixKit 3.15.0 or later.

- Sign in with Smart-ID (QR code or app link) and Mobile-ID (phone number and personal
  code), by buttons on PhoenixKit's log-in and registration pages.
- Make an account at the first sign-in, with a confirmed e-mail address. Sign-in and
  registration are switched separately for each method.
- Connect and remove an identity in Profile Settings, on a computer or on the phone alone.
  The person is told of either by mail and by a notice on the site, where those are on.
- Remove the connected identities where PhoenixKit ends every way into an account
  (`sign_in_credentials/2`). Nobody is told of these.
- Tell the person why Smart-ID did not work, where they can do something about it.
- Verify every answer of SK in full: signature, certificate chain, profile, identity and revocation, over a connection pinned to SK's certificates.
- Settings page: whether sign-in and registration work on each host and why not ("Status"),
  how to try it with a test identity ("Try it"), the production checklist, limits,
  certificates and their dates, and connected identities.
- Tell the Owner before a bundled certificate expires, and accept the next one from the site's configuration.
- Mail texts a site can replace with its own files, listed in PhoenixKit's mail preview.
- Seven languages: English, Estonian, Latvian, Lithuanian, German, French and Russian.
