# Trust anchors and issuing CAs: where each file came from

The Smart-ID files were downloaded on 2026-12-19 and the Mobile-ID files on
2026-12-20, over HTTPS from SK ID Solutions sources, from the official certificate list at
<https://www.skidsolutions.eu/resources/certificates/>, and normalized to a
single PEM certificate per file (`openssl x509 -outform pem`). The SHA-256
fingerprint is over the DER encoding and is the value committed in
`PhoenixKitAuthSmartID.Trust`; the code refuses to load a file whose fingerprint
differs.

SK does not publish the fingerprints on that page. Checks made:

  * the DER and PEM downloads of each production file agree byte for byte;
  * every issuing CA verifies (`openssl verify`) against its root, and only
    against its own root (E under G1E, R under G1R), in both environments;
    every root is self-signed with `CA:TRUE`;
  * on 2026-12-19, an independent re-download of all eight anchors and issuers
    and both TLS pins from `c.sk.ee` and `skidsolutions.eu` gave the same
    SHA-256 as the files here and the manifest in `PhoenixKitAuthSmartID.Trust`;
  * on 2026-12-22, the Estonian Trusted List
    (<https://sr.riik.ee/tsl/estonian-tsl.xml>, issued 2026-12-17) was fetched and
    the SHA-256 of its certificates compared: it lists all five production issuing
    CAs, `EID-Q 2024E`, `EID-Q 2024R`, `EID-Q 2021E`, `EID-SK 2016` and
    `ESTEID-SK 2015`, identical to the files here. The XML signature of the list
    was NOT validated;
  * on 2026-12-22, `EE Certification Centre Root CA` was compared with Microsoft's
    list of included roots in the CCADB, which has the same SHA-256.

Not covered: `ROOT G1E` and `ROOT G1R` are in neither list. They are tied to the
Trusted List through their signatures on the issuing CAs, which are in it; their
own files have a single source (SK). So have the demo anchors.

## demo (`priv/certs/demo`)

Used for the SK demo environment (`sid.demo.sk.ee`) only.

| File | Certificate | Downloaded from | SHA-256 (DER) |
|---|---|---|---|
| `test_root_g1e.pem` | TEST of SK ID Solutions ROOT G1E (root, valid to 2041-07-09) | <https://www.skidsolutions.eu/upload/files/TEST_SK_ROOT_G1_2021E.pem.crt> (the DER from <https://c.sk.ee/TEST_SK_ROOT_G1_2021E.der.crt> has the same fingerprint) | `84242dd8e1a1878f76ff2b5ca0c8ef22c8a8863cf072e56a9f0dc28add96b143` |
| `test_root_g1r.pem` | TEST of SK ID Solutions ROOT G1R (root, valid to 2041-08-18) | <https://www.skidsolutions.eu/upload/files/TEST_SK_ROOT_G1_2021R.pem.crt> (DER from <https://c.sk.ee/TEST_SK_ROOT_G1_2021R.der.crt> agrees) | `97290dfb07895a3501a5e5564a0dd4d89cd6a9fded5bae7ff6e0e747002e23c9` |
| `test_eid_q_2024e.pem` | TEST of SK ID Solutions EID-Q 2024E (issuing CA under G1E) | <https://c.sk.ee/TEST_of_SK_ID_Solutions_EID-Q_2024E.pem.crt> | `063a4e908785a2b45fba27a22d45d9f2bbaa9a382e5b103e1d1036832cee6ac2` |
| `test_eid_q_2024r.pem` | TEST of SK ID Solutions EID-Q 2024R (issuing CA under G1R) | <https://c.sk.ee/TEST_of_SK_ID_Solutions_EID-Q_2024R.pem.crt> (that download is a bundle of the CA and its root; only the CA is kept) | `913d3009b08e7ca3095f6732f38397b3132eb77f9905cf2c0de82c780ccb64df` |

The demo roots are named "TEST SK ROOT G1 2021E/R" on the SK page and in the
AIA extension of the issuing CAs; their certificate subjects read "TEST of SK
ID Solutions ROOT G1E/G1R".

## prod (`priv/certs/prod`)

| File | Certificate | Downloaded from | SHA-256 (DER) |
|---|---|---|---|
| `root_g1e.pem` | SK ID Solutions ROOT G1E (root, valid to 2041-10-04) | <https://c.sk.ee/SK_ID_Solutions_ROOT_G1E.pem.crt> (DER from the sibling `.der.crt` agrees) | `a272de102a8038f7e100eacfb6db1c930d3cb9f51d76b218de3a4a433bcfd182` |
| `root_g1r.pem` | SK ID Solutions ROOT G1R (root, valid to 2041-10-04) | <https://c.sk.ee/SK_ID_Solutions_ROOT_G1R.pem.crt> (DER agrees) | `d012da1a62193928c5b4d89d2a72495b1f77ea5d54f23956bc1df2f75528fefb` |
| `eid_q_2024e.pem` | SK ID Solutions EID-Q 2024E (issuing CA under G1E) | <https://c.sk.ee/EID_Q_2024E.pem.crt> (DER agrees) | `95c4e7e2b5c2617e877442f4276146f8895cee8baa33340efa03e45a66d62d25` |
| `eid_q_2024r.pem` | SK ID Solutions EID-Q 2024R (issuing CA under G1R) | <https://c.sk.ee/EID_Q_2024R.pem.crt> (DER agrees) | `c66244d29cf8033b1d4a6f16d8b0f9db7b27cdabce5ad0c05eff70eda1257235` |
| `ee_root.pem` | EE Certification Centre Root CA (the same file as `mobile_id/prod/ee_root.pem`) | see the Mobile-ID table | `3e84ba4342908516e77573c0992f0979ca084e4685681ff195ccba8a229b8a76` |
| `eid_sk_2016.pem` | EID-SK 2016 (issuing CA under the EE root; the same file as `mobile_id/prod/eid_sk_2016.pem`) | see the Mobile-ID table; on 2026-12-23 <https://c.sk.ee/EID-SK_2016.der.crt> and the file in SK's Smart-ID Java client (`src/main/resources/trusted_certificates/EID-SK_2016.pem.crt`) had the same fingerprint | `e73f1f19a4459a6067a45e84db585d6c1df8f12a739d733f5b28996546f1875a` |

## Which issuing CAs are allowed, and what is NOT verified

For production the module allows the three CAs that SK's "Certificate and OCSP
Profile for Smart-ID" (version 4.8, chapter 2.1) names as issuers of qualified
certificates: `EID-Q 2024E`, `EID-Q 2024R` and `EID-SK 2016`. SK's own Smart-ID Java
client has these three among the certificates it trusts. Not allowed on purpose: the non-qualified CAs
(`EID-NQ 2021E/R`, `NQ-SK 2016`), and `EID-Q 2021E`, which is not in that list.
Smart-ID qualified authentication certificates observed on the demo environment are
issued by `TEST of SK ID Solutions EID-Q 2024E`.

**Two profiles.** SK's response verification accepts either the extended key usage
`1.3.6.1.4.1.62306.5.7.0` with the key usage `digitalSignature` ("issued April 2025
onward"), or `clientAuth` with `digitalSignature`, `keyEncipherment` and
`dataEncipherment` ("older, still valid certificates"). The 2024 CAs came with version
4.7 of the profile (2024-11-27) and issued the older one too until April 2025. A
certificate is generally valid for three years, so `eid_sk_2016.pem` and `ee_root.pem`
can leave this directory in 2028, once SK has dropped the CA from its profile.

**NOT verified:** no production Smart-ID certificate was available. The older profile was
checked on a certificate SK publishes in the tests of its Java client
(`test/fixtures/old_profile` of this repository, issued by `TEST of EID-SK 2016`): chain, key usage, extended
key usage, key and subject. Its policy is the one of SK's test CA
(`1.3.6.1.4.1.10015.3.17.2`); that production writes `1.3.6.1.4.1.10015.17.2` for that CA
too is taken from the profile document (chapter 2.2.3). For the same reason the demo set
does not hold `TEST of EID-SK 2016`: SK lists no demo account that needs it.

Mobile-ID has sets of its own (below), in directories of their own.

## TLS pins (`priv/certs/tls/{demo,prod}`)

The RP API host certificates that `PhoenixKitAuthSmartID.Client` pins. SK publishes
them on <https://sk-eid.github.io/smart-id-documentation/https_pinning.html>
(page read on 2026-12-19). Each file is the PEM download normalized to one
certificate (`openssl x509 -outform pem`); the SHA-256 fingerprint over the DER
is committed in `PhoenixKitAuthSmartID.Trust` and checked on every load.

| File | Host and certificate | Downloaded from | SHA-256 (DER) |
|---|---|---|---|
| `tls/demo/sid_demo_sk_ee_2026.pem` | `sid.demo.sk.ee`, serial `08DBCF97C895277506B305E4093C495D`, valid 2026-10-08 to 2027-03-21 (page: "in use from 2026-10-09") | <https://c.sk.ee/sid_demo_sk_ee_2026_pem.crt> (the `_der.cer` download has the same fingerprint) | `5f832330caf640f3ec066531113c0c786c62c1f2ac3820499b629a1f330cf065` |
| `tls/prod/rp_api_smart_id_com_2026.pem` | `rp-api.smart-id.com`, serial `08A742449634B9F10F0792A8D78B540A`, valid 2026-09-04 to 2027-03-21 (page: "in use from 2026-10-06") | <https://c.sk.ee/rp-api_smart-id_com_pem.crt> (the `_der.cer` download has the same fingerprint) | `594e4fe717dbb30fb94889c13e765f0c43dd97b41f3f2cce5a4b8e798e7dc8f9` |

Cross-check made on 2026-12-19: a plain TLS handshake (no API request) to each
host presented a certificate with exactly these fingerprints, and the demo one
equals the pin above. The page lists only the current
certificate of each host; no "next" certificate was published yet. Both
certificates are issued by DigiCert Global G2 TLS RSA SHA256 2020 CA1 and expire
on 2027-03-21: a replacement must be pinned before then (a release of this package,
or `extra_tls_pins` in the configuration of the site), or the connection fails closed.

## Mobile-ID (`priv/certs/mobile_id/{demo,prod}`, `priv/certs/tls/mobile_id/{demo,prod}`)

Mobile-ID is a separate SK product with its own host, its own issuing CAs and
its own trust set (`PhoenixKitAuthSmartID.Trust` with `method: :mobile_id`). A set never
reads another method's directory; what both need is a copy in each, with the same bytes
and the same fingerprint: ROOT G1E, and in production `EID-SK 2016` with the EE root,
which issued for both methods. The policies in a certificate tell its method there.

Which issuers are allowed comes from SK's own Mobile-ID Java client
(<https://github.com/SK-EID/mid-rest-java-client>, README "Validating the
authentication result": production `EID-Q 2021E`, `EID-SK 2016`, `ESTEID-SK
2015`; test `TEST of SK ID Solutions EID-Q 2021E`, `TEST of EID-SK 2016
reissued`, `TEST of ESTEID-SK 2015`). The certificates of all ten demo test
numbers that SK documents for a successful authentication were fetched on
2026-12-20; all of them chain through one of these three issuers (ESTEID-SK
2015 and EID-SK 2016 under the EE Certification Centre root, EID-Q 2021E under
ROOT G1E), including the Lithuanian numbers (`PNOLT-...`, EID-SK 2016 and
EID-Q 2021E).

All files were downloaded on 2026-12-20 over HTTPS from the official list at
<https://www.skidsolutions.eu/resources/certificates/> and normalized to one
PEM certificate per file (`openssl x509 -outform pem`); the SHA-256 is over the
DER and is committed in `PhoenixKitAuthSmartID.Trust`. Every issuer verifies with
`openssl verify` against the root of its row and no other.

**The policies in a certificate of a person.** `EID-SK 2016` and `EID-Q 2021E` write
`1.3.6.1.4.1.10015.18.1` (SK's "Certificate, CRL and OCSP Profile for Mobile-ID", version
2.3, chapter 2.2.3). `ESTEID-SK 2015` writes `1.3.6.1.4.1.10015.1.3` (the "Certificate, CRL
and OCSP Profile for Personal Identification Documents of the Republic of Estonia", version
8.6, chapter 2.2.3, and the Estonian Trusted List), its test CA
`1.3.6.1.4.1.10015.3.1.3`. All three are accepted, each with `0.4.0.2042.1.2`. `10015.1.1`,
the ID card of `ESTEID-SK 2015`, is not. `10015.18.1` and `10015.3.1.3` were seen in
certificates of the demo; `10015.1.3` is taken from the documents: no production
certificate was available.

### demo (`priv/certs/mobile_id/demo`)

| File | Certificate | Downloaded from | SHA-256 (DER) |
|---|---|---|---|
| `test_ee_root.pem` | TEST of EE Certification Centre Root CA (root, valid to 2030-12-17) | <https://www.sk.ee/upload/files/TEST_of_EE_Certification_Centre_Root_CA.pem.crt> | `8740698fa393e60179e94a18795ea7dba3d081fdc15479a78fc561b42da2c70d` |
| `test_root_g1e.pem` | TEST of SK ID Solutions ROOT G1E (the same file as `demo/test_root_g1e.pem`) | <https://www.skidsolutions.eu/upload/files/TEST_SK_ROOT_G1_2021E.pem.crt> | `84242dd8e1a1878f76ff2b5ca0c8ef22c8a8863cf072e56a9f0dc28add96b143` |
| `test_esteid_sk_2015.pem` | TEST of ESTEID-SK 2015 (under the EE root) | <https://www.sk.ee/upload/files/TEST_of_ESTEID-SK_2015.pem.crt> | `2a44120f27cbfe8dca1b062456e62e35aae0e22c77ca344fca2666c46c0ab684` |
| `test_eid_sk_2016.pem` | TEST of EID-SK 2016 (the "reissued" one; under the EE root) | <https://www.skidsolutions.eu/upload/files/TEST%20of%20EID-SK%202016_reissued.pem> | `716462333ed0f116ac4d7a9edf461b9a21127edaa70345cc2214892ba32a6d33` |
| `test_eid_q_2021e.pem` | TEST of SK ID Solutions EID-Q 2021E (under G1E) | <https://www.skidsolutions.eu/upload/files/TEST_EID-Q_2021E.pem.crt> | `994477a5a63d1087bbcfa0d6721c401c8e1a778987503b0e202777b3c3cb1ff6` |

### prod (`priv/certs/mobile_id/prod`)

| File | Certificate | Downloaded from | SHA-256 (DER) |
|---|---|---|---|
| `ee_root.pem` | EE Certification Centre Root CA (root, valid to 2030-12-17) | <https://www.sk.ee/upload/files/EE_Certification_Centre_Root_CA.pem.crt> | `3e84ba4342908516e77573c0992f0979ca084e4685681ff195ccba8a229b8a76` |
| `root_g1e.pem` | SK ID Solutions ROOT G1E (the same file as `prod/root_g1e.pem`) | <https://c.sk.ee/SK_ID_Solutions_ROOT_G1E.pem.crt> | `a272de102a8038f7e100eacfb6db1c930d3cb9f51d76b218de3a4a433bcfd182` |
| `esteid_sk_2015.pem` | ESTEID-SK 2015 (under the EE root) | <https://www.skidsolutions.eu/upload/files/ESTEID-SK_2015.pem.crt> | `74d992d3910bcf7e34b8b5cd28f91eaeb4f41f3da6394d78b8c43672d43f4f0f` |
| `eid_sk_2016.pem` | EID-SK 2016 (under the EE root) | <https://www.sk.ee/upload/files/EID-SK_2016.pem.crt> | `e73f1f19a4459a6067a45e84db585d6c1df8f12a739d733f5b28996546f1875a` |
| `eid_q_2021e.pem` | SK ID Solutions EID-Q 2021E (under G1E) | <https://c.sk.ee/EID_Q_2021E.pem.crt> | `3b355e9b664df0fa3fcc9222725a9411d72207e318ac9ef1028b211fe03a1052` |

NOT verified: no production Mobile-ID certificate was available (the demo
numbers are the only live source), so which of the three production issuers
issue Mobile-ID authentication certificates today rests on SK's Java client
README. `ROOT G1E` has the same single-source caveat as above. The EE Certification
Centre roots (demo and prod) expire on 2030-12-17.

One quirk of the bundled issuers: `ESTEID-SK 2015` and `EID-SK 2016` (demo and
prod) carry an extended key usage (OCSP signing, client authentication, e-mail
protection) with a key usage of `keyCertSign, cRLSign` only, which OTP's path
validation refuses (`key_usage_mismatch`). The chain check of both methods tolerates
exactly that one finding, only on a certificate that is byte for byte one of
the bundled issuers (never on a leaf or an unknown CA).

### TLS pins (`priv/certs/tls/mobile_id/{demo,prod}`)

| File | Host and certificate | Source | SHA-256 (DER) |
|---|---|---|---|
| `tls/mobile_id/demo/tsp_demo_sk_ee_2026.pem` | `tsp.demo.sk.ee`, serial `02FCCB11...`, valid 2026-01-06 to **2027-02-06**, issued by DigiCert Global G2 TLS RSA SHA256 2020 CA1 | the certificate the host presented in a plain TLS handshake on 2026-12-20; the same DER is published at `https://c.sk.ee/tsp_demo_sk_ee_2026.der` | `3f11a49be6cb6f74ae217281acec7bbef6345c3bd15ac9d8a300e3c6c6f17845` |
| `tls/mobile_id/prod/mid_sk_ee_2026.pem` | `mid.sk.ee` (also `status.sk.ee`), serial `0E4F0285...`, valid 2026-01-06 to **2027-02-06**, same issuer | the certificate the host presented in a plain TLS handshake on 2026-12-20; the same DER is published at `https://c.sk.ee/mid_sk_ee_2026.der` | `b30b591c193f8bb05666d4832ea3257bac04e0d23d727e64105ad725897cb0c8` |

SK publishes the pins of the Mobile-ID hosts too: the page
`https://www.skidsolutions.eu/en/Repository/certs/other-important-certificates`
links `https://c.sk.ee/mid_sk_ee_2026.der` and
`https://c.sk.ee/tsp_demo_sk_ee_2026.der` (SK's Mobile-ID documentation sends the
reader to that page for the HTTPS certificate of the MID API). Both files were downloaded on
2026-12-20 and their SHA-256 values are identical to the two above, so the pins
are SK's published certificates, not trust on first use. Both expire on
**2027-02-06**: a replacement must be pinned before then (a release of this
package, or `extra_tls_pins` in the configuration of the site), or the connection
fails closed. The admin page warns 30 days ahead.
