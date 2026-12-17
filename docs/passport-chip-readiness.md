# Passport chip in the app: production readiness

This is an audit of the passport chip path, written from outside the team. Nobody at Login.gov, GSA, the State Department, ICAO, Apple or Google asked for it, reviewed it or agreed to it. It covers the hand-off link and capture session, `GET` and `POST /api/verify/passport_chip`, `PassportChip::Verifier` and what it calls, device attestation, rate limiting, the offer and its A/B arms, the pages, the analytics events, and how a verified read enters the identity verification session.

Each gap has a state and an owner.

**State**

- **Done, verified**: written, with a spec or a run that is named.
- **Done, untested on real inputs**: written and covered by specs that build their own inputs, never run against a real document, phone or service.
- **Not done**.

**Who can close it**

- **Here**: closable in this repository with no outside input.
- **Passport and phone**: needs a real passport read by a real phone.
- **Team**: needs the Login.gov team, a vendor, or a policy decision.

## The question to answer first

**Should Login.gov accept a passport chip that offers no check against being a copy?**

A chip proves two different things. Passive authentication proves that the data was signed by the issuing country: nobody altered the name, the dates or the photo. It does not prove that the chip being read is the original. Every byte passive authentication relies on can be read from a genuine passport and written to a blank chip, and the copy passes. Only Active Authentication, Chip Authentication, or PACE with Chip Authentication Mapping tell an original chip from a copy, and each is optional for the issuing country.

The app's own record of one real U.S. passport read, reported to me by the app's author and not something I observed, is that the chip opened with Basic Access Control and carried neither data group 14 nor data group 15, which means it offered none of those checks. One read is a data point about one book, not a specification. I could not find a State Department or ICAO document that says what U.S. books support by year of issue, and the one third-party table I found that agrees with that read (below) cites no source.

If U.S. books in circulation do offer no copy check, then for the passports most people here hold, a chip read shows "this is genuine U.S. passport data" and cannot show "this is the passport". What stands between that and a stolen copy of someone's chip is whatever else is asked of the person: a face compared with the chip's photo (#4), the issuing source check, and the attested app.

As built after this audit:

- What the chip offers is taken from the signed security object, not from the app. Data group 15 in the signed list means Active Authentication; Chip Authentication keys in the signed data group 14 mean Chip Authentication.
- The server judges Active Authentication itself and ignores what the app says about it, so a phone that cannot check a chip's kind of key does not cause a refusal.
- Chip Authentication, and PACE with Chip Authentication Mapping, cannot be repeated by the server. For both it takes the attested app's word. The mapping is weaker still in one respect: a chip that uses it need not say so in any file the country signed (its key is in EF.CardSecurity), so the server learns of that check only from the app. It is recorded as its own `copy_check` value, `chip_authentication_mapping`, so that reads resting on it can be counted.
- A chip that offers a check and does not pass it is always refused.
- A chip that offers none is refused as `copy_check_unavailable` unless `passport_chip_without_copy_check_accepted` is true. It defaults to false, so **with defaults a U.S. passport like the one read would be refused.** Turning it on is the policy decision above and should not be made by an engineer.
- Every read records which case it was (`copy_check`: `active_authentication`, `chip_authentication`, `chip_authentication_mapping`, several joined by `+`, or `none`), so the share of reads with no copy check can be measured before deciding.

## Summary

The server can verify the document security object of the two public specimen chips it was given (data group hashes and the document signer's signature), and its own specs cover each signature scheme with generated keys. It has never verified a chip read by a phone, has no country certificates configured, and has no revocation lists. The largest gaps are not code: which master list to trust, how revocation lists arrive, what to do with a chip that cannot prove it is not a copy, and what a chip read is worth without a face comparison.

## 1. Cryptographic coverage of real documents

| Gap | State | Who |
| --- | --- | --- |
| Document signer signatures: RSA PKCS#1 v1.5, RSASSA-PSS, ECDSA, each with SHA-1, SHA-224, SHA-256, SHA-384 and SHA-512 | Done, untested on real inputs beyond two specimens (section 14). Specs sign with generated keys for RSA v1.5, PSS and ECDSA | Here for vectors; passport and phone for real coverage |
| ECDSA keys with the curve written out in full (explicit parameters), which many countries use | Done, untested on real inputs. The curve is matched to a named curve and the key rebuilt. Every parameter is compared: prime, both coefficients, generator, order and cofactor | Here |
| Curves accepted: P-224, P-256, P-384, P-521, brainpoolP224r1 to P512r1. Brainpool "t" curves, secp256k1 and anything else are refused as `unsupported` | Done, verified by spec | Team to confirm the list against the master list in use |
| DSA document signers | Not done. Doc 9303 allows DSA; refused as `unsupported` | Team to decide whether any accepted country still uses it |
| SHA-1 in the security object or its signature | Accepted. Older documents that are still valid use it. No minimum is enforced | Team: policy |
| Minimum key sizes (RSA below 2048 bits, curves below 224 bits) | Not enforced | Team: policy |
| LDS versions: security object version 0 and version 1 (with the LDS version information) | Version 1's extra field is ignored, which is harmless. Untested on a version 1 document | Passport and phone |
| Security object variants: wrapped in tag `77` or bare; signer named by issuer and serial or by key identifier; with or without signed attributes; content in one octet string or in parts | Done, untested on real inputs beyond the specimens, which use issuer and serial with signed attributes | Passport and phone |
| The signer's certificate is the one the signer information names | Done, verified by spec. A security object whose signer names a certificate that is not included is refused | Here |
| Digest named in the signed attributes agrees with the signer information; exactly one signer | Done, verified by spec | Here |
| Active Authentication: RSA (ISO/IEC 9796-2 scheme 1, SHA-1 to SHA-512 trailers) and ECDSA plain signatures | Done, untested on real inputs. No real chip has signed a challenge for this code | Passport and phone |
| Chip Authentication and PACE with Chip Authentication Mapping | Not verified by the server. They are settled between the phone and the chip, and the server takes the attested app's word in `device.clone_checks`, whose entry names are fixed in one place, `PassportChip::CopyChecks::METHODS`: `Active Authentication` (ignored; the server checks the signature), `Chip Authentication` and `Chip Authentication mapping`. The policy is verified by spec in plain Ruby | Team: accept that trust, or design a transcript the server can check |
| A chip whose security object lists data group 15 or 14 but whose read leaves it out | Done, verified by spec: refused as `data_group_missing`. Before this audit the signature check was skipped whenever the app left data group 15 out | Here |

### What U.S. passports support

Nothing below is confirmed by the State Department, the Government Publishing Office or ICAO. Two searches of public sources on 2026-12-16 found no official statement of which protocols U.S. e-passports implement, by generation or at all.

| Source | What it says | How solid |
| --- | --- | --- |
| The `dmrtd` open-source reader's passport support table | U.S. e-passports use Basic Access Control and implement neither PACE nor Active Authentication | Weak. Third party, no citation, no issue years |
| One read of one real U.S. passport by the app's author | Basic Access Control; no data group 14, no data group 15 | One first-hand observation, relayed to me. True of that book only |
| ICAO Doc 9303 part 11 | Active Authentication, Chip Authentication and PACE are optional for an issuing State | Solid, and says nothing about the U.S. |
| Whether the Next Generation Passport (issued from 2021) added PACE or Chip Authentication | Not found | Unknown |

| Gap | State | Who |
| --- | --- | --- |
| Policy for a chip that offers no copy check | Built both ways behind `passport_chip_without_copy_check_accepted` (default false: refuse). Done, verified by spec at the service level; the controller specs for it are written and have not run | Team: policy |
| Confirm what U.S. books support, by generation | Not done | Team, with the State Department |
| Measure it | `copy_check` on `idv_passport_chip_read_submitted` | Team, once reads exist |

## 2. Country certificates (CSCA master list)

| Gap | State | Who |
| --- | --- | --- |
| Which master list is authoritative | Not decided. No certificate is configured, so every read is refused as `untrusted` until one is. Candidates are the ICAO PKD master list, a national master list, or certificates received from the State Department | Team |
| ICAO's download terms | The ICAO master list page puts the download behind terms and conditions that I have not accepted and have not evaluated for this use. Nothing was downloaded from it | Team, with counsel |
| Verifying a master list before using it | Done, untested on real inputs. The list's signature is checked and its signer must chain to a configured publisher root. A list that fails is refused whole | Here; a real list needs the Team's choice above |
| Link certificates | Done, untested on real inputs. A link certificate is kept when a certificate already accepted, or an expired self-signed one from the same list, signed it | Passport and phone, with a real list |
| Refresh | A rake task, `passport_chip:refresh_master_lists`, run by hand. No schedule, no alert when it has not run | Team: runbook |
| Rake task failure behaviour | Done, no spec. A missing file raises before anything is written; an unset destination or an empty result now aborts with a non-zero status and leaves the existing bundle in place. The new bundle is written to a temporary file and renamed | Here |
| Stale bundle | Done, verified by spec. `passport_chip_csca_bundle_max_age_days` (default 0, off). When set and the bundle file is older, its certificates are not used and reads fail as `untrusted`; the read event carries `trust_bundle_age_days` | Team: choose the number |
| Certificate checks on the country certificate: CA basic constraint, key usage | Done, verified by spec. Applied when the extension is present: a certificate that says it is not a CA, or whose key usage leaves out certificate signing, is not an issuer | Here |
| Document signer validity judged at the time of the read | A passport is valid for up to ten years and its signer's certificate for much less, so signer certificates of valid passports are routinely past their end date. `passport_chip_expired_signer_accepted` (default false) accepts a signer certificate that has expired, never one not yet valid, and never an expired country certificate chain that has no link | Team: policy. Doc 9303 part 12 describes the private key usage period; the right rule is probably "the signer was valid when the document was issued", which needs the issue date, and the chip's DG12 is optional |
| Revocation lists | Not sourced. `passport_chip_revocation_lists` is empty. Countries publish CRLs through the PKD and their own sites | Team |
| Revocation list freshness | Done, verified by spec. A list past its next update is ignored and counted as missing | Here |
| A signer whose country has no usable revocation list | Done, verified by spec. `passport_chip_revocation_required` (default false). When true the read is refused as `revocation_unavailable`. When false it passes and the event says `revocation_checked: false` | Team: policy |
| Revocation of a country certificate itself | Not done beyond removing it from configuration | Team: runbook |

## 3. Nonce lifetime, replay and binding

| Gap | State | Who |
| --- | --- | --- |
| Lifetime | Five minutes (`AppAttestation::RequestVerifier::CHALLENGE_TTL`). Done, verified by spec | Here |
| Single use | The nonce is deleted on the first post that presents it, pass or fail. Done, verified by spec: a second post with the same nonce is refused as `nonce` | Here |
| Bound to the capture session | The nonce is stored with the capture session's identifier and refused for another. Done, verified by spec | Here |
| Bound to the request | The attestation's signed client data carries the nonce, the method, the path and the SHA-256 of the body. Done, verified by spec | Here |
| Bound to the chip | Only when the chip has Active Authentication: the challenge it signs is derived from the nonce. Otherwise nothing ties the chip's files to this request, which is the clone question above | Team |
| Bound to the signed-in person | Indirect. The capture session belongs to the person who started it in the browser, and whoever holds the link can complete it, as with the existing phone hand-off. `passport_chip_account_hint_enabled` shows the app a masked email so a person sent a link by someone else can notice | Team: is the hint enough, and should it default to on |
| Where the nonce lives | In the Rails session, so the app must keep the session cookie between the `GET` and the `POST`. A server-side store keyed by capture session would remove that dependence | Here, later |
| A forwarded or re-opened link | Done; specs written, not yet run under Rails. The first client to ask for a nonce claims the capture session: a random token is stored beside the rate limits (Redis, `SET NX`, for the capture session's lifetime) and named in that client's session cookie. A `GET` from any other client answers 409 `{"error":"claimed"}`, and a `POST` must come from the claiming client. A client keeps a claim for each capture session it claimed, so claiming a second does not lock it out of the first. A person whose app loses its cookies starts again from the browser, which makes a new capture session | Here |
| Binding the claim to the attested app key instead of a cookie | Not done. The nonce `GET` carries no attestation today (the attestation's challenge is the nonce it returns). It would need a second challenge | Here, later |
| The steps after the read (selfie and passkey, #4) | Done on #4; specs written, not yet run under Rails. They answer 503, 426 and 409 as the read does, and only the client that claimed the capture session with its chip read may use them; they never make a claim themselves | Here |
| A capture session that is cancelled, expired or replaced | Refused with 404 or 410. Done, verified by spec | Here |
| Comparing the face with the chip portrait through Amazon Rekognition (#4) | Written behind `face_match_adapter: aws_rekognition`; the default stays `none`, which refuses. The server opens the liveness session, keeps its identifier (Redis, three minutes, taken once), hands the app credentials from `sts:AssumeRole` that carry a session policy allowing only `rekognition:StartFaceLivenessSession`, reads the result itself and calls `CompareFaces`. It refuses unless the region, the app's role and both thresholds are set. Adapter specs run in plain Ruby against the SDK's stubbed responses (32 examples with the result specs, 0 failures, 2026-12-16, with `aws-sdk-rekognition` 1.100.0 beside the machine's older `aws-sdk-core`); the controller specs are written and have not run. AWS has never been called. `Gemfile.lock` was edited by hand to add `aws-sdk-rekognition` 1.125.0 and `bundle install` has not run | Team: vendor, authorisation of the service and region, thresholds and their evidence, the consent wording, retention, and whether the app may hold any vendor credential |
| A JPEG 2000 chip portrait with a vendor that takes JPEG and PNG only | Not done. The Rekognition adapter takes a converter and has none by default, so a JPEG 2000 portrait is refused as unavailable. Decoding an untrusted JPEG 2000 file needs a confined decoder | Team |

## 4. Device attestation

| Gap | State | Who |
| --- | --- | --- |
| Depth on iOS (App Attest): certificate chain to Apple's root, nonce extension, key identifier, app identifier, environment, counter | Done, untested on real inputs. Only chains made for the specs have been through it. The native module has never been compiled into an app | Passport and phone |
| Depth on Android (key attestation): chain to configured roots, package and signing digest | Done, untested on real inputs. Revocation of attestation keys (Google's status list) is not checked | Here for the status list design; phone for the rest |
| Failure policy | Closed. No attestation header, or one that fails, is refused as `attestation` and nothing is verified or stored. Done, verified by spec | Here |
| Counter regressions and cloned app keys | iOS counter must increase. Done, verified by spec | Here |
| Fraud signals from the platform (App Attest risk metric, Play Integrity verdicts) | Not used | Team |
| What attestation does not show | That the phone is not jailbroken in a way the platform missed, or that the person holding it is the passport's holder | Team: accepted limits |

## 5. Rate limits and attempt counting

| Gap | State | Who |
| --- | --- | --- |
| Shared counter with document capture | The read uses the `idv_doc_auth` limiter of the person the capture session belongs to. Done, verified by spec | Here |
| What counts | A read that reached verification, pass or fail. A request refused for attestation or nonce does not count, so someone who only knows a capture session identifier cannot spend its owner's attempts | Team: confirm |
| Nonce requests (`GET`) | Not limited beyond the capture session's own lifetime and whatever the platform's request limiting does | Here, if wanted |
| Limit reached | 429 `{"error":"rate_limited"}`. The browser's polling page shows the existing rate-limited page | Done, verified by spec |
| Attempts API events for chip reads | Not done. The existing attempts events for document capture are not sent for a chip read | Team |

## 6. Logging and analytics

Every event and log line on the path was read for personal data.

| Event | Fields | Personal data |
| --- | --- | --- |
| `idv_passport_chip_offered` | placement, platform, flow_path | None |
| `idv_passport_chip_visited` | placement, flow_path and the like | None |
| `idv_passport_chip_left` | placement, flow_path, via | None |
| `idv_passport_chip_read_requested` | none | None |
| `idv_passport_chip_read_refused_claimed` | none | None |
| `idv_passport_chip_read_submitted` | success, error, attested, access, submit_attempts, and after this audit `copy_check`, `revocation_checked`, `trust_bundle_age_days`, `signature_scheme`, `app_version` | None. `access` was free text from the app and is now recorded only when it is exactly `PACE` or `BAC`; `app_version` only when it is digits and dots |
| `idv_passport_chip_digital_id_submitted` | success, error, format | None |
| `app_attestation_verified` | success, platform, enrolled, error | None |

| Gap | State | Who |
| --- | --- | --- |
| Issuing country in events | Removed earlier; not logged | Done |
| The document signer's issuer name | Stored with the capture result as `document_signer_issuer`. It names a country's signing authority, not a person. It is not in any event | Team: confirm it may be kept |
| Request parameters in Rails logs | The repository filters every parameter that is not on its short allowlist of safe keys (`config/initializers/filter_parameter_logging.rb`), and none of this path's parameters is on it | Done, by reading; no spec |
| Exceptions | Parsing errors are turned into error codes and nothing from the document is put in an exception message. A stack overflow from deep nesting is now prevented by a size limit and caught | Done, verified by spec |
| Rake task output | Counts and reasons only | Done |
| Sources of truth for a fraud analyst | The events above carry an error code and no document identifier, so two failed reads of the same document cannot be linked | Team: decide whether a keyed hash of the document number is wanted, and under what privacy review |

## 7. Storage

| Gap | State | Who |
| --- | --- | --- |
| What is kept from the chip | The fields of the machine readable zone (names, date of birth, sex, document number, expiry, issuing country, nationality) and the zone's text, as `Pii::Passport`, in the capture session result | Same store, encryption and lifetime as a photographed passport: `EncryptedRedisStructStorage`, expiring with `doc_capture_request_valid_for_minutes` |
| The security object and raw data groups | Not kept after the request | Done |
| The portrait (data group 2) | Not kept by this branch. The selfie branch (#4) holds it only long enough to compare | See #4 |
| A vendor's liveness session (#4, Rekognition adapter) | The session identifier only, in Redis for three minutes, deleted when read. No audit images are requested and no bucket is configured, so pictures come back to the server as bytes and are not stored by it. The similarity and liveness scores go to the `idv_passport_chip_selfie_submitted` event. What the vendor keeps is the vendor's terms: AWS says inputs may be used to improve its services unless an AWS Organizations AI opt-out policy is set | Team: confirm scores may be logged; set the opt-out |
| Evidence for a later dispute | Because the security object is not kept, a later reviewer cannot re-verify a read | Team: policy, against data minimisation |
| Attested app keys | `app_attestation_keys`: platform, key identifier, public key, app identifier, counter, last use. Not tied to an account. No retention rule | Team: retention |

## 8. Failures, fraud and review

| Gap | State | Who |
| --- | --- | --- |
| Error codes the app can act on | With HTTP 422 and `verified: false`: `attestation`, `nonce`, `clone_check`, `copy_check_unavailable`, `portrait_missing`, `data_group_missing`, `data_group_hash`, `malformed`, `signature`, `unsupported`, `unsupported_key`, `untrusted`, `expired_certificate`, `revocation_unavailable`, `revoked`, `mrz`, `unsupported_document`, `expired_document`, `active_authentication`. On their own status: 404 `not_found`, 409 `claimed`, 410 `cancelled`, 426 `upgrade_required`, 429 `rate_limited`, 503 `unavailable`. The app should treat a code it does not know as a refusal | Done |
| A failed read reaches the browser | A failed result is stored on the capture session and the polling page moves the person on as for a failed photograph | Done, verified by spec |
| Fraud review | Not done. A read refused as `revoked`, `untrusted`, `signature`, `data_group_hash`, `clone_check` or `active_authentication` is an event and a stored failure. Nothing routes it to the fraud review queue or marks the profile | Team |
| Issuing source check | The same State Department MRZ request a photographed passport gets, through the existing client. Never called from here; the mock is used in development | Team, with the real client's credentials in a test environment |
| What a chip read alone amounts to | A verified document with no face comparison. It is stored without a selfie, so it completes verification only where no facial match is required | Team: policy |

## 9. Feature flags, kill switch and minimum app version

| Gap | State | Who |
| --- | --- | --- |
| Flags | `passport_chip_in_app_enabled` and `native_app_attestation_enabled` together turn the path on. Both default to false | Done |
| Kill switch the app can act on | Done, verified by spec. With either flag off, `GET` and `POST /api/verify/passport_chip` answer 503 `{"error":"unavailable"}` and the website stops offering the choice. When on, the nonce `GET` carries `"app": {"available": true, "minimum_version": "…"}` (the version only when one is set). Specs written, not yet run under Rails | Here |
| Minimum app version | Done, verified by spec. `passport_chip_minimum_app_version` (default empty, no gate). The app sends `X-Login-App-Version`. Below the minimum, with no version, or with one that is not digits and dots, `GET` and `POST` answer 426 `{"error":"upgrade_required","minimum_version":"…","store_url":"…"}`. Versions compare as numbers, so 1.10.0 is newer than 1.4.0. Specs written, not yet run under Rails | Here; the app must send the header |
| Per-country or per-signer block | Not done. A country is turned off by removing its certificate from the trust configuration | Team: whether a faster switch is wanted |
| Flag changes need a deploy or restart | As for every `IdentityConfig` value, and the A/B percentages are read at boot | Team: runbook |

## 10. Accessibility and languages

| Gap | State | Who |
| --- | --- | --- |
| Pages | Built from the existing design system components. Looked at on screen at phone and desktop sizes. No screen reader pass, no automated accessibility run (the repository's `:js` accessibility specs have not been run on these pages) | Here once a browser run is possible; Team for a real audit |
| Spanish, French and Chinese strings | Machine-written. They need review by the team's translators before anyone sees them | Team |
| Reading level and content review | Not done | Team |

## 11. Runbook items that do not exist yet

- How the trusted certificates are loaded, by whom, and how a change is reviewed.
- A schedule for refreshing the master list and the revocation lists, and an alert when either is stale.
- What to do when a country's certificate is compromised or withdrawn.
- How to turn the path off (the two flags above) and how long that takes to reach every host.
- What to watch: the rate of each error code on `idv_passport_chip_read_submitted`, `revocation_checked: false`, `trust_bundle_age_days`, and attestation failures by platform.
- How to raise the minimum app version, and how long to wait after a release before doing so.
- Who answers a person whose valid passport is refused, and what they are told.

## 12. Security review

| Gap | State | Who |
| --- | --- | --- |
| Size limits on untrusted input | Done, verified by spec. Security object at most 32 KB, each data group at most 256 KB, at most 16 data groups, 1 MB in total, numbers 1 to 16 only. Over the limit is `malformed` | Here |
| ASN.1 nesting | Done, verified by spec. `OpenSSL::ASN1.decode` recurses, and about a hundred thousand nested sequences overflow Ruby's stack; the size limit keeps nesting far below that, and a `SystemStackError` is caught and reported as `malformed` | Here |
| Truncated, padded and malformed structures | Done, verified by fuzz-style specs: every truncation of a valid security object, 200 random inputs, trailing bytes and 2,000 nested sequences end in an error code, never an exception. A single changed byte is accepted only outside what the country signed | Here |
| Strictness outside the signed content | Not done. The parser reads the structure by position and does not check every tag, so a security object with, say, a SET where a SEQUENCE belongs in an unsigned field still verifies. Nothing the signature covers can change this way (spec), but a strict DER and schema check would be tidier | Here, later |
| Time limit | Not done. Verification is a handful of hash and signature operations on bounded input; no timeout wraps it | Here, if wanted |
| Parameter handling | `data_groups` is read with `to_unsafe_h` on purpose: its keys are data group numbers. Keys are converted to integers and limited to 1 to 16; values are Base64 text. Nothing from the request reaches a query, a file path or a template | Done |
| CSRF | The `POST` skips the authenticity token because it carries no signed-in cookie and must carry a verified attestation over the request body | Team: review the reasoning |
| Brakeman | Not run. The bundle could not be installed (section 13) | Here, with disk space |
| Dependency review | No gem or package is added by this branch | Done |

## 13. What has run

See "What ran and what did not" in the pull request for the list by commit. In short: the service specs for the verifier run in plain Ruby against the real classes (104 examples, 0 failures on 2026-12-16); the controller, request and feature specs last ran under Rails at an earlier commit, and the ones this audit added or changed have not run at all, because the machine had 2 GB of free disk and the bundle needs more than that to install; the whole suite, the browser-driven feature specs, Brakeman and the full RuboCop configuration have never run on this branch.

## 14. Verification against public specimen data

No real passport data was used. Two specimen chips were read from the samples folder of a public mirror of the JMRTD project (`E3V3A/JMRTD`, `abandoned/passporthostapi-test/samples`). JMRTD is licensed LGPL 3.0; the mirror's samples folder carries no licence of its own and the specimens originate from the German and Dutch issuers' test material, so the files are **not** committed here. They were fetched to a scratch directory, run through the verifier, and deleted.

| Specimen | Signer | Result |
| --- | --- | --- |
| `bsi2008` (German specimen, holder "Erika Mustermann") | ECDSA with SHA-1, document signer under "CSCA BDR TEST 19.09.07" | Security object parsed; hashes of data groups 1, 2, 3 and 14 match; signature verifies; MRZ parses with correct check digits |
| `loes2006` (Dutch specimen, holder "Loes Meulendijk") | RSA PKCS#1 v1.5 with SHA-256, "DS Test" under "CSCA Test", Sdu Identification | Security object parsed; hashes of data groups 1, 2 and 15 match; signature verifies; MRZ parses; the Active Authentication key in data group 15 is read as RSA 1024 |

What these did not show: the chain to a country certificate (the test country certificates are not in the samples), revocation, Active Authentication (no chip to sign a challenge), RSASSA-PSS or explicit-curve documents, and anything about a document issued after 2008. Both specimens are long expired, so the whole verifier refuses them as expired at today's date, correctly.

A third file in the same folder is a security object that appears to come from an issued passport. It holds hashes and a signer certificate, not personal fields, but it is not specimen data, so it was deleted and is not part of these results.

## Sources

- ICAO Doc 9303, parts 10, 11 and 12: https://www.icao.int/publications/doc-series/doc-9303
- ICAO master list page and its terms: https://www.icao.int/icao-pkd/icao-master-list
- BSI TR-03110 and TR-03111 (Chip Authentication, plain ECDSA signatures): https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Technische-Richtlinien/TR-nach-Thema-sortiert/tr03110/tr-03110.html
- `dmrtd` passport model support table (third party, unverified): https://privacybydesign.github.io/dmrtd/library/support
- JMRTD: https://jmrtd.org and its certificates page https://jmrtd.org/certificates.shtml
