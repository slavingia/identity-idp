# Sealed facts

A sketch, behind `sealed_facts_enabled` and off by default. Nothing here has been run: the specs were written without a working Ruby environment for this repository, and the routes have never answered a request. Read it as a proposal in code.

## What it is for

An agency's app shows a person a figure the agency already holds, such as last year's adjusted gross income. The person wants to prove that the figure is under a limit to someone else, without showing the figure, and without the agency learning where they proved it.

The app seals the figure on the phone. A seal is a Pedersen commitment on P-256: it hides the figure and cannot be opened to a different one. Login.gov signs the seal. The person's wallet can then prove things about the sealed figure to a checker, who needs only Login.gov's public key.

Login.gov is never sent the figure. It cannot learn it from a seal. It is not contacted when a proof is shown.

## What Login.gov vouches for

Not the figure. Login.gov cannot tell a true seal from a false one.

It vouches for who asked: a person whose identity is verified, signed in to a service provider that is listed for the fact, through an attested copy of that service provider's own app. The app reads the figure and seals it, so the app being genuine is what the whole thing rests on. `SealedFacts::AppCheck` is that check. Do not turn `sealed_facts_require_app_attestation` off outside a test.

## Routes

| Route | Caller | |
| --- | --- | --- |
| `POST /api/sealed_facts/challenge` | The agency's app, with its access token | A challenge to attest against. Nothing is stored: `SealedFacts::Challenge` signs the time and the token it was issued to. |
| `POST /api/sealed_facts/seals` | The agency's app, with its access token and `X-Login-App-Attestation` | Signs the seals. |
| `GET /api/sealed_facts/keys` | Anyone, from any origin | The issuer and the public key. |

### Signing

```
POST /api/sealed_facts/seals
Authorization: Bearer <access token>
X-Login-App-Attestation: v1.<payload>

{"fact":"agi","year":2025,"status":"joint","seals":["<33-byte compressed P-256 point, base64url>", ...]}
```
| `fact` | What the agency's app sealed | `year` | `status` |
| --- | --- | --- | --- |
| `agi` | Adjusted gross income, in whole dollars | The tax year | `single` or `joint` |
| `ssa_earnings` | Earnings on the Social Security record, in whole dollars | The earnings year | `current` |
| `va_rating` | Combined disability rating, as a percentage | The current year | `current` |
| `medicare_b` | 1 if enrolled in Medicare Part B | The current year | `current` |
| `medicaid_ut` | 1 if covered by Utah Medicaid | The current year | `current` |

A status that is not listed for the fact is refused. A yes-or-no fact is a 1, proved to be at least 1, so the same seal and proof serve every fact.


```
{"tokens":["<compact JWS>", ...],"expires_at":1800144000}
```

Each token is a compact JWS signed with ES256.

```
header   {"alg":"ES256","typ":"sealed-fact+jwt","kid":"<key id>"}
claims   {"iss":"<root URL>","fact":"agi","year":2025,"status":"joint","seal":"<as sent>","iat":<day>,"exp":<day + 30 days>}
```

The key order is fixed and a checker rebuilds these bytes exactly, so `SealedFacts::Signer` writes them with `JSON.generate` and never `to_json`. `iat` is midnight UTC of the day of signing, so the date cannot tell two people's seals apart, or two of one person's.

Refusals are `{"error":"<code>"}`:

| Status | Code | When |
| --- | --- | --- |
| 401 | `invalid_token` | No access token, or one that is unknown, expired or not bound as its client requires |
| 403 | `fact_not_allowed` | The service provider is not listed, or not for this fact |
| 403 | `identity_not_verified` | The session was not started as a verified one, or the person has no active profile |
| 403 | `app_not_attested` | The attestation is missing, refused, for another request, or from an app that is not the sealer's |
| 422 | `seal_invalid` | A seal that is not a point on the curve, a year or return type out of range, or any field that does not belong |
| 429 | `rate_limited` | Four signing requests in a day, by default |

A request that carries any field other than the four above is refused, so an app that sent the figure by mistake finds out at once. The event that records the refusal holds none of the request’s other fields.

## Configuration

```yaml
sealed_facts_enabled: true
sealed_facts_signing_key: |
  -----BEGIN EC PRIVATE KEY-----
  ...
sealed_facts_sealers: |
  {
    "urn:gov:gsa:openidconnect.profiles:sp:sso:example:tax-app": {
      "facts": ["agi"],
      "ios_app_ids": ["TEAMID.gov.example.taxapp"],
      "android_apps": [{ "package_name": "gov.example.taxapp", "sha256_cert_fingerprints": ["AB:CD:..."] }]
    }
  }
```

The key is kept for seals alone, so a seal can never be taken for an ID token. In production it belongs with the other signing keys in `AppArtifacts`, and a second key has to be listed for a time when it is rotated. Neither is built.

## What is logged

`sealed_facts_seals_signed` records the service provider, the fact's name, the year, how many seals were signed and why a request was refused. It does not record a seal, and the event is not tied to the person. The rate limit counts requests against the person in Redis for a day.

## What is not here

- **A review.** The proof a wallet builds on a seal is a Bulletproofs range proof written for a design concept in [slavingia/gsa](https://github.com/slavingia/gsa/blob/main/expo/SEALED.md). Nobody has reviewed it. No NIST standard covers range proofs. This route signs a point on a curve and is indifferent to what is later proved about it, but it should not ship before the whole design has been looked at by people who do this for a living.
- **Unlinkable signatures.** Login.gov signs each seal and could recognise one if a checker sent it back. Nothing does. Making it impossible needs a blind or anonymous-credential signature.
- **Any agency's agreement.** `SealedFacts::Signer::FACTS` lists five facts so that one flow can be shown to five agencies: `agi` (IRS), `ssa_earnings` (Social Security), `va_rating` (VA), `medicare_b` (Medicare) and `medicaid_ut` (Utah's Medicaid agency). None of them has been asked, and none has an app that seals anything. A fact is only signed for a service provider whose `sealed_facts_sealers` entry lists it, so with the default `{}` nothing is signed for anyone.
- **A legal reading.** Whether a seal made by an agency's app from return information, and a signature on it from Login.gov, fit 26 U.S.C. 6103 has not been put to counsel.
- **The stored key's app on Login.gov's own routes.** `AppAttestation::RequestVerifier` now refuses a stored key from an app that is not one of the apps named for the request. Without named apps it behaves as before and finds a stored key by its id alone.
