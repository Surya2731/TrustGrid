# ADR 0021: Credential reuse across environments (IDN-15)

Status: accepted, 2026-12-25

## Context

The same secret in production and staging means that the weakest environment opens the strongest one. Finding that needs a comparison of secrets, and a security tool must never hold the secrets it compares.

## Decisions

| # | Decision | Why |
|---|---|---|
| 1 | Only a fingerprint is accepted: a SHA-256 hash, stored as lower-case hex (`credentials.fingerprint`, migration 0019). Anything that is not a hash is refused and never reaches the database; a test proves it | The tool cannot leak what it never held |
| 2 | The API never returns a whole fingerprint, only enough to tell two apart | A fingerprint of a weak secret can be guessed |
| 3 | Each credential has an environment, normalised (`prod`, `production` and `live` are one thing; blank is unknown) | Words differ between teams |
| 4 | The same fingerprint in two environments is `cross_environment`; on two systems, or with two identities in one system, it is reuse. Unknown environment never makes it cross-environment; two production credentials are not | Unknown is not read as bad |
| 5 | A deactivated credential is not reuse; credentials with no fingerprint are not compared; organizations are never compared with each other | |
| 6 | Critical when a holder is privileged, else high; groups come worst first, in a stable order. With no fingerprints the summary says "unknown", not "clean" | |
| 7 | Endpoints: `GET /identities/reused-credentials` and `/identities/reuse-summary` | |

## Known limits

- It compares fingerprints you supply; it does not compute them from live secrets, and it cannot see a secret that was changed slightly between environments.
- A breach-list check (DR-008) is not built.
