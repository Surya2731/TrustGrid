# ADR-0050: Passkeys / FIDO2 WebAuthn Phishing-Resistant MFA (FND-23)

- **Status:** Accepted
- **Date:** 2026-12-30
- **Feature:** `FND-23`

## Context

TOTP codes (`FND-13`) can be phished via real-time adversary-in-the-middle proxies. Enterprise customers require WebAuthn / FIDO2 passkeys (hardware security keys and platform authenticators) bound cryptographically to TRUSTGRID's exact origin and Relying Party ID.

## Decision

1. **Zero-extra-dependency standards-compliant verifier (`auth/webauthn.py`):**
   - Uses `cryptography` to verify WebAuthn Level 2 ceremonies for ES256 (`-7`, ECDSA P-256 + SHA-256, DER and raw 64-byte IEEE P1363), EdDSA (`-8`, Ed25519), and RS256 (`-257`, RSA PKCS#1v1.5 + SHA-256).
   - Verifies exact `origin` membership in `TRUSTGRID_WEBAUTHN_ORIGINS`, constant-time `rpIdHash == SHA-256(rp_id)` match, User Present (`UP`) flag, single-use time-bounded challenge consumption (`webauthn_challenges`), and monotonic `sign_count` clone detection.
2. **Database tables (`0040_passkeys`):**
   - `user_passkeys` stores SPKI public-key PEM, COSE algorithm, credential ID, `sign_count`, `aaguid`, and `transports` (cascading delete with `users`).
   - `webauthn_challenges` stores single-use challenges with expiry and `used_at`.
3. **MFA & policy integration:**
   - Registering a passkey enables `user.mfa_enabled = True`, clearing `mfa_enrolment_required` for both role-mandated and per-organization `require_mfa` policies (`FND-24`).
   - Removing the user's last passkey reverts `mfa_enabled` unless a confirmed TOTP secret remains.
   - Passkey sign-in enforces portal matching and organization IP allowlists (`FND-24`), issues normal session tokens with `mfa=True`, and is rate-limited under `SIGN_IN`.

## Consequences

- Operators deploying behind custom domains set `TRUSTGRID_WEBAUTHN_RP_ID` and `TRUSTGRID_WEBAUTHN_ORIGINS` to their production hostname and origin.
- Cloned authenticators whose `sign_count` fails to advance are refused and logged as `auth.failed_attempt`.
