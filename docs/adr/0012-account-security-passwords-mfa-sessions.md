# ADR 0012: Account security: passwords, authenticator-app MFA and sessions (FND-13)

Status: accepted, 2026-11-18

## Context

The tool that audits other people's MFA must not run without its own. Application users could not change their password, had no second step, could not see or end their sessions, and an admin could not recover a locked-out colleague. D-10 asks for authenticator-app MFA, required for admins by default.

## Decisions

| Decision | Why |
|---|---|
| Change your own password: `POST /auth/password` (current and new). A wrong current password counts toward the same lockout as a wrong login (401, then 429). The new password must follow the policy and differ from the old one (422). Your other sessions end; this one stays. | A stolen session must not be able to change the password quietly, and a changed password must cut off other holders. |
| Admin reset: `POST /users/{id}/reset-password` returns a random temporary password once (`Cache-Control: no-store`), clears any lockout, ends all the user's sessions and forces a change. Until they set a new password only routes that need nothing but a sign-in work; everything else answers 403 `password_change_required`. | Recovery without the admin ever choosing, or later knowing, the real password. |
| TOTP (RFC 6238: SHA-1, 6 digits, 30 seconds), written with the standard library and checked against the RFC vectors. A code is accepted one step either side of now. The step used is recorded in one guarded UPDATE, so a code works once, and an earlier step is refused after a later one. | No extra dependency for 40 lines of maths; the replay rule is the part that needs care. |
| Setup (`POST /auth/mfa/setup`) returns the secret, an `otpauth://` address and 8 recovery codes once. MFA is in force only after `POST /auth/mfa/confirm` with a valid code. Setup again before confirming replaces the secret; after confirming it is a 409. | A mistyped QR code cannot lock the user out. |
| The secret is stored encrypted (Fernet, from the `cryptography` package, a new dependency) with `TRUSTGRID_MFA_ENCRYPTION_KEY`. Production refuses to start without a valid key. In dev and test, with none set, a key is derived from the JWT secret. A value that fails to decrypt is treated as "not valid" and logged by user id only. Recovery codes are stored only as a keyed hash (HMAC-SHA-256). | A copy of the database file alone does not reveal the secrets. |
| Login with MFA: `POST /auth/login` returns `mfa_required` and a 5-minute `challenge_token`, no tokens. `POST /auth/mfa/verify` (public, like login) takes the challenge and a code or a recovery code and returns the tokens. The challenge has a different purpose claim and no session, so it cannot be used as an access token. | Same token shape afterwards; nothing for a client to special-case except the extra step. |
| Wrong codes count toward the login lockout. The password step does not clear the failure count when MFA is on (only a full sign-in does). | Otherwise someone who knows the password could sign in again after every few guesses and try codes without limit. |
| Recovery codes: `abcde-12345`, 40 bits each, one use each, case, spaces and the dash ignored. | Typable; the lockout limits guessing. |
| MFA can be required by role: `TRUSTGRID_REQUIRE_MFA_FOR` (comma list of roles). Unset: admin in production, nobody in dev and test; set to empty: nobody. A user in such a role who has no MFA signs in but every route that needs a permission answers 403 `mfa_enrolment_required` until they enrol; the account, enrolment, password and session routes stay open. | D-10 says "required for admins by default" without breaking local development. |
| Once enrolment is confirmed the same session is open at once: confirming proved the app works. | No second login just after enrolling. |
| Sessions: `GET /auth/sessions` lists your live sessions (id, created, which is this one); `DELETE /auth/sessions/{id}` ends one of yours (404 for anyone else's, so ids reveal nothing). | The plan's list-and-revoke. |
| Admin MFA reset: `POST /users/{id}/reset-mfa` removes the secret and recovery codes, ends the user's sessions and is logged with the admin's id. The user shows `mfa_enabled` and `must_change_password` in the admin views. | Lost phone recovery. |
| New tables `user_mfa` and `mfa_recovery_codes`, and two flags on `users` (migration 0014). | |

## Known limits

- **New dependency:** `cryptography` (50.0.2 at the time of writing). `uv.lock` was refreshed by `uv run`; run `make audit` with internet access to check it.
- The key has no rotation procedure. Changing it makes every stored secret unreadable, so users would need an admin MFA reset. A dev database whose JWT secret changes loses its MFA the same way.
- There is no way for a user to turn their own MFA off or regenerate recovery codes; only an admin reset. Both are simple additions if wanted.
- TOTP only. No WebAuthn, no SMS, no push.
- The session list shows sessions that were not revoked; a session whose refresh token has expired still appears until it is revoked.
- A temporary password is shown to the admin in the API answer; the product sends nothing by email.
- No "remember this device": every sign-in with MFA asks for a code.
- The second step is rate limited only through the account lockout (5 attempts in 15 minutes shared with passwords). There is no per-address limit.
