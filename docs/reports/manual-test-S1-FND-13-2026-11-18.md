# Manual test report: account security, passwords, MFA and sessions (FND-13), 2026-11-18

Build: `make ci` green (1302 tests, 98.44% coverage, ruff, mypy strict, bandit), with a new dependency, `cryptography`.
Run on a live uvicorn server with a throwaway database and four users made on the command line. Authenticator codes were generated with the product's own TOTP code, which is checked against the RFC 6238 test vectors; no real authenticator app was used.

## 1. Live check (MT-S1-15h, MT-S1-15i)

| Check | Result | Right? |
|---|---|---|
| Admin starts MFA setup | secret of 32 characters, an `otpauth://totp/TRUSTGRID:...` address, 8 recovery codes | yes |
| Sign in before confirming | tokens, no code needed | yes |
| Confirm with a wrong code; with a right one | 401; then MFA on | yes |
| Set up again now | 409 | yes |
| Sign in with MFA on | the answer holds only `challenge_token`, `expires_in`, `mfa_required`; no tokens | yes |
| The challenge used as an access token | 401 | yes |
| Verify with a right code (the next time step) | tokens | yes |
| The same code again | 401 "Invalid or expired code" | yes |
| A recovery code; the same recovery code again | tokens; then 401 | yes |
| Another user: 4 wrong codes, then 2 more | 401 x4, then 429 and 429 | yes |
| That user's right code while locked | 429 | yes |
| Admin resets another user's password | a 22-character temporary password; their old session 401; their old password refused | yes |
| That user signs in with the temporary password | identities: `password_change_required`; `/users/me`: 200 | yes |
| They change the password | 204; identities 200 | yes |
| Their sessions: list, then end the other one | one is `current`; 204; the other's token 401; the current one 200 | yes |
| Admin resets a third user's MFA | `mfa_enabled` false; their old session 401; sign-in returns tokens directly | yes |
| The database file | two secrets stored, both starting `gAAAAA` (encrypted), neither containing the plaintext secret; 16 recovery hashes of 64 characters, none containing a plaintext code | yes |
| The server log, searched for every secret, recovery code, temporary password, `otpauth`, password and key phrase | 0 matches for each; events logged by user id only (`login_mfa_required`, `mfa_enabled`, `mfa_recovery_code_used`, `mfa_reset`, ...) | yes |

One line of the script did not test what it meant to: "analyst tries to reset MFA" used a token that had just been ended in the previous step, so it showed 401 rather than 403. The 403 for analyst, viewer and auditor is covered by `test_fnd_13_only_an_admin_resets_a_password`.

## 2. Other checks (tests)

| Check | Result |
|---|---|
| TOTP | matches the four RFC 6238 vectors; one step either side accepted, two refused; a used step and every earlier step refused; anything but six ASCII digits refused |
| Required by role | with `require_mfa_for=admin` an admin without MFA gets 403 `mfa_enrolment_required` on every permission route, can use `/users/me` and enrolment, and is open the moment enrolment is confirmed; other roles are unaffected |
| Settings | production refuses to start without a valid key (names the variable); the default required role is admin in production only; an unknown role in the list is refused |
| Secret box | round trip; a wrong key or a changed value does not open |
| Password step with MFA | a correct password does not reset the count of wrong codes, so signing in again does not give endless guesses |
| Migration 0014 | existing users get no MFA and no forced change; deleting a user removes their MFA rows; rollback restores the old schema and keeps the users |
| FND-05 public-route test | updated on purpose: `/auth/mfa/verify` is public (the caller has only a challenge) |

## 3. Found during the run

- Production start-up now needs the MFA key, so the "docs hidden in production" test needed one, and the FND-15 rollback test, which stepped back one migration, now names its target revision.
- Bandit flagged the literal `"bearer"` as a hardcoded password; the literal was removed.

## 4. Limits

- New dependency: `cryptography`. `uv.lock` was refreshed; `make audit` (needs internet) has not been run for it.
- Not run: a real authenticator app (MT-S1-15h) and a real `prod` start (MT-S1-15j).
- A user cannot turn off their own MFA or make new recovery codes; only an admin reset does it.
- No key rotation. Changing `TRUSTGRID_MFA_ENCRYPTION_KEY`, or the JWT secret in dev where the key is derived from it, makes stored secrets unreadable.
- TOTP only; every sign-in asks for a code; no per-address rate limit beyond the account lockout, which wrong codes and wrong passwords share.
- The session list shows sessions that were not revoked, so one whose refresh token has expired still appears.
- UI-15 (the screens) is not built.
