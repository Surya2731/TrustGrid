# Manual test report: IDN-07 MFA coverage and strength (2026-11-18)

Build: `make ci` green (1159 tests, 98.74% coverage, ruff, mypy strict, bandit).
Run on a live uvicorn server with a throwaway database. 10 identities were imported as `entra_id` (JSON), two were given an administrator role, then an Entra registration report was imported as MFA.

## 1. Live check (MT-S1-15)

| Account (what it was built to be) | Result | Right? |
|---|---|---|
| Admin Nick: administrator role, only a temporary access pass | listed **high** `mfa.none` (a temporary access pass is not MFA) | yes |
| Admin Tom: administrator role, authenticator app and a phone | listed **medium** `mfa.admin_not_phishing_resistant`, best method totp; methods totp (standard), sms (weak) | yes |
| Nora: no methods | listed **medium** `mfa.none` | yes |
| Sam: mobile phone only | listed **low** `mfa.weak`, best method sms | yes |
| Olive: disabled, no methods | listed **low** `mfa.none`, enabled false | yes |
| Fiona: security key, push, phone; Admin Fay: security key; Tom Totp: app | not listed | yes |
| Nina: in no registration row | not listed; `unknown` | yes |
| Service principal with an empty list | ignored: not a human identity | yes |
| A row for a user that was never imported | reported as row 10, `unknown_identity`; 12 methods created from the other 9 rows | yes |
| The same file again | 0 created, 12 unchanged | yes |
| Summary | 8 applicable (enabled, not a machine), 7 known, 1 unknown; 5 with MFA, 2 without; coverage 71.4%, reported 87.5%; by method fido2 2, totp 2, sms 1, none 2 | yes (hand count) |

The server log contains no names, user principal names or ids.

## 2. Other checks

| Check | Result |
|---|---|
| Ranking | Security key and passkey rank highest, SMS lowest; each method maps to its tier |
| Privilege | From an admin-like login, an administrator role in force, an all-actions permission |
| Later files | A real method replaces `none`; `active=false` turns a method off and the next best one decides |
| AWS credential report | `mfa_active` true is method other (standard; flagged only for privileged), false is none, N/A is reported as a missing method; the report needs the `mfa_active` column |
| Layout options | A wrong source format, a source tag on our own layout and JSON for the AWS report are refused with 422 |
| Purging a dataset | Its MFA methods go with its identities |
| Importers for permissions, roles and credentials after the shared code gained MFA and export readers | All their tests still pass |
| Speed | 20,000 identities, 22,579 MFA rows: gaps (5,047 findings) about 1.0 s, summary about 0.4 s. 100,000 identities, 112,762 rows: gaps (25,123 findings) about 5.5 s, summary about 2.1 s |

## 3. Findings

| ID | Finding | Status |
|---|---|---|
| F1 | No MFA data existed | Built: `mfa_methods` table (migration 0012), `import_type=mfa`, the AWS and Entra readers. See ADR 0008 |
| F2 | The plan lists one combined `/identities/summary` | Not built: three focused endpoints instead; the combined one waits for the dashboard |
| F3 | AWS only says whether MFA is on | Recorded as method `other`; flagged only for privileged identities |
| F4 | Entra's passwordless Authenticator is stronger than push | Counted as push (weak) on purpose |
| F5 | The first CI run of this feature was lost when the session ended | Re-run in full: 1159 passed |

## 4. Not done / carried forward

- MT-S1-15b: a real Entra or AWS export is owner-run.
- No transform for Okta, Google Workspace or Duo yet.
- Conditional access and per-sign-in MFA use are not read.
- No UI (UI-03). IDN-11 will fold IDN-03 to IDN-07 into one risk view.
- D-S1-01, D-S1-02 and W3 to W8 are unchanged.
