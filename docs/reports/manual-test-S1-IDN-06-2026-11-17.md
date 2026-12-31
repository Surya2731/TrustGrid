# Manual test report: IDN-06 credential age and rotation (2026-11-17)

Build: 1084 tests pass, 98.75% coverage, ruff, mypy strict and bandit clean. (The first full run failed the bandit gate on a false positive: a hook parameter named `extra` matched a Django rule. Renamed, bandit re-run clean, the affected tests re-run.)
Run on a live uvicorn server with a throwaway database. An AWS credential report of 6 users was imported as identities (`aws_iam`), then as credentials.

## 1. Live check (MT-S1-14)

| Account (what it was built to be) | Result | Right? |
|---|---|---|
| admin-ops: login contains "admin", key 91 days old, last used yesterday; also a console password | listed **high**: "91 days old, older than the 90-day limit for a privileged identity; last used 1 days ago". Password `not_checked` | yes |
| admin-new: admin login, key 89 days | not listed; `ok` | yes |
| svc-a: key 179 days (ok) and a second key 181 days, never used | second key listed **medium**, limit 180, "never used", recommendation delete; the 179-day key is `ok` | yes |
| svc-b: key 800 days old but deactivated | not listed; `inactive` | yes |
| svc-c: active key with no dates (`N/A`) | not listed; `unknown` | yes |
| The root account row | nothing imported (no keys, password not supported) | yes |
| Counts | 6 report rows gave 7 credentials; the same file again: 0 created, 0 updated, 7 unchanged | yes |
| A file whose credential_id was an AWS secret access key | row 2 refused, `looks_like_secret`, nothing stored | yes |

The server log contains no user names, ARNs, key ids or the secret.

## 2. Other checks

| Check | Result |
|---|---|
| Boundary | 90 days is ok; 90 days and 1 second is overdue; 89 days 23:59:59 is ok |
| Two limits | Same 120-day key: not flagged for an ordinary identity (limit 180), flagged high for a privileged one (limit 90) |
| Privilege | From an admin-like login; from an administrator role in force (a role ending in 2 hours counts, an expired one does not); from an all-actions permission |
| Settings | The two limits change what is overdue, through the API; a limit of 0 is refused |
| Secrets | Eight secret shapes are refused and never echoed; ids, labels and thumbprints are accepted |
| Disabled identity | Severity low |
| Later files | Rotating a key (a newer date) clears the finding; a file without the date column leaves the date |
| Purging a dataset | Its credentials go with its identities |
| Importers for permissions and roles after sharing the code with credentials | All their tests still pass |
| Speed of the overdue list | 20,000 identities, 50,000 credentials, 16,675 findings: about 2.9 s. 100,000 identities, 250,000 credentials, 82,992 findings: about 12.9 s |

## 3. Findings

| ID | Finding | Status |
|---|---|---|
| F1 | No credential data existed | Built: `credentials` table (migration 0011), `import_type=credentials`, the AWS credential report, a second limit setting. See ADR 0007 |
| F2 | A credentials file is a place a secret could be pasted by mistake | Refused by a best-effort check; never echoed. Cannot catch every format, so the documentation says never to send secrets |
| F3 | The plan's data model had `fingerprint` and `mfa_method` on Credential | Not added: they belong to IDN-15 and IDN-07 and will be added then |
| F4 | "Older than" (this feature) and "N days or more" (IDN-03, IDN-04) differ | Follows each plan's wording; recorded in the ADR to confirm |
| F5 | Slow at the extreme: a third of all keys overdue at 100,000 identities took 12.9 s | Recorded as a limit; real estates have far fewer overdue keys |
| F6 | The reason reads "last used 1 days ago" | Cosmetic, same wording as IDN-05; left |

## 4. Not done / carried forward

- MT-S1-14b: a real AWS credential report is owner-run. Entra app secrets, GCP keys and AD password ages have no transform.
- Certificate expiry is not judged (age only).
- The generator creates no credentials, so demo data shows none.
- No UI (UI-03). IDN-11 will fold IDN-03 to IDN-06 into one risk view.
- D-S1-01, D-S1-02 and W3 to W8 are unchanged.
