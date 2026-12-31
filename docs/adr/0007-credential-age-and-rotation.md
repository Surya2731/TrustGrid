# ADR 0007: Credential age and rotation (IDN-06)

Status: accepted, 2026-11-17

## Context

IDN-06 flags keys, tokens and certificates older than a rotation limit, with a stricter limit for privileged identities. The product held no credential data, and the plan leaves open what "privileged" means here, whether the limit is "older than" or "N days or more", and how to take credential data in without ever holding a secret.

## Decisions

| Decision | Why |
|---|---|
| A new table `credentials` (identity, credential_id, type, issued_at, last_used, usage_known, active), deleted with its identity, imported with `import_type=credentials`. It shares the importer with permissions and roles: same validation, strict mode, repeat-safety and reporting. | One code path for the three grant-like files. |
| A credential row holds an identifier (a key id, a label, a thumbprint) and dates. Never the secret. The importer refuses a `credential_id` that looks like a secret: well-known token prefixes (GitHub, Slack, GitLab, Google, `sk-`), JSON web tokens, the shape of an AWS secret access key (40 characters of mixed case, digits and / or +), or any value with whitespace. The refused value is never echoed in the report or the log. | A secret that slips into a file would be stored and shown. The check is best effort and cannot catch every format; the documentation says never to put secrets in the file. |
| The AWS credential report is read directly (`source_format=aws_iam`). One report row becomes up to three credentials: `access_key_1`, `access_key_2` and `password`. An empty key slot is not a credential. `N/A`, `no_information` and `not_supported` mean no date. A missing last-use date on a key means reported and never used, as in IDN-04. The report holds no secrets, only ids, flags and dates. | It is the one export that carries key ages, and it is a standard, free file. |
| Overdue means OLDER THAN the limit: exactly the limit is not yet overdue (90 days and 1 second is). The plan words it "older than", unlike IDN-03 and IDN-04 where "N days or more" is flagged. Age is counted from `issued_at`, the creation or last rotation date. | Follows the plan's wording and tests (91 flagged, 89 not). To confirm. |
| Limits: `TRUSTGRID_KEY_MAX_AGE_DAYS` (90) for a privileged identity and `TRUSTGRID_KEY_MAX_AGE_STANDARD_DAYS` (180) for any other. | The plan's third test needs two limits; 180 is its example. |
| Privileged means, first match wins: the source marks it or it has an admin-like login or group (IDN-03's rules); a role in force whose name is an administrator role (IDN-05; an expired role does not count); an all-actions permission (IDN-04). Only the kind of evidence is shown. | Reuses three existing signals instead of a fourth definition. |
| Severity: high for a privileged identity, medium for any other, low if the identity is disabled. One finding per overdue credential. | A disabled identity cannot use the key, but the key still exists. |
| Not judged: a deactivated credential (state inactive), a password (not_checked, because forced rotation of passwords is not recommended), a credential with no issue date or one in the future (unknown, never read as ok). | "Unknown is never read as good". |
| The recommendation is to rotate, preferring short-lived credentials. If usage is reported and the credential was never used, it is to delete it instead. | An unused key is an exposure with no benefit. |
| Judged when asked, never stored. | Same as IDN-03 to IDN-05. |

## Known limits

- Certificate expiry is not part of this feature: it judges age, not the end of validity.
- `issued_at` is the source's last rotation date. A source that does not record rotation shows the creation date, so a rotated key may look older than it is.
- Privilege is judged from names and imported data. An identity that is powerful but has no admin-like login, role or all-actions permission is judged by the standard limit.
- The overdue list reads every credential. About 2.9 s for 20,000 identities and 50,000 credentials (a third of them overdue); about 12.9 s for 100,000 identities and 250,000 credentials.
- Only our own layout and the AWS report are read. Entra app secrets, GCP service account keys and AD password ages need their own transforms (later).
- No credential data comes from the generator, so demo data has none.
- `fingerprint` (credential reuse, IDN-15) and `mfa_method` (IDN-07) are not on the table yet.
