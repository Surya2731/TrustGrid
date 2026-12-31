# ADR 0008: MFA coverage and strength (IDN-07)

Status: accepted, 2026-11-18

## Context

IDN-07 reports which identities have MFA, how strong it is, and which privileged identities lack phishing-resistant MFA. The product held no MFA data. The plan leaves open how to rank methods, what "no data" means, who MFA applies to, and how coverage is counted.

## Decisions

| Decision | Why |
|---|---|
| A new table `mfa_methods` (identity, method, active), deleted with its identity, imported with `import_type=mfa`. It shares the importer with permissions, roles and credentials. The method is a kind (fido2, passkey, certificate, hardware_otp, totp, other, push, voice, email, sms) or `none`. Never a secret, phone number or key. | One code path for the grant-like files; the kind is all the analysis needs. |
| Ranking, strongest first: fido2, passkey, certificate (phishing resistant); hardware_otp, totp, other (standard); push, voice, email, sms (weak). An identity's state is that of its strongest active method. | Matches the plan's "no MFA, SMS or push-only" and "phishing-resistant", and puts SMS lowest. |
| No data is `unknown` and never a finding. "No MFA" needs an explicit `none` row, or every method turned off. A real method outranks a `none` row, so a later file can replace none. A file can turn a method off (`active=false`); files never remove rows. | "Unknown is never read as bad (or good)". |
| One finding per identity, the most specific: `mfa.none` (high if privileged, else medium); `mfa.weak` (high if privileged, else low); `mfa.admin_not_phishing_resistant` (medium). A disabled identity is low. | A privileged identity with SMS is already a weak-MFA finding; a second finding would repeat it. |
| Privileged is decided by the same evidence as credential age (IDN-06): the source marks it or an admin-like login (IDN-03), an administrator role in force (IDN-05), an all-actions permission (IDN-04). | One definition, reused. |
| MFA applies to identities that are not machines or AI agents. Coverage counts enabled identities only. | A service account cannot do MFA; a disabled account cannot sign in. |
| Coverage is `with_mfa` of the identities the source reports on; `reported_percent` says how many of the applicable identities have any data. Breakdown by strongest method and by strength tier. | A high percentage over a tiny reported sample would mislead. |
| The AWS credential report (`source_format=aws_iam`) gives `mfa_active`: true is method `other` (MFA of a kind the source does not report), false is `none`. For a privileged identity, `other` is flagged: phishing resistance cannot be confirmed. | The report does not say which kind. Honest about it, and flags only privileged identities. |
| The Entra registration report (`source_format=entra_id`, `methodsRegistered`) is translated: mobile phones to sms, office phone to voice, email, fido2, Windows Hello to passkey, Authenticator (push and passwordless) to push, software and hardware codes to totp and hardware_otp. Temporary access pass, security questions and passwords are not MFA. An unknown name is `other`. A user with none is `none`. | The most common source of per-user MFA data. |
| Judged when asked, never stored. | Same as IDN-03 to IDN-06. |

## Known limits

- The plan lists one combined `GET /identities/summary` (MFA, stale, permissions). This feature adds `/identities/{id}/mfa`, `/identities/mfa-gaps` and `/identities/mfa-summary`; the combined summary stays for the dashboard work.
- Entra's Authenticator passwordless sign-in is counted as push (weak), although it is stronger than a plain push approval. Conservative on purpose.
- Conditional access, MFA enforcement policy and per-sign-in MFA use are not read: only which methods are enrolled.
- AWS shows only whether MFA is on, not its kind.
- The gap list reads every MFA row. About 1.0 s for 20,000 identities and 22,000 rows; about 5.5 s for 100,000 identities and 113,000 rows. The summary: about 0.4 s and 2.1 s.
- Okta, Google Workspace, Duo and AD (no MFA concept) have no transform yet; the generic layout covers them by hand.
- No MFA data comes from the generator, so demo data has none.
