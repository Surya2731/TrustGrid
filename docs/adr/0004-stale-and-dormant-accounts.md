# ADR 0004: What counts as a stale account (IDN-03)

Status: accepted, 2026-11-17

## Context

IDN-03 flags accounts that are unused for a set number of days (default 60, `TRUSTGRID_STALE_DAYS`), privileged ones first. The plan says "exactly at the threshold is flagged" and "an admin created 90 days ago who never logged in is flagged high". Three things in the plan are not defined: how to treat disabled accounts, what "never used" means without a creation date, and how to know an account is privileged before permission data exists (IDN-04).

## Decisions

| Decision | Why |
|---|---|
| The limit is exact: `now - last sign-in >= stale_days * 24 h`, to the second, all in UTC. | Calendar-day rounding creates arguments at the edge. A test pins 59 d 23:59:59 as not flagged and 60 d as flagged. |
| Judged when asked, never stored. The list API and the detail API evaluate each account against the current time and setting. | A stored flag goes out of date every night and when the setting changes. |
| Only enabled accounts are flagged. A disabled account has status `disabled`. | It cannot be used, so it is a clean-up item, not a risk. |
| Never signed in plus a creation date at or over the limit: `never_used`. Under the limit: `new`. | A new account that nobody has used yet is normal. |
| Never signed in with no creation date: `unknown`, not flagged, and the reason says the age cannot be judged. | Using the import date would make every old account look new. Guessing either way would be wrong sometimes with no signal. |
| The creation date is a new standard field `account_created`, read from AD `whenCreated` (also LDAP generalized time), Entra `createdDateTime`, AWS `user_creation_time`, or a generic `account_created` column. It must be an ISO time with a zone. | The never-used rule needs it. A value that cannot be read is a row error, like `last_login`. |
| A flagged account is `high` when it looks privileged, otherwise `medium`. Privilege is judged from `adminCount`, a `privileged` flag, membership of Domain Admins, Enterprise Admins, Schema Admins or Administrators, an administrator role, or a login word of admin, administrator or root. Reasons name the kind of evidence, never the account. | Real grants arrive with IDN-04. Until then these signals catch the common cases; a login word is the weakest, and is the only one that can be wrong about a person called admin. Whole words only: `admiral` and `administrative-assistant` do not match. |
| `GET /identities?stale=true` returns flagged accounts ordered privileged first, then longest idle. `stale=false` returns the rest. | The plan says to prioritise privileged accounts. The order needs the judgement, so every flagged account is judged and the page is cut afterwards. |
| The SQL filter and the Python rule are written twice and tested to agree on random data. | The filter needs to run in the database for paging and counts. |

## Known limits

- With 100,000 identities and 15% stale, `stale=true` takes about 1.5 s (about 150 ms at 10,000) because every flagged account is judged in Python. Fine for a local tool; if it matters, judge light rows instead of full models, or store a computed severity.
- Privilege from login words and attributes is a stand-in. IDN-04 replaces it with real permissions and IDN-06 with key and credential age.
- Last sign-in means different things per source: AD `lastLogonTimestamp` can lag by up to 14 days, and Entra sign-in activity needs a licence. A source that does not export it gives `unknown` or `never_used`, which is why the reason always says which.
- Rows imported before IDN-03 have no creation date until the source is imported again.
