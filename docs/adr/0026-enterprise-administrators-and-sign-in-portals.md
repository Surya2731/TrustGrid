# ADR 0026: Enterprise administrators, sign-in portals and the platform console (FND-17, FND-18, FND-19, UI-17)

Status: accepted, 2026-12-25

## Context

Platform staff worked across organizations and a customer read their own. Nobody inside an organization could run it: every user, import and setting needed a platform administrator. The owner asked for one platform with an admin, an enterprise and a customer login.

## Decisions

| # | Decision | Why |
|---|---|---|
| 1 | A sixth role, `enterprise`, belongs to exactly one organization, like a customer. It manages that organization's users, data and collectors | An organization can run itself |
| 2 | It holds no permission for organizations, detection rules, purging or the audit log | Rules are global, a purge cannot be undone, and the audit log is for the platform and its auditors |
| 3 | It can create only enterprise and customer accounts, only in its own organization; another organization's user is a 404 | No way up to platform staff |
| 4 | It cannot demote, disable or reset itself (409) | It cannot lock itself out or skip its own MFA |
| 5 | One sign-in service. `portal` (admin, enterprise, customer) is optional; an account at another portal gets 403 `wrong_portal`, which names the right one | Three addresses to hand out, one thing to patch |
| 6 | The portal is checked after the password | A stranger cannot learn what kind of account an address is |
| 7 | The portal is not a security boundary: the permission matrix and organization scope are | The page someone came through never decides what they may do |
| 8 | Onboarding makes the organization and its first administrator in one transaction; the password is shown once and must be changed | No half-made customer |
| 9 | In production an enterprise administrator must use MFA | They can create users and connect data sources |

## Known limits

- Single sign-on (FND-16) is not built.
- Email addresses are unique across the platform, so creating a user with a taken address reveals that it exists somewhere.
- All portals are on one host name.
