# ADR-0047: Per-Organization Access Policies (FND-24)

- **Status:** Accepted
- **Date:** 2026-12-30
- **Feature:** `FND-24`

## Context

Enterprise tenants require per-organization security controls that tighten access without affecting other tenants or platform staff:
1. Restricting sign-in and API access to corporate IP ranges (CIDR allowlists);
2. Capping maximum session lifetime and access token lifetime;
3. Requiring MFA for all users in an organization even when global `require_mfa_for` does not mandate it for their role.

## Decision

1. **Tenant-scoped storage (`organization_policies`, migration `0037_org_access_policies`):**
   - Stores `ip_allowlist` (canonical IPv4/IPv6 CIDR list, max 100 entries), `session_max_hours` (1..720), `access_token_minutes` (5..60), and `require_mfa` per `organization_id`.
   - Registered in `db/tenancy.py` (`_DIRECT`) and protected with PostgreSQL Row-Level Security (`FND-20`).
2. **Fail-closed, timing-safe enforcement in `AuthService`:**
   - **IP allowlist:** Uses the direct peer IP (`request.client.host`, never raw `X-Forwarded-For`, matching `PLT-05`). Checked after password verification on login (preserving constant-time anti-enumeration on unknown/wrong passwords) and on every MFA verify, token refresh, SSO sign-in, and authenticated API call (`get_auth_context`). When non-empty, missing or unparseable peer IPs are refused (`403 ip_not_allowed`) and login/refresh refusals write `auth.failed_attempt`.
   - **Session & access token caps:** `min(global_limit, org_policy_limit)` — an organization can only tighten, never lengthen, platform ceilings.
   - **Required MFA:** Extends `_restriction_of()` so users in an organization with `require_mfa=True` receive `restriction="mfa_enrolment"` until they enrol an authenticator app (or complete provider MFA).
3. **Management API:**
   - `GET /api/v1/organizations/{organization_id}/policy` (`ORGANIZATIONS_READ`) and `PUT /api/v1/organizations/{organization_id}/policy` (`ORGANIZATIONS_MANAGE`), audited as `organization.policy_updated` with before/after values.

## Consequences

- Tightening an organization's IP allowlist or `session_max_hours` takes effect immediately on existing sessions on their very next API call.
- Platform staff accounts (`organization_id=None`) are governed by platform settings, not tenant policies, preventing a tenant policy from locking out platform operators.
