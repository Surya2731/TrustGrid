# ADR-0051: SAML 2.0 Single Sign-On and SCIM 2.0 Directory Provisioning (FND-22)

- **Status:** Accepted
- **Date:** 2026-12-30
- **Feature:** `FND-22`

## Context

Enterprise identity providers (Okta, Microsoft Entra ID, Ping Identity, OneLogin) standardize on SAML 2.0 for federated browser authentication and SCIM 2.0 (RFC 7643 / 7644) for automated user lifecycle provisioning and immediate offboarding.

## Decision

1. **Per-organization SAML 2.0 Service Provider (`auth/saml.py`, migration `0041_saml_scim`):**
   - `saml_providers` (tenant-scoped + PostgreSQL RLS) stores IdP EntityID, SSO URL, X.509 certificate PEM, SP EntityID, ACS URL, attribute mappings, and tenant-only `role_map` (`customer` / `enterprise`).
   - Refuses `<!DOCTYPE`, `<!ENTITY`, `<!ELEMENT`, `<!ATTLIST` and >256 KB payloads before parsing XML (blocks XXE and billion-laughs attacks).
   - Verifies enveloped XMLDSig `<ds:Signature>`: SHA-256 digest over C14N-canonicalized unsigned `<saml:Assertion>` and RSA-SHA256 / ECDSA-SHA256 signature over C14N-canonicalized `<ds:SignedInfo>` against the configured X.509 certificate.
   - Enforces `Issuer`, `Destination`, `Audience`, `NotBefore`/`NotOnOrAfter` (±60s skew), single-use `Assertion/@ID` replay table (`saml_assertions_used`), fail-closed group->role mapping (tenant roles only), and organization IP allowlists (`FND-24`).
   - Serves SP metadata XML (`GET /api/v1/auth/saml/{org_id}/metadata`), AuthnRequest URLs (`GET .../start`), and ACS (`POST .../acs`).
2. **SCIM 2.0 Directory Sync (`auth/scim.py`):**
   - `scim_tokens` (tenant-scoped + PostgreSQL RLS) stores SHA-256 hashes of organization-scoped bearer tokens (`tg_scim_...`, shown once on creation, verified with `hmac.compare_digest`).
   - Implements RFC 7643/7644 `/api/v1/scim/v2/Users` (`GET` with `userName eq` / `active eq` filters, `POST`, `PUT`, `PATCH` Operations, `DELETE`).
   - Every SCIM operation is locked strictly to the token's `organization_id` and restricted to tenant roles (`customer` / `enterprise`).
   - Setting `active=false` via `PUT`, `PATCH`, or `DELETE` immediately revokes all active `auth_sessions` for the user.

## Consequences

- Compromising one customer's SAML IdP or SCIM token cannot mint platform staff roles or read/modify any other tenant's users.
- Offboarding a user in Okta / Entra ID revokes their active TRUSTGRID sessions on the next API request.
