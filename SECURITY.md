# Security Policy

## Supported Versions

Security fixes are applied to the latest commit on the `main` branch.

| Version / Branch | Supported |
|---|---|
| `main` | Yes |
| Older snapshots | No |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Report suspected vulnerabilities privately using GitHub Security Advisories:

- **Private Advisory**: <https://github.com/Surya2731/TrustGrid/security/advisories/new>

When reporting, please include:

1. A clear description of the vulnerability and affected component (API route, auth/RBAC, multi-tenant isolation, frontend, container/deployment config, or dependency).
2. Minimal, reproducible steps or a proof-of-concept test case.
3. Expected vs. actual security behavior and potential impact.

### Response Timeline

- **Acknowledgment**: within 3 business days.
- **Triage & severity assessment**: within 7 business days.
- **Fix & disclosure**: coordinated privately with the reporter before public disclosure.

## Security Architecture Highlights

TRUSTGRID enforces multiple fail-closed controls validated in CI (`make ci`):

- **Startup Guards**: Every non-public route must declare authentication, explicit RBAC permissions, and audit-log coverage before the application starts.
- **Multi-Tenant Isolation**: SQLAlchemy session-level tenant criteria paired with PostgreSQL 17 Row-Level Security (`FORCE ROW LEVEL SECURITY`) and ClickHouse `ROW POLICY` rules when enabled.
- **Safe Operational Defaults**: Containment playbooks default to `dry_run`, outbound network calls are disabled unless explicitly enabled, OpenAPI docs are disabled in `TRUSTGRID_ENV=prod`, and the published demo password is refused in production and real-data modes.
- **Automated Scanning**: Bandit static analysis (`bandit -q -r src`), repository secret scanning (`scripts/scan_secrets.py`), and GitHub Secret Scanning / Push Protection run on every change.

## Scope Notes

- Bundled demo credentials (`Demo-Passw0rd!2026`) and synthetic demo data are intentionally public for local demonstrations and are refused in production mode by design; they are out of scope as credential-leak findings.
- Please test only against local instances you own and control.
