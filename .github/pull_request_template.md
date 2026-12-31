## Summary

<!-- Describe what changed and why. Link any related issue (e.g., Fixes #123). -->

## Type of Change

- [ ] Bug fix
- [ ] New feature
- [ ] Security hardening / fix
- [ ] Performance improvement
- [ ] Refactor / chore / documentation

## Verification Checklist

- [ ] `make lint` passes (`ruff check`, `ruff format --check`, `mypy src` strict)
- [ ] `make docs-check` passes (0 broken links or headings)
- [ ] `make security` passes (`bandit` + `scan_secrets.py`; no real credentials or secrets added)
- [ ] Backend tests pass (`make coverage`, >= 85% coverage)
- [ ] Performance suite passes (`make perf`) if query, ingestion, or scoring paths changed
- [ ] Frontend checks pass (`make fe-lint`, `make fe-test`, `make e2e`) if `frontend/` or API schemas changed
- [ ] New or modified database tables include reversible Alembic migrations and PostgreSQL RLS policies where tenant-scoped
- [ ] New or modified API routes declare RBAC permissions (`api/security.py`) and audit coverage (`audit/coverage.py`)

## Notes for Reviewers

<!-- Mention any migration steps, environment variables, or trade-offs to review closely. -->
