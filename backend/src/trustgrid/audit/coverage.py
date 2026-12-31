"""Every route that changes something says what it writes to the audit log (FND-06).

`create_app` checks this at startup, like the access-rule check in api/security.py: a new POST,
PUT, PATCH or DELETE route that is in neither list below stops the app from starting, so a change
cannot be added that nobody can see afterwards. A route that is deliberately not audited must say
why.
"""

from trustgrid.api.security import Served, route_contexts

_P = "/api/v1"

# (method, path) -> the actions the route writes. tests/api/test_fnd_06_audit_coverage.py runs every
# one and checks that each action named here really appears.
AUDITED_ROUTES: dict[tuple[str, str], tuple[str, ...]] = {
    ("POST", f"{_P}/auth/login"): ("auth.login", "auth.failed_attempt"),
    ("POST", f"{_P}/auth/mfa/verify"): ("auth.login", "auth.failed_attempt"),
    ("POST", f"{_P}/auth/logout"): ("auth.logout",),
    ("POST", f"{_P}/auth/password"): ("auth.password_changed", "auth.failed_attempt"),
    ("POST", f"{_P}/auth/mfa/setup"): ("auth.mfa_setup",),
    ("POST", f"{_P}/auth/mfa/confirm"): ("auth.mfa_enabled",),
    ("POST", f"{_P}/auth/passkeys/register/verify"): ("auth.passkey_registered",),
    ("DELETE", f"{_P}/auth/passkeys/{{passkey_id}}"): ("auth.passkey_removed",),
    ("POST", f"{_P}/auth/passkeys/login/verify"): ("auth.login", "auth.failed_attempt"),
    ("DELETE", f"{_P}/auth/sessions/{{session_id}}"): ("auth.session_revoked",),
    ("POST", f"{_P}/users"): ("user.created",),
    ("PATCH", f"{_P}/users/{{user_id}}"): ("user.updated",),
    ("POST", f"{_P}/users/{{user_id}}/reset-password"): ("user.password_reset",),
    ("POST", f"{_P}/users/{{user_id}}/reset-mfa"): ("user.mfa_reset",),
    ("POST", f"{_P}/users/{{user_id}}/remove-sso-link"): ("user.sso_link_removed",),
    ("POST", f"{_P}/organizations"): ("organization.created",),
    ("POST", f"{_P}/organizations/onboard"): ("organization.created", "user.created"),
    ("PATCH", f"{_P}/organizations/{{organization_id}}"): ("organization.updated",),
    ("PUT", f"{_P}/organizations/{{organization_id}}/policy"): ("organization.policy_updated",),
    ("PUT", f"{_P}/organizations/{{organization_id}}/retention"): ("retention.updated",),
    ("POST", f"{_P}/organizations/{{organization_id}}/retention/run"): ("retention.purged",),
    ("PUT", f"{_P}/organizations/{{organization_id}}/saml"): ("saml.provider_updated",),
    ("POST", f"{_P}/organizations/{{organization_id}}/scim-tokens"): ("scim.token_created",),
    ("DELETE", f"{_P}/organizations/{{organization_id}}/scim-tokens/{{token_id}}"): (
        "scim.token_revoked",
    ),
    ("POST", f"{_P}/auth/saml/{{organization_id}}/acs"): ("auth.login", "auth.failed_attempt"),
    ("POST", f"{_P}/scim/v2/Users"): ("scim.user_created",),
    ("PUT", f"{_P}/scim/v2/Users/{{user_id}}"): ("scim.user_updated",),
    ("PATCH", f"{_P}/scim/v2/Users/{{user_id}}"): ("scim.user_updated",),
    ("DELETE", f"{_P}/scim/v2/Users/{{user_id}}"): ("scim.user_deactivated",),
    ("POST", f"{_P}/imports"): ("import.created",),
    ("POST", f"{_P}/events/ingest"): ("events.ingested",),
    ("POST", f"{_P}/ingest/push"): ("logs.pushed",),
    ("DELETE", f"{_P}/raw-logs/{{object_id}}"): ("raw_log.deleted",),
    ("POST", f"{_P}/jobs/events-ingest"): ("job.enqueued",),
    ("POST", f"{_P}/jobs/detect"): ("job.enqueued",),
    ("POST", f"{_P}/jobs/recompute-risk"): ("job.enqueued",),
    ("POST", f"{_P}/keys/rotate"): ("key.rotated",),
    ("POST", f"{_P}/keys/rewrap"): ("key.rewrapped",),
    ("POST", f"{_P}/api-keys"): ("api_key.created",),
    ("POST", f"{_P}/api-keys/{{key_id}}/rotate"): ("api_key.rotated",),
    ("DELETE", f"{_P}/api-keys/{{key_id}}"): ("api_key.revoked",),
    ("POST", f"{_P}/backups/run"): ("backup.created",),
    ("POST", f"{_P}/backups/{{backup_id}}/test-restore"): ("backup.restore_tested",),
    ("POST", f"{_P}/audit/exports"): ("audit_export.created",),
    ("PATCH", f"{_P}/audit/exports/{{target_id}}"): ("audit_export.updated",),
    ("DELETE", f"{_P}/audit/exports/{{target_id}}"): ("audit_export.deleted",),
    ("POST", f"{_P}/audit/exports/{{target_id}}/run"): ("audit_export.ran",),
    ("POST", f"{_P}/collectors"): ("collector.created",),
    ("PATCH", f"{_P}/collectors/{{collector_id}}"): ("collector.updated",),
    ("DELETE", f"{_P}/collectors/{{collector_id}}"): ("collector.deleted",),
    ("POST", f"{_P}/collectors/{{collector_id}}/run"): ("collector.run",),
    ("POST", f"{_P}/collectors/{{collector_id}}/files"): ("collector.file_uploaded",),
    ("PATCH", f"{_P}/rules/{{rule_id}}"): ("rule.updated",),
    ("POST", f"{_P}/alerts/detect"): ("detection.run",),
    ("POST", f"{_P}/alerts/bulk"): ("alert.updated",),
    ("PATCH", f"{_P}/alerts/{{alert_id}}"): ("alert.updated",),
    ("POST", f"{_P}/incidents"): ("incident.created",),
    ("PATCH", f"{_P}/incidents/{{incident_id}}"): ("incident.updated",),
    ("POST", f"{_P}/incidents/{{incident_id}}/notes"): ("incident.note_added",),
    ("POST", f"{_P}/incidents/{{incident_id}}/evidence"): ("incident.evidence_added",),
    ("POST", f"{_P}/supply/projects"): ("supply.project_imported",),
    ("DELETE", f"{_P}/supply/projects/{{project_id}}"): ("supply.project_deleted",),
    ("POST", f"{_P}/scenarios/{{scenario_id}}/play"): ("scenario.played",),
    ("POST", f"{_P}/reference-lists/{{name}}/entries"): ("reference_list.entry_added",),
    ("DELETE", f"{_P}/reference-lists/{{name}}/entries/{{entry_id}}"): (
        "reference_list.entry_removed",
    ),
    ("DELETE", f"{_P}/infrastructure"): ("infrastructure.deleted",),
    ("PATCH", f"{_P}/people-risk/{{person_id}}"): ("person.reviewed",),
    ("DELETE", f"{_P}/people-risk"): ("people.deleted",),
    ("POST", f"{_P}/playbooks/{{playbook_id}}/run"): ("playbook.run_requested",),
    ("POST", f"{_P}/runs/{{run_id}}/approve"): ("playbook.run_approved", "playbook.run_finished"),
    ("POST", f"{_P}/runs/{{run_id}}/reject"): ("playbook.run_rejected",),
    ("POST", f"{_P}/runs/{{run_id}}/rollback"): ("playbook.run_rolled_back",),
    ("POST", f"{_P}/runs/{{run_id}}/stop"): ("playbook.run_stopped",),
    ("PUT", f"{_P}/response/stop"): ("response.stopped", "response.resumed"),
    ("POST", f"{_P}/elevations"): ("elevation.requested",),
    ("POST", f"{_P}/elevations/{{elevation_id}}/approve"): ("elevation.approved",),
    ("POST", f"{_P}/elevations/{{elevation_id}}/reject"): ("elevation.rejected",),
    ("POST", f"{_P}/elevations/{{elevation_id}}/revoke"): ("elevation.revoked",),
    ("POST", f"{_P}/verifications"): ("verification.created",),
    ("POST", f"{_P}/verifications/{{verification_id}}/complete"): ("verification.completed",),
    ("POST", f"{_P}/verifications/{{verification_id}}/perform"): ("verification.used",),
    ("PUT", f"{_P}/settings"): ("settings.updated",),
    ("POST", f"{_P}/demo/start"): ("demo.started",),
    ("POST", f"{_P}/demo/reset"): ("demo.reset",),
    ("POST", f"{_P}/live-connections"): ("live_connection.created",),
    ("PATCH", f"{_P}/live-connections/{{connection_id}}"): ("live_connection.updated",),
    ("POST", f"{_P}/live-connections/{{connection_id}}/check"): ("live_connection.checked",),
    ("DELETE", f"{_P}/live-connections/{{connection_id}}"): ("live_connection.deleted",),
    ("DELETE", f"{_P}/datasets"): ("dataset.purged",),
    ("DELETE", f"{_P}/integrations"): ("integrations.deleted",),
    ("DELETE", f"{_P}/hr-roster"): ("hr_roster.deleted",),
    ("POST", f"{_P}/identities/classify"): ("identities.classified",),
    ("POST", f"{_P}/identities/correlation-decisions"): ("correlation.decided",),
    ("DELETE", f"{_P}/identities/correlation-decisions"): ("correlation.decision_removed",),
}

NOT_AUDITED_ROUTES: dict[tuple[str, str], str] = {
    ("POST", f"{_P}/scenarios/{{scenario_id}}/replay"): (
        "Runs the rules over made-up events in memory and returns the score; nothing is stored."
    ),
    ("POST", f"{_P}/auth/refresh"): (
        "Rotates a token that an audited sign-in already issued, every few minutes for every "
        "signed-in browser; recording each would bury the events that matter. A stolen token "
        "being reused revokes the session, and that is logged."
    ),
    ("POST", f"{_P}/rules/validate"): (
        "Only reads the YAML it is given and says whether it is a valid rule; nothing is stored, "
        "so there is no change to record."
    ),
    ("POST", f"{_P}/auth/passkeys/register/options"): (
        "Issues a short-lived single-use WebAuthn challenge nonce; no passkey is created until "
        "/auth/passkeys/register/verify succeeds (which is audited)."
    ),
    ("POST", f"{_P}/auth/passkeys/login/options"): (
        "Issues a short-lived single-use WebAuthn challenge nonce before sign-in; the sign-in "
        "attempt itself is audited on /auth/passkeys/login/verify."
    ),
}

_CHANGING = {"POST", "PUT", "PATCH", "DELETE"}
_DOCS_PATHS = {"/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc"}


class UnauditedRouteError(RuntimeError):
    """A route that changes something is neither audited nor on the list of exceptions."""


def changing_routes(app: Served) -> set[tuple[str, str]]:
    return {
        (method, context.path or "")
        for context in route_contexts(app)
        if (context.path or "") not in _DOCS_PATHS
        for method in (context.methods or set()) & _CHANGING
    }


def assert_all_changes_audited(app: Served) -> None:
    routes = changing_routes(app)
    declared = set(AUDITED_ROUTES) | set(NOT_AUDITED_ROUTES)
    unknown = sorted(f"{m} {p}" for m, p in routes - declared)
    if unknown:
        raise UnauditedRouteError(
            "Routes that change data and are not in audit/coverage.py: " + ", ".join(unknown)
        )
    stale = sorted(f"{m} {p}" for m, p in declared - routes)
    if stale:
        raise UnauditedRouteError("audit/coverage.py names no such route: " + ", ".join(stale))
    both = sorted(f"{m} {p}" for m, p in set(AUDITED_ROUTES) & set(NOT_AUDITED_ROUTES))
    if both:
        raise UnauditedRouteError("Both audited and not audited: " + ", ".join(both))
