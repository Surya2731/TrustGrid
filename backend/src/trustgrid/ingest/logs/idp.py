"""Identity provider logs: Okta, Microsoft Entra and Google Workspace (TEL-01).

Field names follow each vendor's published schema: the Okta System Log API (LogEvent), the
Microsoft Graph signIn and directoryAudit resources, and the Google Workspace Admin SDK Reports
API (activities).
"""

import re
from typing import Any

from trustgrid.ingest.logs.base import (
    JsonLogParser,
    Outcome,
    ParsedRecord,
    clean,
    dig,
    first,
    ip,
    required,
    stamp,
    text,
)
from trustgrid.schemas.event import SourceType

_APP = "App"  # in the type of an Okta target: AppInstance, PublicClientApp
_ENTRA_SCOPES = re.compile(r"Scope: ([^,\]]+)")
_OKTA_OUTCOME: dict[str, Outcome] = {
    "success": "success",
    "allow": "success",
    "failure": "failure",
    "deny": "failure",
}


_NO_ID = frozenset({"unknown", "00000000-0000-0000-0000-000000000000"})


def _known(value: Any) -> str | None:
    """The value, unless the vendor wrote there that it has none."""
    found = text(value)
    return None if found is None or found.lower() in _NO_ID else found


def _scopes(value: Any) -> str | None:
    """OAuth scopes as one text with spaces between them, however the source lists them."""
    if isinstance(value, list):
        value = " ".join(v for v in value if isinstance(v, str))
    found = text(value)
    return None if found is None else " ".join(found.replace(",", " ").split())


class OktaParser(JsonLogParser):
    name = "okta"
    source_type = SourceType.IDP
    description = "Okta System Log (GET /api/v1/logs), a JSON list or one event per line"

    def extract(self, item: dict[str, Any], line: int) -> list[ParsedRecord]:
        targets = item.get("target")
        target = targets[0] if isinstance(targets, list) and targets else None
        action = required(text(item.get("eventType")), "eventType")
        if isinstance(targets, list) and action.startswith("app.oauth2.as.consent"):
            # The scopes are listed as targets too: the app is what consent was given to.
            target = next((t for t in targets if _APP in (text(dig(t, "type")) or "")), target)
        debug = dig(item, "debugContext.debugData")
        result = text(dig(item, "outcome.result"))
        return [
            ParsedRecord(
                line=line,
                source_type=self.source_type.value,
                timestamp=required(stamp(item.get("published")), "published"),
                action=action,
                actor_id=_known(dig(item, "actor.id")),
                actor_name=first(
                    _known(dig(item, "actor.alternateId")), _known(dig(item, "actor.displayName"))
                ),
                actor_kind=text(dig(item, "actor.type")),
                target_type=text(dig(target, "type")),
                target_id=first(dig(target, "alternateId"), dig(target, "id")),
                outcome=_OKTA_OUTCOME.get(result.lower()) if result else None,
                src_ip=ip(dig(item, "client.ipAddress")),
                session_id=_known(dig(item, "authenticationContext.externalSessionId")),
                # One kind of id only, or one laptop has several and looks like a stolen session.
                # The fingerprint is in most sign-ins. `dtHash` belongs to a browser session, so it
                # is no device; the id of a registered device is in its own attribute.
                device_id=_known(dig(debug, "deviceFingerprint")),
                country=_known(dig(item, "client.geographicalContext.country")),
                city=_known(dig(item, "client.geographicalContext.city")),
                attributes=clean(
                    {
                        "event_id": item.get("uuid"),
                        "message": item.get("displayMessage"),
                        "reason": dig(item, "outcome.reason"),
                        "severity": item.get("severity"),
                        "user_agent": dig(item, "client.userAgent.rawUserAgent"),
                        "transaction_id": dig(item, "transaction.id"),
                        "scopes": _scopes(
                            dig(debug, "grantedScopes") or dig(debug, "requestedScopes")
                        ),
                        "role": text(dig(debug, "privilegeGranted")),
                        "registered_device": _known(dig(item, "device.id")),
                    }
                ),
                raw=item,
            )
        ]


class EntraSignInParser(JsonLogParser):
    name = "entra_signin"
    source_type = SourceType.IDP
    description = "Microsoft Entra sign-in logs (Graph /auditLogs/signIns), the `value` list"
    wrappers = ("value",)

    def extract(self, item: dict[str, Any], line: int) -> list[ParsedRecord]:
        code = (
            item.get("status", {}).get("errorCode")
            if isinstance(item.get("status"), dict)
            else None
        )
        outcome: Outcome | None = None
        if isinstance(code, int) and not isinstance(code, bool):
            outcome = "success" if code == 0 else "failure"
        return [
            ParsedRecord(
                line=line,
                source_type=self.source_type.value,
                timestamp=required(stamp(item.get("createdDateTime")), "createdDateTime"),
                action="sign_in",
                actor_id=_known(item.get("userId")),
                actor_name=first(item.get("userPrincipalName"), item.get("userDisplayName")),
                actor_kind="User",
                target_type="application",
                target_id=first(item.get("appDisplayName"), item.get("appId")),
                outcome=outcome,
                src_ip=ip(item.get("ipAddress")),
                session_id=_known(item.get("correlationId")),
                device_id=_known(dig(item, "deviceDetail.deviceId")),
                country=_known(dig(item, "location.countryOrRegion")),
                city=_known(dig(item, "location.city")),
                attributes=clean(
                    {
                        "event_id": item.get("id"),
                        "error_code": code,
                        "failure_reason": dig(item, "status.failureReason"),
                        "failure_details": dig(item, "status.additionalDetails"),
                        "client_app": item.get("clientAppUsed"),
                        "interactive": item.get("isInteractive"),
                        "conditional_access": item.get("conditionalAccessStatus"),
                        "risk_level": item.get("riskLevelAggregated"),
                        "resource": item.get("resourceDisplayName"),
                    }
                ),
                raw=item,
            )
        ]


def _changed(target: Any, name: str) -> str | None:
    """The new value of a property an Entra audit record says was changed. It is JSON text: a role
    arrives as "\\"Global Administrator\\""."""
    changes = dig(target, "modifiedProperties")
    for change in changes if isinstance(changes, list) else ():
        if text(dig(change, "displayName")) == name:
            found = text(dig(change, "newValue"))
            return None if found is None else text(found.strip('"'))
    return None


class EntraAuditParser(JsonLogParser):
    name = "entra_audit"
    source_type = SourceType.IDP
    description = "Microsoft Entra audit logs (Graph /auditLogs/directoryAudits), the `value` list"
    wrappers = ("value",)

    def extract(self, item: dict[str, Any], line: int) -> list[ParsedRecord]:
        user = dig(item, "initiatedBy.user")
        app = dig(item, "initiatedBy.app")
        targets = item.get("targetResources")
        target = targets[0] if isinstance(targets, list) and targets else None
        consent = _ENTRA_SCOPES.findall(_changed(target, "ConsentAction.Permissions") or "")
        result = text(item.get("result"))
        outcome: Outcome | None = None
        if result and result.lower() == "success":
            outcome = "success"
        elif result and result.lower() == "failure":
            outcome = "failure"
        if user:
            actor_id = text(dig(user, "id"))
            actor_name = first(dig(user, "userPrincipalName"), dig(user, "displayName"))
            kind = "User"
        else:
            actor_id = first(dig(app, "servicePrincipalId"), dig(app, "appId"))
            actor_name = first(dig(app, "displayName"), actor_id)
            kind = "Application"
        return [
            ParsedRecord(
                line=line,
                source_type=self.source_type.value,
                timestamp=required(stamp(item.get("activityDateTime")), "activityDateTime"),
                action=required(text(item.get("activityDisplayName")), "activityDisplayName"),
                actor_id=actor_id,
                actor_name=actor_name,
                actor_kind=kind,
                target_type=text(dig(target, "type")),
                target_id=first(
                    dig(target, "userPrincipalName"), dig(target, "displayName"), dig(target, "id")
                ),
                outcome=outcome,
                src_ip=ip(dig(user, "ipAddress")),
                attributes=clean(
                    {
                        "event_id": item.get("id"),
                        "category": item.get("category"),
                        "operation_type": item.get("operationType"),
                        "result_reason": item.get("resultReason"),
                        "correlation_id": item.get("correlationId"),
                        "scopes": _scopes(consent),
                        "role": _changed(target, "Role.DisplayName"),
                    }
                ),
                raw=item,
            )
        ]


class GoogleWorkspaceParser(JsonLogParser):
    name = "google_workspace"
    source_type = SourceType.IDP
    description = "Google Workspace Admin SDK Reports activities, the `items` list"
    wrappers = ("items",)

    def extract(self, item: dict[str, Any], line: int) -> list[ParsedRecord]:
        when = required(stamp(dig(item, "id.time")), "id.time")
        events = item.get("events")
        if not isinstance(events, list):
            required(None, "events")
            return []
        records: list[ParsedRecord] = []
        for event in events:
            if not isinstance(event, dict):
                continue
            name = required(text(event.get("name")), "events.name")
            lowered = name.lower()
            outcome: Outcome | None = None
            if lowered.endswith("_success"):
                outcome = "success"
            elif lowered.endswith(("_failure", "_failed")):
                outcome = "failure"
            params: dict[str, Any] = {}
            for parameter in event.get("parameters", []):
                if isinstance(parameter, dict) and (key := text(parameter.get("name"))):
                    params[key] = parameter.get("value")
                    if key == "scope":  # a consent: Google lists the scopes under multiValue
                        params["scopes"] = _scopes(parameter.get("multiValue"))
            records.append(
                ParsedRecord(
                    line=line,
                    source_type=self.source_type.value,
                    timestamp=when,
                    action=name,
                    actor_id=first(dig(item, "actor.profileId"), dig(item, "actor.key")),
                    actor_name=text(dig(item, "actor.email")),
                    actor_kind=text(dig(item, "actor.callerType")),
                    target_type="application",
                    target_id=text(dig(item, "id.applicationName")),
                    outcome=outcome,
                    src_ip=ip(item.get("ipAddress")),
                    attributes=clean(
                        {
                            "event_id": dig(item, "id.uniqueQualifier"),
                            "event_type": event.get("type"),
                            **{k: v for k, v in params.items() if isinstance(v, str | int | float)},
                        }
                    ),
                    raw=item,
                )
            )
        if not records:
            required(None, "events.name")
        return records
