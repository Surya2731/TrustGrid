"""Cloud audit: AWS CloudTrail (TEL-01). Follows the CloudTrail record contents documented by AWS:
a file is {"Records": [...]}, and the same records are often delivered one per line."""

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

# Request parameters that name the thing acted on, when a record has no `resources` list.
_PARAMETER_TARGETS = (
    ("bucketName", "s3_bucket"),
    ("userName", "iam_user"),
    ("roleName", "iam_role"),
    ("policyArn", "iam_policy"),
    ("instanceId", "ec2_instance"),
    ("functionName", "lambda_function"),
    ("keyId", "kms_key"),
    ("secretId", "secret"),
    ("name", "resource"),
)


class CloudTrailParser(JsonLogParser):
    name = "cloudtrail"
    source_type = SourceType.CLOUD_AUDIT
    description = 'AWS CloudTrail: a {"Records": [...]} file, a list, or one record per line'
    wrappers = ("Records",)

    def extract(self, item: dict[str, Any], line: int) -> list[ParsedRecord]:
        identity = item.get("userIdentity")
        identity = identity if isinstance(identity, dict) else {}
        arn = text(identity.get("arn"))
        issuer = dig(identity, "sessionContext.sessionIssuer")
        who = first(
            identity.get("userName"),
            dig(issuer, "userName"),
            identity.get("invokedBy"),
            arn.rsplit("/", 1)[-1] if arn else None,
        )
        target_type, target_id = self._target(item)
        failed = text(item.get("errorCode")) is not None or (
            text(dig(item, "responseElements.ConsoleLogin")) == "Failure"
        )
        outcome: Outcome = "failure" if failed else "success"
        address = ip(item.get("sourceIPAddress"))
        return [
            ParsedRecord(
                line=line,
                source_type=self.source_type.value,
                timestamp=required(stamp(item.get("eventTime")), "eventTime"),
                action=required(text(item.get("eventName")), "eventName"),
                actor_id=first(arn, identity.get("principalId"), identity.get("accountId")),
                actor_name=who,
                actor_kind=text(identity.get("type")),
                target_type=target_type,
                target_id=target_id,
                outcome=outcome,
                src_ip=address,
                attributes=clean(
                    {
                        "event_id": item.get("eventID"),
                        "event_source": item.get("eventSource"),
                        "event_type": item.get("eventType"),
                        "region": item.get("awsRegion"),
                        "account": first(item.get("recipientAccountId"), identity.get("accountId")),
                        "user_agent": item.get("userAgent"),
                        "read_only": item.get("readOnly"),
                        "error_code": item.get("errorCode"),
                        "error_message": item.get("errorMessage"),
                        "access_key_id": identity.get("accessKeyId"),
                        "mfa_authenticated": dig(
                            identity, "sessionContext.attributes.mfaAuthenticated"
                        ),
                        "source_address": None if address else item.get("sourceIPAddress"),
                    }
                ),
                raw=item,
            )
        ]

    @staticmethod
    def _target(item: dict[str, Any]) -> tuple[str | None, str | None]:
        resources = item.get("resources")
        if isinstance(resources, list) and resources and isinstance(resources[0], dict):
            found = first(resources[0].get("ARN"), resources[0].get("arn"))
            if found:
                return first(resources[0].get("type")) or "resource", found
        parameters = item.get("requestParameters")
        if isinstance(parameters, dict):
            for key, kind in _PARAMETER_TARGETS:
                value = text(parameters.get(key))
                if value:
                    return kind, value
        source = text(item.get("eventSource"))
        return ("service", source) if source else (None, None)
