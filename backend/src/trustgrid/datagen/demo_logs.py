"""Demo log files in each vendor's own format, for the ingest pipeline (TEL-02).

The demo estate does not just insert events: it sends these files through the same parsers and
normalizer a customer's logs go through, so the events, the quarantine and every parser show up
the way real data would. A few lines in each file are deliberately bad (no time, no actor, not
JSON, a clock in the future) so the quarantine has something to show. The people are the demo
personas already in the estate. Same `now`, same files.
"""

import json
from dataclasses import dataclass
from datetime import datetime, timedelta

PEOPLE = (
    ("Viktor Hale", "viktor.hale@example.test", "00uviktor0000000001", "WS-VIKTOR"),
    ("Maya Patel", "maya.patel@example.test", "00umaya000000000002", "WS-MAYA"),
    ("Liam Brooks", "liam.brooks@example.test", "00uliam000000000003", "WS-LIAM"),
    ("Noah Kim", "noah.kim@example.test", "00unoah000000000004", "WS-NOAH"),
)
SOURCES = {
    "okta": "demo-okta",
    "entra_signin": "demo-entra-signin",
    "entra_audit": "demo-entra-audit",
    "google_workspace": "demo-google",
    "cloudtrail": "demo-aws",
    "github_audit": "demo-github",
    "sysmon": "demo-sysmon",
    "squid": "demo-proxy",
    "vcenter": "demo-vcenter",
    "trustgrid_json": "demo-helpdesk",
}


ATTACK_SOURCES = {  # extra files, one per scenario source: patterns for the rules to find
    "okta": "demo-okta-attacks",
    "entra_signin": "demo-entra-attacks",
    "cloudtrail": "demo-aws-attacks",
}


@dataclass(frozen=True)
class DemoLogFile:
    parser: str
    source_id: str
    data: bytes
    now: datetime  # the moment the demo is dated to: ingest judges "future" against it


def _iso(when: datetime) -> str:
    return when.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _lines(*items: object) -> bytes:
    return "\n".join(i if isinstance(i, str) else json.dumps(i) for i in items).encode()


def _okta(now: datetime) -> bytes:
    def event(
        n: int, who: tuple[str, str, str, str], kind: str, result: str, ip: str
    ) -> dict[str, object]:
        return {
            "uuid": f"demo-okta-{n}",
            "published": _iso(now - timedelta(hours=2 * n + 1)),
            "eventType": kind,
            "actor": {"id": who[2], "type": "User", "alternateId": who[1], "displayName": who[0]},
            "client": {"ipAddress": ip, "geographicalContext": {"city": "Austin", "country": "US"}},
            "outcome": {"result": result},
            "authenticationContext": {"externalSessionId": f"sess-{n}"},
        }

    good = [
        event(
            n,
            PEOPLE[n % 4],
            "user.session.start",
            "SUCCESS" if n % 5 else "FAILURE",
            f"203.0.113.{10 + n}",
        )
        for n in range(8)
    ]
    return _lines(
        *good,
        event(9, PEOPLE[0], "user.account.update_password", "SUCCESS", "203.0.113.50"),
        "{this line is not JSON",
        {
            **event(10, PEOPLE[1], "user.session.start", "SUCCESS", "203.0.113.60"),
            "published": "yesterday-ish",
        },
        {**event(11, PEOPLE[2], "user.session.start", "SUCCESS", "203.0.113.61"), "actor": {}},
    )


def _entra_signin(now: datetime) -> bytes:
    def row(n: int, who: tuple[str, str, str, str], code: int) -> dict[str, object]:
        return {
            "id": f"demo-signin-{n}",
            "createdDateTime": _iso(now - timedelta(hours=3 * n + 2)),
            "userPrincipalName": who[1],
            "userDisplayName": who[0],
            "userId": who[2],
            "appDisplayName": "Microsoft 365",
            "ipAddress": f"198.51.100.{20 + n}",
            "correlationId": f"corr-{n}",
            "riskLevelAggregated": "none" if code == 0 else "medium",
            "status": {"errorCode": code},
            "deviceDetail": {"deviceId": who[3].lower()},
            "location": {"city": "Dallas", "countryOrRegion": "US"},
        }

    return _lines({"value": [row(n, PEOPLE[n % 4], 0 if n % 4 else 50126) for n in range(6)]})


def _entra_audit(now: datetime) -> bytes:
    return _lines(
        {
            "value": [
                {
                    "id": "demo-diraudit-1",
                    "category": "RoleManagement",
                    "result": "success",
                    "activityDisplayName": "Add member to role",
                    "activityDateTime": _iso(now - timedelta(days=1)),
                    "initiatedBy": {
                        "user": {"id": "it-1", "userPrincipalName": "it.admin@example.test"}
                    },
                    "targetResources": [
                        {"type": "User", "userPrincipalName": PEOPLE[0][1], "id": PEOPLE[0][2]}
                    ],
                },
                {
                    "id": "demo-diraudit-2",
                    "category": "ApplicationManagement",
                    "result": "failure",
                    "activityDisplayName": "Consent to application",
                    "activityDateTime": _iso(now - timedelta(days=2)),
                    "initiatedBy": {
                        "user": {"id": PEOPLE[2][2], "userPrincipalName": PEOPLE[2][1]}
                    },
                    "targetResources": [{"type": "ServicePrincipal", "displayName": "Mailer"}],
                },
                {"id": "demo-diraudit-3", "activityDisplayName": "Update user"},
            ]
        }
    )


def _google(now: datetime) -> bytes:
    def activity(n: int, who: tuple[str, str, str, str], name: str) -> dict[str, object]:
        return {
            "id": {
                "time": _iso(now - timedelta(hours=5 * n + 1)),
                "uniqueQualifier": f"-{n}",
                "applicationName": "login",
            },
            "actor": {"callerType": "USER", "email": who[1], "profileId": who[2]},
            "ipAddress": f"192.0.2.{30 + n}",
            "events": [{"type": "login", "name": name}],
        }

    return _lines(
        {
            "items": [
                activity(0, PEOPLE[1], "login_success"),
                activity(1, PEOPLE[3], "login_failure"),
                activity(2, PEOPLE[3], "login_success"),
                {"id": {"time": _iso(now - timedelta(hours=40))}, "actor": {"email": PEOPLE[0][1]}},
            ]
        }
    )


def _cloudtrail(now: datetime) -> bytes:
    def call(n: int, name: str, source: str, error: str | None = None) -> dict[str, object]:
        record: dict[str, object] = {
            "eventTime": _iso(now - timedelta(hours=4 * n + 1)),
            "eventSource": source,
            "eventName": name,
            "awsRegion": "us-east-1",
            "sourceIPAddress": f"203.0.113.{80 + n}",
            "userIdentity": {
                "type": "IAMUser",
                "arn": "arn:aws:iam::123456789012:user/dev.rao",
                "userName": "dev.rao",
            },
            "eventID": f"demo-ct-{n}",
        }
        if error:
            record["errorCode"] = error
        return record

    return _lines(
        {
            "Records": [
                call(0, "GetObject", "s3.amazonaws.com"),
                call(1, "CreateAccessKey", "iam.amazonaws.com", "AccessDenied"),
                call(2, "AttachRolePolicy", "iam.amazonaws.com"),
                call(3, "RunInstances", "ec2.amazonaws.com"),
                {"eventTime": _iso(now), "userIdentity": {"userName": "dev.rao"}},
            ]
        }
    )


def _github(now: datetime) -> bytes:
    def entry(n: int, action: str, actor: str, **extra: object) -> dict[str, object]:
        return {
            "@timestamp": int((now - timedelta(hours=6 * n + 1)).timestamp() * 1000),
            "action": action,
            "actor": actor,
            "actor_ip": f"203.0.113.{120 + n}",
            "org": "example-org",
            **extra,
        }

    return _lines(
        entry(0, "repo.create", "dev-rao", repo="example-org/payments"),
        entry(1, "oauth_authorization.create", "dev-rao", user="dev-rao"),
        entry(2, "org.add_member", "org-owner", user="new-hire"),
        entry(3, "protected_branch.destroy", "dev-rao", repo="example-org/payments"),
        {"@timestamp": "not a time", "action": "repo.destroy", "actor": "dev-rao"},
    )


def _sysmon(now: datetime) -> bytes:
    def event(
        n: int, who: tuple[str, str, str, str], event_id: int, **data: object
    ) -> dict[str, object]:
        return {
            "EventID": event_id,
            "UtcTime": (now - timedelta(hours=2 * n + 1)).strftime("%Y-%m-%d %H:%M:%S.000"),
            "Computer": who[3],
            "User": f"CORP\\{who[1].split('@')[0]}",
            **data,
        }

    return _lines(
        event(
            0, PEOPLE[1], 1, Image="C:\\Windows\\System32\\cmd.exe", CommandLine="cmd.exe /c whoami"
        ),
        event(
            1,
            PEOPLE[1],
            3,
            Image="C:\\Program Files\\App\\app.exe",
            SourceIp="10.1.1.5",
            DestinationIp="203.0.113.250",
            DestinationPort="443",
        ),
        event(2, PEOPLE[2], 11, TargetFilename="C:\\Users\\liam.brooks\\Downloads\\export.zip"),
        event(3, PEOPLE[3], 22, QueryName="files.example.test"),
        {
            "EventID": 255,
            "UtcTime": (now - timedelta(hours=9)).strftime("%Y-%m-%d %H:%M:%S.000"),
            "Computer": "WS-NOAH",
        },
    )


def _squid(now: datetime) -> bytes:
    def row(n: int, client: str, result: str, method: str, url: str, user: str = "-") -> str:
        stamp = (now - timedelta(minutes=17 * n + 3)).timestamp()
        size = 1000 + n * 37
        return (
            f"{stamp:.3f} {40 + n} {client} {result} {size} {method} {url} {user} "
            "HIER_DIRECT/203.0.113.9 text/html"
        )

    return _lines(
        "# demo proxy log",
        row(0, "10.0.0.11", "TCP_MISS/200", "GET", "http://intranet.example.test/", "maya.patel"),
        row(1, "10.0.0.12", "TCP_DENIED/403", "GET", "http://blocked.example.test/", "liam.brooks"),
        row(2, "10.0.0.13", "TCP_TUNNEL/200", "CONNECT", "files.example.test:443"),
        row(3, "10.0.0.11", "TCP_MISS/502", "POST", "http://api.example.test/upload", "maya.patel"),
        "this line is not a squid record",
    )


def _vcenter(now: datetime) -> bytes:
    def event(n: int, kind: str, user: str, **extra: object) -> dict[str, object]:
        return {
            "key": 5000 + n,
            "createdTime": _iso(now - timedelta(hours=7 * n + 1)),
            "userName": user,
            "eventTypeId": kind,
            **extra,
        }

    return _lines(
        event(
            0,
            "vim.event.UserLoginSessionEvent",
            "VSPHERE.LOCAL\\Administrator",
            ipAddress="10.9.9.9",
        ),
        event(1, "vim.event.BadUsernameSessionEvent", "root", ipAddress="10.9.9.10"),
        event(
            2,
            "vim.event.VmPoweredOffEvent",
            "VSPHERE.LOCAL\\Administrator",
            vm={"name": "vm-fileserver"},
        ),
        event(
            3,
            "vim.event.VmRemovedEvent",
            "VSPHERE.LOCAL\\Administrator",
            vm={"name": "vm-old-build"},
        ),
        {
            **event(4, "vim.event.VmPoweredOnEvent", "VSPHERE.LOCAL\\Administrator"),
            "createdTime": _iso(now + timedelta(days=30)),
        },
    )


def _helpdesk(now: datetime) -> bytes:
    """The help desk's own log, in our JSON format: it has no parser of its own."""

    def entry(n: int, action: str, who: tuple[str, str, str, str]) -> dict[str, object]:
        return {
            "ts": _iso(now - timedelta(hours=9 * n + 2)),
            "source_type": "helpdesk",
            "action": action,
            "actor": {"id": "service.desk@example.test", "type": "human", "name": "Service Desk"},
            "target": {"type": "user", "id": who[1]},
            "outcome": "success",
            "attributes": {"ticket": f"INC-20{n:02d}", "verified_by": "call back"},
        }

    return _lines(
        entry(0, "ticket_opened", PEOPLE[1]),
        entry(1, "software_request", PEOPLE[2]),
        entry(2, "ticket_closed", PEOPLE[1]),
        {"ts": _iso(now - timedelta(hours=3)), "source_type": "helpdesk", "action": "mfa_reset"},
    )


def _okta_attacks(now: datetime) -> bytes:
    """Sign-in attacks against the demo people (TEL-05): each block is the pattern one rule is
    written for. Times are relative to `now`, all inside the last two days."""
    viktor, maya, liam, noah = PEOPLE
    count = 0

    def event(
        who: tuple[str, str, str, str] | None,
        when: datetime,
        kind: str,
        result: str,
        ip: str,
        country: str = "US",
        session: str | None = None,
        actor_kind: str = "User",
        actor: dict[str, str] | None = None,
    ) -> dict[str, object]:
        nonlocal count
        count += 1
        person = actor or {
            "id": who[2] if who else "",
            "alternateId": who[1] if who else "",
            "displayName": who[0] if who else "",
        }
        record: dict[str, object] = {
            "uuid": f"demo-okta-attack-{count}",
            "published": _iso(when),
            "eventType": kind,
            "actor": {"type": actor_kind, **person},
            "client": {"ipAddress": ip, "geographicalContext": {"country": country}},
            "outcome": {"result": result},
        }
        if session:
            record["authenticationContext"] = {"externalSessionId": session}
        return record

    items: list[dict[str, object]] = []
    start = now - timedelta(hours=5)  # DR-007: 14 failed sign-ins on one account in 3.5 minutes
    items += [
        event(
            maya,
            start + timedelta(seconds=15 * n),
            "user.session.start",
            "FAILURE",
            "198.51.100.77",
        )
        for n in range(14)
    ]
    start = now - timedelta(hours=4)  # DR-007B: one address tries nine different accounts
    items += [
        event(
            None,
            start + timedelta(seconds=30 * n),
            "user.session.start",
            "FAILURE",
            "192.0.2.99",
            actor={"id": f"00uspray0000000000{n}", "alternateId": f"temp{n}@example.test"},
        )
        for n in range(9)
    ]
    start = now - timedelta(hours=3)  # DR-002: four denied prompts, then the user gives in
    items += [
        event(
            noah,
            start + timedelta(seconds=20 * n),
            "user.mfa.okta_verify.deny_push",
            "FAILURE",
            "203.0.113.31",
        )
        for n in range(4)
    ]
    items.append(
        event(noah, start + timedelta(minutes=3), "user.session.start", "SUCCESS", "203.0.113.31")
    )
    start = now - timedelta(hours=30)  # DR-001: Austin, then Lagos thirty minutes later
    items += [
        event(viktor, start, "user.session.start", "SUCCESS", "203.0.113.10", "US"),
        event(
            viktor,
            start + timedelta(minutes=30),
            "user.session.start",
            "SUCCESS",
            "198.51.100.140",
            "NG",
        ),
    ]
    start = now - timedelta(hours=6)  # DR-003: one session identifier, two countries
    items += [
        event(
            liam, start, "user.session.start", "SUCCESS", "203.0.113.140", session="sess-hijack-1"
        ),
        event(
            liam,
            start + timedelta(minutes=10),
            "user.authentication.sso",
            "SUCCESS",
            "198.51.100.200",
            "NL",
            session="sess-hijack-1",
        ),
    ]
    items.append(  # DR-011: a service principal signs in the way a person does
        event(
            None,
            now - timedelta(hours=8),
            "user.session.start",
            "SUCCESS",
            "203.0.113.200",
            actor_kind="SystemPrincipal",
            actor={"id": "00usvcbackup0000001", "alternateId": "svc-backup@example.test"},
        )
    )
    return _lines(*items)


def _entra_attacks(now: datetime) -> bytes:
    """DR-028: one person signs in on five different devices within forty minutes."""
    who = PEOPLE[2]
    start = now - timedelta(hours=10)
    rows = [
        {
            "id": f"demo-entra-attack-{n}",
            "createdDateTime": _iso(start + timedelta(minutes=8 * n)),
            "userPrincipalName": who[1],
            "userDisplayName": who[0],
            "userId": who[2],
            "appDisplayName": "Microsoft 365",
            "ipAddress": "198.51.100.88",
            "correlationId": f"corr-attack-{n}",
            "status": {"errorCode": 0},
            "deviceDetail": {"deviceId": f"lab-host-{n}"},
            "location": {"city": "Dallas", "countryOrRegion": "US"},
        }
        for n in range(5)
    ]
    return _lines({"value": rows})


def _cloudtrail_attacks(now: datetime) -> bytes:
    """Defenses switched off and log evidence removed (DR-016, DR-017), a privilege grant (DR-009)
    and one analyst reading far more than usual (DR-013, against their own history)."""

    def call(when: datetime, name: str, source: str, user: str, ident: str) -> dict[str, object]:
        return {
            "eventTime": _iso(when),
            "eventSource": source,
            "eventName": name,
            "awsRegion": "us-east-1",
            "sourceIPAddress": "198.51.100.150",
            "userIdentity": {
                "type": "IAMUser",
                "arn": f"arn:aws:iam::123456789012:user/{user}",
                "userName": user,
            },
            "eventID": ident,
        }

    when = now - timedelta(hours=7)
    records = [
        call(when, "StopLogging", "cloudtrail.amazonaws.com", "dev.rao", "demo-ct-attack-1"),
        call(
            when + timedelta(minutes=2),
            "DeleteLogGroup",
            "logs.amazonaws.com",
            "dev.rao",
            "demo-ct-attack-2",
        ),
        call(
            when + timedelta(minutes=5),
            "PutUserPolicy",
            "iam.amazonaws.com",
            "dev.rao",
            "demo-ct-attack-3",
        ),
    ]
    # Viktor's AWS account is used right after the Lagos sign-in DR-001 flags: his timeline joins
    # the Okta events and these.
    lagos = now - timedelta(hours=30) + timedelta(minutes=45)
    email = PEOPLE[0][1]
    records += [
        call(lagos, "ConsoleLogin", "signin.amazonaws.com", email, "demo-ct-viktor-1"),
        call(
            lagos + timedelta(minutes=4),
            "ListBuckets",
            "s3.amazonaws.com",
            email,
            "demo-ct-viktor-2",
        ),
        call(
            lagos + timedelta(minutes=6), "GetObject", "s3.amazonaws.com", email, "demo-ct-viktor-3"
        ),
    ]
    # Usual: three reads an hour for three days. Then 160 reads in a quarter of an hour.
    records += [
        call(
            now - timedelta(hours=75 - h, minutes=-20 * i),
            "GetObject",
            "s3.amazonaws.com",
            "ana.reyes",
            f"demo-ct-usual-{h}-{i}",
        )
        for h in range(70)
        for i in range(3)
    ]
    spike = now - timedelta(hours=3)
    records += [
        call(
            spike + timedelta(seconds=6 * n),
            "GetObject",
            "s3.amazonaws.com",
            "ana.reyes",
            f"demo-ct-spike-{n}",
        )
        for n in range(160)
    ]
    return _lines({"Records": records})


def build_demo_logs(now: datetime) -> list[DemoLogFile]:
    builders = {
        "okta": _okta,
        "entra_signin": _entra_signin,
        "entra_audit": _entra_audit,
        "google_workspace": _google,
        "cloudtrail": _cloudtrail,
        "github_audit": _github,
        "sysmon": _sysmon,
        "squid": _squid,
        "vcenter": _vcenter,
        "trustgrid_json": _helpdesk,
    }
    attacks = {
        "okta": _okta_attacks,
        "entra_signin": _entra_attacks,
        "cloudtrail": _cloudtrail_attacks,
    }
    return [
        *(
            DemoLogFile(parser, SOURCES[parser], build(now), now)
            for parser, build in builders.items()
        ),
        *(
            DemoLogFile(parser, ATTACK_SOURCES[parser], build(now), now)
            for parser, build in attacks.items()
        ),
    ]
