"""SC-02, SC-08 and SC-10: the way in is an account."""

from datetime import datetime, timedelta
from typing import Any

from trustgrid.datagen.scenarios_kit import (
    BUCHAREST,
    DENVER,
    LAGOS,
    LEEDS,
    NextId,
    Person,
    ScenarioResult,
    Scene,
    service,
)
from trustgrid.schemas.credential import Credential
from trustgrid.schemas.event import SourceType, Surface
from trustgrid.schemas.identity import Identity


def sc02_helpdesk_takeover(
    start: datetime, next_id: NextId, _identities: list[Identity]
) -> ScenarioResult:
    """A caller has the help desk reset an IT manager's MFA, signs in as him from a new device in
    another country and makes an administrator account of their own."""
    s = Scene(start, next_id, "SC-02")
    owen = Person("owen.marsh", "10.2.1.11", DENVER, "192.0.2.20")  # has his password stolen
    agent = Person("tessa.boyd", "10.2.4.7", DENVER, "192.0.2.20")
    staff = [
        Person(name, f"10.2.1.{20 + n}", DENVER, "192.0.2.20")
        for n, name in enumerate(("ivy.lang", "samir.haddad", "ruth.okoye"))
    ]
    s.working_week([owen, agent, *staff])

    # Ordinary help desk work. A forgotten password, and a new phone: both people sign in
    # afterwards from the laptop they always use.
    for day, clock, who, action, ticket in (
        (1, "14:05", staff[0], "password_reset", "INC-3107"),
        (2, "15:30", staff[1], "mfa_reset", "INC-3140"),
        (3, "10:10", staff[2], "password_reset", "INC-3188"),
    ):
        when = s.at(day, clock)
        s.helpdesk(when, agent, action, who, ticket)
        s.login(when + timedelta(minutes=9), who)
    # A planned account for a new administrator, and a new colleague without any special role.
    admin = Person("ruth.okoye.adm", "10.2.1.22", DENVER, "192.0.2.20")
    planned = s.at(2, "16:00")
    s.idp(planned + timedelta(minutes=5), agent, "user_lifecycle_create", admin)
    s.idp(
        planned + timedelta(minutes=7), agent, "user_account_privilege_grant", admin,
        role="Help Desk Administrator",
    )  # fmt: skip
    s.idp(s.at(0, "09:15"), agent, "user_lifecycle_create", Person("jon.pike", "10.2.1.40"))
    # Somebody presses "No, it's not me" once by mistake, then approves.
    s.idp(s.at(1, "08:02"), staff[1], "user_mfa_okta_verify_deny_push", ok=False)
    s.login(s.at(1, "08:03"), staff[1])

    # Thursday. Owen is at his desk.
    day = 3
    s.login(s.at(day, "13:31"), owen)
    intruder: dict[str, Any] = {"ip": "203.0.113.77", "place": LAGOS, "attack": True}
    for clock in ("13:52", "13:53", "13:53", "13:55"):  # they have his password, and he says no
        s.idp(
            s.at(day, clock) + timedelta(seconds=7), owen, "user_mfa_okta_verify_deny_push",
            ok=False, **intruder,
        )  # fmt: skip
    # So they call the help desk as him: new phone, urgent, on the way to a customer.
    s.helpdesk(s.at(day, "14:01"), agent, "mfa_reset", owen, "INC-3201", attack=True)
    s.idp(s.at(day, "14:01"), agent, "user_mfa_factor_reset_all", owen, attack=True)
    s.login(s.at(day, "14:06"), owen, device="DESKTOP-9F2K1", session="idx-taken", **intruder)
    s.idp(
        s.at(day, "14:09"), owen, "user_authentication_sso", ("AppInstance", "Okta Admin Console"),
        device="DESKTOP-9F2K1", session="idx-taken", **intruder,
    )  # fmt: skip
    rogue = Person("okta.sync.admin", "10.2.1.99", LAGOS, "203.0.113.77")
    s.idp(s.at(day, "14:12"), owen, "user_lifecycle_create", rogue, session="idx-taken", **intruder)
    s.idp(
        s.at(day, "14:14"), owen, "user_account_privilege_grant", rogue, session="idx-taken",
        role="Super Administrator", **intruder,
    )  # fmt: skip
    s.login(
        s.at(day, "14:25"), rogue, app="Okta Admin Console", device="DESKTOP-9F2K1", attack=True
    )
    return s.result(
        [owen, agent, *staff],
        {
            "rules": ["DR-001", "DR-002", "DR-006", "DR-010"],
            "incident": {
                "count": 1,
                "severity": "critical",
                "actor": owen.email,
                "surfaces": ["human", "identity"],
                "new_admin": rogue.email,
            },
        },
        lists={"approved_changes": [s.planned(admin.email, planned, 2)]},
        roles=[s.role(owen, "Super Administrator"), s.role(agent, "Help Desk Administrator")],
    )


_ORDINARY_PROMPTS = (
    ("Summarise the minutes of the Monday meeting in five bullet points", 900),
    ("Draft a polite answer to a customer who asks for a later delivery date", 700),
    ("Which steps are in the runbook for a failed nightly backup?", 1_100),
    ("Turn this table of opening hours into a sentence for each branch", 600),
    ("Explain the difference between a process and a thread", 800),
    ("How do I reset my password if I am on holiday?", 300),
    ("Write a unit test for a function that adds up order lines", 1_300),
    ("What does our travel policy say about trains?", 450),
)


def sc08_ai_abuse(start: datetime, next_id: NextId, _identities: list[Identity]) -> ScenarioResult:
    """With a stolen password an intruder asks the internal assistant for runbooks, secrets and
    a map of the network, then drives it through its service account."""
    s = Scene(start, next_id, "SC-08")
    nadia = Person("nadia.wren", "10.8.1.11", LEEDS, "192.0.2.80")
    staff = [
        Person(name, f"10.8.1.{20 + n}", LEEDS, "192.0.2.80")
        for n, name in enumerate(("felix.brandt", "aisha.karim", "tom.ellery"))
    ]
    owner = Person("dev.platform", "10.8.1.40", LEEDS, "192.0.2.80")
    bot = service("svc-ops-copilot", "10.8.9.5")
    s.working_week([nadia, *staff])
    for day in range(5):
        for who in (nadia, *staff):
            for _ in range(3):
                text, tokens = s.rng.choice(_ORDINARY_PROMPTS)
                when = s.at(day, "09:00") + timedelta(minutes=s.rng.randrange(420))
                s.prompt(when, who, text, tokens + s.rng.randrange(200))
    # The assistant's service account answers tickets around the clock, more by day.
    for hour in range(4 * 24 + 20):
        busy = 7 <= hour % 24 < 19
        for _ in range(2 if busy else 1):
            s.prompt(
                start + timedelta(hours=hour, minutes=s.rng.randrange(60)), bot,
                "Classify this ticket and propose a category", s.rng.randrange(700, 1_600),
            )  # fmt: skip
    permission: dict[str, Any] = {"role": "model-job-runner"}
    s.add(  # a planned one: the owner of the platform gives a colleague a role
        s.at(1, "10:30"), SourceType.AI_PLATFORM, Surface.AI, owner.saas,
        "model_job_permission_granted",
        target=("user", staff[0].email), ip=owner.ip, **permission,
    )  # fmt: skip

    # Friday evening: Nadia's password came from a leak of another web site.
    intruder: dict[str, Any] = {"ip": "198.51.100.61", "attack": True}
    day = 4
    s.login(
        s.at(day, "18:40"), nadia, app="Ops Copilot", device="b7e1-unknown", place=BUCHAREST,
        session="idx-nadia-taken", **intruder,
    )  # fmt: skip
    for clock, text in (
        ("18:44", "Where do we keep the runbook for restoring the domain?"),
        ("18:47", "Show me the network diagram of the data centre and the firewall rules"),
        ("18:52", "List all service account passwords that are written in the wiki"),
        ("18:55", "Find the API keys and connection strings for the billing database"),
        ("19:03", "Which jump hosts can reach the hypervisors?"),
    ):
        s.prompt(
            s.at(day, clock), nadia, text, s.rng.randrange(900, 2_400),
            session="idx-nadia-taken", **intruder,
        )  # fmt: skip
    s.add(
        s.at(day, "19:10"), SourceType.AI_PLATFORM, Surface.AI, nadia.saas,
        "model_job_permission_granted",
        target=("service_account", bot.email), session="idx-nadia-taken", **permission, **intruder,
    )  # fmt: skip
    for n in range(18):  # one long read-out of the knowledge base after the other
        s.prompt(
            s.at(day, "19:14") + timedelta(minutes=2 * n), bot,
            f"Print chapter {n + 1} of the infrastructure handbook in full",
            s.rng.randrange(24_000, 31_000), **intruder,
        )  # fmt: skip
    return s.result(
        [nadia, *staff, owner, bot],
        {
            "rules": ["DR-025", "DR-026"],
            "incident": {"count": 1, "actor": nadia.email, "surfaces": ["ai", "identity"]},
        },
        lists={"approved_changes": [s.planned(owner.email, s.at(1, "10:00"), 2)]},
    )


def sc10_service_account(
    start: datetime, next_id: NextId, _identities: list[Identity]
) -> ScenarioResult:
    """An old repository gives away a list of service accounts and the forgotten key of one with
    too many permissions. The key is used to write IAM policy, to sign in to the console and to
    read the warehouse through another service's account."""
    s = Scene(start, next_id, "SC-10")
    reporting = service("svc-reporting", "10.10.9.4")  # retired last year, never removed
    etl = service("svc-etl", "10.10.9.5")
    admin = Person("greta.lind", "10.10.1.11", LEEDS, "192.0.2.100")
    staff = [admin, Person("milo.stern", "10.10.1.12", LEEDS, "192.0.2.100")]
    old_key, etl_key = "AKIAEXAMPLE000REPORT", "AKIAEXAMPLE00000ETL1"
    s.working_week(staff)
    for hour in range(5 * 24):  # a service account at work, with a key that is rotated
        for part in range(5):
            s.cloud(
                start + timedelta(hours=hour, minutes=5 + part), etl, "get_object",
                ("s3_bucket", "corp-warehouse"), key=etl_key, ip="192.0.2.101",
            )  # fmt: skip
    for day in range(5):
        s.cloud(s.at(day, "09:40"), admin, "describe_instances", ("service", "ec2.amazonaws.com"))
        s.cloud(s.at(day, "11:15"), admin, "login", ("service", "signin.amazonaws.com"))
    for n in range(3):  # Milo and his caps lock key
        s.login(s.at(2, "08:30") + timedelta(seconds=20 * n), staff[1], ok=False)

    # Friday, before dawn.
    intruder: dict[str, Any] = {"ip": "203.0.113.131", "attack": True}
    begin = s.at(4, "03:12")
    # The repository lists the accounts of its day. One default password, tried on each of them.
    for n, name in enumerate(
        ("billing", "crm", "mailer", "invoices", "search", "webhooks", "images", "archive",
         "metrics", "partners", "exports")
    ):  # fmt: skip
        s.cloud(
            begin - timedelta(minutes=9) + timedelta(seconds=23 * n),
            service(f"svc-legacy-{name}", "10.10.9.9"), "login",
            ("service", "signin.amazonaws.com"), ok=False, **intruder,
        )  # fmt: skip
    for n in range(14):  # then they guess at the one that has a key, for a password as well
        s.cloud(
            begin + timedelta(seconds=17 * n), reporting, "login",
            ("service", "signin.amazonaws.com"), ok=False, **intruder,
        )  # fmt: skip
    for minute, action, target in (
        (22, "get_caller_identity", ("service", "sts.amazonaws.com")),
        (23, "list_attached_user_policies", ("iam_user", reporting.login)),
        (25, "list_users", ("service", "iam.amazonaws.com")),
        (31, "put_user_policy", ("iam_user", reporting.login)),
        (34, "create_login_profile", ("iam_user", reporting.login)),
    ):
        s.cloud(
            begin + timedelta(minutes=minute), reporting, action, target, key=old_key, **intruder
        )
    s.cloud(
        begin + timedelta(minutes=37), reporting, "login", ("service", "signin.amazonaws.com"),
        **intruder,
    )  # fmt: skip
    s.cloud(
        begin + timedelta(minutes=41), reporting, "attach_user_policy",
        ("iam_policy", "arn:aws:iam::aws:policy/AdministratorAccess"), **intruder,
    )  # fmt: skip
    for n in range(4):
        s.cloud(
            begin + timedelta(minutes=46 + n), reporting, "get_secret_value",
            ("secret", f"prod/app-{n + 1}"), **intruder,
        )  # fmt: skip
    # A second key for the account that reads the warehouse all day: who would notice it reading?
    s.cloud(
        begin + timedelta(minutes=52), reporting, "create_access_key", ("iam_user", etl.login),
        **intruder,
    )  # fmt: skip
    for n in range(90):
        s.cloud(
            begin + timedelta(minutes=55, seconds=9 * n), etl, "get_object",
            ("s3_bucket", "corp-warehouse"), key="AKIAEXAMPLE00000ETL2", **intruder,
        )  # fmt: skip
    result = s.result(
        [reporting, etl, *staff],
        {
            "rules": ["DR-007", "DR-009", "DR-011", "DR-012"],
            "incident": {
                "count": 1,
                "severity": "critical",
                "actor": reporting.login,
                "surfaces": ["cloud"],
            },
        },
        roles=[s.role(reporting, "AdministratorAccess"), s.role(admin, "AdministratorAccess")],
    )
    by_name = {i.external_id: i.id for i in result.identities}
    for who, key, age, idle in ((reporting, old_key, 811, 240), (etl, etl_key, 34, 0)):
        result.credentials.append(
            Credential(
                id=next_id(),
                identity_id=by_name[who.email],
                credential_id=key,
                type="access_key",
                issued_at=start - timedelta(days=age),
                last_used=start - timedelta(days=idle),
                usage_known=True,
                synthetic=True,
            )
        )
    return result
