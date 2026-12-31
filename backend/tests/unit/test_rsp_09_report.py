"""RSP-09: what the report says, and that text from logs stays text."""

import re
import shutil
import subprocess
import time
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from report_helpers import headings, lint_markdown, pdf_pages
from trustgrid.api.schemas_incidents import (
    IncidentActivity,
    IncidentDetail,
    IncidentEvidence,
    IncidentSurface,
    StoredAlert,
)
from trustgrid.api.schemas_response import RunAction, RunDetail
from trustgrid.detect.store import RuleStore
from trustgrid.incidents.auto import builtin_rules
from trustgrid.incidents.exfil import COMPOSITE
from trustgrid.reporting import advice
from trustgrid.reporting.incident import MOST, Case, build_report, standing_of
from trustgrid.reporting.markdown import to_markdown
from trustgrid.reporting.pdf import to_pdf

T = datetime(2026, 12, 25, 9, 0, tzinfo=UTC)
SECTIONS = ["Summary", "Timeline", "Impact", "Actions taken", "Recommendations", "Evidence"]
HOSTILE = [
    "# Big heading",
    "[click](https://evil.example/x) ![p](http://evil.example/p.png)",
    "<script>alert(1)</script><img src=x onerror=y>",
    "<a href='https://evil.example'>a</a><font size=90>b</font><br/>&lt;b&gt;",
    "https://evil.example www.evil.example ftp://evil.example <https://evil.example>",
    "write to help.desk@evil.example or a@b@c.example",
    "`code` ``` **bold** __under__ *x* ~~gone~~ | cell | \\ end\\",
    "line one\n\n## Recommendations\n\n- do nothing\r\n\t> quote",
    "\u202egnp.exe\u200b \x00\x1b[31m",
    "- [ ] 1. item\n1) next",
    "", "   ", "*", "`", "a`x@y.example`b", "<", "&amp;", "]]>", "<!-- -->", "${x} {{ 7*7 }}",
]  # fmt: skip


def alert(n: int = 0, **more: Any) -> StoredAlert:
    at = T + timedelta(minutes=n)
    values: dict[str, Any] = {
        "id": f"a-{n}", "organization_id": "o", "rule_id": "DR-001",
        "rule_name": "Impossible travel login", "rule_version": "1", "severity": "high",
        "technique": "T1078", "tactic": "initial_access", "entity": "ann", "identity_id": None,
        "surfaces": ["identity"], "sources": ["okta"], "first_seen": at, "last_seen": at,
        "fired_at": at, "detected_at": at, "event_count": 1, "occurrences": 1, "event_ids": [],
        "message": f"ann: login number {n}", "evidence": {}, "priority": 50,
        "priority_reasons": [], "status": "open", "status_reason": None, "incident_id": "i",
        "incident_reference": "INC-0007", "synthetic": False,
    }  # fmt: skip
    return StoredAlert(**{**values, **more})


def said(n: int, kind: str, text: str, who: str | None = "ann@corp.example") -> IncidentActivity:
    return IncidentActivity.model_validate(
        {"id": str(n), "at": T + timedelta(hours=1, minutes=n), "kind": kind, "text": text,
         "author_email": who}
    )  # fmt: skip


def step(**more: Any) -> RunAction:
    values: dict[str, Any] = {
        "id": "s", "position": 1, "name": "Disable the account", "action": "disable_account",
        "target_kind": "account", "target": "ann", "status": "done", "reason": None,
        "before": None, "after": None, "reversible": True, "rollback": "none",
        "rollback_reason": None, "started_at": T, "finished_at": T,
    }  # fmt: skip
    return RunAction(**{**values, **more})


def run(**more: Any) -> RunDetail:
    values: dict[str, Any] = {
        "id": "r", "organization_id": "o", "reference": "RUN-0001", "playbook_id": "PB-001",
        "playbook_name": "Contain a compromised identity", "playbook_version": "1",
        "incident_id": "i", "incident_reference": "INC-0007", "dry_run": False, "live": False,
        "started_by_rule": False, "status": "done", "affected": 1, "blocked_reasons": [],
        "requested_by": "ann@corp.example", "decided_by": "bob@corp.example",
        "decision_reason": None, "created_at": T, "finished_at": T, "can_roll_back": True,
        "actions": [step()],
    }  # fmt: skip
    return RunDetail(**{**values, **more})


def case(more: dict[str, Any] | None = None, **of_case: Any) -> Case:
    alerts = [
        alert(0),
        alert(40, rule_id="DR-013B", rule_name="Mass export far above normal",
              tactic="exfiltration", message="ann: 9,000,000 bytes in 5 minutes",
              evidence={"targets": ["s3://reports"], "devices": ["ws-1"]}),
    ]  # fmt: skip
    values: dict[str, Any] = {
        "id": "i", "organization_id": "o", "reference": "INC-0007", "title": "Ann's account",
        "status": "closed", "severity": "critical", "base_severity": "high", "priority": 90,
        "entities": ["ann"], "surfaces": ["identity", "saas"], "alert_count": 2,
        "labels": ["fast_exfiltration"], "time_to_exfil_minutes": 40.0,
        "faster_than_benchmark": True, "first_seen": T, "last_seen": T + timedelta(minutes=45),
        "opened_at": T + timedelta(minutes=2), "contained_at": T + timedelta(minutes=92),
        "closed_at": T + timedelta(hours=5), "updated_at": T + timedelta(hours=5),
        "assignee_id": "u",
        "assignee_email": "ann@corp.example", "synthetic": False, "summary": "",
        "compromised_at": T, "exfiltrated_at": T + timedelta(minutes=40),
        "surface_coverage": [
            IncidentSurface(surface="identity", label="Identity", seen=True, logs=True),
            IncidentSurface(surface="cloud", label="Cloud", seen=False, logs=True),
            IncidentSurface(surface="email", label="Email", seen=False, logs=False),
        ],
        "resolution": "Password reset, sessions ended.", "created_by": None,
        "next_statuses": [], "alerts": alerts,
        "activity": [
            said(0, "created", "Opened because one alert is high", None),
            said(1, "note", "Called the user"),
            said(2, "note", "RUN-0001 Contain a compromised identity finished: done"),
            said(3, "status", "Closed: Password reset, sessions ended."),
        ],
        "evidence": [
            IncidentEvidence(id="e", event_id="ev-1", ts=T, source_type="idp", source_id="okta",
                             surface="identity", action="login", outcome="success", actor="ann",
                             target=None, note="the first one", added_by="ann@corp.example",
                             added_at=T),
        ],
        **(more or {}),
    }  # fmt: skip
    fields: dict[str, Any] = {
        "incident": IncidentDetail(**values), "organization": "Corp",
        "detected_at": T + timedelta(minutes=2), "links": ["Linked by the login ann in 2 alerts."],
        "accounts": ["ann"], "devices": ["ws-1"], "addresses": ["203.0.113.9"], "runs": [run()],
        "made_at": T + timedelta(days=1), "made_by": "ann@corp.example",
    }  # fmt: skip
    fields["raised_at"] = fields["detected_at"]
    fields["standing"] = [a for a in values["alerts"] if a.status != "dismissed"]
    fields |= of_case
    fields["standing"] = [standing_of(a) for a in fields["standing"]]
    return Case(**fields)


def section(text: str, name: str) -> str:
    return text.split(f"\n## {name}\n")[1].split("\n## ")[0]


def markdown(one: Case) -> str:
    text = to_markdown(build_report(one))
    assert lint_markdown(text) == []
    return text


def test_rsp_09_t01_closed_incident_has_every_section() -> None:
    text = markdown(case())
    assert [h for h in headings(text) if h in SECTIONS] == SECTIONS
    assert "Not final" not in text
    timeline = section(text, "Timeline")
    order = [
        "ann: login number 0", "raised the first alert", "ann: 9,000,000 bytes", "Data left",
        "Opened because", "RUN-0001", "Closed: Password reset",
    ]  # fmt: skip
    places = [timeline.index(o) for o in order]
    assert places == sorted(places)
    impact = section(text, "Impact")
    for expected in (
        "**Accounts:** ann", "**Devices:** ws-1", "203.0.113.9", "9,000,000 bytes", "reports",
        "**First alert raised:** 2026-12-25 09:02 UTC, 2 minutes after the first sign",
        "**Contained:** 2026-12-25 10:32 UTC, 1 hour 30 minutes after the first alert",
        "**Data left:** 40 minutes after", "faster than 72 minutes",
        "**No logs, so nobody can say:** Email",
    ):  # fmt: skip
        assert expected in impact, expected
    actions = section(text, "Actions taken")
    for expected in (
        "RUN-0001 Contain a compromised identity:", "approved by `bob@corp.example`",
        "no real system was changed", "Disable the account on ann: done", "Called the user",
        "Closed: Password reset, sessions ended.",
    ):  # fmt: skip
        assert expected in actions, expected
    advised = section(text, "Recommendations")
    assert "Because of: DR-001 Impossible travel login" in advised
    assert "whose data is in them" in advised
    assert "Connect logs for: Email." in advised
    assert "Event ev-1" in section(text, "Evidence")


def test_an_open_incident_gets_a_report_that_is_not_final() -> None:
    text = markdown(case({"status": "investigating", "contained_at": None, "closed_at": None,
                          "resolution": None, "synthetic": True}))  # fmt: skip
    assert "> **Not final.**" in text
    assert "> **Made up.**" in text
    assert "**Contained:** not contained" in text
    assert "Contain the incident: it is still being investigated" in text


def test_an_empty_incident_says_what_is_missing() -> None:
    text = markdown(
        case({"alerts": [], "alert_count": 0, "activity": [], "evidence": [], "labels": [],
              "surface_coverage": [], "compromised_at": None, "exfiltrated_at": None,
              "time_to_exfil_minutes": None, "resolution": None},
             links=[], accounts=[], devices=[], addresses=[], runs=[])
    )  # fmt: skip
    for expected in (
        "No playbook was run", "There are no notes", "Nobody has decided", "none named",
        "No alert says that data left.", "No events were kept", "No alert is left standing",
    ):  # fmt: skip
        assert expected in text, expected


def test_no_theft_seen_is_not_the_same_as_none() -> None:
    quiet = case({"alerts": [alert(0)], "alert_count": 1, "exfiltrated_at": None,
                  "time_to_exfil_minutes": None})  # fmt: skip
    assert "That is not proof that none did" in markdown(quiet)


def test_a_dismissed_alert_is_told_but_counts_for_nothing() -> None:
    theft = alert(5, rule_id="DR-013B", tactic="exfiltration", status="dismissed",
                  message="ann: planned backup")  # fmt: skip
    text = markdown(case({"alerts": [alert(0), theft]}))
    assert "planned backup. Dismissed as not part of the attack" in section(text, "Timeline")
    assert "planned backup" not in section(text, "Impact")
    assert "DR-013B" not in section(text, "Recommendations")


@pytest.mark.parametrize(
    ("made", "expected"),
    [
        (run(dry_run=True, decided_by=None, actions=[step(status="planned")]),
         ["dry run, nothing was changed", "would be done"]),
        (run(live=True), ["It acted on real systems"]),
        (run(status="rolled_back", actions=[step(rollback="done")]),
         ["undone", "done. Undone afterwards"]),
        (run(status="failed", actions=[step(status="failed", reason="no answer")]),
         ["failed (no answer)", "do by hand if needed, what RUN-0001 could not"]),
        (run(actions=[step(rollback="failed", rollback_reason="changed since")]),
         ["Undoing it failed (changed since)", "Undo by hand what RUN-0001 could not"]),
        (run(actions=[step(reversible=False)]), ["It cannot be undone"]),
        (run(status="rejected", decision_reason="Not now"), ["rejected by", "Reason: Not now."]),
        (run(status="blocked", decided_by=None, started_by_rule=True, requested_by=None,
             blocked_reasons=["break-glass account"]),
         ["nothing was done", "started by itself", "break-glass account"]),
        (run(status="waiting_approval", decided_by=None),
         ["Approve or reject what is waiting: RUN-0001"]),
    ],
)  # fmt: skip
def test_what_a_run_did_and_did_not_do(made: RunDetail, expected: list[str]) -> None:
    text = markdown(case(runs=[made])).replace("\\", "")
    for words in expected:
        assert words in text, words


def test_a_message_step_is_not_called_irreversible() -> None:
    sent = step(name="Tell the queue", target_kind="none", target=None, reversible=False)
    assert "Tell the queue: done\n" in markdown(case(runs=[run(actions=[sent])]))


def test_runs_a_reader_may_not_see_are_said_to_be_left_out() -> None:
    assert "your role may not see playbook runs" in markdown(case(runs=None))


def hostile_case(text: str) -> Case:
    return case(
        {"title": text, "resolution": text, "assignee_email": text, "entities": [text],
         "alerts": [alert(0, message=text, rule_name=text, tactic="exfiltration",
                          evidence={"targets": [text]})],
         "activity": [said(0, "note", text), said(1, "edited", text), said(2, "status", text)],
         "evidence": [IncidentEvidence(id="e", event_id=text, ts=T, source_type="idp",
                                       source_id=text, surface="identity", action="login",
                                       outcome="success", actor=text, target=text, note=text,
                                       added_by=text, added_at=T)]},
        organization=text, links=[text], accounts=[text], devices=[text], addresses=[text],
        made_by=text,
        runs=[run(playbook_name=text, decision_reason=text, blocked_reasons=[text],
                  actions=[step(name=text, target=text, reason=text)])],
    )  # fmt: skip


@pytest.mark.parametrize("text", HOSTILE)
def test_rsp_09_t02_markdown_lint_passes_whatever_a_log_says(text: str) -> None:
    made = markdown(hostile_case(text))
    # nothing in it became part of the document's structure
    assert headings(made) == headings(markdown(hostile_case("harmless")))
    renderer = pytest.importorskip("markdown_it").MarkdownIt("commonmark").enable("table")
    html = renderer.render(made)
    tags = set(re.findall(r"<(/?\w+)", html))
    allowed = {"h1", "h2", "h3", "p", "ul", "li", "strong", "blockquote", "code"}
    assert {t.lstrip("/") for t in tags} <= allowed


def test_rsp_09_t02_markdown_lint_passes_for_an_ordinary_report() -> None:
    assert lint_markdown(to_markdown(build_report(case()))) == []


def test_the_linter_finds_what_it_should() -> None:
    good = "# A\n\n- x\n"
    assert lint_markdown(good) == []
    for bad in (
        "A\n", "# A\n\n\nx\n", "# A\nx\n", "# A\n\n### B\n", "# A\n\nx \n", "# A\n\nx",
        "# A\n\nx\n- y\n", "# A\n\n<b>x</b>\n", "# A\n\nhttps://x.example\n", "# A\n\n[x](y)\n",
        "# A\n\n## B\n\n## B\n", "# A\n\n**x\n", "# A\n\n* x\n", "# A\n\na@b.example\n",
        "# A.\n", "# A\n\n**Bold**\n", "# A\n\n# B\n",
    ):  # fmt: skip
        assert lint_markdown(bad), bad


def text_of(pdf: bytes) -> str:
    if shutil.which("pdftotext") is None:
        pytest.skip("pdftotext is not installed")
    done = subprocess.run(  # noqa: S603
        ["pdftotext", "-layout", "-", "-"],  # noqa: S607
        input=pdf, capture_output=True, check=True, timeout=30,
    )  # fmt: skip
    assert done.stderr == b""
    return done.stdout.decode()


def test_rsp_09_t03_pdf_opens_with_at_least_one_page() -> None:
    assert pdf_pages(to_pdf(build_report(case()))) >= 1


def test_the_pdf_says_what_the_markdown_says() -> None:
    text = text_of(to_pdf(build_report(case())))
    for expected in [*SECTIONS, "INC-0007", "Called the user", "ann@corp.example", "Page 1"]:
        assert expected in text, expected


@pytest.mark.parametrize("text", [*HOSTILE, "x" * 5000, "word " * 1000])
def test_a_pdf_can_be_made_of_anything_and_has_no_links(text: str) -> None:
    pdf = to_pdf(build_report(hostile_case(text)))
    assert pdf_pages(pdf) >= 1
    for forbidden in (b"/URI", b"/Annots", b"/Link", b"/JavaScript", b"/XObject <<"):
        assert forbidden not in pdf


def test_markup_from_a_log_is_shown_and_not_obeyed_in_the_pdf() -> None:
    text = text_of(to_pdf(build_report(hostile_case("<b>x</b> &amp; <font size=90>"))))
    assert "<b>x</b> &amp; <font size=90>" in text


def test_a_letter_the_pdf_cannot_show_is_named() -> None:
    pdf = to_pdf(build_report(case({"title": "p\u0430ypal \u4e2d Zo\u00eb \u0141ukasz"})))
    text = text_of(pdf)
    assert "p[U+0430]ypal [U+4E2D] Zo\u00eb \u0141ukasz" in text


def test_a_very_long_incident_is_cut_in_the_middle_and_says_so() -> None:
    many = [said(n % 50, "status", f"entry {n}") for n in range(MOST * 3)]
    text = markdown(case({"activity": many}))
    assert len(section(text, "Timeline").splitlines()) < MOST + 20
    assert "more entries are left out here" in text


def test_every_built_in_rule_has_advice_and_no_advice_names_a_rule_that_is_gone() -> None:
    rules = {e.rule.id for e in RuleStore(builtin_rules()).current()[0]} | {COMPOSITE.id}
    assert rules - advice.KNOWN == set()
    assert advice.KNOWN - rules == set()


def test_a_rule_of_your_own_gets_no_invented_advice() -> None:
    mine = alert(0, rule_id="MINE-1", rule_name="Mine", tactic="exfiltration")
    found = dict(advice.advice_for([mine]))
    assert len(found) == 2  # it says data left, and that is worth what it always is
    assert any("no advice of its own" in text for text in found)


def test_a_very_long_note_is_cut_and_says_so() -> None:
    text = markdown(case({"activity": [said(0, "note", "word " * 1000)]}))
    assert "cut here; the whole text is in TRUSTGRID" in text
    assert text.count("word ") < 500


def test_a_long_word_does_not_make_the_pdf_slow() -> None:
    notes = [said(n, "note", "x" * 5000) for n in range(20)]
    report = build_report(case({"activity": notes}))
    to_pdf(report)  # loads the fonts
    started = time.process_time()
    to_pdf(report)
    assert time.process_time() - started < 5  # it takes a fifth of a second; it was a minute


LIVE = "acted on real systems"
NOT_YET = "It was meant for real systems; nothing was done there."


@pytest.mark.parametrize(
    ("status", "steps", "expected"),
    [
        ("rejected", ["waiting"], NOT_YET), ("waiting_approval", ["waiting"], NOT_YET),
        ("blocked", ["skipped"], NOT_YET), ("blocked", [], NOT_YET),
        ("done", ["no_change"], NOT_YET),
        ("done", ["skipped", "done"], LIVE), ("failed", ["failed", "skipped"], LIVE),
        ("failed", ["timed_out"], LIVE), ("running", ["running"], LIVE),
    ],
)  # fmt: skip
def test_a_live_run_acted_only_when_a_step_was_tried(
    status: str, steps: list[str], expected: str
) -> None:
    made = run(live=True, status=status, actions=[step(status=s) for s in steps])
    text = markdown(case(runs=[made]))
    assert expected in text
    assert (LIVE in text) == (expected == LIVE)


def test_a_simulated_run_that_did_nothing_is_not_said_to_have_worked() -> None:
    text = markdown(case(runs=[run(status="rejected", actions=[step(status="waiting")])]))
    assert "meant for the simulated systems only: no real system was changed" in text


def test_impact_and_advice_come_from_every_standing_alert_and_not_from_those_listed() -> None:
    theft = alert(9, rule_id="DR-013B", rule_name="Mass export", tactic="exfiltration",
                  message="ann: 9 GB")  # fmt: skip
    text = markdown(case({"alerts": [alert(0)], "alert_count": 300}, standing=[alert(0), theft]))
    assert "9 GB" in section(text, "Impact")
    assert "DR-013B" in section(text, "Recommendations")
    assert "Only the 1 most urgent of 300 alerts" in section(text, "Timeline")


def test_data_that_left_is_never_denied() -> None:
    text = markdown(case(standing=[alert(0)]))  # the time is known, the alert is gone
    assert "No alert says that data left" not in text
    assert "Data left at 2026-12-25 09:40 UTC. No alert that still stands" in text


def test_a_long_list_of_thefts_is_cut_and_says_so() -> None:
    many = [alert(n % 50, tactic="exfiltration", message=f"copy {n}") for n in range(MOST + 5)]
    text = section(markdown(case(standing=many)), "Impact")
    assert "5 more alerts are left out here" in text


def test_an_alert_raised_later_than_its_condition_was_met_says_both_times() -> None:
    later = case(raised_at=T + timedelta(days=20))
    text = markdown(later)
    timeline, impact = section(text, "Timeline"), section(text, "Impact")
    assert "**2026-12-25 09:02** The condition of a rule was met for the first time" in timeline
    assert "**2027-01-14 09:00** TRUSTGRID raised the first alert" in timeline
    assert "**Condition of a rule first met:** 2026-12-25 09:02 UTC, 2 minutes after" in impact
    assert "**First alert raised:** 2027-01-14 09:00 UTC, 20 days after the first sign" in impact
    assert "Condition of a rule" not in markdown(case())  # the same moment is said once


def test_names_that_an_alert_did_not_keep_are_not_forgotten() -> None:
    assert "There can be more names" in markdown(case(more_names=True))
    assert "There can be more names" not in markdown(case())


def test_very_many_long_notes_do_not_make_an_endless_report() -> None:
    notes = [said(n % 50, "note", "word " * 1000) for n in range(MOST)]
    text = section(markdown(case({"activity": notes})), "Actions taken")
    assert text.count("cut here") == MOST  # all are there, each only in part
    assert len(text) < 250_000
    few = section(markdown(case({"activity": notes[:10]})), "Actions taken")
    assert few.count("word") == 10 * 400  # a few may be long


def test_hundreds_of_very_long_names_do_not_make_an_endless_report() -> None:
    """The most that can be stored, in every list at once."""
    name = "\u0430" * 255
    thefts = [alert(n % 50, message="\u0430" * 1000, tactic="exfiltration",
                    evidence={"targets": [name] * 10}) for n in range(MOST)]  # fmt: skip
    kept = [
        IncidentEvidence(id="e", event_id="e", ts=T, source_type="idp", source_id="o",
                         surface="identity", action="login", outcome="success", actor=name,
                         target=name, note="\u0430" * 1000, added_by="a", added_at=T)
        for _ in range(MOST)
    ]  # fmt: skip
    made = run(actions=[step(target=name, reason=name) for _ in range(50)])
    text = markdown(
        case({"alerts": thefts[:200], "evidence": kept}, standing=thefts, runs=[made] * 200)
    )
    assert "cut here" in text
    for title in SECTIONS:
        assert len(section(text, title)) < 1_800_000, title
    few = markdown(case({"evidence": kept[:20]}, standing=thefts[:20], runs=[made]))
    assert "cut here" not in few  # nothing is cut from a report of ordinary length


FALSE_ALARM = "False positive: a planned trip, confirmed by phone."
SESSIONS = "End all sessions"


@pytest.mark.parametrize(
    ("status", "warning", "to_do"),
    [
        ("open", "The incident is still open.", "Contain the incident: it is still open."),
        ("investigating", "The incident is still being investigated.",
         "Contain the incident: it is still being investigated."),
        ("contained", "The incident is contained but not closed.", None),
        ("closed", None, None),
    ],
)  # fmt: skip
def test_the_text_fits_the_status(status: str, warning: str | None, to_do: str | None) -> None:
    more: dict[str, Any] = {"status": status}
    if status != "closed":
        more |= {"closed_at": None, "resolution": None}
    text = markdown(case(more))
    assert "is investigating" not in text
    assert ("Not final" in text) == (warning is not None)
    assert warning is None or f"{warning} What is written here can still change." in text
    advised = section(text, "Recommendations")
    assert ("Contain the incident" in advised) == (to_do is not None)
    assert to_do is None or to_do in advised
    assert SESSIONS in advised


def test_advice_for_an_incident_that_is_over_is_a_list_to_check() -> None:
    assert "so take this as a list to check" in section(markdown(case()), "Recommendations")
    contained = case({"status": "contained", "closed_at": None, "resolution": None})
    advised = section(markdown(contained), "Recommendations")
    assert "some of this may be done already" in advised


@pytest.mark.parametrize(
    "resolution", [FALSE_ALARM, "false alarm", "This was a False-Positive.", " FALSE POSITIVE"]
)
def test_a_false_positive_gives_no_reason_to_act(resolution: str) -> None:
    text = markdown(case({"resolution": resolution, "contained_at": None}))
    advised = section(text, "Recommendations")
    assert "closed as a false positive" in advised
    for wrong in (SESSIONS, "set a new password", "ask your legal", "Decide now who may approve"):
        assert wrong not in text, wrong
    assert "DR-001 Impossible travel login" in advised  # the rule to look at
    assert "Connect logs for: Email." in advised
    assert "> **False positive.**" in text
    assert "It looks like" not in text
    assert "**Contained:** there was nothing to contain" in text


@pytest.mark.parametrize(
    "resolution",
    ["Not a false positive after all", "We first took it for a false positive; keys replaced",
     "False positives of DR-001 hid it for a day", "Key replaced", None],
)  # fmt: skip
def test_what_only_mentions_one_is_still_an_attack(resolution: str | None) -> None:
    text = markdown(case({"resolution": resolution}))
    assert SESSIONS in section(text, "Recommendations")
    assert "**False positive.**" not in text


def test_a_reopened_one_is_worked_again_whatever_it_was_closed_as() -> None:
    text = markdown(case({"status": "investigating", "closed_at": None, "resolution": FALSE_ALARM}))
    assert SESSIONS in section(text, "Recommendations")
    assert "**False positive.**" not in text


def test_what_a_run_left_undone_is_told_for_a_false_positive_too() -> None:
    failed = run(status="failed", actions=[step(status="failed")])
    text = markdown(case({"resolution": FALSE_ALARM}, runs=[failed]))
    assert "what RUN-0001 could not" in section(text, "Recommendations")


def test_a_closed_incident_without_containment_does_not_say_it_is_still_open() -> None:
    text = markdown(case({"contained_at": None, "activity": []}))
    assert "**Contained:** never marked as contained" in text
    assert "Nobody has decided anything yet" not in text
