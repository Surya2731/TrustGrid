"""TEL-10: what is stored when DR-031B and DR-031C both fire on the same files."""

from datetime import timedelta

from sqlalchemy import select

from helpers import make_app
from incident_helpers import event
from response_helpers import T, incident
from trustgrid.db.models import AlertRecord, IncidentRecord
from trustgrid.db.session import session_scope
from trustgrid.schemas.event import Outcome, SourceType, Surface, Target

KINDS = ("docx", "xlsx", "pdf", "jpg", "pptx", "sql")


def test_tel_10_two_rules_on_the_same_files_are_one_incident_and_say_how_many() -> None:
    app = make_app()
    incident(app, [
        event(
            T + timedelta(seconds=n), "CORP\\ann", "file_rename", source_id="sysmon",
            source_type=SourceType.ENDPOINT, surface=Surface.ENDPOINT, outcome=Outcome.UNKNOWN,
            device_id="ws-1", attributes={"image": "C:\\x\\job.exe"},
            target=Target(type="file", id=f"D:\\s\\f{n}.{KINDS[n % 6]}.royal"),
        )
        for n in range(150)
    ])  # fmt: skip

    with session_scope(app.state.session_factory) as session:
        alerts = {a.rule_id: a for a in session.scalars(select(AlertRecord))}
        assert sorted(alerts) == ["DR-031B", "DR-031C"]
        assert len(session.scalars(select(IncidentRecord)).all()) == 1
        for alert in alerts.values():
            assert alert.evidence["also_distinct"] == 150
            assert "with 6 different values of document_kind in 150 different targets in 2" in (
                alert.message
            )
