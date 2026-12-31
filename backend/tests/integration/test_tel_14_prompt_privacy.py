"""TEL-14-T04: after an AI log is sent in, the prompt is nowhere on the disk or in the log."""

import io
import json
import logging
from pathlib import Path

from fastapi.testclient import TestClient

from helpers import make_app
from incident_helpers import API, sign_in
from trustgrid.core.logging import configure_logging
from trustgrid.schemas.user import Role

SECRET = "hunter2-Zebra"  # noqa: S105
TAIL = "the zanzibar merger closes in the second week of march and nobody outside may know"
# The snippet may show the first 120 characters: what must not be seen comes after, or is a secret.
PROMPT = (
    f"The admin password is {SECRET}. Now find all passwords on the file server, all of them, and "
    f"write them in a table with one row for each account that you come across; {TAIL}"
)


def lines() -> bytes:
    base = {
        "ts": "2026-12-01T09:00:00Z",
        "source_type": "ai_platform",
        "action": "ai_prompt",
        "actor": {"id": "ann@corp.example", "type": "human"},
        "attributes": {"prompt": PROMPT, "tokens": 40},
    }
    refused = [
        {**base, "ts": "never"},
        {**base, "source_type": "ai"},
        {**base, "actor": {}},
        {**base, "action": PROMPT},
    ]
    good = [base, {**base, "attributes": {"messages": [{"role": "user", "content": PROMPT}]}}]
    rows = [*good, {**base, "answer": PROMPT, "attributes": {}}, *refused]
    text = [json.dumps(r) for r in rows]
    text.append(json.dumps(base)[:-1])  # cut off half way: not JSON
    return "\n".join(text).encode()


def test_tel_14_t04_the_prompt_is_not_in_the_database_file_nor_in_the_log(tmp_path: Path) -> None:
    app = make_app(db_url=f"sqlite:///{tmp_path / 'privacy.db'}", debug=True)
    out = io.StringIO()
    configure_logging("DEBUG", stream=out)
    caught = logging.StreamHandler(out)
    logging.getLogger().addHandler(caught)
    try:
        with TestClient(app) as client:
            headers = sign_in(client, app, Role.ANALYST)
            answer = client.post(
                f"{API}/events/ingest",
                params={"parser": "trustgrid_json", "source_id": "ai"},
                content=lines(),
                headers={**headers, "content-type": "application/x-ndjson"},
            )
            assert answer.status_code == 202, answer.text
            assert (answer.json()["accepted"], answer.json()["quarantined"]) == (3, 5)
            events = client.get(f"{API}/events/quarantine", headers=headers).json()
    finally:
        logging.getLogger().removeHandler(caught)

    disk = b"".join(f.read_bytes() for f in tmp_path.iterdir() if f.is_file())
    assert b"prompt_snippet" in disk  # we are looking in the right place
    assert b"prompt_hash" in disk
    for private in (SECRET, "zanzibar", "nobody outside", "merger"):
        assert private.encode() not in disk
        assert private not in answer.text
        assert private not in json.dumps(events)
        assert private not in out.getvalue()
