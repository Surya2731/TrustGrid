"""TEL-16: collector packs."""

from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from trustgrid.collect import pack as pack_module
from trustgrid.collect.pack import PACKS_DIR, Pack, packs, preview
from trustgrid.ingest.logs import PARSERS
from trustgrid.schemas.collector import Transport


def okta() -> dict[str, object]:
    return yaml.safe_load((PACKS_DIR / "okta" / "pack.yaml").read_text())  # type: ignore[no-any-return]


def test_tel_16_t01_there_is_a_pack_for_every_kind_of_log_we_can_read() -> None:
    assert {p.parser for p in packs().values()} == set(PARSERS)
    assert {p.id for p in packs().values() if Transport.API in p.transports} == {
        "okta",
        "entra-signin",
        "entra-audit",
        "github-audit",
    }


@pytest.mark.parametrize("pack_id", sorted(packs()))
def test_tel_16_t02_every_packs_sample_becomes_events(pack_id: str) -> None:
    pack = packs()[pack_id]
    events, refused = preview(pack)
    assert len(events) >= 2
    assert refused <= 1
    assert all(e.source_type is pack.source_type and e.synthetic for e in events)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"parser": "nope"}, "no log parser"),
        ({"interval_minutes": 1}, "greater than or equal to 5"),
        ({"surprise": 1}, "Extra inputs"),
    ],
)
def test_tel_16_t03_a_bad_pack_is_refused(change: dict[str, object], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        Pack.model_validate({**okta(), **change})


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"scopes": ["okta.users.manage"]}, "read-only scopes"),
        ({"url": "http://{domain}/api/v1/logs"}, "must be https"),
        ({"next_field": "next"}, "next_field goes with"),
    ],
)
def test_tel_16_t04_a_pack_can_only_describe_a_read_only_https_api(
    change: dict[str, object], message: str
) -> None:
    body = okta()
    body["api"] = {**body["api"], **change}  # type: ignore[dict-item]
    with pytest.raises(ValidationError, match=message):
        Pack.model_validate(body)


@pytest.mark.parametrize(
    ("url", "allowed"),
    [
        ("https://acme.okta.com/api/v1/logs", True),
        ("https://ACME.okta.com:443/x", True),
        ("http://acme.okta.com/x", False),
        ("https://okta.com/x", False),
        ("https://a.b.okta.com/x", False),
        ("https://acme.okta.com.evil.test/x", False),
        ("https://evil.test/acme.okta.com", False),
        ("https://acme.okta.com@evil.test/", False),
        ("https://user:pw@acme.okta.com/", False),
        ("https://acme.okta.com:8443/", False),
        ("https://acme.okta.com:bad/", False),
        ("https://169.254.169.254/latest", False),
        ("file:///etc/passwd", False),
    ],
)
def test_tel_16_t05_only_the_vendors_own_hosts_are_ever_contacted(url: str, allowed: bool) -> None:
    api = packs()["okta"].api
    assert api is not None
    assert api.allows(url) is allowed


def test_tel_16_t06_a_folder_that_does_not_match_its_pack_stops_the_app(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "other").mkdir()
    (tmp_path / "other" / "pack.yaml").write_text(yaml.safe_dump(okta()))
    monkeypatch.setattr(pack_module, "PACKS_DIR", tmp_path)
    packs.cache_clear()
    try:
        with pytest.raises(ValueError, match="named after the pack"):
            packs()
    finally:
        monkeypatch.undo()
        packs.cache_clear()
