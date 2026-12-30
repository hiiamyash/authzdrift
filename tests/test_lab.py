"""End to end: the real scanner over real HTTP against the bundled app."""

import json

import anyio
import pytest

from authzdrift import lab
from authzdrift.config import parse
from authzdrift.engine import replay
from authzdrift.report import FORMATS


def test_finds_exactly_the_planted_bugs(lab_report):
    secure, _, report = lab_report
    found = {(f.kind, f.tool) for f in report.findings}
    assert found == (set() if secure else lab.PLANTED)
    assert all(f.confidence == "confirmed" for f in report.findings)


def test_every_pair_is_verified(lab_report):
    _, _, report = lab_report
    assert report.proved
    assert [p.tool for p in report.pairs if not p.verified] == []
    assert {p.tool for p in report.pairs} >= set(lab.DECOYS)
    assert report.warnings == []


def test_write_tools_are_never_called(lab_report):
    _, _, report = lab_report
    assert "name suggests a write" in report.skipped["delete_document"]
    assert lab.DELETED == []


def test_admin_is_never_reported(lab_report):
    _, _, report = lab_report
    assert "root" not in {i.identity for f in report.findings for i in f.instances}


@pytest.mark.parametrize("name", FORMATS)
def test_reports_hold_no_credentials_or_leaked_values(lab_report, name):
    text = FORMATS[name](lab_report[2])
    for secret in ("alice-token", "Bearer", "91250", "48210", "Acme merger plan", "signing keys"):
        assert secret not in text


def test_sarif_shape(lab_report):
    secure, _, report = lab_report
    run = json.loads(FORMATS["sarif"](report))["runs"][0]
    rules = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert len(run["results"]) == (0 if secure else 5)
    assert all(r["ruleId"] in rules and r["locations"] for r in run["results"])


def test_replay_tells_open_from_fixed():
    with lab.running() as url:
        config = parse(lab.config_for(url))
        from authzdrift.engine import scan

        saved = json.loads(FORMATS["json"](anyio.run(scan, config)))
        again = anyio.run(replay, config, saved)
    assert [r.state for r in again] == ["reproduced"] * 5
    with lab.running(secure=True) as url:
        fixed = anyio.run(replay, parse(lab.config_for(url)), saved)
    assert [r.state for r in fixed] == ["fixed"] * 5
