from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from src.findings import (
    MAX_MESSAGE_CHARS,
    Finding,
    InvalidFindingError,
    findings_from_bandit,
)
from src.tools import security

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"

ITEM = {
    "test_id": "B602",
    "issue_severity": "HIGH",
    "issue_confidence": "HIGH",
    "line_number": 13,
    "issue_text": "subprocess call with shell=True identified, security issue.",
    "issue_cwe": {"id": 78, "link": "https://cwe.mitre.org/data/definitions/78.html"},
}


def test_parses_a_bandit_item():
    findings = findings_from_bandit({"results": [ITEM]})
    assert findings == (
        Finding("bandit", "B602", "HIGH", "HIGH", 13, 78, ITEM["issue_text"]),
    )


def test_missing_cwe_becomes_none():
    item = {key: value for key, value in ITEM.items() if key != "issue_cwe"}
    assert findings_from_bandit({"results": [item]})[0].cwe is None


def test_empty_report_has_no_findings():
    assert findings_from_bandit({"results": []}) == ()


def test_long_message_is_truncated():
    item = dict(ITEM, issue_text="x" * (MAX_MESSAGE_CHARS + 100))
    finding = findings_from_bandit({"results": [item]})[0]
    assert len(finding.untrusted_message) == MAX_MESSAGE_CHARS


def test_finding_is_immutable():
    finding = findings_from_bandit({"results": [ITEM]})[0]
    with pytest.raises(FrozenInstanceError):
        finding.line = 1


@pytest.mark.parametrize(
    "change",
    [
        {"test_id": "B12"},
        {"issue_severity": "SEVERE"},
        {"line_number": "7"},
        {"line_number": True},
        {"line_number": -1},
        {"test_id": None},
    ],
)
def test_malformed_item_is_rejected_not_skipped(change):
    with pytest.raises(InvalidFindingError):
        findings_from_bandit({"results": [dict(ITEM, **change)]})


def test_malformed_report_is_rejected():
    for report in ({}, {"results": "nope"}, None, []):
        with pytest.raises(InvalidFindingError):
            findings_from_bandit(report)


def test_real_bandit_output_parses_into_findings():
    report = security._run_bandit(EXAMPLES / "vulnerable_demo.py")
    findings = findings_from_bandit(report)
    cwe_by_rule = {finding.rule_id: finding.cwe for finding in findings}
    assert {"B105", "B324", "B602"} <= set(cwe_by_rule)
    assert cwe_by_rule["B602"] == 78
    assert all(finding.tool == "bandit" for finding in findings)
