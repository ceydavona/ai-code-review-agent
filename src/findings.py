"""Typed findings produced by analysis tools.

Tool output used to travel as plain text and was parsed back with regular
expressions. A Finding carries the same facts as validated data.

The message comes from the tool and can quote the reviewed code, for example
the value of a hardcoded password. That is why the field is called
untrusted_message: it must never be sent to a model.
"""

import re
from dataclasses import dataclass

MAX_MESSAGE_CHARS = 500
MAX_LINE = 10_000_000
_BANDIT_RULE_ID = re.compile(r"B\d{3}")
_LEVELS = frozenset({"LOW", "MEDIUM", "HIGH", "UNDEFINED"})


class InvalidFindingError(Exception):
    """A tool result did not have the expected shape."""


@dataclass(frozen=True)
class Finding:
    """One issue reported by one tool."""

    tool: str
    rule_id: str
    severity: str
    confidence: str
    line: int
    cwe: int | None
    untrusted_message: str


def _level(value: object) -> str:
    if not isinstance(value, str) or value.upper() not in _LEVELS:
        raise InvalidFindingError
    return value.upper()


def _line(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise InvalidFindingError
    if not 0 <= value <= MAX_LINE:
        raise InvalidFindingError
    return value


def _cwe(value: object) -> int | None:
    """CWE is optional metadata: anything unusable becomes None."""
    if not isinstance(value, dict):
        return None
    number = value.get("id")
    if isinstance(number, bool) or not isinstance(number, int) or number <= 0:
        return None
    return number


def _bandit_finding(item: object) -> Finding:
    if not isinstance(item, dict):
        raise InvalidFindingError
    rule_id = item.get("test_id")
    if not isinstance(rule_id, str) or not _BANDIT_RULE_ID.fullmatch(rule_id):
        raise InvalidFindingError
    message = item.get("issue_text")
    if not isinstance(message, str):
        raise InvalidFindingError
    return Finding(
        tool="bandit",
        rule_id=rule_id,
        severity=_level(item.get("issue_severity")),
        confidence=_level(item.get("issue_confidence")),
        line=_line(item.get("line_number")),
        cwe=_cwe(item.get("issue_cwe")),
        untrusted_message=message[:MAX_MESSAGE_CHARS],
    )


def findings_from_bandit(report: object) -> tuple[Finding, ...]:
    """Convert Bandit's JSON report. Fails closed: never skips a bad entry."""
    results = report.get("results") if isinstance(report, dict) else None
    if not isinstance(results, list):
        raise InvalidFindingError
    return tuple(_bandit_finding(item) for item in results)
