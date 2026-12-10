"""Measure how the security scan compares with the answer key in examples/.

Usage: python -m src.evaluate
"""

import json
import re
from dataclasses import dataclass
from pathlib import Path

from src.tools.security import make_security_scan

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"

# Matches report lines such as: "- [HIGH/HIGH] B602 line 13: ..."
_FINDING_LINE = re.compile(r"^- \[[A-Z]+/[A-Z]+\] (B\d{3}) ", re.MULTILINE)


@dataclass(frozen=True)
class FileResult:
    """Comparison of one example file with its answer key entry."""

    filename: str
    is_clean: bool
    has_planted_issue: bool
    expected: frozenset[str]
    found: frozenset[str]

    @property
    def detected(self) -> frozenset[str]:
        return self.expected & self.found

    @property
    def missed(self) -> frozenset[str]:
        return self.expected - self.found

    @property
    def extra(self) -> frozenset[str]:
        return self.found - self.expected


def evaluate(examples_dir: Path = EXAMPLES_DIR) -> list[FileResult]:
    """Scan every file listed in the answer key and compare the results."""
    key = json.loads((examples_dir / "answer_key.json").read_text(encoding="utf-8"))
    scan = make_security_scan(examples_dir)
    results = []
    for filename in sorted(key):
        entry = key[filename]
        report = scan(str(examples_dir / filename)).text
        results.append(
            FileResult(
                filename=filename,
                is_clean=entry["clean"],
                has_planted_issue=bool(entry["vulnerabilities"]),
                expected=frozenset(entry["bandit_expected"]),
                found=frozenset(_FINDING_LINE.findall(report)),
            )
        )
    return results


def _cell(values: frozenset[str]) -> str:
    return ", ".join(sorted(values)) or "-"


def format_summary(results: list[FileResult]) -> str:
    """Return the evaluation as a Markdown table with totals."""
    expected_total = sum(len(r.expected) for r in results)
    detected_total = sum(len(r.detected) for r in results)
    gaps = [r.filename for r in results if r.has_planted_issue and not r.expected]
    false_alarms = [r.filename for r in results if r.is_clean and r.found]

    if expected_total:
        share = detected_total / expected_total
        detection = f"{detected_total}/{expected_total} ({share:.0%})"
    else:
        detection = "no expected findings"

    lines = [
        "# Evaluation: Bandit vs answer key",
        "",
        "| File | Expected | Detected | Missed | Not in answer key |",
        "|---|---|---|---|---|",
    ]
    for r in results:
        lines.append(
            f"| `{r.filename}` | {_cell(r.expected)} | {_cell(r.detected)} "
            f"| {_cell(r.missed)} | {_cell(r.extra)} |"
        )
    lines += [
        "",
        f"- Expected findings detected: {detection}",
        f"- Known gaps (planted issue, no Bandit finding expected): {len(gaps)}",
        f"- False alarms on clean files: {len(false_alarms)}",
        "",
        "Findings under 'Not in answer key' are not counted as errors; review them by hand.",
    ]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    print(format_summary(evaluate()))

