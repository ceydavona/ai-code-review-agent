import json
from pathlib import Path

from src.evaluate import evaluate, format_summary

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def _write_key(directory, key):
    (directory / "answer_key.json").write_text(json.dumps(key), encoding="utf-8")


def _setup(tmp_path):
    (tmp_path / "bad.py").write_text('password = "hunter2"\n')
    (tmp_path / "clean.py").write_text("x = 1\n")
    (tmp_path / "gap.py").write_text("x = 2\n")
    _write_key(
        tmp_path,
        {
            "bad.py": {
                "clean": False,
                "vulnerabilities": ["hardcoded password"],
                "bandit_expected": ["B105"],
            },
            "clean.py": {"clean": True, "vulnerabilities": [], "bandit_expected": []},
            "gap.py": {
                "clean": False,
                "vulnerabilities": ["something Bandit cannot see"],
                "bandit_expected": [],
            },
        },
    )


def test_detects_expected_finding_and_stays_quiet_on_clean_file(tmp_path):
    _setup(tmp_path)
    by_name = {r.filename: r for r in evaluate(tmp_path)}
    assert by_name["bad.py"].detected == {"B105"}
    assert not by_name["bad.py"].missed
    assert not by_name["clean.py"].found


def test_summary_counts_detection_and_known_gaps(tmp_path):
    _setup(tmp_path)
    text = format_summary(evaluate(tmp_path))
    assert "1/1 (100%)" in text
    assert "Known gaps (planted issue, no Bandit finding expected): 1" in text
    assert "False alarms on clean files: 0" in text


def test_false_alarm_is_counted(tmp_path):
    (tmp_path / "dirty.py").write_text('password = "hunter2"\n')
    _write_key(
        tmp_path,
        {"dirty.py": {"clean": True, "vulnerabilities": [], "bandit_expected": []}},
    )
    text = format_summary(evaluate(tmp_path))
    assert "False alarms on clean files: 1" in text


def test_missed_finding_is_reported(tmp_path):
    (tmp_path / "ok.py").write_text("x = 1\n")
    _write_key(
        tmp_path,
        {
            "ok.py": {
                "clean": False,
                "vulnerabilities": ["claimed issue"],
                "bandit_expected": ["B105"],
            }
        },
    )
    result = evaluate(tmp_path)[0]
    assert result.missed == {"B105"}
    assert "0/1 (0%)" in format_summary([result])


def test_real_examples_match_the_answer_key():
    results = evaluate(EXAMPLES)
    assert all(not r.missed for r in results)
    assert all(not r.found for r in results if r.is_clean)
