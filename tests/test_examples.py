import json
from pathlib import Path

import pytest

from src.main import run

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
ANSWER_KEY = json.loads((EXAMPLES / "answer_key.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("filename", sorted(ANSWER_KEY))
def test_example_matches_answer_key(filename, capsys):
    code = run([str(EXAMPLES / filename)], root=EXAMPLES)
    out = capsys.readouterr().out
    entry = ANSWER_KEY[filename]

    assert code == 0
    assert str(EXAMPLES) not in out  # reports never leak full paths
    for test_id in entry["bandit_expected"]:
        assert test_id in out
    if entry["clean"]:
        assert f"findings for {filename}: 0" in out