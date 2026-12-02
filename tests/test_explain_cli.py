import pytest

from src.explain import DISCLAIMER
from src.main import run
from src.ollama_client import OllamaUnavailableError


class _FakeGenerator:
    def __init__(self, answer="Explained by the fake model.", error=None):
        self.answer = answer
        self.error = error
        self.prompts = []

    def generate(self, prompt):
        self.prompts.append(prompt)
        if self.error:
            raise self.error
        return self.answer


def _bad_file(tmp_path):
    target = tmp_path / "bad.py"
    target.write_text('password = "hunter2"\n')
    return target


def test_explain_adds_labelled_section(tmp_path, capsys):
    generator = _FakeGenerator()
    code = run([str(_bad_file(tmp_path)), "--explain"], root=tmp_path, generator=generator)
    out = capsys.readouterr().out
    assert code == 0
    assert "## AI explanation (local model)" in out
    assert "Explained by the fake model." in out
    assert DISCLAIMER in out


def test_model_is_not_called_without_explain_flag(tmp_path, capsys):
    generator = _FakeGenerator()
    run([str(_bad_file(tmp_path))], root=tmp_path, generator=generator)
    out = capsys.readouterr().out
    assert generator.prompts == []
    assert "AI explanation" not in out


def test_reviewed_text_never_reaches_the_model(tmp_path):
    generator = _FakeGenerator()
    run([str(_bad_file(tmp_path)), "--explain"], root=tmp_path, generator=generator)
    prompt = generator.prompts[0]
    assert "Hardcoded password string" in prompt
    assert "hunter2" not in prompt


def test_report_still_works_when_model_is_unavailable(tmp_path, capsys):
    generator = _FakeGenerator(error=OllamaUnavailableError())
    code = run([str(_bad_file(tmp_path)), "--explain"], root=tmp_path, generator=generator)
    out = capsys.readouterr().out
    assert code == 0
    assert "B105" in out
    assert "Explanation unavailable: OllamaUnavailableError" in out


def test_invalid_model_name_is_rejected(tmp_path):
    with pytest.raises(SystemExit) as exc:
        run([str(_bad_file(tmp_path)), "--model", "bad name; rm"], root=tmp_path)
    assert exc.value.code == 2
