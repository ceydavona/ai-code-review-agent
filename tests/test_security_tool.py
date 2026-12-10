import pytest

from src.tools import security
from src.tools.security import (
    InvalidTargetError,
    ScanFailedError,
    TargetOutsideRootError,
    TargetTooLargeError,
    make_security_scan,
)


def test_reports_findings_for_vulnerable_file(tmp_path):
    target = tmp_path / "bad.py"
    target.write_text('password = "hunter2"\n')
    result = make_security_scan(tmp_path)(str(target))
    assert "B105" in result.text
    assert "B105" in [finding.rule_id for finding in result.findings]
    assert all(finding.tool == "bandit" for finding in result.findings)


def test_reports_zero_findings_for_clean_file(tmp_path):
    target = tmp_path / "clean.py"
    target.write_text("x = 1\n")
    result = make_security_scan(tmp_path)(str(target))
    assert "findings for clean.py: 0" in result.text
    assert result.findings == ()


def test_rejects_file_outside_allowed_root(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text("x = 1\n")
    with pytest.raises(TargetOutsideRootError):
        make_security_scan(root)(str(outside))


def test_rejects_non_python_file(tmp_path):
    target = tmp_path / "notes.txt"
    target.write_text("hello")
    with pytest.raises(InvalidTargetError):
        make_security_scan(tmp_path)(str(target))


def test_rejects_too_large_file(tmp_path, monkeypatch):
    monkeypatch.setattr(security, "MAX_FILE_BYTES", 10)
    target = tmp_path / "big.py"
    target.write_text("x = 1\n" * 10)
    with pytest.raises(TargetTooLargeError):
        make_security_scan(tmp_path)(str(target))


def test_secrets_are_removed_from_child_environment(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "dummy-value")
    assert "ANTHROPIC_API_KEY" not in security._safe_env()


def test_unlisted_variables_are_not_passed(monkeypatch):
    monkeypatch.setenv("AWS_PROFILE", "dummy")
    monkeypatch.setenv("MY_CUSTOM_VALUE", "dummy")
    env = security._safe_env()
    assert "AWS_PROFILE" not in env
    assert "MY_CUSTOM_VALUE" not in env
    assert all(name.upper() in security._ALLOWED_ENV for name in env)


def test_variables_needed_to_run_python_are_kept(monkeypatch):
    monkeypatch.setenv("PATH", "dummy-path")
    assert security._safe_env()["PATH"] == "dummy-path"


def test_profile_variables_are_kept_so_tools_find_their_cache_dir(monkeypatch):
    monkeypatch.setenv("USERPROFILE", "dummy-profile")
    assert security._safe_env()["USERPROFILE"] == "dummy-profile"


def test_scan_does_not_create_a_stray_tilde_directory(tmp_path, monkeypatch):
    target = tmp_path / "ok.py"
    target.write_text("x = 1\n")
    monkeypatch.chdir(tmp_path)
    security.make_security_scan(tmp_path)(str(target))
    assert not (tmp_path / "~").exists()


def test_scan_runs_on_a_private_copy_and_cleans_it_up(tmp_path, monkeypatch):
    target = tmp_path / "ok.py"
    target.write_text("x = 1\n")
    seen = {}

    def fake_run(path):
        seen["path"] = path
        seen["content"] = path.read_text()
        return {"results": []}

    monkeypatch.setattr(security, "_run_bandit", fake_run)
    result = security.make_security_scan(tmp_path)(str(target))
    assert seen["path"] != target.resolve()
    assert seen["content"] == "x = 1\n"
    assert not seen["path"].exists()
    assert "findings for ok.py: 0" in result.text


def test_file_that_grows_after_validation_is_rejected(tmp_path, monkeypatch):
    target = tmp_path / "grow.py"
    target.write_text("x = 1\n" * 10)
    monkeypatch.setattr(security, "validate_target", lambda t, r: target)
    monkeypatch.setattr(security, "MAX_FILE_BYTES", 10)
    with pytest.raises(TargetTooLargeError):
        make_security_scan(tmp_path)(str(target))


def test_unreadable_bandit_report_fails_instead_of_reporting_clean(tmp_path, monkeypatch):
    target = tmp_path / "ok.py"
    target.write_text("x = 1\n")
    monkeypatch.setattr(security, "_run_bandit", lambda path: {"results": "nope"})
    with pytest.raises(ScanFailedError):
        make_security_scan(tmp_path)(str(target))
