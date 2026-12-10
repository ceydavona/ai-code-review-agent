"""Security scan tool: runs Bandit on one Python file, safely."""

import json
import os
# Justification: this tool exists to launch Bandit as a separate process.
import subprocess  # nosec B404
import sys
import tempfile
from pathlib import Path

from src.agent import ToolFunction, ToolOutput
from src.findings import Finding, InvalidFindingError, findings_from_bandit

MAX_FILE_BYTES = 1_000_000
TIMEOUT_SECONDS = 60
MAX_FINDINGS = 50

# Only these environment variables are passed to Bandit. Everything else,
# including anything that might hold a credential, is left out.
_ALLOWED_ENV = frozenset(
    {
        "PATH",
        "PATHEXT",
        "SYSTEMROOT",
        "SYSTEMDRIVE",
        "WINDIR",
        "COMSPEC",
        "TEMP",
        "TMP",
        "TMPDIR",
        "USERPROFILE",
        "LOCALAPPDATA",
        "APPDATA",
        "HOMEDRIVE",
        "HOMEPATH",
        "LANG",
        "LC_ALL",
    }
)


class InvalidTargetError(Exception):
    """Target is not a regular .py file."""


class TargetOutsideRootError(Exception):
    """Target is outside the allowed directory."""


class TargetTooLargeError(Exception):
    """Target is larger than MAX_FILE_BYTES."""


class ScanTimeoutError(Exception):
    """Bandit did not finish in time."""


class ScanFailedError(Exception):
    """Bandit failed or returned unreadable output."""


def validate_target(target: str, allowed_root: Path) -> Path:
    """Return the resolved path if the target is safe to scan."""
    path = Path(target).resolve()  # resolves "..", relative paths and symlinks
    root = allowed_root.resolve()
    if not path.is_relative_to(root):
        raise TargetOutsideRootError
    if path.suffix != ".py" or not path.is_file():
        raise InvalidTargetError
    if path.stat().st_size > MAX_FILE_BYTES:
        raise TargetTooLargeError
    return path


def _safe_env() -> dict[str, str]:
    """Only the environment variables on the allowlist."""
    return {
        name: value
        for name, value in os.environ.items()
        if name.upper() in _ALLOWED_ENV
    }


def _run_bandit(path: Path) -> dict:
    command = [sys.executable, "-m", "bandit", "-f", "json", "-q", str(path)]
    try:
        # Justification: argument list with shell=False, and the target path was
        # validated by validate_target (absolute, inside allowed root, .py file).
        completed = subprocess.run(  # nosec B603
            command,
            capture_output=True,
            text=True,
            timeout=TIMEOUT_SECONDS,
            env=_safe_env(),
            shell=False,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ScanTimeoutError from exc
    # Bandit exits with 1 when it finds issues, which is a normal result.
    if completed.returncode not in (0, 1):
        raise ScanFailedError
    try:
        return json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise ScanFailedError from exc


def _summarize(findings: tuple[Finding, ...], path: Path) -> str:
    lines = [f"Bandit findings for {path.name}: {len(findings)}"]
    for finding in findings[:MAX_FINDINGS]:
        lines.append(
            f"- [{finding.severity}/{finding.confidence}] "
            f"{finding.rule_id} line {finding.line}: {finding.untrusted_message}"
        )
    if len(findings) > MAX_FINDINGS:
        lines.append(f"... {len(findings) - MAX_FINDINGS} more findings not shown")
    return "\n".join(lines)


def make_security_scan(allowed_root: Path) -> ToolFunction:
    """Build a security_scan tool restricted to allowed_root."""

    def security_scan(target: str) -> ToolOutput:
        path = validate_target(target, allowed_root)
        # Read once, bounded, then scan a private copy so that what Bandit sees
        # cannot change after validation. The copy has a fixed, safe name.
        with path.open("rb") as handle:
            data = handle.read(MAX_FILE_BYTES + 1)
        if len(data) > MAX_FILE_BYTES:
            raise TargetTooLargeError
        with tempfile.TemporaryDirectory(prefix="review_") as workdir:
            copy = Path(workdir) / "target.py"
            copy.write_bytes(data)
            report = _run_bandit(copy)
        try:
            findings = findings_from_bandit(report)
        except InvalidFindingError as exc:
            raise ScanFailedError from exc
        return ToolOutput(_summarize(findings, path), findings)

    return security_scan
