"""Command line entry point.

Usage: python -m src.main <file.py> [--output report.md] [--explain] [--model NAME]
"""

import argparse
import re
import sys
from pathlib import Path

from src.agent import Agent
from src.explain import TextGenerator, explain_findings
from src.llm import RuleBasedBrain, ToolName
from src.ollama_client import DEFAULT_MODEL, OllamaClient
from src.report import build_report
from src.tools.security import make_security_scan

_MODEL_NAME = re.compile(r"^[A-Za-z0-9._:/-]{1,64}$")


class InvalidOutputError(Exception):
    """Output path is not a .md file inside the allowed directory."""


def build_agent(root: Path) -> Agent:
    """Agent for v0.2: a fixed plan with only the security scan."""
    return Agent(
        RuleBasedBrain(plan=(ToolName.SECURITY_SCAN,)),
        {ToolName.SECURITY_SCAN: make_security_scan(root)},
    )


def validate_output_path(output: str, root: Path) -> Path:
    """Return the resolved output path if it is safe to write to."""
    path = Path(output).resolve()
    if not path.is_relative_to(root.resolve()):
        raise InvalidOutputError
    if path.suffix != ".md" or not path.parent.is_dir():
        raise InvalidOutputError
    return path


def _model_name(value: str) -> str:
    if not _MODEL_NAME.fullmatch(value):
        raise argparse.ArgumentTypeError("invalid model name")
    return value


def run(
    argv: list[str] | None = None,
    root: Path | None = None,
    generator: TextGenerator | None = None,
) -> int:
    parser = argparse.ArgumentParser(
        prog="code-review-agent",
        description="Review a Python file with the code review agent.",
    )
    parser.add_argument("target", help="Python file to review")
    parser.add_argument(
        "--output",
        help="Write the report to this .md file (inside the current directory)",
    )
    parser.add_argument(
        "--explain",
        action="store_true",
        help="Add an explanation of the findings from a local Ollama model",
    )
    parser.add_argument(
        "--model",
        type=_model_name,
        default=DEFAULT_MODEL,
        help=f"Ollama model used by --explain (default: {DEFAULT_MODEL})",
    )
    args = parser.parse_args(argv)
    allowed_root = (root or Path.cwd()).resolve()

    output_path = None
    if args.output:
        try:
            output_path = validate_output_path(args.output, allowed_root)
        except InvalidOutputError:
            print(
                "Error: --output must be a .md file inside the current directory.",
                file=sys.stderr,
            )
            return 2

    result = build_agent(allowed_root).run(args.target)

    explanation = None
    if args.explain and ToolName.SECURITY_SCAN in result.outputs:
        client = generator if generator is not None else OllamaClient(model=args.model)
        explanation = explain_findings(client, result.outputs[ToolName.SECURITY_SCAN])

    report = build_report(args.target, result, explanation)

    if output_path is not None:
        output_path.write_text(report, encoding="utf-8")
        print(f"Report written to {output_path.name}")
    else:
        print(report)
    return 0 if result.finished else 1


if __name__ == "__main__":
    sys.exit(run())
