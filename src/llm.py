"""Brain interface for the code review agent.

The agent asks a "brain" what to do next. The brain can be rule-based,
a local model (Ollama) or any other source, as long as it follows the
same Brain contract. The brain may only choose from the tools listed
in ToolName, so it can never trigger anything outside that allowlist.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import StrEnum


class ToolName(StrEnum):
    """The only actions the agent is allowed to take."""

    SECURITY_SCAN = "security_scan"
    RUN_TESTS = "run_tests"
    WRITE_REPORT = "write_report"
    FINISH = "finish"


@dataclass(frozen=True)
class Action:
    """A single decision made by the brain."""

    tool: ToolName


@dataclass(frozen=True)
class Step:
    """One finished step: the tool that ran and what it returned."""

    tool: ToolName
    output: str


class Brain(ABC):
    """Contract that every brain must follow."""

    @abstractmethod
    def decide(self, history: tuple[Step, ...]) -> Action:
        """Return the next action, given the steps already completed."""


class RuleBasedBrain(Brain):
    """Free brain without any model: follows a fixed plan in order."""

    _DEFAULT_PLAN = (
        ToolName.SECURITY_SCAN,
        ToolName.RUN_TESTS,
        ToolName.WRITE_REPORT,
    )

    def __init__(self, plan: tuple[ToolName, ...] = _DEFAULT_PLAN) -> None:
        self._plan = plan

    def decide(self, history: tuple[Step, ...]) -> Action:
        done = {step.tool for step in history}
        for tool in self._plan:
            if tool not in done:
                return Action(tool)
        return Action(ToolName.FINISH)
