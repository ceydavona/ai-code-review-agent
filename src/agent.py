"""Agent loop: ask the brain what to do, run the chosen tool, repeat."""

from collections.abc import Callable, Mapping
from dataclasses import dataclass

from src.findings import Finding
from src.llm import Brain, Step, ToolName

MAX_STEPS = 10


@dataclass(frozen=True)
class ToolOutput:
    """What a tool returns: text for the report and typed findings."""

    text: str
    findings: tuple[Finding, ...] = ()


# A tool receives the path of the file under review and returns a ToolOutput.
ToolFunction = Callable[[str], ToolOutput]


@dataclass(frozen=True)
class AgentResult:
    """Outcome of one agent run."""

    completed: tuple[ToolName, ...]
    outputs: dict[ToolName, str]
    finished: bool
    error: str | None = None
    findings: tuple[Finding, ...] = ()


class Agent:
    """Runs tools chosen by a brain, within a fixed step limit."""

    def __init__(
        self,
        brain: Brain,
        tools: Mapping[ToolName, ToolFunction],
        max_steps: int = MAX_STEPS,
    ) -> None:
        self._brain = brain
        self._tools = dict(tools)
        self._max_steps = max_steps

    def run(self, target: str) -> AgentResult:
        completed: list[ToolName] = []
        outputs: dict[ToolName, str] = {}
        findings: list[Finding] = []
        history: list[Step] = []

        for _ in range(self._max_steps):
            action = self._brain.decide(tuple(history))

            if action.tool is ToolName.FINISH:
                return AgentResult(
                    tuple(completed), outputs, finished=True, findings=tuple(findings)
                )

            tool = self._tools.get(action.tool)
            if tool is None:
                return self._fail(
                    completed, outputs, findings, f"No tool registered: {action.tool}"
                )

            try:
                result = tool(target)
                text, found = result.text, tuple(result.findings)
            except Exception as exc:  # report only the error type, never its message
                return self._fail(
                    completed,
                    outputs,
                    findings,
                    f"Tool {action.tool} failed: {type(exc).__name__}",
                )
            outputs[action.tool] = text
            findings.extend(found)
            completed.append(action.tool)
            history.append(Step(action.tool, text))

        return self._fail(completed, outputs, findings, "Step limit reached")

    @staticmethod
    def _fail(
        completed: list[ToolName],
        outputs: dict[ToolName, str],
        findings: list[Finding],
        message: str,
    ) -> AgentResult:
        return AgentResult(
            tuple(completed),
            outputs,
            finished=False,
            error=message,
            findings=tuple(findings),
        )
