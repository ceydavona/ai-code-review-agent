from src.agent import Agent, ToolOutput
from src.findings import Finding
from src.llm import Action, Brain, RuleBasedBrain, Step, ToolName

FINDING = Finding("bandit", "B105", "LOW", "MEDIUM", 9, 259, "message")


def _fake_tools():
    return {
        ToolName.SECURITY_SCAN: lambda target: ToolOutput(f"scan {target}", (FINDING,)),
        ToolName.RUN_TESTS: lambda target: ToolOutput(f"tests {target}"),
        ToolName.WRITE_REPORT: lambda target: ToolOutput(f"report {target}"),
    }


class _NeverFinishesBrain(Brain):
    def decide(self, history):
        return Action(ToolName.SECURITY_SCAN)


class _RecordingBrain(Brain):
    def __init__(self):
        self.seen = []

    def decide(self, history):
        self.seen.append(history)
        if not history:
            return Action(ToolName.SECURITY_SCAN)
        return Action(ToolName.FINISH)


def test_runs_full_plan_and_finishes():
    result = Agent(RuleBasedBrain(), _fake_tools()).run("example.py")
    assert result.finished
    assert result.error is None
    assert result.completed == (
        ToolName.SECURITY_SCAN,
        ToolName.RUN_TESTS,
        ToolName.WRITE_REPORT,
    )
    assert result.outputs[ToolName.SECURITY_SCAN] == "scan example.py"
    assert result.findings == (FINDING,)


def test_stops_at_step_limit():
    agent = Agent(_NeverFinishesBrain(), _fake_tools(), max_steps=3)
    result = agent.run("example.py")
    assert not result.finished
    assert result.error == "Step limit reached"
    assert len(result.completed) == 3


def test_fails_when_tool_is_not_registered():
    tools = _fake_tools()
    del tools[ToolName.RUN_TESTS]
    result = Agent(RuleBasedBrain(), tools).run("example.py")
    assert not result.finished
    assert "No tool registered" in result.error


def test_tool_failure_reports_only_error_type():
    def broken_tool(target):
        raise ValueError("secret path C:\\private\\file.py")

    tools = _fake_tools()
    tools[ToolName.SECURITY_SCAN] = broken_tool
    result = Agent(RuleBasedBrain(), tools).run("example.py")
    assert not result.finished
    assert "ValueError" in result.error
    assert "private" not in result.error


def test_brain_sees_tool_output_in_history():
    brain = _RecordingBrain()
    Agent(brain, _fake_tools()).run("example.py")
    assert brain.seen[0] == ()
    assert brain.seen[1] == (Step(ToolName.SECURITY_SCAN, "scan example.py"),)


def test_findings_from_all_steps_are_collected():
    second = Finding("bandit", "B602", "HIGH", "HIGH", 13, 78, "other")
    tools = _fake_tools()
    tools[ToolName.RUN_TESTS] = lambda target: ToolOutput("tests", (second,))
    result = Agent(RuleBasedBrain(), tools).run("example.py")
    assert result.findings == (FINDING, second)


def test_tool_returning_plain_text_is_reported_as_failure():
    tools = _fake_tools()
    tools[ToolName.SECURITY_SCAN] = lambda target: "plain text"
    result = Agent(RuleBasedBrain(), tools).run("example.py")
    assert not result.finished
    assert "AttributeError" in result.error
