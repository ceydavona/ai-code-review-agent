from src.llm import Action, RuleBasedBrain, Step, ToolName


def _done(*tools):
    return tuple(Step(tool, "output") for tool in tools)


def test_first_action_is_security_scan():
    brain = RuleBasedBrain()
    assert brain.decide(()) == Action(ToolName.SECURITY_SCAN)


def test_follows_plan_in_order():
    brain = RuleBasedBrain()
    assert brain.decide(_done(ToolName.SECURITY_SCAN)) == Action(ToolName.RUN_TESTS)


def test_finishes_when_plan_is_complete():
    brain = RuleBasedBrain()
    history = _done(ToolName.SECURITY_SCAN, ToolName.RUN_TESTS, ToolName.WRITE_REPORT)
    assert brain.decide(history) == Action(ToolName.FINISH)


def test_custom_plan_is_respected():
    brain = RuleBasedBrain(plan=(ToolName.SECURITY_SCAN,))
    assert brain.decide(()) == Action(ToolName.SECURITY_SCAN)
    assert brain.decide(_done(ToolName.SECURITY_SCAN)) == Action(ToolName.FINISH)
