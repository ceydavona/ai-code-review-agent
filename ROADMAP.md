# Roadmap

Each phase ends with a working, tested, pushed version.

## Definition of Done (every task)
- `python -m pytest` passes
- `python -m bandit -r src` is clean (accepted risks are justified in code)
- No secrets in code or git history
- New code has tests
- Docs updated when behavior changes

## Phase 0: Foundation (done)
Environment, Brain interface, agent loop, Bandit tool, tests.

## Phase 1: End-to-end without an LLM (done, v0.1)
Markdown report, CLI, intentionally vulnerable examples with an answer key, end-to-end tests.

## Phase 2: Local LLM with Ollama (done, v0.2)
- Done: model chosen by hand on the target machine (qwen2.5-coder 7B, 3B as fallback)
- Done: brain interface extended so the brain sees tool outputs
- Done: localhost-only Ollama client with size limits and timeouts
- Done: findings explainer; the model never receives text from the reviewed file
- Done: prompt injection tests and measured evaluation of the Bandit scan against the answer key
- Deliberately not done: a model-driven brain that chooses tools. With a single analysis tool there is nothing to choose, so the brain stays rule-based until more tools exist.
- Not done yet: automated evaluation of the quality of the model's explanations. Findings so far were checked by hand and are listed in the README.

## Phase 3: Test generation (optional, not started)
Execution is off by default and requires an explicit flag.
Temp directory, timeout, output limit, filtered environment. Network isolation limits documented.

## Phase 4: Hardening (not started)
CI with tests and Bandit on every push, pip-audit, Dependabot, secret scanning.

## Phase 5: Showcase (v1.0)
Screenshots or a short demo, a larger evaluation set, final README pass, release.

## Ideas for later
More analysis tools (dependency audit, secret detection), which would also give a model-driven brain something to choose. Multi-file review. JavaScript support. Automated scoring of explanation quality.
