# AI Code Review Agent

A small agent that reviews a Python file for security issues **without running it** and produces a Markdown report.

> **Status: v0.1.** The agent loop, the security scan and the report work today and are covered by tests. The agent does **not use an AI model yet**: its "brain" is a fixed, rule-based plan. A local LLM brain (Ollama) is the next planned step, see [ROADMAP.md](ROADMAP.md).

## What it does

```
file.py  ->  Agent (loop, step limit)  ->  Brain (decides next tool)  ->  Tool: Bandit scan  ->  Markdown report
```

- **Agent** (`src/agent.py`): asks the brain what to do next, runs the chosen tool, repeats. Stops after at most 10 steps.
- **Brain** (`src/llm.py`): picks the next action. It can only choose from an allowlist of tools, so it can never trigger anything outside that list. Today this is `RuleBasedBrain`; other brains can follow the same interface.
- **Tool** (`src/tools/security.py`): runs [Bandit](https://bandit.readthedocs.io) on one file.
- **Report** (`src/report.py`): turns the result into Markdown.

## Quick start

Tested on Windows with Python 3.13.

```
git clone https://github.com/ceydavona/ai-code-review-agent.git
cd ai-code-review-agent
python -m venv agent_env
agent_env\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Usage

```
python -m src.main examples\vulnerable_demo.py
python -m src.main examples\vulnerable_demo.py --output examples\demo_report.md
```

Exit codes: `0` finished, `1` the agent stopped with an error, `2` invalid arguments. Only files inside the current directory are scanned, and `--output` must be a `.md` file inside it.

Run the tests and the self-scan:

```
python -m pytest
python -m bandit -r src
```

## Security design

- The reviewed code is **never executed**. Bandit analyses it statically.
- The target must be a `.py` file, at most 1 MB, inside the allowed directory (paths are resolved first, so `..` and symlink tricks do not escape).
- Bandit is started with an argument list and `shell=False`, with a 60 second timeout.
- Environment variables that look like secrets (KEY, TOKEN, SECRET, PASSWORD) are not passed to the child process.
- Errors in reports show only the error type, never the message. Reports show the file name, never the full path.
- Report text is placed in a code block that the scanned content cannot break out of.
- The project scans itself with Bandit. The two remaining notices are suppressed with a written justification in the code.

## Evaluation on the examples

`examples/` holds files that are **intentionally vulnerable**. Never import or run them. `examples/answer_key.json` records what each file contains, and the tests compare the report with it.

| File | Planted issue | Bandit result |
|---|---|---|
| `vulnerable_demo.py` | hardcoded password, `shell=True`, MD5 | found (B105, B602, B324) |
| `sql_injection.py` | SQL built with string formatting | found (B608) |
| `unsafe_deserialization.py` | `pickle.loads`, `yaml.load` | found (B301, B506) |
| `path_traversal.py` | unchecked file name | **missed**, 0 findings |
| `clean_example.py` | none | 0 findings, as expected |

## Limitations

- Python files only, one file per run.
- Bandit is the only analysis tool. It misses issues that need data-flow understanding, such as the path traversal example above.
- The brain follows a fixed plan. It does not reason about findings, explain them or suggest fixes yet.
- Test generation and any execution of reviewed code are not implemented.
- Results are a starting point for a human reviewer, not a guarantee that code is safe.

## Roadmap

See [ROADMAP.md](ROADMAP.md). Next: a local LLM brain via Ollama with validated output and a fallback to the rule-based brain, plus a measured evaluation against the answer key.
