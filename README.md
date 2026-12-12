# AI Code Review Agent

A small agent that reviews a Python file for security issues **without running it** and writes a Markdown report. Optionally, a **local** language model (Ollama) explains the findings. Nothing leaves your machine and no paid API is needed.

> **Status: v0.2.** The agent follows a fixed, rule-based plan and uses [Bandit](https://bandit.readthedocs.io) for the analysis. The language model is used **only to explain findings**: it does not plan, does not see the reviewed code and cannot change anything. See [ROADMAP.md](ROADMAP.md) and [SECURITY.md](SECURITY.md).

## What it does

```
file.py -> Agent (loop, step limit) -> Brain (decides next tool) -> Tool: Bandit scan
                                                                          |
                         Markdown report  <-  optional: local model explains the findings
```

| Part | File | Job |
|---|---|---|
| Agent | `src/agent.py` | Asks the brain what to do, runs the tool, repeats. At most 10 steps. |
| Brain | `src/llm.py` | Chooses the next tool from a fixed allowlist. It receives the history of finished steps and their outputs. Today: `RuleBasedBrain`. |
| Security tool | `src/tools/security.py` | Runs Bandit on one file, safely. |
| Explainer | `src/explain.py` | Builds a prompt from validated facts only and asks the local model for an explanation. |
| Ollama client | `src/ollama_client.py` | Talks to a local Ollama server. Localhost only. |
| Findings | `src/findings.py` | Typed, validated findings. The tool message is marked untrusted and is never sent to the model. |
| Report | `src/report.py` | Builds the Markdown report. |
| Evaluation | `src/evaluate.py` | Compares the scan with `examples/answer_key.json`. |
| CLI | `src/main.py` | Command line entry point. |

## Quick start

Tested on Windows with Python 3.13.

```
git clone https://github.com/ceydavona/ai-code-review-agent.git
cd ai-code-review-agent
python -m venv agent_env
agent_env\Scripts\Activate.ps1
pip install -r requirements.txt
```

The explanation feature is optional. To use it, install [Ollama](https://ollama.com) and pull a model:

```
ollama pull qwen2.5-coder:7b
```

## Usage

```
python -m src.main examples\vulnerable_demo.py
python -m src.main examples\vulnerable_demo.py --output examples\demo_report.md
python -m src.main examples\vulnerable_demo.py --explain
python -m src.main examples\vulnerable_demo.py --explain --model qwen2.5-coder:3b
```

- `--explain` adds a clearly labelled "AI explanation" section. If Ollama is not running, the report is still produced and says that the explanation is unavailable.
- Exit codes: `0` finished, `1` the agent stopped with an error, `2` invalid arguments.
- Only files inside the current directory are scanned, and `--output` must be a `.md` file inside it.

Run the tests, the self-scan and the evaluation:

```
python -m pytest
python -m bandit -r src
python -m src.evaluate
```

## Security design

- The reviewed code is **never executed**. Bandit analyses it statically.
- The target must be a `.py` file, at most 1 MB, inside the allowed directory (paths are resolved first, so `..` and symlink tricks do not escape).
- Bandit is started with an argument list and `shell=False`, with a 60 second timeout. Variables that look like secrets (KEY, TOKEN, SECRET, PASSWORD) are not passed to it.
- **The model never receives text from the reviewed file.** Bandit messages can contain code (for example the value of a hardcoded password), so the prompt contains only the rule id, severity, confidence, line number and a description written by this project.
- The Ollama client refuses any host except `127.0.0.1`, `localhost` and `::1`, limits the prompt and answer size and uses a timeout. Errors show only the error type.
- Model output is untrusted. It is labelled as unverified, truncated and placed in a code block that it cannot close.
- The brain can only choose from a fixed list of tools. Unknown tool names are rejected.
- Reports show the file name, never the full path.
- The project scans itself with Bandit. The two remaining notices are suppressed with a written justification in the code.
- Prompt injection is covered by end-to-end tests (`tests/test_injection.py`).

## Evaluation on the examples

`examples/` holds files that are **intentionally vulnerable**. Never import or run them. `examples/answer_key.json` records what each file contains.

| File | Planted issue | Bandit result |
|---|---|---|
| `vulnerable_demo.py` | hardcoded password, `shell=True`, MD5 | found (B105, B602, B324) |
| `sql_injection.py` | SQL built with string formatting | found (B608) |
| `unsafe_deserialization.py` | `pickle.loads`, `yaml.load` | found (B301, B506) |
| `path_traversal.py` | unchecked file name | **missed**, 0 findings |
| `clean_example.py` | none | 0 findings, as expected |

Result of `python -m src.evaluate`: 6 of 6 expected findings detected, 1 known gap, 0 false alarms. The answer key was written by the author and has only 5 files, so this shows that the measurement works, not that Bandit is good in general.

## What the local model gets right and wrong

Informal checks on one machine (RTX 4050 Laptop with 6 GB, `qwen2.5-coder:7b`), a single run each, not a benchmark:

- Explanations for B105 (hardcoded password) and B602 (`shell=True`) were correct.
- B404 (`import subprocess`) was explained as command injection, although the rule only flags the import. A rule description saying so did not change the answer.
- B324 (MD5) was explained as a problem for password hashing, although the code hashes generic data. The model does not see the code and filled the gap with an assumption.
- In a separate question about path traversal, the 3B model proposed a fix that would crash, and the 7B model proposed a working fix with a check that was stricter than needed.
- The 7B model produced about 25 tokens per second on a short prompt, with part of the model running on the CPU because it does not fully fit in 6 GB.

This is why explanations are labelled as unverified. Read them as hints, not as findings.

## Windows launcher

Drag a `.py` file onto `review.bat`. It copies the file to `inbox\`, scans it, writes `reports\<name>.md` and opens the report. From a terminal you can add options: `review.bat file.py --explain`. The `inbox` and `reports` folders are listed in `.gitignore`.

## Handling reports safely

Bandit quotes the code it flags. A report for a file with a hardcoded password therefore contains that password. Treat reports like the code they describe: do not paste them into issues, chats or public repositories. The model's explanation never contains text from your file, but the scan section of the report does.

## Limitations

- Python files only, one file per run.
- Bandit is the only analysis tool. It misses issues that need data-flow understanding, such as the path traversal example.
- The model explains rules in general terms. It cannot comment on your specific code, and its explanations can be wrong.
- The brain follows a fixed plan. The model does not choose tools or write fixes.
- Test generation and any execution of reviewed code are not implemented.
- Results are a starting point for a human reviewer, not a guarantee that code is safe.

## Roadmap

See [ROADMAP.md](ROADMAP.md). Next: more analysis tools, a larger evaluation set, automated checks on every push and dependency scanning.

Turkish summary: [README.tr.md](README.tr.md)


