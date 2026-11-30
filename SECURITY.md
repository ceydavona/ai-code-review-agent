# Security

This document describes what the project protects, the main threats and the limits of the current version (v0.1).

## Trust model

- The **file under review is untrusted input.** It may contain anything, including text written to mislead tools or readers.
- The project itself, its dependencies and the machine it runs on are trusted.
- The reviewed code is **never executed**. It is only read and analysed statically by Bandit.

## Threats and mitigations

| Threat | Mitigation in v0.1 |
|---|---|
| Path escape (`..`, symlinks, absolute paths) | Paths are resolved first, then must be inside the allowed directory. Tested. |
| Wrong or dangerous file types, huge files | Only `.py` regular files up to 1 MB. Tested. |
| Command injection through the file name | Bandit is started with an argument list and `shell=False`. The path is validated and absolute. |
| Hanging scan | 60 second timeout. |
| Secret leakage to the child process | Variables with KEY, TOKEN, SECRET or PASSWORD in their name are not passed on. Tested. |
| Information leakage in reports | Reports show the file name only, never the full path. Failed tools report only the error type, never the message. Tested. |
| Markdown injection from scanned content | Tool output is placed in a code block that the content cannot close. Tested. |
| Endless agent loop | Hard limit of 10 steps. Tested. |
| Brain choosing an unintended action | The brain can only choose from a fixed allowlist of tools. Unknown tools are rejected. Tested. |
| Overwriting arbitrary files through `--output` | Output must be a `.md` file inside the current directory. Tested. |
| Unsafe code in this project | The project is scanned with Bandit. Two notices (use of `subprocess`) are suppressed with a written justification in the code. |

## Known limitations

- Bandit is a pattern-based scanner. It does **not** catch every vulnerability. In the examples it misses the path traversal case (`examples/path_traversal.py`). A clean report is not proof that code is safe.
- There is no sandbox. This is acceptable only because reviewed code is never executed. Any future feature that runs code must be off by default and needs a separate threat analysis.
- The `examples/` directory contains intentionally vulnerable code. Never import or run it.

## Not implemented yet

- AI model brain. When added, prompt injection from the reviewed file becomes a real risk. Planned controls: the existing tool allowlist, validation of every model answer and a fallback to the rule-based brain. Tests for this are planned before release.
- Automated dependency checks (pip-audit), CI that runs tests and Bandit on every push, Dependabot and secret scanning.
- Test generation and execution of reviewed code.

## Dependencies

Versions are pinned in `requirements.txt`. The `anthropic` package is installed but not used in v0.1 and will be removed if the project stays with a local model.

## Reporting a problem

Please open an issue on the GitHub repository. Do not include secrets or private code in it.
