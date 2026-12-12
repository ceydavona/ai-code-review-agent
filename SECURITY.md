# Security

This document describes what the project protects, the main threats and the limits of the current version.

## Trust model

- The **file under review is untrusted input.** It may contain anything, including text written to mislead tools, models or readers.
- The **local language model's output is untrusted too.** It can be wrong, and it is treated as text, never as instructions.
- The project itself, its pinned dependencies, the Ollama installation and the machine it runs on are trusted.
- The reviewed code is **never executed**. It is only read and analysed statically by Bandit.

## Threats and mitigations

| Threat | Mitigation |
|---|---|
| Path escape (`..`, symlinks, absolute paths) | Paths are resolved first, then must be inside the allowed directory. Tested. |
| Wrong or dangerous file types, huge files | Only `.py` regular files up to 1 MB. The size limit is enforced again while reading. Tested. |
| Command injection through the file name | Bandit is started with an argument list and `shell=False`. It only ever sees a private copy with a fixed name. |
| File changing between validation and scan | The file is read once and Bandit scans a private temporary copy that is deleted afterwards. Tested. A very small gap between the check and the read remains (see limitations). |
| Hanging scan | 60 second timeout. |
| Secret leakage to the child process | Bandit receives only an allowlist of environment variables (PATH, system and temp locations, profile folders). Everything else is withheld, whatever it is called. Tested. |
| Stray files written into the project | Bandit's plugin loader keeps a cache under the user profile. Without the profile variables it wrote a folder named `~` into the project. The variables are now passed on and a test checks that no such folder appears. |
| Information leakage in reports | Reports show the file name only, never the full path. Failed tools report only the error type. Tested. |
| Markdown injection from scanned content | Tool output is placed in a code block that the content cannot close. Tested. |
| Endless agent loop | Hard limit of 10 steps. Tested. |
| Brain choosing an unintended action | The brain can only choose from a fixed allowlist of tools. Unknown tools are rejected. Tested. |
| Overwriting arbitrary files through `--output` | Output must be a `.md` file inside the current directory. Tested. |
| Prompt injection from the reviewed file | The prompt contains only the rule id, severity, confidence, line number and a description written by this project. Bandit messages are never sent because they can contain code. Rule ids and numbers are validated with strict patterns. Tested end to end (`tests/test_injection.py`). |
| Unreadable tool output reported as clean | Bandit's JSON is converted into typed findings and every field is validated. Anything unexpected makes the scan fail instead of reporting zero findings. Tested. |
| Quoted code reaching the model through a finding | The message field of a finding is named `untrusted_message` and is never used in the prompt. A test shows that different messages produce the same prompt. Tested. |
| Reviewed code sent to a remote service | The Ollama client refuses every host except `127.0.0.1`, `localhost` and `::1`. Tested. |
| Misleading model output in the report | Output is labelled as unverified, truncated to 3000 characters and placed in a code block it cannot close. Tested. |
| Model server problems | Prompt size limit, answer size limit, 120 second timeout, only the error type is reported. The report is still produced without the explanation. Tested. |
| Unsafe code in this project | The project is scanned with Bandit. Two notices (use of `subprocess`) are suppressed with a written justification in the code. |

## Known limitations

- **Reports can contain secrets.** Bandit quotes the code it flags, so a report for a file with a hardcoded password contains that password. Treat reports like the code they describe: do not paste them into issues, chats or public repositories. `review.bat` writes reports to `reports\`, which is listed in `.gitignore`.
- Bandit is a pattern-based scanner. It does **not** catch every vulnerability. In the examples it misses the path traversal case (`examples/path_traversal.py`). A clean report is not proof that code is safe.
- The explanation model **does not see the reviewed code**, which is what makes the injection defence strong. The price is that it explains rules in general terms and can attach wrong assumptions, for example describing an MD5 finding as a password hashing problem. Treat explanations as hints.
- Only one kind of prompt injection has been tested: hostile text inside the reviewed file. The tests cannot prove the absence of other attack paths.
- There is still a tiny window between validating the path and opening the file. A local attacker who can swap the file at exactly that moment could make the tool read a different file inside the allowed directory. For a single-user local tool this is accepted.
- The environment allowlist includes the user profile folders, because Bandit's plugin loader needs them. The Bandit process can therefore write its plugin cache there.
- The Ollama server and the model files are trusted. Models are downloaded from the Ollama library and are not verified further. The server must stay bound to the local machine. Do not expose it to the network.
- There is no sandbox. This is acceptable only because reviewed code is never executed. Any future feature that runs code must be off by default and needs its own threat analysis.
- The `examples/` directory contains intentionally vulnerable code. Never import or run it.

## Not implemented yet

- Letting the model choose tools or write fixes. If this is added, the tool allowlist and the validation of every model answer must come first.
- Automated checks on every push (CI), dependency auditing with pip-audit, Dependabot and secret scanning. A dependency audit needs network access to a vulnerability database, so that part will not work fully offline.
- Test generation and execution of reviewed code.

## Dependencies

Versions are pinned in `requirements.txt` and were checked in a clean environment. The project does not use any hosted model API.

## Reporting a problem

Please open an issue on the GitHub repository. Do not include secrets or private code in it.

