"""Our own analysis rules, written with Python's ast module.

The reviewed code is only parsed, never executed.

PT001 (CWE-22, path traversal): a function parameter is joined onto a base
path (BASE / name, os.path.join(BASE, name), "dir/" + name, f-strings,
str.format) and the result reaches a file operation, and the function has no
containment check (is_relative_to or os.path.commonpath).

This is a heuristic, not full data-flow analysis. Known limits:
- Only one function at a time is analysed; values passed to other functions
  are not followed.
- If the base is also a parameter the rule stays silent.
- Allowlist checks such as "if name in ALLOWED" are not recognised.
- Blacklist checks such as '".." in name' are deliberately not accepted.
- open(name) on its own is not reported: it is not a join onto a base.
"""

import ast

from src.findings import Finding

RULE_ID = "PT001"
CWE_PATH_TRAVERSAL = 22
MESSAGE = (
    "Function parameter is joined onto a path and reaches a file operation "
    "without a path containment check"
)
MAX_PASSES = 5

_PATH_METHOD_SINKS = frozenset(
    {"read_text", "read_bytes", "write_text", "write_bytes", "open", "unlink"}
)
_OS_SINKS = frozenset({"remove", "unlink", "rmdir", "listdir", "scandir"})
_JOIN_OPERATORS = (ast.Div, ast.Add, ast.Mod)


class CheckFailedError(Exception):
    """The source could not be analysed. Never treated as a clean result."""


def _parameter_names(function: ast.AST) -> set[str]:
    args = function.args
    names = [arg.arg for arg in args.posonlyargs + args.args + args.kwonlyargs]
    for extra in (args.vararg, args.kwarg):
        if extra is not None:
            names.append(extra.arg)
    return {name for name in names if name not in ("self", "cls")}


def _body_nodes(function: ast.AST):
    """All nodes of one function, without descending into nested scopes."""
    stack = list(function.body)
    while stack:
        node = stack.pop()
        yield node
        for child in ast.iter_child_nodes(node):
            if not isinstance(
                child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)
            ):
                stack.append(child)


def _is_os_path_join(func: ast.AST) -> bool:
    if not (isinstance(func, ast.Attribute) and func.attr == "join"):
        return False
    owner = func.value
    if isinstance(owner, ast.Attribute):
        return owner.attr == "path"
    return isinstance(owner, ast.Name) and owner.id in {"posixpath", "ntpath"}


def _call_args(node: ast.Call) -> list[ast.AST]:
    return list(node.args) + [keyword.value for keyword in node.keywords]


def _tainted(node: ast.AST, tainted: set[str]) -> bool:
    """Does the value depend on a function parameter?"""
    if isinstance(node, ast.Name):
        return node.id in tainted
    if isinstance(node, ast.BinOp):
        return _tainted(node.left, tainted) or _tainted(node.right, tainted)
    if isinstance(node, ast.JoinedStr):
        return any(
            isinstance(part, ast.FormattedValue) and _tainted(part.value, tainted)
            for part in node.values
        )
    if isinstance(node, ast.Attribute):
        # Path(x).name keeps only the last component, which is safe.
        return node.attr != "name" and _tainted(node.value, tainted)
    if isinstance(node, ast.Subscript):
        return _tainted(node.value, tainted)
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return any(_tainted(item, tainted) for item in node.elts)
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Attribute) and node.func.attr == "basename":
            return False
        if any(_tainted(arg, tainted) for arg in _call_args(node)):
            return True
        return isinstance(node.func, ast.Attribute) and _tainted(node.func.value, tainted)
    return False


def _joined(node: ast.AST, tainted: set[str], joined: set[str]) -> bool:
    """Is a parameter joined onto some other base path in this value?"""
    if isinstance(node, ast.Name):
        return node.id in joined
    if isinstance(node, ast.BinOp):
        if (
            isinstance(node.op, _JOIN_OPERATORS)
            and _tainted(node.right, tainted)
            and not _tainted(node.left, tainted)
        ):
            return True
        return _joined(node.left, tainted, joined) or _joined(node.right, tainted, joined)
    if isinstance(node, ast.JoinedStr):
        has_text = any(
            isinstance(part, ast.Constant) and isinstance(part.value, str) and part.value
            for part in node.values
        )
        has_tainted = any(
            isinstance(part, ast.FormattedValue) and _tainted(part.value, tainted)
            for part in node.values
        )
        return has_text and has_tainted
    if isinstance(node, ast.Attribute):
        return node.attr != "name" and _joined(node.value, tainted, joined)
    if isinstance(node, ast.Call):
        func = node.func
        args = _call_args(node)
        if _is_os_path_join(func):
            later = node.args[1:]
            return any(_tainted(arg, tainted) for arg in later) or any(
                _joined(arg, tainted, joined) for arg in args
            )
        if isinstance(func, ast.Attribute) and func.attr == "joinpath":
            return any(_tainted(arg, tainted) for arg in args) or _joined(
                func.value, tainted, joined
            )
        if (
            isinstance(func, ast.Attribute)
            and func.attr == "format"
            and isinstance(func.value, ast.Constant)
            and isinstance(func.value.value, str)
        ):
            return any(_tainted(arg, tainted) for arg in args)
        if any(_joined(arg, tainted, joined) for arg in args):
            return True
        return isinstance(func, ast.Attribute) and _joined(func.value, tainted, joined)
    return False


def _propagate(node: ast.AST, tainted: set[str], joined: set[str]) -> None:
    if isinstance(node, ast.Assign):
        value, targets = node.value, node.targets
    elif isinstance(node, (ast.AnnAssign, ast.AugAssign)) and node.value is not None:
        value, targets = node.value, [node.target]
    else:
        return
    names = [target.id for target in targets if isinstance(target, ast.Name)]
    if _joined(value, tainted, joined):
        tainted.update(names)
        joined.update(names)
    elif _tainted(value, tainted):
        tainted.update(names)


def _validates(nodes: list[ast.AST], tainted: set[str], joined: set[str]) -> bool:
    """Is there a containment check on a value built from a parameter?"""
    for node in nodes:
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
            continue
        attr = node.func.attr
        if attr == "is_relative_to" and (
            _joined(node.func.value, tainted, joined) or _tainted(node.func.value, tainted)
        ):
            return True
        if attr == "commonpath" and any(
            _tainted(arg, tainted) or _joined(arg, tainted, joined) for arg in node.args
        ):
            return True
    return False


def _is_sink(node: ast.AST, tainted: set[str], joined: set[str]) -> bool:
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    if isinstance(func, ast.Name) and func.id == "open":
        if node.args:
            target = node.args[0]
        else:
            target = next((kw.value for kw in node.keywords if kw.arg == "file"), None)
        return target is not None and _joined(target, tainted, joined)
    if isinstance(func, ast.Attribute):
        if func.attr in _PATH_METHOD_SINKS:
            return _joined(func.value, tainted, joined)
        if (
            func.attr in _OS_SINKS
            and isinstance(func.value, ast.Name)
            and func.value.id == "os"
        ):
            return bool(node.args) and _joined(node.args[0], tainted, joined)
    return False


def _analyze(function: ast.AST) -> list[int]:
    tainted = set(_parameter_names(function))
    joined: set[str] = set()
    nodes = list(_body_nodes(function))
    for _ in range(MAX_PASSES):
        before = (len(tainted), len(joined))
        for node in nodes:
            _propagate(node, tainted, joined)
        if (len(tainted), len(joined)) == before:
            break
    if _validates(nodes, tainted, joined):
        return []
    return sorted({node.lineno for node in nodes if _is_sink(node, tainted, joined)})


def check_source(source: str) -> tuple[Finding, ...]:
    """Analyse Python source text. Raises CheckFailedError instead of guessing."""
    lines: set[int] = set()
    try:
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                lines.update(_analyze(node))
    except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
        raise CheckFailedError from exc
    return tuple(
        Finding("custom", RULE_ID, "MEDIUM", "LOW", line, CWE_PATH_TRAVERSAL, MESSAGE)
        for line in sorted(lines)
    )
