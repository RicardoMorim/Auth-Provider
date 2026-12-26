"""Syntax-aware FastAPI rules with direct import-alias resolution.

This is deliberately local to a module: resolving assignments or inter-module
data flow would claim more precision than Gate 01 can provide.
"""

from dataclasses import dataclass
import ast


@dataclass(frozen=True)
class Detection:
    rule_id: str
    line: int
    end_line: int
    start: int
    end: int


class PythonSyntaxError(ValueError):
    pass


def _name(node: ast.AST, aliases: dict[str, str]) -> str:
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        base = _name(node.value, aliases)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def _is_false(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value is False


def _is_true(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def _is_sql_expression(node: ast.AST) -> bool:
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    return (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr == "format" and isinstance(node.func.value, ast.Constant)
            and isinstance(node.func.value.value, str))


def _offsets(source: str):
    # ast locations are UTF-8 byte offsets, including on Windows.  Keep every
    # source span in that coordinate system so evidence never slices a Unicode
    # code point in the middle.
    lines = source.encode("utf-8").splitlines(keepends=True)
    offsets, total = [], 0
    for line in lines:
        offsets.append(total)
        total += len(line)
    return offsets, total


def _detection(rule_id: str, node: ast.AST, offsets: list[int], total: int) -> Detection:
    start = offsets[node.lineno - 1] + node.col_offset
    end_line = getattr(node, "end_lineno", node.lineno)
    end_col = getattr(node, "end_col_offset", node.col_offset)
    end = (offsets[end_line - 1] if end_line - 1 < len(offsets) else total) + end_col
    return Detection(rule_id, node.lineno, end_line, start, min(end, total))


def detect(source: str, *, path: str = "") -> list[Detection]:
    """Parse a file once and return deterministic banned-call detections."""
    try:
        tree = ast.parse(source, filename=path or "<source>")
    except SyntaxError as exc:
        line = exc.lineno or 1
        column = exc.offset or 1
        raise PythonSyntaxError(f"{path}:{line}:{column}: Python source cannot be parsed") from exc

    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                aliases[item.asname or item.name.split(".")[0]] = item.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for item in node.names:
                aliases[item.asname or item.name] = f"{node.module}.{item.name}"

    offsets, total = _offsets(source)
    findings: list[Detection] = []
    for node in ast.walk(tree):
        # The parser must stay at least as broad as the regex it replaced: CERT_NONE is banned
        # wherever it is referenced (verify_mode, cert_reqs=, ssl_cert_reqs=, dict values, ...).
        if isinstance(node, (ast.Name, ast.Attribute)) and _name(node, aliases).rsplit(".", 1)[-1] == "CERT_NONE":
            findings.append(_detection("PY.TLS_VERIFY_OFF", node, offsets, total))
        if isinstance(node, ast.Call):
            callee = _name(node.func, aliases)
            keywords = {item.arg: item.value for item in node.keywords if item.arg}
            if callee in {"eval", "exec", "builtins.eval", "builtins.exec"}:
                findings.append(_detection("PY.DYNAMIC_EXEC", node, offsets, total))
            if callee in {"pickle.load", "pickle.loads", "cPickle.load", "cPickle.loads", "dill.load", "dill.loads",
                          "marshal.load", "marshal.loads", "shelve.open", "yaml.unsafe_load"}:
                findings.append(_detection("PY.UNSAFE_DESERIALIZE", node, offsets, total))
            if callee in {"yaml.load", "yaml.load_all"}:
                loader_node = keywords.get("Loader") or (node.args[1] if len(node.args) > 1 else None)
                loader = _name(loader_node, aliases) if loader_node is not None else ""
                if loader not in {"yaml.SafeLoader", "SafeLoader"}:
                    findings.append(_detection("PY.UNSAFE_DESERIALIZE", node, offsets, total))
            # Any callee: wrappers and rebound modules (s = subprocess; s.run(...)) still spawn a shell.
            if _is_true(keywords.get("shell")):
                findings.append(_detection("PY.SHELL", node, offsets, total))
            # These always run their string through /bin/sh, with no shell= switch to check.
            if (callee in {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput"}
                    or callee.rsplit(".", 1)[-1] in {"create_subprocess_shell", "subprocess_shell"}):
                findings.append(_detection("PY.SHELL", node, offsets, total))
            if callee == "ssl._create_unverified_context":
                findings.append(_detection("PY.TLS_VERIFY_OFF", node, offsets, total))
            if _is_false(keywords.get("verify")) or _is_false(keywords.get("check_hostname")):
                findings.append(_detection("PY.TLS_VERIFY_OFF", node, offsets, total))
            if callee.rsplit(".", 1)[-1] == "Markup" and node.args and isinstance(node.args[0], ast.JoinedStr):
                findings.append(_detection("PY.TEMPLATE_AUTOESCAPE_OFF", node, offsets, total))
            if _is_false(keywords.get("autoescape")):
                findings.append(_detection("PY.TEMPLATE_AUTOESCAPE_OFF", node, offsets, total))

            sql_call = callee.rsplit(".", 1)[-1] in {"execute", "executemany", "exec_driver_sql", "raw"}
            text_call = callee.rsplit(".", 1)[-1] == "text"
            if node.args and ((sql_call and _is_sql_expression(node.args[0])) or
                              (text_call and _is_sql_expression(node.args[0]))):
                findings.append(_detection("PY.SQL_FORMAT", node, offsets, total))
        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)) and _is_false(node.value):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                attribute = _name(target, aliases).rsplit(".", 1)[-1]
                if attribute in {"verify", "check_hostname"}:
                    findings.append(_detection("PY.TLS_VERIFY_OFF", node, offsets, total))
                if attribute == "autoescape":
                    findings.append(_detection("PY.TEMPLATE_AUTOESCAPE_OFF", node, offsets, total))

    # A single call can match no more than one branch per rule, but sort to make
    # reports stable across ast.walk implementation details.
    return sorted({item for item in findings}, key=lambda item: (item.line, item.end_line, item.rule_id))
