"""Tree-sitter based Spring source checks for syntax nodes, never comments."""

from dataclasses import dataclass
from functools import lru_cache


@dataclass(frozen=True)
class Detection:
    rule_id: str
    line: int
    end_line: int
    start: int
    end: int


class JvmParserError(ValueError):
    pass


SQL_METHODS = frozenset({"createQuery", "createNativeQuery", "prepareStatement", "executeQuery", "executeUpdate",
                         "queryForObject", "queryForList", "queryForMap", "queryForRowSet", "query", "update",
                         "execute", "batchUpdate"})
TRUST_ALL_IDENTIFIERS = frozenset({"X509TrustManager", "NoopHostnameVerifier", "ALLOW_ALL_HOSTNAME_VERIFIER",
                                  "TrustAllStrategy", "TrustSelfSignedStrategy", "InsecureTrustManagerFactory"})
SHELLS = frozenset({"sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "powershell.exe"})
SHELL_FLAGS = frozenset({"-c", "/c", "-Command"})
STRING_TYPES = frozenset({"string_literal", "multiline_string_literal"})


MISSING_PARSERS = ("Tree-sitter parser dependencies are missing; install the reviewed "
                   ".assurance/requirements-parser.txt before Gate 01")


def missing_parser_dependencies() -> str:
    """The doctor's view of _parser: an actionable message instead of a Gate 01 ScanError."""
    try:
        _parser(".java")
    except JvmParserError as exc:
        return str(exc)
    return ""


@lru_cache(maxsize=None)
def _parser(suffix: str):
    try:
        from tree_sitter import Language, Parser
        import tree_sitter_java
        import tree_sitter_kotlin
    except ImportError as exc:
        raise JvmParserError(MISSING_PARSERS) from exc
    module = tree_sitter_kotlin if suffix == ".kt" else tree_sitter_java
    return Parser(Language(module.language()))


def _walk(node):
    yield node
    for child in node.children:
        yield from _walk(child)


def _text(source: bytes, node) -> str:
    return source[node.start_byte:node.end_byte].decode("utf-8")


def _leaf_texts(source: bytes, node) -> list[str]:
    return [_text(source, child) for child in _walk(node) if not child.children]


def _detection(rule_id: str, node) -> Detection:
    return Detection(rule_id, node.start_point.row + 1, node.end_point.row + 1, node.start_byte, node.end_byte)


def _first_argument(node):
    candidates = [child for child in node.children if child.type not in {"(", ")", ","}]
    if not candidates:
        return None
    expression = candidates[0]
    if expression.type == "value_argument":
        named = [child for child in expression.children if child.is_named]
        return named[0] if named else None
    return expression


def _has_sql_concatenation(node, source: bytes) -> bool:
    """A concat is relevant only when it constructs the SQL expression itself.

    A query can have unrelated numeric additions inside nested helper calls or
    later parameters; those do not make a parameterized query injectable.
    """
    expression = _first_argument(node)
    if expression is None:
        return False
    if expression.type != "binary_expression" or "+" not in _leaf_texts(source, expression):
        return False
    return any(child.type in STRING_TYPES for child in _walk(expression))


def _is_kotlin_template(node, source: bytes) -> bool:
    """A Kotlin string that splices a value: "... $id" or "... ${user.id}".

    This grammar emits ${...} (and $id inside raw strings) as an interpolation node, but $id inside
    a plain string as a "$" string_content followed by the identifier text. An escaped \\$ is an
    escape_sequence, and "$" before a digit or at the end is literal text.
    """
    if node.type not in STRING_TYPES:
        return False
    parts = node.children
    for index, part in enumerate(parts):
        if part.type == "interpolation":
            return True
        if (part.type == "string_content" and _text(source, part) == "$" and index + 1 < len(parts)
                and parts[index + 1].type == "string_content"):
            following = _text(source, parts[index + 1])
            if following[:1].isalpha() or following[:1] == "_":
                return True
    return False


def _has_sql_template(node, source: bytes) -> bool:
    expression = _first_argument(node)
    return expression is not None and _is_kotlin_template(expression, source)


def _contains_string_format(arguments, source: bytes) -> bool:
    expression = _first_argument(arguments)
    if expression is None:
        return False
    for child in _walk(expression):
        if child.type in {"method_invocation", "call_expression"}:
            leaves = _leaf_texts(source, child)
            if "formatted" in leaves or ("String" in leaves and "format" in leaves):
                return True
    return False


def _call_name(node, source: bytes) -> str:
    name = node.child_by_field_name("name")
    if name is not None:
        return _text(source, name)
    arguments = _arguments(node)
    before_arguments = arguments.start_byte if arguments else node.end_byte
    names = [_text(source, child) for child in _walk(node)
             if not child.children and child.type in {"identifier", "type_identifier"}
             and child.start_byte < before_arguments]
    return names[-1] if names else ""


def _arguments(node):
    for child in node.children:
        if child.type in {"argument_list", "value_arguments"}:
            return child
    return None


def _has_shell_pair(node, source: bytes) -> bool:
    """A shell program followed by its command flag in one argument list or array.

    Not tied to ProcessBuilder: pb.command("sh", "-c", c) and List.of("sh", "-c", c) spawn a shell too.
    """
    if node.type not in {"argument_list", "value_arguments", "array_initializer", "collection_literal"}:
        return False
    items = []
    for child in node.children:
        if child.type == "value_argument":
            named = [grand for grand in child.children if grand.is_named]
            child = named[0] if len(named) == 1 else child
        if child.is_named:
            items.append(_text(source, child).strip('"') if child.type == "string_literal" else None)
    return any(first in SHELLS and second in SHELL_FLAGS for first, second in zip(items, items[1:], strict=False))


def detect(source: str, *, suffix: str, path: str = "") -> list[Detection]:
    raw = source.encode("utf-8")
    root = _parser(suffix).parse(raw).root_node
    # Tree-sitter error recovery still preserves unambiguous call and type nodes.
    # Keep scanning them so an incomplete candidate cannot hide a banned sink;
    # the Java/Kotlin build remains the syntax verdict in the following gate.
    findings: list[Detection] = []
    for node in _walk(root):
        if node.type in {"method_invocation", "call_expression"}:
            name = _call_name(node, raw)
            args = _arguments(node)
            if name in SQL_METHODS and args and (_has_sql_concatenation(args, raw) or _contains_string_format(args, raw)
                                                 or _has_sql_template(args, raw)):
                findings.append(_detection("SPRING.SQL_CONCAT", node))
            leaves = _leaf_texts(raw, node)
            if name == "exec" and "Runtime" in leaves and "getRuntime" in leaves:
                findings.append(_detection("SPRING.SHELL", node))
        if _has_shell_pair(node, raw):
            findings.append(_detection("SPRING.SHELL", node))
        if not node.children and node.type in {"type_identifier", "identifier"} and _text(raw, node) in TRUST_ALL_IDENTIFIERS:
            findings.append(_detection("SPRING.TRUST_ALL", node))
        if node.type in {"lambda_expression", "lambda_literal"}:
            leaves = _leaf_texts(raw, node)
            context = node
            contexts = []
            for _ in range(3):
                if context is None:
                    break
                contexts.append(_text(raw, context).lower())
                context = context.parent
            if "true" in leaves and any("hostnameverifier" in value for value in contexts):
                findings.append(_detection("SPRING.TRUST_ALL", node))
    return sorted({item for item in findings}, key=lambda item: (item.line, item.end_line, item.rule_id))
