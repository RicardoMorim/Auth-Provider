"""Tree-sitter JS/TS checks for what the line regexes cannot see: a sink reached through a folded constant.

The regex layer of Gate 01 stays the primary verdict. This layer only *adds* detections, so a parser problem can never
turn off something that blocks today. It resolves string constants (concatenation, template literals, `const` names)
and then asks the same questions as the rules: is this property a raw HTML sink, a prototype write or dynamic code?

    el['inner' + 'HTML'] = x            const k = `inner${'HTML'}`; el[k] = x
    Reflect.set(el, 'outer' + 'HTML', x)   (0, eval)(code)   window['ev' + 'al'](code)
    const { setPrototypeOf } = Object;

Limits: constants are resolved within one file, by name, and every assignment to a name is merged (an over-approximation
on purpose). A value that comes from a parameter, an import, a property or a call is unknown and is not flagged: there is
no taint analysis and no cross-module alias resolution, and the tsec/safety-web compile layer and the Trusted Types
runtime are still what catch those.
"""

from dataclasses import dataclass
from functools import lru_cache
import posixpath
import re
import time


@dataclass(frozen=True)
class Detection:
    rule_id: str
    line: int
    end_line: int
    start: int
    end: int
    detail: str = ""  # why the AST layer reported it, shown next to the rule message


class JsParserError(ValueError):
    pass


SINK_PROPS = frozenset({"innerHTML", "outerHTML", "insertAdjacentHTML", "srcdoc", "setHTMLUnsafe", "parseHTMLUnsafe",
                        "createContextualFragment", "dangerouslySetInnerHTML"})
SINK_RULE, PROTO_RULE, DYNAMIC_RULE = "XSS.HTML_SINK", "JS.PROTOTYPE_POLLUTION", "INJECT.DYNAMIC_EXEC"
HANDLER_RULE, URL_RULE = "XSS.INLINE_HANDLER", "XSS.JS_URL"
GLOBALS = frozenset({"window", "globalThis", "self", "global"})
DYNAMIC = frozenset({"eval", "Function"})
MAX_NODES = 2_000_000  # syntax-node visits per file across all passes
MAX_DEPTH = 300  # nested expression levels folded before the scan fails
MAX_SECONDS = 20  # wall clock per file
MAX_VALUES = 16  # folding stops (value unknown) rather than exploding on a long chain of alternatives
WRAPPERS = frozenset({"parenthesized_expression", "as_expression", "satisfies_expression", "non_null_expression"})
ESCAPE = re.compile(r"\\(?:u\{([0-9a-fA-F]{1,6})\}|u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|(.))", re.DOTALL)
SUFFIXES = frozenset({".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"})
COMPONENT_SUFFIXES = frozenset({".vue", ".svelte", ".astro"})
SCRIPT_BLOCK = re.compile(r"<script\b[^>]*>(.*?)</script\s*>", re.DOTALL | re.IGNORECASE)
FRONTMATTER = re.compile(r"\A---[ \t]*\n(.*?)\n---[ \t]*(?:\n|\Z)", re.DOTALL)

MISSING_PARSERS = ("JS/TS parser dependencies are missing; install the reviewed "
                   ".assurance/requirements-parser.txt before Gate 01 (scan.js_ast is on)")


def missing_parser_dependencies() -> str:
    """The doctor's view of _parser: an actionable message instead of a Gate 01 ScanError."""
    try:
        _parser(".js")
        _parser(".ts")
        _parser(".tsx")
    except JsParserError as exc:
        return str(exc)
    return ""


@lru_cache(maxsize=None)
def _parser(suffix: str):
    try:
        from tree_sitter import Language, Parser
        import tree_sitter_javascript
        import tree_sitter_typescript
    except ImportError as exc:
        raise JsParserError(MISSING_PARSERS) from exc
    if suffix == ".tsx":
        language = tree_sitter_typescript.language_tsx()
    elif suffix in {".ts", ".mts", ".cts"}:
        language = tree_sitter_typescript.language_typescript()
    else:
        language = tree_sitter_javascript.language()
    return Parser(Language(language))


class _Limits:
    """The source is written by whoever opened the PR: bound the work so a hostile file ends in a clear, fail-closed
    error instead of a crash, a hang or a silent skip."""

    def __init__(self):
        self.nodes = 0
        self.deadline = time.monotonic() + MAX_SECONDS

    def tick(self):
        self.nodes += 1
        if self.nodes > MAX_NODES:
            raise JsParserError(f"JS/TS file is too large to analyse ({MAX_NODES} syntax nodes); split it")
        if self.nodes % 1024 == 0 and time.monotonic() > self.deadline:
            raise JsParserError(f"JS/TS analysis of one file exceeded {MAX_SECONDS}s; split it")


def _walk(root, limits: "_Limits"):
    """Pre-order, iterative: a deeply nested file cannot exhaust the interpreter's recursion limit."""
    stack = [root]
    while stack:
        node = stack.pop()
        limits.tick()
        yield node
        stack.extend(reversed(node.children))


def _text(raw: bytes, node) -> str:
    return raw[node.start_byte:node.end_byte].decode("utf-8", errors="replace")


def _unescape(text: str) -> str:
    def decode(match):
        code = match.group(1) or match.group(2) or match.group(3)
        return chr(int(code, 16)) if code else match.group(4)
    return ESCAPE.sub(decode, text)


def _unwrap(node):
    while node is not None and node.type in WRAPPERS:
        named = node.named_children
        node = named[0] if named else None
    return node


def _product(left, right):
    if left is None or right is None:
        return None
    values = frozenset(a + b for a in left for b in right)
    return values if len(values) <= MAX_VALUES else None


def _fold_string(node, raw: bytes, consts: dict, depth: int):
    return frozenset({_unescape(_text(raw, node)[1:-1])})


def _fold_template(node, raw: bytes, consts: dict, depth: int):
    result = frozenset({""})
    for child in node.children:
        if child.type in {"string_fragment", "escape_sequence"}:
            result = _product(result, frozenset({_unescape(_text(raw, child))}))
        elif child.type == "template_substitution":
            inner = list(child.named_children)
            result = _product(result, _values(inner[0], raw, consts, depth + 1) if inner else None)
        if result is None:
            return None
    return result


def _fold_binary(node, raw: bytes, consts: dict, depth: int):
    operator = node.child_by_field_name("operator")
    if operator is None or _text(raw, operator) != "+":
        return None
    return _product(_values(node.child_by_field_name("left"), raw, consts, depth + 1),
                    _values(node.child_by_field_name("right"), raw, consts, depth + 1))


def _fold_identifier(node, raw: bytes, consts: dict, depth: int):
    return consts.get(_text(raw, node))


def _fold_member(node, raw: bytes, consts: dict, depth: int):
    prop = node.child_by_field_name("property")
    return _property_values(node.child_by_field_name("object"), {_text(raw, prop)} if prop is not None else None, raw, consts)


def _fold_subscript(node, raw: bytes, consts: dict, depth: int):
    index = _values(node.child_by_field_name("index"), raw, consts, depth + 1)
    return _property_values(node.child_by_field_name("object"), index, raw, consts)


def _fold_call(node, raw: bytes, consts: dict, depth: int):
    function = node.child_by_field_name("function")
    return consts.get(f"{_text(raw, function)}()") if function is not None and function.type == "identifier" else None


FOLDERS = {"string": _fold_string, "template_string": _fold_template, "binary_expression": _fold_binary,
           "identifier": _fold_identifier, "member_expression": _fold_member, "subscript_expression": _fold_subscript,
           "call_expression": _fold_call}


def _values(node, raw: bytes, consts: dict, depth: int = 0):
    """The possible string values of an expression, or None when any part of it is unknown."""
    if depth > MAX_DEPTH:
        # Unknown would let a sink hide behind deep nesting, so this fails the scan instead.
        raise JsParserError(f"JS/TS expression nested deeper than {MAX_DEPTH} levels cannot be analysed; simplify it")
    node = _unwrap(node)
    folder = FOLDERS.get(node.type) if node is not None else None
    return folder(node, raw, consts, depth) if folder else None


def _property_values(owner, names, raw: bytes, consts: dict):
    """The values of `owner.<name>` for every possible name, or None when any of them is unknown."""
    if owner is None or owner.type != "identifier" or not names:
        return None
    found = [consts.get(f"{_text(raw, owner)}.{name}") for name in names]
    if any(value is None for value in found):
        return None
    merged = frozenset().union(*found)
    return merged if len(merged) <= MAX_VALUES else None


def _returned(function):
    """The expression a one-expression function returns: `() => 'x'` or `function f() { return 'x' }`; else None."""
    body = function.child_by_field_name("body")
    if body is None:
        return None
    if body.type != "statement_block":
        return body
    statements = [child for child in body.named_children if child.type != "comment"]
    if len(statements) == 1 and statements[0].type == "return_statement" and statements[0].named_children:
        return statements[0].named_children[0]
    return None


def _object_literal(value):
    """The object literal a value is, looking through `as const` and `Object.freeze({...})`."""
    target = _unwrap(value)
    if target is not None and target.type == "call_expression":
        function, arguments = target.child_by_field_name("function"), target.child_by_field_name("arguments")
        named = arguments.named_children if arguments is not None else []
        if function is not None and function.type == "member_expression" and len(named) == 1 \
                and function.text == b"Object.freeze":
            target = _unwrap(named[0])
    return target if target is not None and target.type == "object" else None


def _pairs(literal, raw: bytes):
    for child in literal.named_children:
        if child.type != "pair":
            continue
        key, value = child.child_by_field_name("key"), child.child_by_field_name("value")
        if key is None or value is None or key.type not in {"property_identifier", "string"}:
            continue  # computed keys and spreads stay unknown
        yield (_unescape(_text(raw, key)[1:-1]) if key.type == "string" else _text(raw, key)), value


FUNCTION_TYPES = frozenset({"arrow_function", "function_expression", "function_declaration", "function"})


def _binding_pair(node):
    """(name node, value node) a declaration introduces, or (None, None)."""
    if node.type == "function_declaration":
        return node.child_by_field_name("name"), node
    if node.type == "variable_declarator":
        return node.child_by_field_name("name"), node.child_by_field_name("value")
    if node.type == "assignment_expression":
        return node.child_by_field_name("left"), node.child_by_field_name("right")
    return None, None


def _member_binding(name, value, raw: bytes):
    owner, prop = name.child_by_field_name("object"), name.child_by_field_name("property")
    if owner is not None and owner.type == "identifier" and prop is not None and prop.type == "property_identifier":
        yield f"{_text(raw, owner)}.{_text(raw, prop)}", value


def _named_binding(name, value, raw: bytes):
    key, target = _text(raw, name), _unwrap(value)
    if target is not None and target.type in FUNCTION_TYPES:
        returned = _returned(target)
        if returned is not None:
            yield f"{key}()", returned
        return
    literal = _object_literal(value)
    if literal is None:
        yield key, value
        return
    for prop, expression in _pairs(literal, raw):
        yield f"{key}.{prop}", expression


def _bindings(node, raw: bytes):
    """(key, value expression) pairs a node introduces. A key is a name (`K`), an object property (`KEYS.html`) or a
    function result (`pick()`), so all three live in one map and cross-file analysis carries them too."""
    name, value = _binding_pair(node)
    if name is None or value is None:
        return
    if name.type == "member_expression":
        yield from _member_binding(name, value, raw)
    elif name.type == "identifier":
        yield from _named_binding(name, value, raw)


@dataclass
class _Index:
    """One walk of a file: the bindings that feed constant folding and the nodes a rule may report."""
    raw: bytes
    root: object
    bindings: list
    nodes: list


DETECT_TYPES = frozenset({"subscript_expression", "computed_property_name", "member_expression", "call_expression",
                          "assignment_expression", "object_pattern"})


def _index(root, raw: bytes, limits: _Limits) -> _Index:
    bindings, nodes = [], []
    for node in _walk(root, limits):
        bindings.extend(_bindings(node, raw))
        if node.type in DETECT_TYPES or (node.type == "identifier" and raw[node.start_byte:node.end_byte] in {b"eval", b"Function"}):
            nodes.append(node)
    return _Index(raw, root, bindings, nodes)


def _fold(index: _Index, seed: dict | None = None) -> dict:
    """key -> every string it may hold in this file. Every assignment is merged, so `let k = 'a'; k = 'innerHTML'` counts.
    `seed` holds the values imported from other project files."""
    found: dict[str, frozenset] = dict(seed or {})
    for _ in range(3):  # a few passes resolve constants defined from other constants
        changed = False
        for key, value in index.bindings:
            values = _values(value, index.raw, found)
            merged = found.get(key, frozenset()) | values if values else None
            if merged and merged != found.get(key):
                found[key] = merged
                changed = True
        if not changed:
            break
    return found


def _name(raw: bytes, node) -> str:
    node = _unwrap(node)
    return _text(raw, node) if node is not None and node.type in {"identifier", "property_identifier"} else ""


def _ends_in_constructor(node, raw: bytes, consts: dict) -> bool:
    node = _unwrap(node)
    if node is None:
        return False
    if node.type == "identifier":
        return _text(raw, node) == "constructor"
    if node.type == "member_expression":
        prop = node.child_by_field_name("property")
        return prop is not None and _text(raw, prop) == "constructor"
    if node.type == "subscript_expression":
        values = _values(node.child_by_field_name("index"), raw, consts)
        return bool(values and "constructor" in values)
    return False


def _property_rule(values: frozenset, owner: str, owner_node=None, raw: bytes = b"", consts: dict | None = None) -> str:
    """The rule a property name (one of `values`) triggers when read or written on `owner`, or ''."""
    if values & SINK_PROPS:
        return SINK_RULE
    if "__proto__" in values or ("setPrototypeOf" in values and owner == "Object"):
        return PROTO_RULE
    if "prototype" in values and owner_node is not None and _ends_in_constructor(owner_node, raw, consts or {}):
        return PROTO_RULE
    if values & DYNAMIC and owner in GLOBALS:
        return DYNAMIC_RULE
    if values & {"write", "writeln"} and owner == "document":
        return SINK_RULE
    return ""


def _detection(rule_id: str, node, detail: str = "") -> Detection:
    return Detection(rule_id, node.start_point.row + 1, node.end_point.row + 1, node.start_byte, node.end_byte, detail)


def _call_rule(node, raw: bytes, consts: dict) -> str:
    """Reflect.set(el, 'inner' + 'HTML', x) and Object.defineProperty(el, k, ...): the property is the second argument."""
    function = _unwrap(node.child_by_field_name("function"))
    arguments = node.child_by_field_name("arguments")
    if function is None or function.type != "member_expression" or arguments is None:
        return ""
    owner, prop = _name(raw, function.child_by_field_name("object")), _name(raw, function.child_by_field_name("property"))
    if not (owner == "Reflect" and prop == "set" or owner == "Object" and prop in {"defineProperty", "defineProperties"}):
        return ""
    args = arguments.named_children
    values = _values(args[1], raw, consts) if len(args) > 1 else None
    return _property_rule(values, "") if values else ""


def _pattern_rule(node, raw: bytes) -> str:
    """const { setPrototypeOf } = Object; const { write } = document; const { eval: run } = window."""
    parent = node.parent
    value = parent.child_by_field_name("value") if parent is not None and parent.type == "variable_declarator" else None
    owner = _name(raw, value)
    if not owner:
        return ""
    names = set()
    for child in node.named_children:
        key = child if child.type == "shorthand_property_identifier_pattern" else child.child_by_field_name("key")
        if key is not None:
            names.add(_text(raw, key))
    return _property_rule(frozenset(names), owner)


def _dynamic_reference(node, raw: bytes) -> bool:
    """A bare `eval` in any expression position (indirect eval `(0, eval)(x)`, `const run = eval`), or `Function` called or aliased."""
    text = _text(raw, node)
    if text == "eval":
        return True
    parent = node.parent
    if text != "Function" or parent is None:
        return False
    if parent.type == "call_expression":
        return parent.child_by_field_name("function") == node
    return parent.type == "variable_declarator" and parent.child_by_field_name("value") == node


URL_PROPS = frozenset({"href", "src", "action", "formAction", "data"})
URL_ATTRIBUTES = frozenset({"href", "src", "action", "formaction", "data"})
# Real DOM event-handler attributes only: `online`, `one` or `onward` are ordinary attribute names.
HANDLER = re.compile(r"on(?:click|dblclick|auxclick|contextmenu|mouse[a-z]+|key[a-z]+|load\w*|error|abort|focus\w*|blur|change|input|"
                     r"invalid|submit|reset|select\w*|scroll\w*|resize|touch[a-z]+|pointer[a-z]+|drag[a-z]*|drop|copy|cut|paste|"
                     r"wheel|toggle|animation[a-z]+|transition[a-z]+|play\w*|pause|ended|seek\w*|volumechange|timeupdate|"
                     r"beforeunload|unload|hashchange|popstate|message|storage|begin|end|repeat|show|cancel|close|beforeinput|"
                     r"formdata|slotchange|securitypolicyviolation)")


def _attribute_rule(node, raw: bytes, consts: dict) -> str:
    """el.setAttribute('on' + 'click', f), el.setAttribute('src' + 'doc', html), el.setAttribute('href', 'java' + 'script:x')."""
    function = _unwrap(node.child_by_field_name("function"))
    arguments = node.child_by_field_name("arguments")
    if function is None or function.type != "member_expression" or arguments is None:
        return ""
    prop = function.child_by_field_name("property")
    args = arguments.named_children
    if prop is None or _text(raw, prop) != "setAttribute" or len(args) < 2:
        return ""
    names = {name.lower() for name in _values(args[0], raw, consts) or ()}
    values = _values(args[1], raw, consts)
    if any(HANDLER.fullmatch(name) for name in names):
        return HANDLER_RULE
    if "srcdoc" in names:
        return SINK_RULE
    if names & URL_ATTRIBUTES and values and any(_is_script_url(value) for value in values):
        return URL_RULE
    return ""


def _is_script_url(value: str) -> bool:
    return re.sub(r"[\x00-\x20]", "", value).lower().startswith("javascript:")


def _assignment_rule(node, raw: bytes, consts: dict) -> str:
    """a.href = 'java' + 'script:alert(1)' and location.href = ...: a script URL the regex cannot see in one token."""
    left = node.child_by_field_name("left")
    if left is None or left.type != "member_expression":
        return ""
    prop = left.child_by_field_name("property")
    if prop is None or _text(raw, prop) not in URL_PROPS:
        return ""
    values = _values(node.child_by_field_name("right"), raw, consts)
    return URL_RULE if values and any(_is_script_url(value) for value in values) else ""


def _named(values, owner: str, owner_node, raw: bytes, consts: dict) -> tuple[str, str]:
    """(rule, explanation) for a property access whose name is one of `values`."""
    for value in sorted(values or ()):
        rule = _property_rule(frozenset({value}), owner, owner_node, raw, consts)
        if rule:
            return rule, f"the property name is built from constants and resolves to {value!r}"
    return "", ""


NO_RULE = ("", "")


def _explained(rule: str, why: str) -> tuple[str, str]:
    return (rule, why) if rule else NO_RULE


def _rule_subscript(node, raw: bytes, consts: dict):
    owner = node.child_by_field_name("object")
    return _named(_values(node.child_by_field_name("index"), raw, consts), _name(raw, owner), owner, raw, consts)


def _rule_computed(node, raw: bytes, consts: dict):
    named = node.named_children
    return _named(_values(named[0], raw, consts) if named else None, "", None, raw, consts)


def _rule_member(node, raw: bytes, consts: dict):
    prop = node.child_by_field_name("property")
    dynamic = prop is not None and _name(raw, node.child_by_field_name("object")) in GLOBALS and _text(raw, prop) in DYNAMIC
    return (DYNAMIC_RULE, "dynamic code reached through a global object") if dynamic else NO_RULE


def _rule_call(node, raw: bytes, consts: dict):
    rule = _call_rule(node, raw, consts) or _attribute_rule(node, raw, consts)
    return _explained(rule, "the attribute, property or URL is built from constants")


def _rule_assignment(node, raw: bytes, consts: dict):
    return _explained(_assignment_rule(node, raw, consts), "the URL is built from constants and starts with javascript:")


def _rule_pattern(node, raw: bytes, consts: dict):
    return _explained(_pattern_rule(node, raw), "a dangerous member is destructured from Object, document or a global")


def _rule_identifier(node, raw: bytes, consts: dict):
    return (DYNAMIC_RULE, "indirect or aliased dynamic code") if _dynamic_reference(node, raw) else NO_RULE


NODE_RULES = {"subscript_expression": _rule_subscript, "computed_property_name": _rule_computed,
              "member_expression": _rule_member, "call_expression": _rule_call, "assignment_expression": _rule_assignment,
              "object_pattern": _rule_pattern, "identifier": _rule_identifier}


def _node_rule(node, raw: bytes, consts: dict) -> tuple[str, str]:
    """(rule id, explanation) a node triggers, or ("", "")."""
    handler = NODE_RULES.get(node.type)
    return handler(node, raw, consts) if handler else NO_RULE


def detect(source: str, *, suffix: str, imports: dict | None = None) -> list[Detection]:
    raw = source.encode("utf-8")
    root = _parser(suffix).parse(raw).root_node
    index = _index(root, raw, _Limits())
    consts = _fold(index, imports)
    hits = [(node, *_node_rule(node, raw, consts)) for node in index.nodes]
    found = [_detection(rule, node, detail) for node, rule, detail in hits if rule]
    return sorted(set(found), key=lambda item: (item.line, item.end_line, item.rule_id))


# --- Constants across files -----------------------------------------------------------------------------------------
# `export const K = 'innerHTML'` in one module and `el[K] = x` in another. Only string constants flow: no function is
# called, no module runs, and a specifier that is a package (not a project file) stays unknown.

EXTENSIONS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts")
MAX_ROUNDS = 4  # import chains longer than this stay unknown


def _resolve(importer: str, specifier: str, files: set[str], aliases: dict) -> str | None:
    """The project file a specifier names, or None (a package, a missing file, or a path outside the project)."""
    if specifier.startswith("."):
        base = posixpath.normpath(posixpath.join(posixpath.dirname(importer), specifier))
    else:
        prefix = max((p for p in aliases if specifier.startswith(p)), key=len, default=None)
        if prefix is None:
            return None
        base = posixpath.normpath(posixpath.join(aliases[prefix], specifier[len(prefix):]))
    if base.startswith(".."):
        return None
    extension = posixpath.splitext(base)[1]
    stem = base[:-len(extension)] if extension in EXTENSIONS else base
    for candidate in (base, *(stem + ext for ext in EXTENSIONS), *(f"{base}/index{ext}" for ext in EXTENSIONS)):
        if candidate in files:
            return candidate
    return None


def _specifier(raw: bytes, node) -> str:
    source = node.child_by_field_name("source")
    return _unescape(_text(raw, source)[1:-1]) if source is not None else ""


def _import_entries(node, raw: bytes):
    """(local name, exported name or "default", specifier) for each name an import statement binds."""
    specifier = _specifier(raw, node)
    for clause in (c for c in node.children if c.type == "import_clause"):
        for part in clause.children:
            if part.type == "identifier":
                yield _text(raw, part), "default", specifier
            elif part.type == "named_imports":
                for item in (c for c in part.children if c.type == "import_specifier"):
                    name, alias = item.child_by_field_name("name"), item.child_by_field_name("alias")
                    yield _text(raw, alias or name), _text(raw, name), specifier


def _declared_names(declaration, raw: bytes) -> list[str]:
    """Names an `export const ...` or `export function ...` declares."""
    if declaration is None:
        return []
    if declaration.type == "function_declaration":
        name = declaration.child_by_field_name("name")
        return [_text(raw, name)] if name is not None else []
    if declaration.type != "lexical_declaration":
        return []
    names = (d.child_by_field_name("name") for d in declaration.children if d.type == "variable_declarator")
    return [_text(raw, name) for name in names if name is not None and name.type == "identifier"]


def _export_entries(node, raw: bytes):
    """(exports, reexports) of one export statement."""
    specifier = _specifier(raw, node)
    exports = {name: name for name in _declared_names(node.child_by_field_name("declaration"), raw)}
    value = node.child_by_field_name("value")
    if value is not None and value.type == "identifier":
        exports["default"] = _text(raw, value)
    reexports = []
    for clause in (c for c in node.children if c.type == "export_clause"):
        for item in (c for c in clause.children if c.type == "export_specifier"):
            name, alias = item.child_by_field_name("name"), item.child_by_field_name("alias")
            exported = _text(raw, alias or name)
            if specifier:
                reexports.append((exported, _text(raw, name), specifier))
            else:
                exports[exported] = _text(raw, name)
    return exports, reexports


def _module_info(root, raw: bytes):
    """(imports, exports, reexports) of a module's top level.
    imports: (local name, exported name or "default", specifier); exports: exported name -> local name;
    reexports: (exported name, name in the other module, specifier)."""
    imports, exports, reexports = [], {}, []
    for node in root.children:
        if node.type == "import_statement":
            imports.extend(_import_entries(node, raw))
        elif node.type == "export_statement":
            local, again = _export_entries(node, raw)
            exports.update(local)
            reexports.extend(again)
    return imports, exports, reexports


def _renamed(values: dict, old: str, new: str) -> dict:
    """`old`, `old.prop` and `old()` of a constants map under the name `new`."""
    return {new + key[len(old):]: value for key, value in values.items()
            if key == old or key.startswith(old + ".") or key == old + "()"}


def _load_modules(files: dict[str, str], aliases: dict) -> dict:
    known, modules = set(files), {}
    for rel, source in files.items():
        raw = source.encode("utf-8")
        root = _parser(posixpath.splitext(rel)[1]).parse(raw).root_node
        imports, exports, reexports = _module_info(root, raw)
        modules[rel] = (_index(root, raw, _Limits()),
                        [(local, name, _resolve(rel, spec, known, aliases)) for local, name, spec in imports], exports,
                        [(exported, name, _resolve(rel, spec, known, aliases)) for exported, name, spec in reexports])
    return modules


def _round_for(module, values: dict):
    """(seed, exported) of one module, given what the other modules export right now."""
    index, imports, exports, reexports = module
    seed = {}
    for local, name, target in imports:
        if target:
            seed.update(_renamed(values[target], name, local))
    consts = _fold(index, seed)
    exported = {}
    for name, local in exports.items():
        exported.update(_renamed(consts, local, name))
    for name, other, target in reexports:
        if target:
            exported.update(_renamed(values[target], other, name))
    return seed, exported


def analyse_project(files: dict[str, str], aliases: dict | None = None) -> dict[str, dict]:
    """rel path -> {local name: string values} for what each file imports from other project files."""
    modules = _load_modules(files, aliases or {})
    values: dict[str, dict] = {rel: {} for rel in modules}
    seeds: dict[str, dict] = {rel: {} for rel in modules}
    for _ in range(MAX_ROUNDS):
        changed = False
        for rel, module in modules.items():
            seed, exported = _round_for(module, values)
            if exported != values[rel] or seed != seeds[rel]:
                values[rel], seeds[rel], changed = exported, seed, True
        if not changed:
            break
    return seeds


def embedded_script(source: str, suffix: str) -> str:
    """The script of a .vue, .svelte or .astro file (`<script>` blocks, plus the `---` frontmatter of Astro) with everything
    else blanked. Newlines and UTF-8 byte lengths are kept, so a detection's line and byte range still point at the original
    file. The template stays with the line regexes; it has no JS to parse."""
    spans = [match.span(1) for match in SCRIPT_BLOCK.finditer(source)]
    if suffix == ".astro" and (front := FRONTMATTER.match(source)):
        spans.append(front.span(1))

    def blank(text: str) -> str:
        return re.sub(r"[^\n]", lambda match: " " * len(match.group().encode("utf-8")), text)

    parts, position = [], 0
    for begin, end in sorted(spans):
        if begin >= position:  # spans come from the original text, so build the output from segments, not by index
            parts += [blank(source[position:begin]), source[begin:end]]
            position = end
    parts.append(blank(source[position:]))
    return "".join(parts)
