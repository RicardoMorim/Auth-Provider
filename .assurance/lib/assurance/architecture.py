"""Clean architecture gate (opt-in with `[architecture]`): the dependency rule, judged from the imports.

Layers are listed from the innermost (domain) outwards. A source file may depend on its own layer
and on inner layers only, and each layer may forbid external packages (a framework, an ORM, an HTTP
client) so business rules stay framework-independent. The gate fails closed:
- every Python, JS/TS, Java or Kotlin source in the scan scope must belong to exactly one layer, so a
  new top-level folder cannot sit outside the rule;
- an import the gate cannot resolve statically (`importlib.import_module`, `__import__`, `import(x)`,
  `require(x)` with a computed argument) inside a layered file is a failure, not a skip.
The layers live in the protected `assurance.toml`; moving a file between layers is a human decision.
"""

import ast
import posixpath
import re
from pathlib import Path

from .static import ScanError, matches, read_source, source_files


PY = (".py",)
JS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts")
JVM = (".java", ".kt")
LANGUAGES = PY + JS + JVM
SHOWN = 20
DEFAULT_LAYERS = ("domain", "application", "adapters", "infrastructure")
# What `init --architecture` proposes per profile family; a human adapts the globs to the real tree.
TEMPLATE_PATHS = {
    "fastapi": {"domain": ["__PKG_DIR__domain/**"], "application": ["__PKG_DIR__application/**"],
                "adapters": ["__PKG_DIR__adapters/**", "__PKG_DIR__security/**"],
                "infrastructure": ["__PKG_DIR__infrastructure/**", "__PKG_DIR__*.py"]},
    "python": {"domain": ["__PKG_DIR__domain/**"], "application": ["__PKG_DIR__application/**"],
               "adapters": ["__PKG_DIR__adapters/**", "__PKG_DIR__cli.py", "__PKG_DIR__security/**"],
               "infrastructure": ["__PKG_DIR__infrastructure/**", "__PKG_DIR__*.py"]},
    "js": {"domain": ["src/domain/**"], "application": ["src/application/**"],
           "adapters": ["src/adapters/**", "src/app/**", "src/components/**", "src/security/**", "src/pages/**"],
           "infrastructure": ["src/infrastructure/**", "src/*.*", "*.*"]},
    "jvm": {"domain": ["src/main/**/domain/**"], "application": ["src/main/**/application/**"],
            "adapters": ["src/main/**/adapters/**", "src/main/**/security/**"],
            "infrastructure": ["src/main/**/infrastructure/**", "src/main/**/*Application.*"]},
}
TEMPLATE_FORBID = {
    "fastapi": ["fastapi", "starlette", "sqlalchemy", "sqlmodel", "requests", "httpx", "uvicorn"],
    "python": ["requests", "httpx", "sqlalchemy", "sqlmodel", "django", "flask"],
    "js": ["react", "react-dom", "next", "express", "vite", "axios"],
    "jvm": ["org.springframework", "jakarta.persistence", "jakarta.servlet", "android"],
}
FAMILY = {"fastapi": "fastapi", "python-lib": "python", "ci-platform": "python", "nextjs": "js", "vite-react": "js", "express": "js",
          "spring-boot": "jvm", "jvm": "jvm", "android": "jvm"}

JS_STATIC = re.compile(r"\b(?:import|export)\s+(?!\()(?:[^'\";]*?\bfrom\s*)?(['\"])(.*?)\1", re.S)
JS_CALL = re.compile(r"(?<![\w.$])(?:import|require)\s*\(\s*")
JS_LITERAL = re.compile(r"(['\"])([^'\"\n]*)\1\s*\)|`([^`$]*)`\s*\)")
JVM_PACKAGE = re.compile(r"^\s*package\s+([\w.]+)", re.M)
# Not anchored at the end: `import a.B; import c.D;` and a trailing comment are legal on one line.
JVM_IMPORT = re.compile(r"(?:^|;)[ \t]*import\s+(?:static\s+)?(\w+(?:\.\w+)*)(\.\*)?", re.M)


# --- Policy ---------------------------------------------------------------------------------------

def _names(value, name) -> list[str]:
    if not isinstance(value, list) or any(not isinstance(x, str) or not x.strip() for x in value):
        raise ValueError(f"{name} must be a list of non-empty strings")
    return value


def parse(data: dict):
    """The validated `[architecture]` table, or None when the gate is off."""
    raw = data.get("architecture")
    if raw is None:
        return None
    if not isinstance(raw, dict) or set(raw) - {"layers", "paths", "forbid", "aliases", "exclude"}:
        raise ValueError("architecture accepts layers, paths, forbid, aliases and exclude")
    layers = tuple(_names(raw.get("layers", []), "architecture.layers"))
    if len(layers) < 2 or len(set(layers)) != len(layers):
        raise ValueError("architecture.layers needs at least two distinct layers, innermost first")
    paths, forbid, aliases = raw.get("paths", {}), raw.get("forbid", {}), raw.get("aliases", {})
    if not all(isinstance(table, dict) for table in (paths, forbid, aliases)):
        raise ValueError("architecture.paths, forbid and aliases must be tables")
    if set(paths) != set(layers) or set(forbid) - set(layers):
        raise ValueError("architecture.paths must list every layer (and only layers); forbid may name layers only")
    for layer in layers:
        if not _names(paths[layer], f"architecture.paths.{layer}"):
            raise ValueError(f"architecture.paths.{layer} must name at least one glob")
    for prefix, target in aliases.items():
        if not prefix or not isinstance(target, str) or target.startswith(("/", "\\")) or ".." in target.split("/"):
            raise ValueError("architecture.aliases must map import prefixes to relative project paths")
    return {"layers": layers, "paths": {layer: paths[layer] for layer in layers},
            "forbid": {layer: _names(forbid.get(layer, []), f"architecture.forbid.{layer}") for layer in layers},
            "aliases": dict(aliases), "exclude": _names(raw.get("exclude", []), "architecture.exclude")}


def template_lines(profile: str, enabled: bool) -> list[str]:
    """The `[architecture]` block `default_text` writes: active with `init --architecture`, else commented."""
    family = FAMILY.get(profile)
    head = ["", "# Clean architecture (Gate 01): layers from the innermost outwards. A file may import its own layer",
            "# and inner layers only; `forbid` keeps frameworks out of the core. Every source must be in exactly one layer."]
    if not family:
        return head + ["# Not available for this profile."]
    lines = ["[architecture]", f"layers = {_list(DEFAULT_LAYERS)}"]
    if family == "js":
        lines.append('aliases = { "@/" = "src/" }')
    lines += ["", "[architecture.paths]"]
    lines += [f"{layer} = {_list(globs)}" for layer, globs in TEMPLATE_PATHS[family].items()]
    lines += ["", "[architecture.forbid]", f"domain = {_list(TEMPLATE_FORBID[family])}",
              f"application = {_list(TEMPLATE_FORBID[family])}"]
    return head + (lines if enabled else ["# " + line if line else "#" for line in lines])


def _list(values) -> str:
    return "[" + ", ".join(f'"{value}"' for value in values) + "]"


# --- Layer assignment -----------------------------------------------------------------------------

def _layers_of(rel: str, spec) -> list[str]:
    return [layer for layer in spec["layers"] if any(matches(rel, glob) for glob in spec["paths"][layer])]


def _sources(project: Path, config, spec) -> list[str]:
    rels = (p.relative_to(project).as_posix() for p in source_files(project, config.exclude) if p.suffix.lower() in LANGUAGES)
    return [rel for rel in rels if not any(matches(rel, glob) for glob in spec["exclude"])]


# --- Imports: (line, kind, target) where kind is "file", "external" or "dynamic" ------------------

def _python_index(files):
    index = {}
    for rel in files:
        if not rel.endswith(".py"):
            continue
        parts = rel[:-3].split("/")
        if parts[-1] == "__init__":
            parts = parts[:-1]
        for start in ((0, 1) if parts and parts[0] == "src" else (0,)):
            if parts[start:]:
                index[".".join(parts[start:])] = rel
    return index


def _resolve_python(name: str, index):
    parts = name.split(".")
    return next((index[".".join(parts[:end])] for end in range(len(parts), 0, -1) if ".".join(parts[:end]) in index), None)


def _relative_base(package: str, node: ast.ImportFrom) -> str:
    anchor = package.split(".") if package else []
    anchor = anchor[:len(anchor) - (node.level - 1)] if node.level > 1 else anchor
    base = ".".join(anchor + ([node.module] if node.module else []))
    return base[4:] if base.startswith("src.") else base


def _python_imports(rel: str, source: str, index):
    try:
        tree = ast.parse(source, filename=rel)
    except SyntaxError as exc:
        raise ScanError(f"{rel}:{exc.lineno or 1}: Python source cannot be parsed") from exc
    module = rel[:-3].replace("/", ".").removesuffix(".__init__")
    package = module if rel.endswith("__init__.py") else module.rpartition(".")[0]
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            called = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else ""
            if called in {"__import__", "import_module"}:
                yield node.lineno, "dynamic", called
            continue
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            base = _relative_base(package, node) if node.level else (node.module or "")
            names = [f"{base}.{alias.name}" if base else alias.name for alias in node.names] + [base]
        else:
            continue
        for name in dict.fromkeys(n for n in names if n):
            target = _resolve_python(name, index)
            yield (node.lineno, "file", target) if target else (node.lineno, "external", name)


def _js_resolve(rel: str, specifier: str, files: set[str], aliases):
    """The layered source a specifier names, "" for a local non-source file, None for a package."""
    if specifier.startswith("."):
        base = posixpath.normpath(posixpath.join(posixpath.dirname(rel), specifier))
    else:
        prefix = max((p for p in aliases if specifier.startswith(p)), key=len, default=None)
        if prefix is None:
            return None
        base = posixpath.normpath(posixpath.join(aliases[prefix], specifier[len(prefix):]))
    extension = posixpath.splitext(base)[1]
    stem = base[:-len(extension)] if extension in JS else base
    for candidate in (base, *(stem + ext for ext in JS), *(f"{base}/index{ext}" for ext in JS)):
        if candidate in files:
            return candidate
    return ""


def _line(source: str, offset: int) -> int:
    return source.count("\n", 0, offset) + 1


def _js_imports(rel: str, source: str, files: set[str], aliases):
    found = [(m.start(), m.group(2)) for m in JS_STATIC.finditer(source)]
    for call in JS_CALL.finditer(source):
        literal = JS_LITERAL.match(source, call.end())
        if literal is None:
            yield _line(source, call.start()), "dynamic", source[call.start():call.end() + 20].strip()
        else:
            found.append((call.start(), literal.group(2) if literal.group(1) else literal.group(3)))
    for offset, specifier in found:
        target = _js_resolve(rel, specifier, files, aliases)
        if target:
            yield _line(source, offset), "file", target
        elif target is None:
            yield _line(source, offset), "external", specifier


def _jvm_index(project: Path, files):
    classes, packages = {}, {}
    for rel in files:
        if rel.endswith(JVM):
            declared = JVM_PACKAGE.search(read_source(project / rel, project))
            package = declared.group(1) if declared else ""
            classes[f"{package}.{Path(rel).stem}".lstrip(".")] = rel
            packages.setdefault(package, []).append(rel)
    return classes, packages


def _jvm_imports(source: str, index):
    classes, packages = index
    for match in JVM_IMPORT.finditer(source):
        name, line = match.group(1), _line(source, match.start())
        parts = name.split(".")
        target = next((classes[".".join(parts[:end])] for end in range(len(parts), 0, -1)
                       if ".".join(parts[:end]) in classes), None)
        if target:
            yield line, "file", target
        elif name in packages:
            for rel in packages[name]:
                yield line, "file", rel
        else:
            yield line, "external", name


# --- Verdict --------------------------------------------------------------------------------------

def _forbidden(name: str, entries, separator: str) -> str:
    return next((entry for entry in entries if name == entry or name.startswith(entry + separator)), "")


def _assign(files, spec):
    problems, layer_of = [], {}
    for rel in files:
        layers = _layers_of(rel, spec)
        if len(layers) == 1:
            layer_of[rel] = layers[0]
        else:
            where = "in no layer" if not layers else f"in more than one layer ({', '.join(layers)})"
            problems.append(f"{rel} is {where}; assign it in [architecture.paths]")
    return problems, layer_of


def check(project: Path, config) -> str:
    """Every dependency rule violation, or "" when the imports all point inwards."""
    spec = config.architecture
    files = _sources(project, config, spec)
    if not files:
        return "no Python, JS/TS, Java or Kotlin sources in any layer; the gate would be vacuous"
    problems, layer_of = _assign(files, spec)
    rank = {layer: i for i, layer in enumerate(spec["layers"])}
    file_set, py_index = set(files), _python_index(files)
    jvm_index = _jvm_index(project, files) if any(rel.endswith(JVM) for rel in files) else ({}, {})
    for rel, layer in layer_of.items():
        source = read_source(project / rel, project)
        if rel.endswith(PY):
            imports, separator = _python_imports(rel, source, py_index), "."
        elif rel.endswith(JS):
            imports, separator = _js_imports(rel, source, file_set, spec["aliases"]), "/"
        else:
            imports, separator = _jvm_imports(source, jvm_index), "."
        for line, kind, target in imports:
            where = f"{rel}:{line}"
            if kind == "dynamic":
                problems.append(f"{where} dynamic import ({target}) cannot be checked against the layers")
            elif kind == "external" and _forbidden(target, spec["forbid"][layer], separator):
                problems.append(f"{where} {layer} must not import {_forbidden(target, spec['forbid'][layer], separator)}")
            elif kind == "file" and target in layer_of and rank[layer_of[target]] > rank[layer]:
                problems.append(f"{where} {layer} must not depend on {layer_of[target]} ({target})")
    if not problems:
        return ""
    shown = "; ".join(problems[:SHOWN]) + (f"; ... {len(problems) - SHOWN} more" if len(problems) > SHOWN else "")
    return f"{len(problems)} dependency rule violation(s): {shown}"


def run(project: Path, config) -> list[dict]:
    """The Gate 01 `architecture` check, or nothing when the policy has no `[architecture]` table."""
    if config.architecture is None:
        return []
    try:
        error = check(project, config)
    except (ScanError, OSError) as exc:
        error = str(exc)
    return [{"name": "architecture", "gate": "01", "status": "failed" if error else "passed", "detail": error}]
