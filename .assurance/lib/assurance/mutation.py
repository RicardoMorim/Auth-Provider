"""Mutation testing of the changed lines (opt-in with `[tests.mutation]`; Python sources only).

`code_coverage` proves a changed line was *executed*. That is not proof a test *checks* it: a test that calls the code
and asserts nothing covers every line. This gate makes small semantic changes (mutants) to the lines this change touched
and that the tests executed, re-runs the tier's own command against each, and requires the tests to fail. A mutant that
survives names a line whose behaviour no assertion pins down.

Rules that keep the verdict honest:
- Mutants live in a temporary copy of the tree; the working tree is never written, so a crash or timeout cannot leave
  mutated source behind (and in protected CI the candidate tree belongs to the sandbox account).
- Nothing runs unless `tests:<tier>` passed and its coverage report exists: on a red suite every mutant "fails".
- The unmutated copy must pass first, and a canary (the first target module made unimportable) must fail. A copy the
  tests do not actually import (an editable install pointing at the original tree) would let every mutant survive or,
  worse, be reported as killed for an unrelated reason, so both are checked.
- Only lines that are changed and executed are targeted; selection is deterministic (by hash) and capped by
  `max_mutants`. A timeout counts as killed, since the mutant hung the suite.
- Nothing mutable is a pass that says so, never a silent one; changed executed lines in other languages are named
  as not mutated. Equivalent mutants exist: a reviewer lowers `min_score` in the protected policy, the agent cannot.
"""

import ast
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import shutil
import time

from . import code_coverage
from .evidence_contract import run_evidence_command
from .process import candidate_tempdir, hand_to_candidate
from .static import read_source

MUTATION_KEYS = {"tier", "max_mutants", "min_score"}
DEFAULT_MAX_MUTANTS = 20
MAX_MUTANTS = 200
SHOWN = 10
COPY_SKIP = (".git", "node_modules", ".venv", "venv", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".tox", ".next")
CANARY = 'raise RuntimeError("assurance mutation canary: this module must not be importable")\n'

COMPARE = {ast.Eq: ast.NotEq, ast.NotEq: ast.Eq, ast.Lt: ast.GtE, ast.LtE: ast.Gt, ast.Gt: ast.LtE, ast.GtE: ast.Lt,
           ast.Is: ast.IsNot, ast.IsNot: ast.Is, ast.In: ast.NotIn, ast.NotIn: ast.In}
ARITHMETIC = {ast.Add: ast.Sub, ast.Sub: ast.Add, ast.Mult: ast.Div, ast.Div: ast.Mult, ast.FloorDiv: ast.Mult}
BOOLEAN = {ast.And: ast.Or, ast.Or: ast.And}


@dataclass(frozen=True)
class Mutant:
    rel: str
    line: int
    column: int
    operator: str
    index: int  # position of the node in `ast.walk` order, stable for a given source

    @property
    def label(self) -> str:
        return f"{self.rel}:{self.line} {self.operator}"

    @property
    def digest(self) -> str:
        return sha256(f"{self.rel}:{self.line}:{self.column}:{self.operator}".encode()).hexdigest()


def _is_string_operand(node: ast.BinOp) -> bool:
    return any(isinstance(side, ast.JoinedStr) or (isinstance(side, ast.Constant) and isinstance(side.value, (str, bytes)))
               for side in (node.left, node.right))


def _operators(node: ast.AST) -> list[tuple[str, object]]:
    """(description, how) pairs for one node. `how` edits a copy of the node, or is ("replace", new node)."""
    found = []
    if isinstance(node, ast.Compare) and len(node.ops) == 1 and type(node.ops[0]) in COMPARE:
        found.append((f"{type(node.ops[0]).__name__} -> {COMPARE[type(node.ops[0])].__name__}",
                      lambda n: setattr(n, "ops", [COMPARE[type(n.ops[0])]()])))
    elif isinstance(node, ast.BoolOp):
        found.append((f"{type(node.op).__name__} -> {BOOLEAN[type(node.op)].__name__}",
                      lambda n: setattr(n, "op", BOOLEAN[type(n.op)]())))
    elif isinstance(node, ast.BinOp) and type(node.op) in ARITHMETIC and not _is_string_operand(node):
        found.append((f"{type(node.op).__name__} -> {ARITHMETIC[type(node.op)].__name__}",
                      lambda n: setattr(n, "op", ARITHMETIC[type(n.op)]())))
    elif isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        found.append(("remove not", ("replace", node.operand)))
    elif isinstance(node, ast.Constant) and isinstance(node.value, bool):
        found.append((f"{node.value} -> {not node.value}", lambda n: setattr(n, "value", not n.value)))
    elif isinstance(node, ast.Constant) and type(node.value) is int:
        found.append((f"{node.value} -> {node.value + 1}", lambda n: setattr(n, "value", n.value + 1)))
    elif isinstance(node, ast.Return) and node.value is not None and not (isinstance(node.value, ast.Constant) and node.value.value is None):
        found.append(("return None", lambda n: setattr(n, "value", ast.Constant(value=None))))
    elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
        found.append(("delete call", lambda n: setattr(n, "value", ast.Constant(value=None))))
    return found


def _parents(tree: ast.AST) -> dict[ast.AST, ast.AST]:
    return {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}


def sites(source: str, rel: str, wanted: set[int]) -> list[Mutant]:
    """Every mutation point on the `wanted` lines. A file that does not parse has none (Gate 01 reports it)."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    parents = _parents(tree)
    found = []
    for index, node in enumerate(ast.walk(tree)):
        line = getattr(node, "lineno", None)
        if line not in wanted or (isinstance(node, ast.Constant) and isinstance(parents.get(node), ast.Expr)):
            continue  # docstrings and bare constants carry no behaviour
        found += [Mutant(rel, line, node.col_offset, description, index) for description, _ in _operators(node)]
    return found


def _replace(parent: ast.AST, old: ast.AST, new: ast.AST):
    for field, value in ast.iter_fields(parent):
        if value is old:
            setattr(parent, field, new)
            return
        if isinstance(value, list) and old in value:
            value[value.index(old)] = new
            return


def render(source: str, mutant: Mutant) -> str | None:
    """The mutated source, or None when that mutation does not produce valid Python."""
    tree = ast.parse(source)
    node = list(ast.walk(tree))[mutant.index]
    parents = _parents(tree)
    for description, how in _operators(node):
        if description != mutant.operator:
            continue
        if isinstance(how, tuple):
            _replace(parents[node], node, how[1])
        else:
            how(node)
        break
    else:
        return None
    try:
        text = ast.unparse(ast.fix_missing_locations(tree)) + "\n"
        compile(text, mutant.rel, "exec")
    except (SyntaxError, ValueError, RecursionError):
        return None
    return text


def select(mutants: list[Mutant], limit: int) -> list[Mutant]:
    """A deterministic sample: the same change always gets the same mutants, spread over files by hash."""
    return sorted(mutants, key=lambda item: item.digest)[:limit]


def targets(project: Path, config, spec, report, base: Path | None) -> tuple[dict[str, set[int]], list[str]]:
    """({Python source: lines that are changed and executed}, other-language sources that have such lines)."""
    wanted, other = {}, []
    for rel in code_coverage.required_sources(project, config, spec["coverage"]):
        lines = code_coverage.lines_for(rel, report) or {}
        touched = code_coverage.changed_lines(code_coverage.base_source(project, rel, base), read_source(project / rel, project))
        executed = {number for number in touched if lines.get(number, 0) > 0}
        if not executed:
            continue
        if rel.endswith(".py"):
            wanted[rel] = executed
        else:
            other.append(rel)
    return wanted, other


def _result(status: str, detail: str, **summary) -> dict:
    result = {"name": "mutation:changed-lines", "gate": "02", "status": status, "detail": detail}
    if summary:
        result["summary"] = summary
    return result


def _shown(items: list[str]) -> str:
    return "; ".join(items[:SHOWN]) + (f"; ... {len(items) - SHOWN} more" if len(items) > SHOWN else "")


def _runner(copy_root: Path, tier: dict, timeout: int):
    contract = {"kind": "junit", **{key: tier[key] for key in ("min_cases", "required_tests", "required_prefixes")}}
    outputs = {"coverage": "coverage.xml", "coverage_dir": "."}

    def run(name: str):
        return run_evidence_command(copy_root, name, tier["command"], contract, timeout, outputs=outputs)
    return run


def _sanity(run, copy_root: Path, first: str, command_timeout: int) -> tuple[int, str]:
    """(per-mutant timeout, error). The unmutated copy passes; the canary copy fails."""
    started = time.monotonic()
    baseline = run("mutation:baseline")
    seconds = time.monotonic() - started
    if baseline["status"] != "passed":
        return 0, f"the unmutated copy of the tree did not pass, so no mutant can be judged: {baseline['detail']}"
    path = copy_root / first
    original = path.read_bytes()
    try:
        path.write_text(CANARY, encoding="utf-8")
        canary = run("mutation:canary")
    finally:
        path.write_bytes(original)
    if canary["status"] == "passed":
        return 0, (f"the tests passed with {first} made unimportable: they do not run the code in the tree under test "
                   "(an editable install or a path outside the project?), so mutation would prove nothing")
    return min(command_timeout, max(60, int(seconds * 3) + 1)), ""


def _judge(run, copy_root: Path, sources: dict[str, str], chosen: list[Mutant]) -> tuple[int, list[str], int]:
    """(killed, survivors, mutants that were not valid Python). The file is restored after every run."""
    survived, killed, skipped = [], 0, 0
    for mutant in chosen:
        text = render(sources[mutant.rel], mutant)
        if text is None:
            skipped += 1
            continue
        path = copy_root / mutant.rel
        original = path.read_bytes()
        try:
            path.write_text(text, encoding="utf-8")
            outcome = run("mutation:mutant")
        finally:
            path.write_bytes(original)
        if outcome["status"] == "passed":
            survived.append(mutant.label)
        else:
            killed += 1
    return killed, survived, skipped


def check(project: Path, config, spec, box: dict, tier_result: dict | None, base: Path | None) -> dict:
    """The `mutation:changed-lines` check. `box` holds this run's coverage report, `tier_result` the mutation tier's check."""
    mutation, tier = spec["mutation"], spec["tiers"][spec["mutation"]["tier"]]
    if tier_result is None or tier_result["status"] != "passed" or "report" not in box:
        return _result("failed", f"not run: tests:{mutation['tier']} did not pass with a coverage report, so a surviving mutant "
                                 "would prove nothing")
    try:
        wanted, other = targets(project, config, spec, box["report"], base)
        sources = {rel: read_source(project / rel, project) for rel in wanted}
    except (OSError, ValueError) as exc:
        return _result("failed", f"could not read the changed lines: {exc}")
    mutants = [m for rel, lines in wanted.items() for m in sites(sources[rel], rel, lines)]
    note = f"; {len(other)} changed executed file(s) in other languages are not mutated: {_shown(other)}" if other else ""
    if not mutants:
        what = "changed executed Python lines have no mutation point" if wanted else "no changed executed Python line to mutate"
        return _result("passed", what + note, mutants=0, not_mutated=other)
    with candidate_tempdir() as tmp:
        copy_root = Path(tmp) / "tree"
        try:
            shutil.copytree(project, copy_root, symlinks=True, ignore=shutil.ignore_patterns(*COPY_SKIP))
            hand_to_candidate(copy_root)
        except OSError as exc:
            return _result("failed", f"could not copy the tree for mutation: {exc}")
        timeout, error = _sanity(_runner(copy_root, tier, config.command_timeout), copy_root, sorted(wanted)[0], config.command_timeout)
        if error:
            return _result("failed", error)
        killed, survived, skipped = _judge(_runner(copy_root, tier, timeout), copy_root, sources,
                                           select(mutants, mutation["max_mutants"]))
    judged = killed + len(survived)
    score = 100.0 if not judged else 100.0 * killed / judged
    summary = {"mutants": len(mutants), "judged": judged, "killed": killed, "survived": survived, "skipped": skipped,
               "not_mutated": other, "timeout_seconds": timeout}
    if not judged:
        return _result("passed", "no selected mutation produced valid Python" + note, **summary)
    if score < mutation["min_score"]:
        return _result("failed", f"{killed} of {judged} mutant(s) killed ({score:.0f}%, need {mutation['min_score']}%): the tests run "
                                 f"these changed lines without checking them. Add the assertion that fails for: {_shown(survived)}{note}",
                       **summary)
    return _result("passed", f"{killed} of {judged} mutant(s) killed ({score:.0f}%){note}", **summary)


def parse(raw, tiers, coverage) -> dict:
    """The validated `[tests.mutation]` table."""
    if not isinstance(raw, dict) or set(raw) - MUTATION_KEYS:
        raise ValueError(f"tests.mutation accepts {', '.join(sorted(MUTATION_KEYS))}")
    spec = {"tier": raw.get("tier", "unit"), "max_mutants": raw.get("max_mutants", DEFAULT_MAX_MUTANTS),
            "min_score": raw.get("min_score", 100)}
    if coverage is None:
        raise ValueError("tests.mutation needs [tests.coverage]: only lines the tests executed can be mutated")
    if spec["tier"] not in tiers or not tiers[spec["tier"]]["command"]:
        raise ValueError("tests.mutation.tier must be a listed tier with a command")
    if type(spec["max_mutants"]) is not int or not 1 <= spec["max_mutants"] <= MAX_MUTANTS:
        raise ValueError(f"tests.mutation.max_mutants must be 1..{MAX_MUTANTS}")
    if type(spec["min_score"]) is not int or not 0 <= spec["min_score"] <= 100:
        raise ValueError("tests.mutation.min_score must be a whole percentage 0..100")
    return spec


def template_lines() -> list[str]:
    """The commented `[tests.mutation]` block of the default policy (never enabled by `init`: it costs a run per mutant)."""
    return ["# Opt-in, Python sources only, one extra run of the tier per mutant: the changed lines the tests execute must also be",
            "# checked by them. Lower min_score only for equivalent mutants a reviewer has read.",
            "# [tests.mutation]", '# tier = "unit"', f"# max_mutants = {DEFAULT_MAX_MUTANTS}", "# min_score = 100"]
