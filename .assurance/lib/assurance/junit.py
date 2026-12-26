"""JUnit XML as evidence: the required tests ran in this run and passed (a skip is not a pass)."""

import re
from . import xml_safe


def _name(case) -> str:
    """pytest: `test_x[param]`; Gradle: `method()`; Surefire: `method`."""
    return re.sub(r"(?:\[.*\]|\(\))$", "", case.get("name", ""))


def junit_problems(xml_texts, required: set[str], *, min_cases: int = 1,
                   required_prefixes: tuple[str, ...] = ()) -> str:
    """Return evidence failures for JUnit XML written by the current command.

    ``required`` is for stable test names. ``required_prefixes`` supports
    parameterised tests whose concrete names contain a changing payload. A
    report with no testcase elements is always vacuous by default.
    """
    seen, bad = set(), []
    cases = 0
    for text in ([xml_texts] if isinstance(xml_texts, str) else xml_texts):
        try:
            root = xml_safe.fromstring(text)
        except xml_safe.ParseError as exc:
            return f"unreadable JUnit report: {exc}"
        for case in root.iter("testcase"):
            name = _name(case)
            seen.add(name)
            cases += 1
            for outcome in ("failure", "error", "skipped"):
                if case.find(outcome) is not None:
                    bad.append(f"{name} {outcome}")
    if cases < min_cases:
        return ("JUnit report contains no test cases" if cases == 0 else
                f"JUnit report ran {cases} test case(s), need at least {min_cases}")
    missing = sorted(required - seen)
    if missing:
        return "required security tests did not run: " + ", ".join(missing)
    missing_prefixes = sorted(prefix for prefix in required_prefixes if not any(name.startswith(prefix) for name in seen))
    if missing_prefixes:
        return "required security test prefixes did not run: " + ", ".join(missing_prefixes)
    return "; ".join(bad)
