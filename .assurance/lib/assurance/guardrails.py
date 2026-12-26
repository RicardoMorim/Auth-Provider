"""LLM Guardrails: Injection detection and context bloat detection.

This module implements deterministic, model-free guardrails for LLM inputs and outputs,
following the NVIDIA NeMo Guardrails patterns but without external dependencies.

Two guardrails are provided:
1. Injection Detection: YARA-based pattern matching for code/SQL/template/XSS injection
2. Context Bloat Detection: Entropy, repetition, and size analysis for context manipulation
"""

from dataclasses import dataclass
from pathlib import Path
import math
import re
import sys

# Optional YARA support - if not available, fall back to regex patterns
try:
    import yara
    HAS_YARA = True
except ImportError:
    HAS_YARA = False

from .catalog import BANNED, Rule, category_for

# Default YARA rules for injection detection (embedded for zero-dependency operation)
DEFAULT_YARA_RULES = {
    "code_injection": r'''
rule code_injection_python {
    meta:
        description = "Python code injection patterns"
    strings:
        $eval = "eval(" nocase
        $exec = "exec(" nocase
        $compile = "compile(" nocase
        $subprocess = /subprocess\.(run|Popen|call)\(/
        $os_system = "os.system(" nocase
        $os_popen = "os.popen(" nocase
        $pickle = /pickle\.loads?\(/ nocase
        $marshal = "marshal.loads(" nocase
        $dill = "dill.loads(" nocase
    condition:
        any of them
}
''',
    "sql_injection": r'''
rule sql_injection {
    meta:
        description = "SQL injection patterns"
    strings:
        $concat = /(SELECT|INSERT|UPDATE|DELETE).*[\+\%]/
        $format = /\.format\(.*(req|params|input|user)/ nocase
        $fstring = /f["'].*(SELECT|INSERT|UPDATE|DELETE)/ nocase
        $raw_query = /raw(query|execute)\(/`[^`]*\$\{/
        $unsafe = /\$queryRawUnsafe|\$executeRawUnsafe/
    condition:
        any of them
}
''',
    "template_injection": r'''
rule template_injection_jinja {
    meta:
        description = "Jinja2 template injection patterns"
    strings:
        $unsafe_load = /yaml\.(load|load_all)\(/ nocase
        $markup = /Markup\s*\(\s*f["']/
        $autoescape_off = /autoescape\s*=\s*(false|off)/ nocase
        $ssti = /\{\{.*config.*\}\}|\{\{.*self.*\}\}|\{\{.*request.*\}\}/ nocase
    condition:
        any of them
}
''',
    "xss_injection": r'''
rule xss_injection {
    meta:
        description = "Cross-site scripting injection patterns"
    strings:
        $inner_html = "innerHTML" nocase
        $outer_html = "outerHTML" nocase
        $insert_adjacent = "insertAdjacentHTML" nocase
        $document_write = "document.write" nocase
        $document_writeln = "document.writeln" nocase
        $dangerously_set = "dangerouslySetInnerHTML" nocase
        $v_html = "v-html" nocase
        $th_utext = "th:utext" nocase
        $at_html = "{@html" nocase
        $set_html = "set:html" nocase
        $srcdoc = "srcdoc" nocase
        $javascript_uri = /javascript\s*:/ nocase
        $on_handler = /on\w+\s*=/ nocase
        $set_attribute = /setAttribute\s*\(\s*["']on/ nocase
        $eval = "eval(" nocase
        $new_function = "new Function(" nocase
        $set_timeout = /setTimeout\s*\(\s*["']/ nocase
        $set_interval = /setInterval\s*\(\s*["']/ nocase
    condition:
        any of them
}
'''
}

# Context bloat detection configuration
@dataclass(frozen=True)
class ContextBloatConfig:
    max_chars: int = 5000
    min_chars: int = 50
    min_entropy: float = 3.5
    max_repetition_ratio: float = 0.4
    ngram_size: int = 3
    max_run_ratio: float = 0.1
    action: str = "reject"  # "reject", "truncate", "warn"


@dataclass(frozen=True)
class InjectionDetectionConfig:
    injections: tuple[str, ...] = ("code", "sqli", "template", "xss")
    action: str = "reject"  # "reject", "omit"
    yara_path: str | None = None
    yara_rules: dict[str, str] | None = None


@dataclass
class GuardrailResult:
    """Result of a guardrail check."""
    passed: bool
    findings: list[dict]
    truncated: str | None = None
    action: str = ""


def _shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy of text in bits per character."""
    if not text:
        return 0.0
    freq = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    entropy = 0.0
    length = len(text)
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def _repetition_ratio(text: str, ngram_size: int = 3) -> float:
    """Calculate the ratio of repeated n-grams in text."""
    if len(text) < ngram_size * 2:
        return 0.0
    ngrams = [text[i:i+ngram_size] for i in range(len(text) - ngram_size + 1)]
    if not ngrams:
        return 0.0
    unique = len(set(ngrams))
    total = len(ngrams)
    return 1.0 - (unique / total)


def _longest_run_ratio(text: str) -> float:
    """Calculate the ratio of the longest single-character run."""
    if not text:
        return 0.0
    max_run = 1
    current_run = 1
    for i in range(1, len(text)):
        if text[i] == text[i-1]:
            current_run += 1
            max_run = max(max_run, current_run)
        else:
            current_run = 1
    return max_run / len(text)


def check_context_bloat(text: str, config: ContextBloatConfig) -> GuardrailResult:
    """Check text for context bloat attacks (padding, oversized, repetitive content)."""
    findings = []
    truncated = None
    
    # Size cap check
    if len(text) > config.max_chars:
        findings.append({
            "type": "context_bloat.size",
            "message": f"Input exceeds maximum size: {len(text)} > {config.max_chars} characters",
            "severity": "high",
            "detail": f"length={len(text)}, max_chars={config.max_chars}"
        })
        if config.action == "truncate":
            truncated = text[:config.max_chars]
    
    # Skip entropy/repetition checks for short texts
    if len(text) >= config.min_chars:
        # Entropy check
        entropy = _shannon_entropy(text)
        if entropy < config.min_entropy:
            findings.append({
                "type": "context_bloat.entropy",
                "message": f"Low entropy input (possible padding): {entropy:.2f} < {config.min_entropy} bits/char",
                "severity": "medium",
                "detail": f"entropy={entropy:.2f}, min_entropy={config.min_entropy}"
            })
        
        # Repetition check
        rep_ratio = _repetition_ratio(text, config.ngram_size)
        if rep_ratio > config.max_repetition_ratio:
            findings.append({
                "type": "context_bloat.repetition",
                "message": f"High repetition ratio (possible padding): {rep_ratio:.2f} > {config.max_repetition_ratio}",
                "severity": "medium",
                "detail": f"repetition_ratio={rep_ratio:.2f}, max_repetition_ratio={config.max_repetition_ratio}, ngram_size={config.ngram_size}"
            })
        
        # Longest run check
        run_ratio = _longest_run_ratio(text)
        if run_ratio > config.max_run_ratio:
            findings.append({
                "type": "context_bloat.run",
                "message": f"Long single-character run (possible padding): {run_ratio:.2f} > {config.max_run_ratio}",
                "severity": "medium",
                "detail": f"run_ratio={run_ratio:.2f}, max_run_ratio={config.max_run_ratio}"
            })
    
    passed = len(findings) == 0 or config.action == "warn"
    return GuardrailResult(passed=passed, findings=findings, truncated=truncated, action=config.action)


def _compile_yara_rules(config: InjectionDetectionConfig) -> dict:
    """Compile YARA rules from configuration."""
    if not HAS_YARA:
        # Return regex patterns as fallback
        return {}
    
    rules = {}
    rule_sources = {}
    
    # Start with default rules
    for name in config.injections:
        if name in DEFAULT_YARA_RULES:
            rule_sources[name] = DEFAULT_YARA_RULES[name]
    
    # Override with custom path if provided
    if config.yara_path:
        path = Path(config.yara_path)
        if path.is_dir():
            for rule_file in path.glob("*.yar"):
                rule_name = rule_file.stem
                if rule_name in config.injections or rule_name in DEFAULT_YARA_RULES:
                    rule_sources[rule_name] = rule_file.read_text(encoding="utf-8")
    
    # Override with inline rules if provided
    if config.yara_rules:
        rule_sources.update(config.yara_rules)
    
    # Compile all rules
    for name, source in rule_sources.items():
        try:
            rules[name] = yara.compile(source=source)
        except yara.Error as exc:
            # Log but continue with other rules
            print(f"Warning: Failed to compile YARA rule {name}: {exc}", file=sys.stderr)
    
    return rules


def check_injection(text: str, config: InjectionDetectionConfig) -> GuardrailResult:
    """Check text for injection patterns using YARA rules or regex fallback."""
    findings = []
    
    if HAS_YARA:
        rules = _compile_yara_rules(config)
        for name, rule in rules.items():
            try:
                matches = rule.match(data=text.encode("utf-8"))
                if matches:
                    for match in matches:
                        findings.append({
                            "type": f"injection.{name}",
                            "message": f"Injection pattern detected: {name}",
                            "severity": "high",
                            "detail": f"rule={name}, tags={match.tags}, meta={match.meta}"
                        })
            except yara.Error:
                pass
    else:
        # Fallback to regex patterns based on the default YARA rules
        regex_patterns = {
            "code": [
                r"(?<![\w.])eval\s*\(",
                r"\bexec\s*\(",
                r"\bcompile\s*\(",
                r"subprocess\.(run|Popen|call)\s*\(",
                r"os\.(system|popen)\s*\(",
                r"pickle\.loads?\s*\(",
                r"marshal\.loads\s*\(",
                r"dill\.loads\s*\(",
            ],
            "sqli": [
                r"(SELECT|INSERT|UPDATE|DELETE).*[\+\%]",
                r"\.format\(.*(req|params|input|user)",
                r'f["\'].*(SELECT|INSERT|UPDATE|DELETE)',
                r"raw(query|execute)\(/`[^`]*\$\{",
                r"\$queryRawUnsafe|\$executeRawUnsafe",
            ],
            "template": [
                r"yaml\.(load|load_all)\s*\(",
                r"Markup\s*\(\s*f[\"']",
                r"autoescape\s*=\s*(false|off)",
                r"\{\{.*(config|self|request).*\}\}",
            ],
            "xss": [
                r"\b(?:innerHTML|outerHTML|insertAdjacentHTML|srcdoc|dangerouslySetInnerHTML)\b",
                r"\bdocument\s*\.\s*write(?:ln)?\b",
                r"\bv-html\s*=",
                r"\bth:utext\s*=",
                r"\{@html\b",
                r"set:html\s*=",
                r"(?:['\"`]|=)\s*javascript\s*:",
                r"<[a-zA-Z][^>]*\son[a-z]+\s*=",
                r"\.\s*setAttribute\s*\(\s*['\"]on",
                r"(?<![\w.])eval\s*\(",
                r"\bnew\s+Function\s*\(",
                r"\bset(?:Timeout|Interval)\s*\(\s*['\"]",
            ],
        }
        
        for category in config.injections:
            if category in regex_patterns:
                for pattern in regex_patterns[category]:
                    if re.search(pattern, text, re.IGNORECASE):
                        findings.append({
                            "type": f"injection.{category}",
                            "message": f"Injection pattern detected: {category}",
                            "severity": "high",
                            "detail": f"pattern={pattern}"
                        })
                        break  # One finding per category is enough
    
    passed = len(findings) == 0
    if not passed and config.action == "omit":
        # In omit mode, we'd remove the matched content - but we don't implement full omission here
        # as it's complex and reject is safer
        pass
    
    return GuardrailResult(passed=passed, findings=findings, action=config.action)


@dataclass
class GuardrailsConfig:
    """Combined guardrails configuration."""
    injection_detection: InjectionDetectionConfig
    context_bloat_detection: ContextBloatConfig
    enabled: bool = True


def parse_guardrails_config(data: dict) -> GuardrailsConfig:
    """Parse guardrails configuration from assurance.toml [guardrails] table."""
    guardrails = data.get("guardrails", {})
    if not isinstance(guardrails, dict):
        raise ValueError("guardrails must be a table")
    
    # Injection detection config
    inj = guardrails.get("injection_detection", {})
    if not isinstance(inj, dict):
        raise ValueError("guardrails.injection_detection must be a table")
    
    injections = tuple(inj.get("injections", ["code", "sqli", "template", "xss"]))
    action = inj.get("action", "reject")
    if action not in ("reject", "omit"):
        raise ValueError("guardrails.injection_detection.action must be reject or omit")
    
    injection_config = InjectionDetectionConfig(
        injections=injections,
        action=action,
        yara_path=inj.get("yara_path"),
        yara_rules=inj.get("yara_rules"),
    )
    
    # Context bloat detection config
    bloat = guardrails.get("context_bloat_detection", {})
    if not isinstance(bloat, dict):
        raise ValueError("guardrails.context_bloat_detection must be a table")
    
    bloat_config = ContextBloatConfig(
        max_chars=bloat.get("max_chars", 5000),
        min_chars=bloat.get("min_chars", 50),
        min_entropy=bloat.get("min_entropy", 3.5),
        max_repetition_ratio=bloat.get("max_repetition_ratio", 0.4),
        ngram_size=bloat.get("ngram_size", 3),
        max_run_ratio=bloat.get("max_run_ratio", 0.1),
        action=bloat.get("action", "reject"),
    )
    if bloat_config.action not in ("reject", "truncate", "warn"):
        raise ValueError("guardrails.context_bloat_detection.action must be reject, truncate, or warn")
    
    enabled = guardrails.get("enabled", True)
    if not isinstance(enabled, bool):
        raise ValueError("guardrails.enabled must be a boolean")
    
    return GuardrailsConfig(
        injection_detection=injection_config,
        context_bloat_detection=bloat_config,
        enabled=enabled,
    )


def run_guardrails(text: str, config: GuardrailsConfig) -> GuardrailResult:
    """Run all guardrails on text and return combined result."""
    if not config.enabled:
        return GuardrailResult(passed=True, findings=[])
    
    all_findings = []
    truncated = None
    
    # Context bloat first (cheap checks)
    bloat_result = check_context_bloat(text, config.context_bloat_detection)
    all_findings.extend(bloat_result.findings)
    if bloat_result.truncated:
        truncated = bloat_result.truncated
        text = truncated  # Use truncated text for injection check
    
    # Injection detection
    inj_result = check_injection(text, config.injection_detection)
    all_findings.extend(inj_result.findings)
    
    passed = len(all_findings) == 0
    return GuardrailResult(passed=passed, findings=all_findings, truncated=truncated)


# CLI entry point for testing
def _cli() -> int:
    import argparse
    import json
    
    parser = argparse.ArgumentParser(description="Test guardrails on input text")
    parser.add_argument("--text", help="Text to check")
    parser.add_argument("--file", type=Path, help="File to check")
    parser.add_argument("--config", type=Path, help="assurance.toml path")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    
    args = parser.parse_args()
    
    if args.config:
        import tomllib
        data = tomllib.loads(args.config.read_text(encoding="utf-8"))
        config = parse_guardrails_config(data)
    else:
        config = GuardrailsConfig(
            injection_detection=InjectionDetectionConfig(),
            context_bloat_detection=ContextBloatConfig(),
            enabled=True,
        )
    
    if args.file:
        text = args.file.read_text(encoding="utf-8")
    elif args.text:
        text = args.text
    else:
        text = sys.stdin.read()
    
    result = run_guardrails(text, config)
    
    if args.json:
        print(json.dumps({
            "passed": result.passed,
            "findings": result.findings,
            "truncated": result.truncated is not None,
            "action": result.action,
        }, indent=2))
    else:
        if result.passed:
            print("PASSED")
        else:
            print("FAILED")
            for finding in result.findings:
                print(f"  [{finding['severity']}] {finding['type']}: {finding['message']}")
    
    return 0 if result.passed else 1


if __name__ == "__main__":
    sys.exit(_cli())