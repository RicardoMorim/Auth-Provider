"""Guidance as skills, not PDFs: playbooks an agent can load, installed next to the harness.

`trusted-types-migration` and `strict-csp-rollout` are curated. `safe-api-replacement` is generated from the
banned-API catalog for the project's profile, so the skill and the gate cannot drift apart. Skills are guidance
only: nothing here is enforcement, and an installed skill is never overwritten.
"""

from pathlib import Path

from .catalog import BANNED, REMEDIATION, RULES
from .ui_quality import SKILL_TEMPLATES, generate_ui_quality_skills

PRESET = Path(__file__).resolve().parent / "presets" / "skills"
JS_PROFILES = {"nextjs", "vite-react"}
CURATED = ("trusted-types-migration", "strict-csp-rollout")
SAFE_API = "safe-api-replacement"
UI_QUALITY_SKILLS = tuple(SKILL_TEMPLATES.keys())
TARGETS = (".claude/skills", ".agents/skills")
SKILL_FILE = "SKILL.md"


def render_safe_api(profile: str) -> str:
    """The banned APIs that apply to this profile, each with its safe replacement, as a skill."""
    rules = [rule for rule in RULES if rule.kind == BANNED and (not rule.profiles or profile in rule.profiles)]
    lines = ["---", f"name: {SAFE_API}",
             "description: Replace an API the rules gate bans with its safe equivalent. Use when Gate 01 reports a banned finding "
             "or before writing code that touches HTML, code execution, shells, SQL, deserialization or TLS.",
             "---", "", "# Safe API replacement", "",
             f"Generated from the banned-API catalog for the `{profile}` profile. A banned finding is a build error: change the",
             "code to the replacement, never the gate. A genuine false positive goes to a human as a reviewed exemption.", "",
             "| Rule | Category | Do this instead |", "| --- | --- | --- |"]
    lines += [f"| `{rule.id}` | {rule.category} | {rule.message.replace('|', '/')} |" for rule in rules]
    examples = [(rule.id, REMEDIATION[rule.id]) for rule in rules if rule.id in REMEDIATION]
    if examples:
        lines += ["", "## Worked examples", ""]
        for rule_id, item in examples:
            lines += [f"### {rule_id}", "", item["summary"], "", "```", f"- {item['before']}", f"+ {item['after']}", "```", "",
                      f"Limit: {item['limits']}", ""]
    return "\n".join(lines).rstrip() + "\n"


def names(profile: str) -> tuple[str, ...]:
    """Browser-only playbooks are for the JS frontends; the safe-API skill is for every profile.
    UI quality skills are added for profiles with a full frontend/UI."""
    base = (*(CURATED if profile in JS_PROFILES else ()), SAFE_API)
    # Add UI quality skills for profiles with a full UI (not just API)
    ui_profiles = {"nextjs", "vite-react", "express", "fastapi", "spring-boot"}
    if profile in ui_profiles:
        return base + UI_QUALITY_SKILLS
    return base


def bundle(profile: str) -> dict[str, str]:
    """skill name -> SKILL.md text for a profile (reads the kit's presets, so only `init`/`skills` call it)."""
    skills = {}
    for name in names(profile):
        if name == SAFE_API:
            skills[name] = render_safe_api(profile)
        elif name in SKILL_TEMPLATES:
            skills[name] = SKILL_TEMPLATES[name]
        else:
            skills[name] = (PRESET / name / SKILL_FILE).read_text(encoding="utf-8")
    return skills


def install(project: Path, profile: str) -> list[str]:
    """Write every missing skill under each target. Existing files are kept. Returns the paths written."""
    written = []
    for root in TARGETS:
        for name, text in bundle(profile).items():
            path = project / root / name / SKILL_FILE
            if not path.exists():
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8")
                written.append(path.relative_to(project).as_posix())
    # Also generate UI quality skills (separate location, .agents/skills)
    ui_profiles = {"nextjs", "vite-react", "express", "fastapi", "spring-boot"}
    if profile in ui_profiles:
        ui_skills = generate_ui_quality_skills(project, profile)
        written.extend(p.relative_to(project).as_posix() for p in ui_skills)
    return written


def missing(project: Path, profile: str) -> list[str]:
    missing_files = [f"{root}/{name}/{SKILL_FILE}" for root in TARGETS for name in names(profile)
            if not (project / root / name / SKILL_FILE).is_file()]
    # Check UI quality skills
    ui_profiles = {"nextjs", "vite-react", "express", "fastapi", "spring-boot"}
    if profile in ui_profiles:
        for skill_name in UI_QUALITY_SKILLS:
            skill_path = project / ".agents" / "skills" / f"{skill_name}.md"
            if not skill_path.is_file():
                missing_files.append(skill_path.relative_to(project).as_posix())
    return missing_files
