"""Small adoption pointers for four agents. Enforcement remains in repository CI."""

from pathlib import Path
import os


MARKER = "agentic-assurance:global-v1"
GLOBAL_FILES = {
    "Codex": Path(".codex/AGENTS.md"),
    "Claude Code": Path(".claude/CLAUDE.md"),
    "Antigravity": Path(".gemini/GEMINI.md"),
    "OpenCode": Path(".config/opencode/AGENTS.md"),
}


def _text(kit: Path):
    command = f'py "{kit / "assurance_cli.py"}"' if os.name == "nt" else f'python3 "{kit / "assurance_cli.py"}"'
    return (f"\n\n<!-- {MARKER} -->\n"
            "For app/API implementation work, consult the assurance contract before coding: "
            f"`{command} context --project <project-path> --json`. "
            "If absent, infer the profile and prepare adoption with this kit's `init`; work only in the active repository. "
            "Follow the next actions, fix code and collect evidence autonomously; run full `verify` after each implementation loop. "
            "Preserve protected controls; never run `seal`, `harden` or `baseline` autonomously. "
            "Group human decisions into a prepared review packet and summarize material results/blockers. "
            "Protected CI decides release; model review and context are guidance.\n")


def bootstrap(home: Path, kit: Path, *, apply: bool):
    if not (kit / "assurance_cli.py").is_file():
        raise ValueError("Kit path has no assurance_cli.py")
    snippet = _text(kit.resolve())
    results = {}
    for agent, relative in GLOBAL_FILES.items():
        path = home / relative
        if path.is_symlink():
            raise ValueError(f"Refusing symlinked global instruction file: {path}")
        old = path.read_text(encoding="utf-8") if path.is_file() else ""
        present = MARKER in old
        results[agent] = "present" if present else "missing"
        if apply and not present:
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as output:
                output.write(snippet)
            results[agent] = "installed"
    return results
