"""Human-only steps (seal, harden, baseline) must be confirmed at a real console.

A local agent runs as the same user and can always call the seal function, so this is a guardrail, not
enforcement: it makes an agent that only has a command channel (no terminal attached) stop, and it makes a
re-seal a deliberate, visible act. The authority stays the protected CI run against the base checkout.
"""

from pathlib import Path
import os


class HumanRequired(ValueError):
    """The step needs a person at an interactive terminal."""


def open_console():
    """(reader, writer) on the controlling console, never on stdin/stdout, which an agent's command channel owns."""
    if os.name == "nt":
        return open("CONIN$", "r", encoding="utf-8"), open("CONOUT$", "w", encoding="utf-8")
    return open("/dev/tty", "r", encoding="utf-8"), open("/dev/tty", "w", encoding="utf-8")


def confirm(action: str, project: Path, *, console=None) -> None:
    """Ask on the console; the answer is the project directory name. Raises HumanRequired."""
    expected = project.resolve().name
    try:
        reader, writer = (console or open_console)()
    except OSError as exc:
        raise HumanRequired(f"`{action}` is a human step and needs an interactive terminal; an agent must not run it") from exc
    try:
        writer.write(f"{action} changes what the gates trust. Type the project directory name ({expected}) to continue: ")
        writer.flush()
        answer = reader.readline().strip()
    finally:
        reader.close()
        writer.close()
    if answer != expected:
        raise HumanRequired(f"`{action}` cancelled: confirmation did not match")
