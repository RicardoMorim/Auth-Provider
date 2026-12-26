"""The one place the harness parses XML it did not write itself (JUnit, PMD, detekt, SpotBugs, lint, coverage).

External entities and entity-expansion bombs both need a DOCTYPE. Build reports never carry one, so a document
that declares a DOCTYPE or an ENTITY is refused before the parser sees it. That removes the XXE and "billion
laughs" classes without a third-party dependency in the protected runner, and it is why the two stdlib uses
below carry the only reviewed suppressions of the SAST xml rules (bare markers: the shared pipeline prefixes rule ids).
"""

from pathlib import Path
from xml.etree import ElementTree  # nosemgrep

ParseError = ElementTree.ParseError
_FORBIDDEN = (b"<!doctype", b"<!entity")


def _check(data: bytes) -> bytes:
    # UTF-16 and UTF-32 reports spell the markers with NUL bytes between letters; drop them before matching.
    lowered = data.replace(b"\x00", b"").lower()
    if any(marker in lowered for marker in _FORBIDDEN):
        raise ParseError("DOCTYPE and ENTITY declarations are not accepted in reports")
    return data


def fromstring(text: str | bytes) -> ElementTree.Element:
    data = text.encode("utf-8") if isinstance(text, str) else text
    return ElementTree.fromstring(_check(data))  # nosemgrep


def parse_root(path: Path | str) -> ElementTree.Element:
    return fromstring(Path(path).read_bytes())
