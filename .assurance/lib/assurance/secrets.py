"""Best-effort redaction before model calls and diagnostic output."""

import re

from .catalog import SECRET_RULES


ASSIGNMENT = re.compile(r"(?i)(\b(?:password|secret|token|api[_-]?key|credential|authorization|access[_-]?token|refresh[_-]?token|private[_-]?key)\b\s*[:=]\s*['\"])([^'\"]+)(['\"])")
TOKEN = re.compile(r"\b(?:sk-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9_]{20,}|AIza[A-Za-z0-9_-]{25,}|(?:AKIA|ASIA)[A-Z0-9]{16})\b")
# Everything Gate 01 blocks as a live credential is also redacted from its own evidence.
PROVIDER_TOKEN = re.compile(next(rule.pattern for rule in SECRET_RULES if rule.id == "SECRET.PROVIDER_TOKEN"))
URL_CREDENTIALS = re.compile(r"(\b[a-z][a-z0-9+.-]*://[^\s:/@'\"]+:)[^\s@/'\"]+(@)")
BEARER = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]{20,}=?=?")
PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")


def redact(text: str) -> str:
    def key_replacement(match):
        return "[PRIVATE KEY REDACTED]" + "\n" * match.group(0).count("\n")
    text = PRIVATE_KEY.sub(key_replacement, text)
    text = ASSIGNMENT.sub(r"\1[REDACTED]\3", text)
    text = TOKEN.sub("[TOKEN REDACTED]", text)
    text = PROVIDER_TOKEN.sub("[TOKEN REDACTED]", text)
    text = URL_CREDENTIALS.sub(r"\1[REDACTED]\2", text)
    return BEARER.sub("Bearer [REDACTED]", text)
