"""Read-only inspection of required assurance statuses on GitHub.com."""

import json
import os
import re
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import HTTPRedirectHandler, Request, build_opener


class _NoRedirect(HTTPRedirectHandler):
    """Keep the optional read token on the configured GitHub API origin."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _read(path, opener):
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    token = os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = Request(f"https://api.github.com{path}", headers=headers)
    limit = 2_000_000
    with opener.open(request, timeout=15) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError("GitHub response exceeded the size limit")
    return json.loads(data)


def _branch_rules(path, opener):
    for page in range(1, 21):
        rules = _read(f"{path}?per_page=100&page={page}", opener)
        if not isinstance(rules, list) or any(not isinstance(rule, dict) for rule in rules):
            raise ValueError("unexpected active branch rules response")
        yield from rules
        if len(rules) < 100:
            return
    raise ValueError("active branch rules exceeded the pagination limit")


def _required_checks(rules):
    checks = []
    for rule in rules:
        if rule.get("type") != "required_status_checks":
            continue
        parameters = rule.get("parameters")
        entries = parameters.get("required_status_checks") if isinstance(parameters, dict) else None
        if not isinstance(entries, list) or any(
            not isinstance(item, dict) or not isinstance(item.get("context"), str) for item in entries
        ):
            raise ValueError("unexpected required status check response")
        checks.extend(entries)
    return checks


def _check_source(context: str, checks: list[dict], app_id: int) -> tuple[bool, str]:
    sources = [item.get("integration_id") for item in checks if item["context"] == context]
    if not sources:
        return False, "missing required check"
    if app_id not in sources:
        return False, f"required check is not pinned to GitHub App {app_id}"
    if any(source not in (None, -1, app_id) for source in sources):
        return False, "required check has conflicting GitHub App pins"
    return True, f"required, pinned to GitHub App {app_id}"


def inspect_rules(repo: str, app_id: int, *, seam_review=False, opener=None) -> tuple[int, list[str]]:
    """Return exit code and diagnostics for active default-branch rulesets."""
    if not re.fullmatch(r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+", repo) or repo.split("/")[1] in {".", ".."}:
        raise ValueError("use --github-repo OWNER/REPO")
    if app_id <= 0:
        raise ValueError("--assurance-app-id must be a positive GitHub App ID")
    opener = opener or build_opener(_NoRedirect())
    path = f"/repos/{repo}"
    try:
        metadata = _read(path, opener)
        branch = metadata.get("default_branch") if isinstance(metadata, dict) else None
        if not isinstance(branch, str) or not branch:
            raise ValueError("missing default branch in GitHub response")
        checks = _required_checks(_branch_rules(f"{path}/rules/branches/{quote(branch, safe='')}", opener))
    except HTTPError as exc:
        return 2, [f"GitHub rulesets unverifiable (HTTP {exc.code}). Check repository access and GH_TOKEN."]
    except (OSError, ValueError):
        return 2, ["GitHub rulesets unverifiable. Could not read complete default-branch rules."]

    contexts = ["assurance/deterministic"]
    if seam_review:
        contexts.append("assurance/seam-review")
    messages = [f"Active GitHub rulesets for {repo} default branch {branch!r}:"]
    results = [_check_source(context, checks, app_id) for context in contexts]
    messages.extend(f"  {context}: {detail}" for context, (_, detail) in zip(contexts, results, strict=True))
    return (0 if all(passed for passed, _ in results) else 1), messages
