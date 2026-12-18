"""Shared helpers for the owasp-top10-scan scripts. Python 3.8+ standard library only."""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

SKILL_DIR = Path(__file__).resolve().parent.parent
REFERENCES = SKILL_DIR / "references"

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
TOOL_VERSION = "0.1.0"

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}  # lower = worse
SEVERITY_TO_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
# Representative numeric score, written as the GitHub-style "security-severity" rule property.
SEVERITY_TO_SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}

CATEGORIES = {
    "A01": "Broken Access Control",
    "A02": "Security Misconfiguration",
    "A03": "Software Supply Chain Failures",
    "A04": "Cryptographic Failures",
    "A05": "Injection",
    "A06": "Insecure Design",
    "A07": "Authentication Failures",
    "A08": "Software or Data Integrity Failures",
    "A09": "Security Logging & Alerting Failures",
    "A10": "Mishandling of Exceptional Conditions",
}
OTHER = "Other"

# Directories never walked: VCS metadata, installed dependencies, build output, virtualenvs.
EXCLUDED_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "bower_components", "jspm_packages", "vendor",
    ".venv", "venv", "__pycache__", ".tox", ".nox", ".mypy_cache", ".pytest_cache",
    "dist", "build", "out", "target", "bin", "obj", ".next", ".nuxt", ".angular", "coverage",
    ".terraform", ".gradle", ".idea", ".vscode", ".owasp-scan",
}

LOCKFILE_NAMES = {
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
    "Pipfile.lock", "uv.lock", "go.sum", "Cargo.lock", "composer.lock", "Gemfile.lock",
    "packages.lock.json",
}


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def load_json(path: Path, default=None):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except FileNotFoundError:
        return default


def write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, sort_keys=False)
        fh.write("\n")
    os.replace(tmp, path)


def iter_files(repo: Path, exclude: tuple = (), max_bytes: int | None = None):
    """Yield files under repo, skipping EXCLUDED_DIRS and any path in `exclude` (e.g. the output dir)."""
    repo = repo.resolve()
    excluded = {Path(p).resolve() for p in exclude}
    for root, dirs, files in os.walk(repo):
        root_path = Path(root)
        dirs[:] = sorted(
            d for d in dirs
            if d not in EXCLUDED_DIRS and (root_path / d).resolve() not in excluded
            and not (root_path / d).is_symlink()
        )
        for name in sorted(files):
            p = root_path / name
            if p.is_symlink():
                continue
            if max_bytes is not None:
                try:
                    if p.stat().st_size > max_bytes:
                        continue
                except OSError:
                    continue
            yield p


def read_text(path: Path) -> str | None:
    """Read a text file; return None for binary or unreadable files."""
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


def rel(repo: Path, path: Path) -> str:
    try:
        return path.resolve().relative_to(repo.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def git_commit(repo: Path) -> str | None:
    """Commit SHA of repo HEAD, via git if present, else by reading .git directly."""
    try:
        out = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=10,
        )
        if out.returncode == 0:
            return out.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    git_dir = repo / ".git"
    head = git_dir / "HEAD"
    try:
        content = head.read_text().strip()
    except OSError:
        return None
    if not content.startswith("ref:"):
        return content
    ref = content.split(":", 1)[1].strip()
    ref_file = git_dir / ref
    if ref_file.exists():
        return ref_file.read_text().strip()
    packed = git_dir / "packed-refs"
    if packed.exists():
        for line in packed.read_text().splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[1] == ref:
                return parts[0]
    return None


def fingerprint(*parts) -> str:
    return hashlib.sha256("\x1f".join(str(p) for p in parts).encode()).hexdigest()[:32]


# --------------------------------------------------------------------------- SARIF


def make_rule(rule_id: str, name: str, description: str, *, cwe: str, owasp: str,
              severity: str, remediation: str, help_uri: str | None = None) -> dict:
    """A SARIF reportingDescriptor carrying our CWE / OWASP / severity metadata."""
    tags = ["security", cwe, f"OWASP-{owasp}:2025"]
    rule = {
        "id": rule_id,
        "name": name,
        "shortDescription": {"text": name},
        "fullDescription": {"text": description},
        "help": {"text": remediation},
        "defaultConfiguration": {"level": SEVERITY_TO_LEVEL[severity]},
        "properties": {
            "tags": tags,
            "cwe": cwe,
            "owasp2025": owasp,
            "severity": severity,
            "security-severity": SEVERITY_TO_SCORE[severity],
        },
    }
    if help_uri:
        rule["helpUri"] = help_uri
    return rule


def make_result(rule: dict, message: str, uri: str, line: int | None, *, snippet: str | None = None,
                severity: str | None = None, confidence: str = "medium", extra: dict | None = None) -> dict:
    sev = severity or rule["properties"]["severity"]
    region = {}
    if line:
        region["startLine"] = int(line)
    if snippet:
        region["snippet"] = {"text": snippet}
    loc = {"artifactLocation": {"uri": uri, "uriBaseId": "SRCROOT"}}
    if region:
        loc["region"] = region
    props = {
        "severity": sev,
        "confidence": confidence,
        "cwe": rule["properties"]["cwe"],
        "owasp2025": rule["properties"]["owasp2025"],
    }
    if extra:
        props.update(extra)
    return {
        "ruleId": rule["id"],
        "level": SEVERITY_TO_LEVEL[sev],
        "message": {"text": message},
        "locations": [{"physicalLocation": loc}],
        "partialFingerprints": {"primaryLocationLineHash/v1": fingerprint(rule["id"], uri, line, snippet or "")},
        "properties": props,
    }


def sarif_log(tool_name: str, rules: list, results: list, *, repo: Path,
              info_uri: str | None = None, invocation: dict | None = None) -> dict:
    # Only ship rules that fired, in a stable order.
    used = {r["ruleId"] for r in results}
    driver = {
        "name": tool_name,
        "version": TOOL_VERSION,
        "rules": [r for r in rules if r["id"] in used],
    }
    if info_uri:
        driver["informationUri"] = info_uri
    run = {
        "tool": {"driver": driver},
        "originalUriBaseIds": {"SRCROOT": {"uri": repo.resolve().as_uri() + "/"}},
        "results": results,
    }
    if invocation:
        run["invocations"] = [invocation]
    return {"$schema": SARIF_SCHEMA, "version": SARIF_VERSION, "runs": [run]}
