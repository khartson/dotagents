"""Tier 0 secret scan: regexes for well-known token formats plus a generic
'credential-looking name assigned a literal' rule.

Secret values never leave this module unredacted: evidence shows at most the
first and last two characters and the length.
"""
from __future__ import annotations

import math
import re
from pathlib import Path

from _lib import LOCKFILE_NAMES, SEVERITIES, iter_files, line_of, make_result, make_rule, read_text, rel

TOOL_NAME = "tier0-secrets"
COVERAGE = {"A04": "committed private keys", "A07": "hard-coded credentials and API tokens"}
MAX_BYTES = 2_000_000

SKIP_SUFFIXES = (
    ".min.js", ".min.css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".pdf", ".zip",
    ".gz", ".tgz", ".jar", ".dll", ".exe", ".so", ".woff", ".woff2", ".ttf", ".eot", ".mp3", ".mp4",
    ".svg", ".lock",
)
TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|spec|specs|test-?data|fixtures?|mocks?|examples?|samples?|e2e|cypress)(/|$)"
                       r"|[._-](test|spec)\.[a-z]+$", re.I)
CONFIG_SUFFIXES = (".env", ".properties", ".ini", ".cfg", ".conf", ".toml", ".yml", ".yaml")

CRED_REMEDIATION = ("Remove the secret from source, rotate it (assume it is compromised: it is in git history), "
                    "and load it at runtime from a secret store or environment variable.")
KEY_REMEDIATION = ("Remove the key from source, generate a new key pair (the old one is in git history), and load "
                   "keys from a secret store, HSM/KMS or a mounted file outside the repo.")


def _rule(rid, name, desc, cwe, owasp, sev, remediation=CRED_REMEDIATION):
    return make_rule(f"secrets/{rid}", name, desc, cwe=cwe, owasp=owasp, severity=sev, remediation=remediation)


# (rule, compiled regex, group holding the secret value)
PATTERNS = [
    (_rule("private-key", "Private key in source", "A PEM/OpenSSH private key block is committed.",
           "CWE-321", "A04", "high", KEY_REMEDIATION),
     re.compile(r"-----BEGIN ((?:RSA|EC|DSA|OPENSSH|PGP|ENCRYPTED) )?PRIVATE KEY( BLOCK)?-----"), 0),
    (_rule("aws-access-key-id", "AWS access key ID", "An AWS access key ID is committed.",
           "CWE-798", "A07", "high"),
     re.compile(r"\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b"), 1),
    (_rule("aws-secret-access-key", "AWS secret access key", "An AWS secret access key is committed.",
           "CWE-798", "A07", "critical"),
     re.compile(r"(?i)aws_?secret_?(?:access_?)?key[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})\b"), 1),
    (_rule("github-token", "GitHub token", "A GitHub personal access, OAuth, app or refresh token is committed.",
           "CWE-798", "A07", "high"),
     re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b"), 1),
    (_rule("gitlab-token", "GitLab token", "A GitLab personal access token is committed.", "CWE-798", "A07", "high"),
     re.compile(r"\b(glpat-[A-Za-z0-9_\-]{20,})\b"), 1),
    (_rule("slack-token", "Slack token", "A Slack API token is committed.", "CWE-798", "A07", "high"),
     re.compile(r"\b(xox[abposr]-[A-Za-z0-9-]{10,})\b"), 1),
    (_rule("slack-webhook", "Slack webhook URL", "A Slack incoming-webhook URL is committed.",
           "CWE-798", "A07", "medium"),
     re.compile(r"(https://hooks\.slack\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9_]+)"), 1),
    (_rule("google-api-key", "Google API key", "A Google API key is committed.", "CWE-798", "A07", "medium"),
     re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b"), 1),
    (_rule("stripe-key", "Stripe secret key", "A live Stripe secret or restricted key is committed.",
           "CWE-798", "A07", "critical"),
     re.compile(r"\b((?:sk|rk)_live_[0-9A-Za-z]{20,})\b"), 1),
    (_rule("sendgrid-key", "SendGrid API key", "A SendGrid API key is committed.", "CWE-798", "A07", "high"),
     re.compile(r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})\b"), 1),
    (_rule("npm-token", "npm access token", "An npm access token is committed.", "CWE-798", "A07", "high"),
     re.compile(r"\b(npm_[A-Za-z0-9]{36})\b"), 1),
    (_rule("openai-key", "OpenAI API key", "An OpenAI API key is committed.", "CWE-798", "A07", "high"),
     re.compile(r"\b(sk-(?:proj-)?[A-Za-z0-9_\-]{20,}T3BlbkFJ[A-Za-z0-9_\-]{20,})\b"), 1),
    (_rule("anthropic-key", "Anthropic API key", "An Anthropic API key is committed.", "CWE-798", "A07", "high"),
     re.compile(r"\b(sk-ant-[A-Za-z0-9_\-]{80,})\b"), 1),
    (_rule("azure-storage-key", "Azure storage account key", "An Azure storage connection string with an account "
           "key is committed.", "CWE-798", "A07", "high"),
     re.compile(r"AccountKey=([A-Za-z0-9+/=]{60,})"), 1),
    (_rule("jwt", "JSON Web Token", "A JWT is committed. It may be a live session/bearer token.",
           "CWE-798", "A07", "low"),
     re.compile(r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})"), 1),
    (_rule("url-credentials", "Credentials in URL", "A URL with an embedded username and password is committed.",
           "CWE-798", "A07", "medium"),
     re.compile(r"\b[a-z][a-z0-9+.\-]{1,20}://[^\s:/@'\"]{1,64}:([^\s:/@'\"]{3,128})@[A-Za-z0-9.\-]+"), 1),
    (_rule("connection-string-password", "Password in connection string",
           "A connection string with a literal password is committed.", "CWE-798", "A07", "medium"),
     re.compile(r"(?i)\b(?:password|pwd)\s*=\s*([^;'\"\s]{4,})\s*;"), 1),
]

GENERIC_RULE = _rule(
    "generic-credential", "Hard-coded credential",
    "A variable or key whose name suggests a credential is assigned a literal value.",
    "CWE-798", "A07", "medium")

_KEYWORDS = r"(?:passw(?:or)?d|passwd|pwd|secret|api[_\-]?key|apikey|access[_\-]?key|private[_\-]?key|auth[_\-]?token|" \
            r"access[_\-]?token|client[_\-]?secret|token|credentials?)"
GENERIC_QUOTED = re.compile(
    r"""(?i)([A-Za-z0-9_.\-]*""" + _KEYWORDS + r"""[A-Za-z0-9_.\-]*)["']?\s*(?:[:=]|:=|=>|==)\s*(["'])([^"'\s]{6,200})\2""")
GENERIC_UNQUOTED = re.compile(
    r"""(?im)^\s*(?:export\s+)?([A-Za-z0-9_.\-]*""" + _KEYWORDS + r"""[A-Za-z0-9_.\-]*)\s*[:=]\s*([^\s"'#]{6,200})\s*$""")

PLACEHOLDER = re.compile(
    r"(?i)^(\$\{.*\}|\$\(.*\)|\{\{.*\}\}|<.*>|%[sd]|%\(.*\)s|\*+|x+|\.+|-+|_+|null|none|nil|undefined|true|false|"
    r"changeme|change_me|placeholder|example|redacted|secret|password|passwd|your[_\-].*|my[_\-].*|.*example.*|"
    r"dummy|test|testing|sample|foobar|todo|tbd|env\(.*|process\.env.*|os\.environ.*|config\..*|settings\..*)$")
# Identifiers on the right-hand side mean a variable/config reference, not a literal.
IDENTIFIER_RHS = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+$|^[A-Z_][A-Z0-9_]*$")
# Names that contain a keyword but aren't credentials.
NAME_ALLOW = re.compile(r"(?i)(token_?type|token_?url|token_?endpoint|password_?(policy|reset|field|hint|label|"
                        r"length|min|max|regex|pattern|confirm|strength)|secret_?(name|ref|key_?ref)|_?(path|file|"
                        r"dir|url|uri|header|param|label|placeholder|message|msg|text|id|key_?id)$|tokenizer|tokens$)")


def entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())


def redact(value: str) -> str:
    if len(value) >= 12:
        return f"{value[:2]}…{value[-2:]} (len {len(value)})"
    return f"*** (len {len(value)})"


def _downgrade(sev: str) -> str:
    i = SEVERITIES.index(sev)
    return SEVERITIES[min(i + 1, len(SEVERITIES) - 1)]


def _redacted_line(line: str, spans) -> str:
    """Replace each (start, end) span (line-relative) with its redacted form."""
    out, pos = [], 0
    for s, e in sorted(spans):
        if s < pos:
            continue
        out.append(line[pos:s])
        out.append(f"[REDACTED {redact(line[s:e])}]")
        pos = e
    out.append(line[pos:])
    text = "".join(out).strip()
    return text if len(text) <= 240 else text[:237] + "..."


def _generic_ok(name: str, value: str) -> bool:
    if NAME_ALLOW.search(name):
        return False
    if PLACEHOLDER.match(value) or IDENTIFIER_RHS.match(value):
        return False
    if len(set(value)) < 4 or entropy(value) < 2.0:
        return False
    return True


def scan_text(text: str, path: str, is_config: bool):
    """Yield (rule, line_no, value_span_abs, value) for each secret in text."""
    claimed = []  # absolute spans already reported, so the generic rule doesn't double-count

    for rule, rx, group in PATTERNS:
        for m in rx.finditer(text):
            span = m.span(group)
            claimed.append(span)
            yield rule, line_of(text, m.start()), span, m.group(group)

    def overlaps(span):
        return any(s < span[1] and span[0] < e for s, e in claimed)

    generic = [(m, 3) for m in GENERIC_QUOTED.finditer(text)]
    if is_config:
        generic += [(m, 2) for m in GENERIC_UNQUOTED.finditer(text)]
    for m, g in generic:
        span = m.span(g)
        value = m.group(g)
        if overlaps(span) or not _generic_ok(m.group(1), value):
            continue
        claimed.append(span)
        yield GENERIC_RULE, line_of(text, m.start(g)), span, value


def scan(repo: Path, *, exclude=()):
    rules = [r for r, _, _ in PATTERNS] + [GENERIC_RULE]
    results = []
    stats = {"files_scanned": 0, "files_skipped": 0, "test_path_findings": 0}
    for f in iter_files(repo, exclude=exclude, max_bytes=MAX_BYTES):
        lower = f.name.lower()
        if f.name in LOCKFILE_NAMES or lower.endswith(SKIP_SUFFIXES):
            stats["files_skipped"] += 1
            continue
        text = read_text(f)
        if text is None:
            stats["files_skipped"] += 1
            continue
        stats["files_scanned"] += 1
        rpath = rel(repo, f)
        is_config = lower.endswith(CONFIG_SUFFIXES) or lower.startswith(".env")
        in_test = bool(TEST_PATH.search(rpath))

        found = list(scan_text(text, rpath, is_config))
        if not found:
            continue
        lines = text.splitlines()
        # Redact every finding on a line in that line's evidence, not only its own.
        by_line = {}
        for rule, ln, span, value in found:
            by_line.setdefault(ln, []).append(span)
        line_starts = {}
        for rule, ln, span, value in found:
            if ln not in line_starts:
                line_starts[ln] = sum(len(l) + 1 for l in lines[:ln - 1])
            base = line_starts[ln]
            line_text = lines[ln - 1] if ln - 1 < len(lines) else ""
            rel_spans = [(max(s - base, 0), min(e - base, len(line_text))) for s, e in by_line[ln]
                         if s - base < len(line_text)]
            if rule["id"] == "secrets/private-key":
                snippet = line_text.strip()
                shown = "private key block"
            else:
                snippet = _redacted_line(line_text, rel_spans)
                shown = redact(value)
            sev = rule["properties"]["severity"]
            confidence = "high" if rule is not GENERIC_RULE else "medium"
            note = ""
            if in_test:
                sev = _downgrade(sev)
                confidence = "low"
                note = " (test/example path: severity lowered one level)"
                stats["test_path_findings"] += 1
            msg = f"{rule['name']} in {rpath}:{ln} — value {shown}{note}"
            results.append(make_result(rule, msg, rpath, ln, snippet=snippet, severity=sev, confidence=confidence,
                                       extra={"secretType": rule["name"], "testPath": in_test,
                                              "remediation": rule["help"]["text"]}))
    return rules, results, stats
