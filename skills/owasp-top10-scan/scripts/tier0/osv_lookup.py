"""Tier 0 dependency check: parse lockfiles/manifests, look up versions on api.osv.dev.

Only package name, ecosystem and version leave the machine. `offline=True` skips the
lookup and only inventories dependencies.
"""
from __future__ import annotations

import json
import math
import re
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from _lib import (LOCKFILE_NAMES, TOOL_VERSION, iter_files, load_json, make_result, make_rule,
                  read_text, rel, write_json)

TOOL_NAME = "tier0-osv"
COVERAGE = {"A03": "known-vulnerable dependencies (OSV.dev); lockfile presence"}
OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/{}"
USER_AGENT = f"owasp-top10-scan/{TOOL_VERSION}"
TIMEOUT = 30

EXACT_SEMVER = re.compile(r"^[=v]?(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-+]+)?)$")

NO_LOCKFILE_RULE = make_rule(
    "deps/no-lockfile", "Dependencies are not locked",
    "A dependency manifest has no lockfile, so installed versions are not reproducible and could not be "
    "checked against known vulnerabilities. Only exact version pins in the manifest were checked.",
    cwe="CWE-1357", owasp="A03", severity="low",
    remediation="Commit the lockfile (package-lock.json, poetry.lock, packages.lock.json, ...) and install "
                "from it in CI (npm ci, poetry install --sync, dotnet restore --locked-mode).",
)


# --------------------------------------------------------------------------- parsers
# Each parser returns a list of (name, version) for one file.


def _npm_lock(text: str):
    data = json.loads(text)
    out = []
    pkgs = data.get("packages")
    if isinstance(pkgs, dict):
        for key, meta in pkgs.items():
            if not key or not isinstance(meta, dict) or meta.get("link"):
                continue
            name = meta.get("name") or key.rsplit("node_modules/", 1)[-1]
            ver = meta.get("version")
            if name and isinstance(ver, str) and re.match(r"^\d", ver):
                out.append((name, ver))
        return out

    def walk(deps):
        for name, meta in (deps or {}).items():
            if not isinstance(meta, dict):
                continue
            ver = meta.get("version", "")
            if isinstance(ver, str) and re.match(r"^\d", ver):
                out.append((name, ver))
            walk(meta.get("dependencies"))

    walk(data.get("dependencies"))
    return out


def _yarn_lock(text: str):
    out = []
    name = None
    for line in text.splitlines():
        if line and not line[0].isspace() and line.rstrip().endswith(":") and not line.startswith("#"):
            spec = line.rstrip()[:-1].split(",")[0].strip().strip('"')
            if spec.startswith("__metadata"):
                name = None
                continue
            at = spec.find("@", 1) if spec.startswith("@") else spec.find("@")
            name = spec[:at] if at > 0 else None
            continue
        m = re.match(r'^\s+version:?\s+"?([^"\s]+)"?\s*$', line)
        if m and name and re.match(r"^\d", m.group(1)) and "use.local" not in m.group(1):
            out.append((name, m.group(1)))
            name = None
    return out


_PNPM_KEY = re.compile(r"""^  ['"]?/?((?:@[^/@\s'"]+/)?[^/@\s('"]+)[@/](\d[^:('_\s'"]*)""")


def _pnpm_lock(text: str):
    out, in_pkgs = [], False
    for line in text.splitlines():
        if re.match(r"^(packages|snapshots):\s*$", line):
            in_pkgs = True
            continue
        if line and not line[0].isspace():
            in_pkgs = False
        if in_pkgs:
            m = _PNPM_KEY.match(line)
            if m:
                out.append((m.group(1), m.group(2)))
    return out


def _package_json_pins(text: str):
    """Exact pins from package.json, plus the count of range/tag specs we can't resolve."""
    data = json.loads(text)
    pins, unresolved = [], 0
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, spec in (data.get(section) or {}).items():
            m = EXACT_SEMVER.match(str(spec).strip())
            if m:
                pins.append((name, m.group(1)))
            else:
                unresolved += 1
    return pins, unresolved


def _toml_packages(text: str, require_source: bool = False):
    out = []
    for block in re.split(r"^\[\[package\]\]\s*$", text, flags=re.M)[1:]:
        block = re.split(r"^\[(?!\[package)", block, maxsplit=1, flags=re.M)[0]
        n = re.search(r'^name\s*=\s*"([^"]+)"', block, re.M)
        v = re.search(r'^version\s*=\s*"([^"]+)"', block, re.M)
        if n and v and (not require_source or re.search(r"^source\s*=", block, re.M)):
            out.append((n.group(1), v.group(1)))
    return out


def _requirements(text: str):
    pins, unresolved = [], 0
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        line = line.split(";", 1)[0].strip()
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._\-]*)(?:\[[^\]]*\])?\s*===?\s*([0-9][^\s,\\]*)$", line)
        if m:
            pins.append((m.group(1), m.group(2)))
        elif re.match(r"^[A-Za-z0-9]", line):
            unresolved += 1
    return pins, unresolved


def _pyproject_pins(text: str):
    pins = re.findall(r'''["']([A-Za-z0-9][A-Za-z0-9._\-]*)(?:\[[^\]]*\])?\s*==\s*([0-9][^"';, ]*)["']''', text)
    return list(pins)


def _pipfile_lock(text: str):
    data = json.loads(text)
    out = []
    for section in ("default", "develop"):
        for name, meta in (data.get(section) or {}).items():
            ver = (meta or {}).get("version", "")
            if ver.startswith("=="):
                out.append((name, ver[2:]))
    return out


def _nuget_lock(text: str):
    data = json.loads(text)
    out = set()
    for fw in (data.get("dependencies") or {}).values():
        for name, meta in (fw or {}).items():
            ver = (meta or {}).get("resolved")
            if ver:
                out.add((name, ver))
    return sorted(out)


_NUGET_REF = re.compile(
    r'<Package(?:Reference|Version)\s+[^>]*?Include="([^"]+)"[^>]*?Version="([^"]+)"', re.I)
_NUGET_REF_CHILD = re.compile(
    r'<PackageReference\s+[^>]*?Include="([^"]+)"[^>]*?>\s*<Version>([^<]+)</Version>', re.I)
_NUGET_CONFIG = re.compile(r'<package\s+[^>]*?id="([^"]+)"[^>]*?version="([^"]+)"', re.I)


def _nuget_project(text: str):
    out = []
    for rx in (_NUGET_REF, _NUGET_REF_CHILD, _NUGET_CONFIG):
        for name, ver in rx.findall(text):
            ver = ver.strip()
            if re.match(r"^\d+(\.\d+)*([-+][\w.\-]+)?$", ver):
                out.append((name, ver))
    return out


def _go_mod(text: str):
    out = []
    in_block = False
    for raw in text.splitlines():
        line = raw.split("//", 1)[0].strip()
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        m = re.match(r"^(?:require\s+)?(\S+)\s+(v\d\S*)$", line) if (in_block or line.startswith("require ")) else None
        if m:
            out.append((m.group(1), m.group(2)))
    return out


def _gemfile_lock(text: str):
    out, in_specs = [], False
    for line in text.splitlines():
        if line.strip() == "specs:":
            in_specs = True
            continue
        if line and not line.startswith(" "):
            in_specs = False
        m = re.match(r"^    ([A-Za-z0-9_.\-]+) \(([^)]+)\)$", line) if in_specs else None
        if m:
            out.append((m.group(1), re.sub(r"-(x86|arm|aarch|universal|java|x64).*$", "", m.group(2))))
    return out


def _composer_lock(text: str):
    data = json.loads(text)
    return [(p["name"], p["version"].lstrip("v")) for s in ("packages", "packages-dev")
            for p in (data.get(s) or []) if p.get("name") and p.get("version")]


def _pypi_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


# --------------------------------------------------------------------------- inventory


def _has_ancestor_lock(repo: Path, start: Path, names) -> bool:
    """True if a lockfile in start, or in an ancestor that lists start (a workspace), covers it."""
    if any((start / n).exists() for n in names):
        return True
    repo = repo.resolve()
    d = start.resolve()
    while d != repo and d.parent != d:
        d = d.parent
        for n in names:
            lock = d / n
            if lock.exists():
                sub = start.resolve().relative_to(d).as_posix()
                text = read_text(lock) or ""
                if f'"{sub}"' in text or f"{sub}:" in text or f'"{sub}/' in text:
                    return True
    return False


def _installed_node_modules(pkg_dir: Path):
    nm = pkg_dir / "node_modules"
    out = []
    if not nm.is_dir():
        return out
    candidates = []
    for child in nm.iterdir():
        if child.name.startswith("@") and child.is_dir():
            candidates.extend(c for c in child.iterdir() if c.is_dir())
        elif child.is_dir() and not child.name.startswith("."):
            candidates.append(child)
    for c in candidates:
        meta = load_json(c / "package.json", default=None)
        if isinstance(meta, dict) and meta.get("name") and meta.get("version"):
            out.append((meta["name"], meta["version"]))
    return out


NODE_LOCKS = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml")
PY_LOCKS = ("poetry.lock", "Pipfile.lock", "uv.lock")


def inventory(repo: Path, exclude=()):
    """Return (deps, unresolved, parse_errors).

    deps: list of dicts {ecosystem, name, version, file, source}
    unresolved: list of {file, ecosystem, count, reason}
    """
    deps, unresolved, errors = [], [], []

    def add(eco, pairs, f, source):
        for name, ver in pairs:
            deps.append({"ecosystem": eco, "name": name, "version": ver, "file": rel(repo, f), "source": source})

    for f in iter_files(repo, exclude=exclude, max_bytes=50_000_000):
        name = f.name
        lower = name.lower()
        try:
            if name in ("package-lock.json", "npm-shrinkwrap.json"):
                add("npm", _npm_lock(read_text(f) or "{}"), f, "lockfile")
            elif name == "yarn.lock":
                add("npm", _yarn_lock(read_text(f) or ""), f, "lockfile")
            elif name == "pnpm-lock.yaml":
                add("npm", _pnpm_lock(read_text(f) or ""), f, "lockfile")
            elif name == "package.json":
                if _has_ancestor_lock(repo, f.parent, NODE_LOCKS):
                    continue
                installed = _installed_node_modules(f.parent)
                if installed:
                    add("npm", installed, f, "installed")
                    continue
                pins, n_unres = _package_json_pins(read_text(f) or "{}")
                add("npm", pins, f, "manifest-pin")
                if n_unres:
                    unresolved.append({"file": rel(repo, f), "ecosystem": "npm", "count": n_unres,
                                       "reason": "no lockfile or node_modules; range/tag versions not checked"})
            elif name in ("poetry.lock", "uv.lock"):
                add("PyPI", _toml_packages(read_text(f) or ""), f, "lockfile")
            elif name == "Pipfile.lock":
                add("PyPI", _pipfile_lock(read_text(f) or "{}"), f, "lockfile")
            elif re.match(r"requirements.*\.txt$", lower):
                pins, n_unres = _requirements(read_text(f) or "")
                add("PyPI", pins, f, "manifest-pin")
                if n_unres:
                    unresolved.append({"file": rel(repo, f), "ecosystem": "PyPI", "count": n_unres,
                                       "reason": "unpinned requirements not checked"})
            elif name == "pyproject.toml":
                if _has_ancestor_lock(repo, f.parent, PY_LOCKS):
                    continue
                add("PyPI", _pyproject_pins(read_text(f) or ""), f, "manifest-pin")
            elif name == "packages.lock.json":
                add("NuGet", _nuget_lock(read_text(f) or "{}"), f, "lockfile")
            elif lower.endswith((".csproj", ".fsproj", ".vbproj")) or name in ("packages.config",
                                                                               "Directory.Packages.props"):
                if (f.parent / "packages.lock.json").exists():
                    continue
                add("NuGet", _nuget_project(read_text(f) or ""), f, "manifest-pin")
            elif name == "go.mod":
                add("Go", _go_mod(read_text(f) or ""), f, "manifest-pin")
            elif name == "Gemfile.lock":
                add("RubyGems", _gemfile_lock(read_text(f) or ""), f, "lockfile")
            elif name == "Cargo.lock":
                add("crates.io", _toml_packages(read_text(f) or "", require_source=True), f, "lockfile")
            elif name == "composer.lock":
                add("Packagist", _composer_lock(read_text(f) or "{}"), f, "lockfile")
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            errors.append(f"{rel(repo, f)}: could not parse ({exc.__class__.__name__}: {exc})")

    for d in deps:
        if d["ecosystem"] == "PyPI":
            d["name"] = _pypi_name(d["name"])
    return deps, unresolved, errors


# --------------------------------------------------------------------------- OSV client


def _http_json(url: str, payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, method="POST" if data else "GET",
                                 headers={"User-Agent": USER_AGENT, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:  # noqa: S310 (fixed https host)
        return json.loads(resp.read().decode("utf-8"))


def query_batch(packages):
    """packages: list of (ecosystem, name, version). Returns {index: [vuln ids]}."""
    found = {}
    for start in range(0, len(packages), 1000):
        chunk = packages[start:start + 1000]
        queries = [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in chunk]
        resp = _http_json(OSV_BATCH, {"queries": queries})
        for i, res in enumerate(resp.get("results", [])):
            ids = [v["id"] for v in res.get("vulns", []) or []]
            token = res.get("next_page_token")
            while token:
                q = dict(queries[i], page_token=token)
                more = _http_json(OSV_BATCH, {"queries": [q]})["results"][0]
                ids += [v["id"] for v in more.get("vulns", []) or []]
                token = more.get("next_page_token")
            if ids:
                found[start + i] = ids
    return found


def fetch_vulns(ids, cache_dir: Path | None):
    def one(vid):
        cache = cache_dir / f"{re.sub(r'[^A-Za-z0-9._-]', '_', vid)}.json" if cache_dir else None
        if cache and cache.exists():
            return vid, load_json(cache)
        data = _http_json(OSV_VULN.format(vid))
        if cache:
            write_json(cache, data)
        return vid, data

    with ThreadPoolExecutor(max_workers=8) as pool:
        return dict(pool.map(one, sorted(set(ids))))


# --------------------------------------------------------------------------- severity


_CVSS3 = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def _roundup(x: float) -> float:
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss3_score(vector: str) -> float | None:
    """CVSS v3.x base score from a vector string (spec section 7.1)."""
    try:
        m = dict(part.split(":", 1) for part in vector.split("/")[1:])
        scope_changed = m["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if scope_changed else 0.62, "H": 0.5 if scope_changed else 0.27}[m["PR"]]
        cia = [_CVSS3["C"][m[k]] for k in ("C", "I", "A")]
        iss = 1 - (1 - cia[0]) * (1 - cia[1]) * (1 - cia[2])
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope_changed else 6.42 * iss
        expl = 8.22 * _CVSS3["AV"][m["AV"]] * _CVSS3["AC"][m["AC"]] * pr * _CVSS3["UI"][m["UI"]]
    except (KeyError, ValueError):
        return None
    if impact <= 0:
        return 0.0
    return _roundup(min((1.08 if scope_changed else 1) * (impact + expl), 10))


def score_to_severity(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


def vuln_severity(vuln: dict) -> tuple[str, str]:
    """(severity, basis) for an OSV record."""
    ghsa = (vuln.get("database_specific") or {}).get("severity")
    if isinstance(ghsa, str):
        mapped = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium",
                  "LOW": "low"}.get(ghsa.upper())
        if mapped:
            return mapped, f"GHSA {ghsa.upper()}"
    for sev in vuln.get("severity") or []:
        if sev.get("type") == "CVSS_V3":
            score = cvss3_score(sev.get("score", ""))
            if score is not None:
                return score_to_severity(score), f"CVSS {score}"
    for aff in vuln.get("affected") or []:
        eco_sev = (aff.get("ecosystem_specific") or {}).get("severity")
        if isinstance(eco_sev, str) and eco_sev.lower() in ("critical", "high", "medium", "low"):
            return eco_sev.lower(), "ecosystem severity"
    return "medium", "no severity published; defaulted"


def fixed_versions(vuln: dict, eco: str, name: str) -> list[str]:
    norm = _pypi_name if eco == "PyPI" else (lambda s: s)
    fixed = []
    for aff in vuln.get("affected") or []:
        pkg = aff.get("package") or {}
        if pkg.get("ecosystem") != eco or norm(pkg.get("name", "")) != norm(name):
            continue
        for rng in aff.get("ranges") or []:
            for ev in rng.get("events") or []:
                if "fixed" in ev and ev["fixed"] not in fixed:
                    fixed.append(ev["fixed"])
    return fixed


# --------------------------------------------------------------------------- scan


def _locate(texts: dict, repo: Path, dep: dict) -> int:
    """Best-effort line number of a dependency in its file."""
    f = dep["file"]
    if f not in texts:
        texts[f] = (read_text(repo / f) or "").splitlines()
    lines = texts[f]
    name, ver = dep["name"], dep["version"]
    needles = [f'"node_modules/{name}"', f'"{name}"', f"'{name}'", name]
    for needle in needles:
        for i, line in enumerate(lines):
            if needle in line and any(ver in l for l in lines[i:i + 6]):
                return i + 1
    for i, line in enumerate(lines):
        if name in line:
            return i + 1
    return 1


def scan(repo: Path, *, exclude=(), offline: bool = False, cache_dir: Path | None = None):
    deps, unresolved, errors = inventory(repo, exclude=exclude)
    rules, results = [], []
    stats = {
        "dependencies": len(deps),
        "unique_packages": len({(d["ecosystem"], d["name"], d["version"]) for d in deps}),
        "by_ecosystem": {},
        "by_source": {},
        "unresolved": unresolved,
        "parse_errors": errors,
        "queried": False,
        "vulnerable_packages": 0,
    }
    for d in deps:
        stats["by_ecosystem"][d["ecosystem"]] = stats["by_ecosystem"].get(d["ecosystem"], 0) + 1
        stats["by_source"][d["source"]] = stats["by_source"].get(d["source"], 0) + 1

    texts: dict = {}
    for u in unresolved:
        if u["ecosystem"] != "npm":
            continue
        dep_file = u["file"]
        results.append(make_result(
            NO_LOCKFILE_RULE,
            f"{dep_file}: no lockfile; {u['count']} dependencies use ranges or tags and were not checked for "
            "known vulnerabilities.",
            dep_file, 1, confidence="high"))
    if results:
        rules.append(NO_LOCKFILE_RULE)

    if offline or not deps:
        return rules, results, stats

    unique = sorted({(d["ecosystem"], d["name"], d["version"]) for d in deps})
    hits = query_batch(unique)
    stats["queried"] = True
    all_ids = [vid for ids in hits.values() for vid in ids]
    vulns = fetch_vulns(all_ids, cache_dir) if all_ids else {}
    by_pkg = {unique[i]: ids for i, ids in hits.items()}
    stats["vulnerable_packages"] = len(by_pkg)
    stats["advisories"] = len(set(all_ids))

    def prefer(vid):  # GHSA records carry severity and CWEs; prefer them when databases overlap
        return (0 if vid.startswith("GHSA-") else 1, vid)

    seen_rules = set()
    for d in deps:
        key = (d["ecosystem"], d["name"], d["version"])
        claimed, dupes_of = set(), {}
        kept = []
        for vid in sorted(by_pkg.get(key, []), key=prefer):
            v = vulns.get(vid) or {}
            if v.get("withdrawn"):
                continue
            ids = {vid, *(v.get("aliases") or [])}
            owner = next((k for k in kept if ids & dupes_of[k]), None)
            if owner:
                dupes_of[owner] |= ids
                claimed.add(vid)
                continue
            dupes_of[vid] = set(ids)
            kept.append(vid)
        for vid in kept:
            v = vulns.get(vid) or {}
            duplicate_ids = sorted(dupes_of[vid] - {vid} - set(v.get("aliases") or []))
            sev, basis = vuln_severity(v)
            fixed = fixed_versions(v, d["ecosystem"], d["name"])
            summary = (v.get("summary") or (v.get("details") or "").split("\n")[0] or vid).strip()[:200]
            aliases = sorted((a for a in v.get("aliases") or [] if a != vid),
                             key=lambda a: (not a.startswith("CVE-"), a))
            cwes = (v.get("database_specific") or {}).get("cwe_ids") or []
            fix_text = (f"Upgrade {d['name']} to {' / '.join(fixed[:3])} or later"
                        if fixed else f"No fixed version of {d['name']} is published; replace or mitigate it")
            rule_id = f"osv/{vid}"
            if rule_id not in seen_rules:
                seen_rules.add(rule_id)
                rules.append(make_rule(
                    rule_id, summary,
                    f"{vid}{' (' + ', '.join(aliases[:3]) + ')' if aliases else ''}: {summary}",
                    cwe="CWE-1395", owasp="A03", severity=sev,
                    remediation=fix_text + ", then regenerate the lockfile.",
                    help_uri=f"https://osv.dev/vulnerability/{vid}"))
            rule = next(r for r in rules if r["id"] == rule_id)
            line = _locate(texts, repo, d)
            snippet = f"{d['name']}@{d['version']}"
            msg = (f"{d['name']}@{d['version']} ({d['ecosystem']}) is affected by {vid}"
                   f"{' / ' + aliases[0] if aliases else ''}: {summary}")
            results.append(make_result(
                rule, msg, d["file"], line, snippet=snippet, severity=sev,
                confidence="high" if d["source"] in ("lockfile", "installed") else "medium",
                extra={
                    "package": d["name"], "version": d["version"], "ecosystem": d["ecosystem"],
                    "vulnId": vid, "aliases": aliases, "duplicateIds": duplicate_ids,
                    "fixedVersions": fixed, "underlyingCwes": cwes,
                    "severityBasis": basis, "dependencySource": d["source"], "remediation": fix_text + ".",
                }))
    return rules, results, stats
