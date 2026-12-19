#!/usr/bin/env python3
"""Merge raw scanner output into one SARIF file mapped to the OWASP Top 10:2025.

    python3 scripts/normalize.py --out ./.owasp-scan

Reads   <out>/raw/*.sarif, <out>/agent-review.json (optional), <out>/run.json
Writes  <out>/findings.sarif

Category mapping, in order of precedence (recorded per finding as `owaspMappingSource`):
  1. cwe-map      — the finding's CWE looked up in references/cwe-map.json
  2. tool-2025    — an OWASP 2025 category the tool itself attached (A01..A10 / Axx:2025)
  3. tool-2021    — an OWASP 2021 tag, remapped with references/owasp-2021-to-2025.json
  4. unmapped     — goes to the "Other" bucket; never dropped
Severity is normalized to critical|high|medium|low|info (table below).
Duplicates on (cwe, file, start_line, normalized rule id) are merged and list every source tool.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from urllib.parse import unquote, urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _lib import (CATEGORIES, OTHER, REFERENCES, SARIF_SCHEMA, SARIF_VERSION, SEVERITIES, SEVERITY_RANK,  # noqa: E402
                  SEVERITY_TO_LEVEL, SEVERITY_TO_SCORE, TOOL_VERSION, fingerprint, load_json, now_iso, write_json)

# Native severity words -> normalized. Tool-specific overrides (e.g. Sonar's CRITICAL) belong in M2 ingest.
NATIVE_SEVERITY = {
    "critical": "critical", "blocker": "critical",
    "high": "high", "error": "high", "important": "high", "severe": "high",
    "medium": "medium", "moderate": "medium", "warning": "medium", "major": "medium",
    "low": "low", "minor": "low", "note": "low",
    "info": "info", "informational": "info", "information": "info", "none": "info", "trivial": "info",
}
LEVEL_SEVERITY = {"error": "high", "warning": "medium", "note": "low", "none": "info"}
CONFIDENCE_RANK = {"high": 0, "medium": 1, "low": 2}
TAXONOMY = "OWASP Top 10 2025"

CWE_RE = re.compile(r"(?i)\bcwe[\s\-_/:]*0*(\d{1,4})\b")
OWASP_RE = re.compile(r"(?i)\bA\s*(10|0?[1-9])\s*[:_\-]\s*(2021|2025)\b")
BARE_2025_RE = re.compile(r"^A(10|0[1-9])$")


# --------------------------------------------------------------------------- references


def load_cwe_map() -> dict:
    raw = load_json(REFERENCES / "cwe-map.json", default={}) or {}
    table = raw.get("map") if isinstance(raw.get("map"), dict) else raw
    out = {}
    for k, v in table.items():
        if k.startswith("_"):
            continue
        cwe = norm_cwe(k)
        cat = norm_cat(v)
        if cwe and cat:
            out[cwe] = cat
    return out


def load_2021_map() -> dict:
    raw = load_json(REFERENCES / "owasp-2021-to-2025.json", default={}) or {}
    return {k: norm_cat(v) for k, v in raw.items() if not k.startswith("_") and norm_cat(v)}


def norm_cwe(value) -> str | None:
    m = CWE_RE.search(str(value or ""))
    return f"CWE-{int(m.group(1))}" if m else None


def norm_cat(value) -> str | None:
    m = re.match(r"^\s*A\s*(10|0?[1-9])\b", str(value or ""), re.I)
    return f"A{int(m.group(1)):02d}" if m else None


# --------------------------------------------------------------------------- extraction


def _props(obj) -> dict:
    return (obj or {}).get("properties") or {}


def _tags(*objs) -> list[str]:
    tags = []
    for o in objs:
        tags += [str(t) for t in _props(o).get("tags") or []]
    return tags


def extract_cwes(result: dict, rule: dict) -> list[str]:
    cwes = []

    def add(v):
        if isinstance(v, (list, tuple)):
            for x in v:
                add(x)
            return
        c = norm_cwe(v)
        if c and c not in cwes:
            cwes.append(c)

    for o in (result, rule):
        p = _props(o)
        for key in ("cwe", "cwes", "CWE", "cwe_ids"):
            if key in p:
                add(p[key])
    for t in _tags(result, rule):
        if CWE_RE.search(t):
            add(t)
    for o in (result, rule):
        for rel in (o or {}).get("relationships") or []:
            target = rel.get("target") or {}
            if "cwe" in str((target.get("toolComponent") or {}).get("name", "")).lower():
                add(f"CWE-{target.get('id')}")
        for taxon in (o or {}).get("taxa") or []:
            if "cwe" in str((taxon.get("toolComponent") or {}).get("name", "")).lower():
                add(f"CWE-{taxon.get('id')}")
    return cwes


def extract_owasp_tags(result: dict, rule: dict) -> tuple[str | None, str | None]:
    """(2025 category, 2021 tag) as declared by the tool, if any."""
    c2025, t2021 = None, None
    for o in (result, rule):
        p = _props(o)
        for key in ("owasp2025", "owasp"):
            v = p.get(key)
            if v and not c2025:
                s = str(v)
                m = OWASP_RE.search(s)
                if m and m.group(2) == "2021":
                    t2021 = t2021 or f"A{int(m.group(1)):02d}:2021"
                elif BARE_2025_RE.match(s.strip().upper()) or (m and m.group(2) == "2025"):
                    c2025 = norm_cat(s)
    for t in _tags(result, rule):
        for m in OWASP_RE.finditer(t):
            if m.group(2) == "2025" and not c2025:
                c2025 = f"A{int(m.group(1)):02d}"
            elif m.group(2) == "2021" and not t2021:
                t2021 = f"A{int(m.group(1)):02d}:2021"
    return c2025, t2021


def normalize_severity(result: dict, rule: dict) -> tuple[str, str]:
    """(severity, basis)."""
    for o, where in ((result, "result"), (rule, "rule")):
        p = _props(o)
        for key in ("severity", "Severity", "problem.severity", "issue_severity"):
            v = p.get(key)
            if isinstance(v, str) and v.strip().lower() in NATIVE_SEVERITY:
                return NATIVE_SEVERITY[v.strip().lower()], f"{where}.{key}={v}"
    for o, where in ((result, "result"), (rule, "rule")):
        v = _props(o).get("security-severity")
        try:
            score = float(v)
        except (TypeError, ValueError):
            continue
        sev = ("critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4
               else "low" if score > 0 else "info")
        return sev, f"{where}.security-severity={v}"
    level = result.get("level") or ((rule or {}).get("defaultConfiguration") or {}).get("level")
    if level in LEVEL_SEVERITY:
        return LEVEL_SEVERITY[level], f"level={level}"
    return "medium", "default"


def resolve_uri(loc: dict, run: dict, repo: Path) -> str | None:
    art = loc.get("artifactLocation") or {}
    uri = art.get("uri")
    if not uri:
        return None
    base_id = art.get("uriBaseId")
    if base_id and not urlparse(uri).scheme:
        base = ((run.get("originalUriBaseIds") or {}).get(base_id) or {}).get("uri")
        if base and urlparse(base).scheme == "file":
            uri = base.rstrip("/") + "/" + uri.lstrip("/")
    parsed = urlparse(uri)
    if parsed.scheme == "file":
        path = Path(unquote(parsed.path))
        try:
            return path.resolve().relative_to(repo.resolve()).as_posix()
        except ValueError:
            return path.as_posix()
    uri = unquote(uri)
    return uri[2:] if uri.startswith("./") else uri


def norm_rule_id(rule_id: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", rule_id.lower()).strip("-")


# --------------------------------------------------------------------------- agent review


AGENT_FIELDS = ("title", "file", "severity", "confidence", "evidence", "remediation")


def load_agent_review(path: Path):
    """Return (sarif_run or None, reviewed dict, errors)."""
    data = load_json(path, default=None)
    if data is None:
        return None, {}, []
    errors = []
    reviewed = {}
    for i, r in enumerate(data.get("reviewed") or []):
        cat = norm_cat(r.get("category"))
        if not cat:
            errors.append(f"reviewed[{i}]: category must be A01..A10")
            continue
        reviewed[cat] = {"checked": r.get("checked", ""), "notes": r.get("notes", "")}
    rules, results = {}, []
    for i, f in enumerate(data.get("findings") or []):
        missing = [k for k in AGENT_FIELDS if not f.get(k)]
        if not (f.get("category") or f.get("cwe")):
            missing.append("category or cwe")
        sev = str(f.get("severity", "")).lower()
        conf = str(f.get("confidence", "")).lower()
        if sev and sev not in SEVERITIES:
            errors.append(f"findings[{i}]: severity must be one of {', '.join(SEVERITIES)}")
        if conf and conf not in CONFIDENCE_RANK:
            errors.append(f"findings[{i}]: confidence must be high, medium or low")
        if missing:
            errors.append(f"findings[{i}]: missing {', '.join(missing)}")
            continue
        cat = norm_cat(f.get("category"))
        cwe = norm_cwe(f.get("cwe"))
        rid = f.get("rule_id") or "agent/" + norm_rule_id(f["title"])[:60]
        rules.setdefault(rid, {
            "id": rid, "name": f["title"], "shortDescription": {"text": f["title"]},
            "help": {"text": f["remediation"]},
            "properties": {"tags": [t for t in ("security", cwe, f"OWASP-{cat}:2025" if cat else None) if t]},
        })
        region = {"snippet": {"text": str(f["evidence"])[:600]}}
        if f.get("line"):
            region["startLine"] = int(f["line"])
        props = {"severity": sev, "confidence": conf, "remediation": f["remediation"]}
        if cwe:
            props["cwe"] = cwe
        if cat:
            props["owasp2025"] = cat
        results.append({
            "ruleId": rid,
            "level": SEVERITY_TO_LEVEL.get(sev, "warning"),
            "message": {"text": f.get("message") or f["title"]},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["file"]}, "region": region}}],
            "properties": props,
        })
    run = {"tool": {"driver": {"name": "agent-review", "rules": list(rules.values())}}, "results": results}
    return run, reviewed, errors


# --------------------------------------------------------------------------- main


def collect_runs(out: Path):
    for p in sorted((out / "raw").glob("*.sarif")):
        data = load_json(p, default=None)
        if not isinstance(data, dict):
            print(f"[normalize] skipping unreadable {p.name}", file=sys.stderr)
            continue
        for run in data.get("runs") or []:
            yield p.name, run


def normalize(out: Path) -> dict:
    run_info = load_json(out / "run.json", default={}) or {}
    repo = Path(run_info.get("repo") or ".")
    cwe_map = load_cwe_map()
    map2021 = load_2021_map()

    runs = list(collect_runs(out))
    agent_run, reviewed, agent_errors = load_agent_review(out / "agent-review.json")
    if agent_errors:
        raise SystemExit("[normalize] agent-review.json is invalid:\n  " + "\n  ".join(agent_errors))
    if agent_run:
        runs.append(("agent-review.json", agent_run))

    merged: dict[tuple, dict] = {}
    rules_out: dict[str, dict] = {}
    rule_owner: dict[str, str] = {}
    stats = {"input_results": 0, "mapping": {"cwe-map": 0, "tool-2025": 0, "tool-2021": 0, "unmapped": 0},
             "disagreements": 0, "sources": {}}

    for source_file, run in runs:
        driver = ((run.get("tool") or {}).get("driver") or {})
        tool = driver.get("name") or source_file
        rule_index = {r.get("id"): r for r in driver.get("rules") or []}
        rule_list = driver.get("rules") or []
        stats["sources"][tool] = stats["sources"].get(tool, 0) + len(run.get("results") or [])
        for res in run.get("results") or []:
            stats["input_results"] += 1
            rid = res.get("ruleId") or (res.get("rule") or {}).get("id")
            if not rid and isinstance(res.get("ruleIndex"), int) and res["ruleIndex"] < len(rule_list):
                rid = rule_list[res["ruleIndex"]].get("id")
            rid = rid or "unknown"
            rule = rule_index.get(rid) or {}

            cwes = extract_cwes(res, rule)
            tag2025, tag2021 = extract_owasp_tags(res, rule)
            category, source, cwe = None, "unmapped", (cwes[0] if cwes else None)
            for c in cwes:
                if c in cwe_map:
                    category, source, cwe = cwe_map[c], "cwe-map", c
                    break
            if not category and tag2025:
                category, source = tag2025, "tool-2025"
            if not category and tag2021 and map2021.get(tag2021):
                category, source = map2021[tag2021], "tool-2021"
            category = category or OTHER
            tool_cat = tag2025 or (map2021.get(tag2021) if tag2021 else None)
            disagree = source == "cwe-map" and tool_cat and tool_cat != category
            stats["mapping"][source] += 1
            stats["disagreements"] += bool(disagree)

            severity, sev_basis = normalize_severity(res, rule)
            props = _props(res)
            confidence = str(props.get("confidence") or "medium").lower()
            if confidence not in CONFIDENCE_RANK:
                confidence = "medium"

            locs = res.get("locations") or []
            phys = (locs[0].get("physicalLocation") if locs else None) or {}
            uri = resolve_uri(phys, run, repo) if phys else None
            region = phys.get("region") or {}
            line = region.get("startLine")
            snippet = (region.get("snippet") or {}).get("text")

            # Rule ids from different tools can collide; prefix the later one.
            out_rid = rid
            if out_rid in rule_owner and rule_owner[out_rid] != tool:
                out_rid = f"{tool}/{rid}"
            if out_rid not in rules_out:
                rule_owner[out_rid] = tool
                r = dict(rule) if rule else {"id": out_rid, "shortDescription": {"text": rid}}
                r["id"] = out_rid
                rules_out[out_rid] = r

            key = (cwe or "", uri or "", line or 0, norm_rule_id(rid))
            remediation = props.get("remediation") or ((rule.get("help") or {}).get("text"))
            if key in merged:
                m = merged[key]
                p = m["properties"]
                if tool not in p["sourceTools"]:
                    p["sourceTools"].append(tool)
                if rid not in p["sourceRuleIds"]:
                    p["sourceRuleIds"].append(rid)
                if SEVERITY_RANK[severity] < SEVERITY_RANK[p["severity"]]:
                    p["severity"] = severity
                    m["level"] = SEVERITY_TO_LEVEL[severity]
                if CONFIDENCE_RANK[confidence] < CONFIDENCE_RANK[p["confidence"]]:
                    p["confidence"] = confidence
                p["mergedCount"] += 1
                continue

            new_props = {k: v for k, v in props.items() if k not in ("severity", "confidence", "cwe", "owasp2025")}
            new_props.update({
                "owasp2025": category,
                "owaspName": CATEGORIES.get(category, "Other / unmapped"),
                "owaspMappingSource": source,
                "cwe": cwe,
                "allCwes": cwes,
                "severity": severity,
                "severityBasis": sev_basis,
                "confidence": confidence,
                "sourceTools": [tool],
                "sourceRuleIds": [rid],
                "mergedCount": 1,
            })
            if disagree:
                new_props["owaspToolTag"] = tool_cat
            if remediation:
                new_props["remediation"] = remediation
            new_loc = {}
            if uri:
                new_loc["artifactLocation"] = {"uri": uri, "uriBaseId": "SRCROOT"}
            new_region = {k: v for k, v in region.items() if k in ("startLine", "startColumn", "endLine", "endColumn")}
            if snippet:
                new_region["snippet"] = {"text": snippet}
            if new_region:
                new_loc["region"] = new_region
            merged[key] = {
                "ruleId": out_rid,
                "level": SEVERITY_TO_LEVEL[severity],
                "message": res.get("message") or {"text": rid},
                "locations": [{"physicalLocation": new_loc}] if new_loc else [],
                "taxa": [{"id": category, "toolComponent": {"name": TAXONOMY}}],
                "partialFingerprints": {"owaspScan/v1": fingerprint(*key)},
                "properties": new_props,
            }

    results = sorted(merged.values(), key=lambda r: (
        r["properties"]["owasp2025"] if r["properties"]["owasp2025"] != OTHER else "Z",
        SEVERITY_RANK[r["properties"]["severity"]],
        ((r["locations"] or [{}])[0].get("physicalLocation", {}).get("artifactLocation", {}).get("uri", "")),
        ((r["locations"] or [{}])[0].get("physicalLocation", {}).get("region", {}).get("startLine", 0)),
    ))
    used = {r["ruleId"] for r in results}
    for r in rules_out.values():
        p = r.setdefault("properties", {})
        sev = p.get("severity")
        if sev in SEVERITY_TO_SCORE and "security-severity" not in p:
            p["security-severity"] = SEVERITY_TO_SCORE[sev]

    stats["output_results"] = len(results)
    stats["cwe_map_entries"] = len(cwe_map)
    by_cat = {c: 0 for c in list(CATEGORIES) + [OTHER]}
    by_sev = {s: 0 for s in SEVERITIES}
    for r in results:
        by_cat[r["properties"]["owasp2025"]] += 1
        by_sev[r["properties"]["severity"]] += 1
    stats["by_category"] = by_cat
    stats["by_severity"] = by_sev

    sarif = {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {"driver": {
                "name": "owasp-top10-scan",
                "version": TOOL_VERSION,
                "informationUri": "https://owasp.org/Top10/",
                "rules": [r for rid, r in rules_out.items() if rid in used],
            }},
            "taxonomies": [{
                "name": TAXONOMY,
                "version": "2025",
                "informationUri": "https://owasp.org/Top10/",
                "taxa": [{"id": k, "name": v} for k, v in CATEGORIES.items()]
                        + [{"id": OTHER, "name": "Other / unmapped"}],
            }],
            "originalUriBaseIds": {"SRCROOT": {"uri": repo.resolve().as_uri() + "/"}},
            "versionControlProvenance": ([{"repositoryUri": repo.resolve().as_uri(),
                                           "revisionId": run_info["commit"]}] if run_info.get("commit") else []),
            "results": results,
            "properties": {
                "normalizedAt": now_iso(),
                "stats": stats,
                "agentReviewed": reviewed,
            },
        }],
    }
    write_json(out / "findings.sarif", sarif)
    return stats


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=".owasp-scan", help="output directory used by run_scans.py")
    args = ap.parse_args(argv)
    out = Path(args.out).resolve()
    if not (out / "raw").is_dir():
        ap.error(f"{out / 'raw'} not found; run run_scans.py first")
    stats = normalize(out)
    m = stats["mapping"]
    print(f"[normalize] {stats['input_results']} raw -> {stats['output_results']} findings; "
          f"mapped via cwe-map {m['cwe-map']}, tool 2025 tag {m['tool-2025']}, tool 2021 tag {m['tool-2021']}, "
          f"unmapped {m['unmapped']}", file=sys.stderr)
    if stats["cwe_map_entries"] == 0:
        print("[normalize] WARNING: references/cwe-map.json has no entries; categories come from tool tags only",
              file=sys.stderr)
    print(f"[normalize] wrote {out / 'findings.sarif'}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
