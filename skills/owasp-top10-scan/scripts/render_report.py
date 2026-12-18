#!/usr/bin/env python3
"""Render <out>/findings.sarif + <out>/run.json into <out>/report.md.

    python3 scripts/render_report.py --out ./.owasp-scan

The HTML report (assets/report.html.tmpl) lands in M3; this writes Markdown only.
"""
from __future__ import annotations

import argparse
import re
import sys
from collections import OrderedDict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _lib import CATEGORIES, OTHER, SEVERITIES, load_json  # noqa: E402

# Categories where scanners are weak; the report flags them when no agent review happened.
REVIEW_FIRST = {"A01", "A06", "A07", "A09", "A10"}
SEV_ABBR = {"critical": "C", "high": "H", "medium": "M", "low": "L", "info": "I"}
GROUP_AT = 4          # a rule with this many hits in one category+severity is rendered as one grouped entry
MAX_LOCATIONS = 40    # per grouped entry; the rest are in findings.sarif
MAX_ADVISORIES = 12   # per vulnerable package


def _vkey(v: str):
    return [int(x) for x in re.findall(r"\d+", str(v))[:4]]


def suggested_upgrade(installed: str, advisories: list) -> tuple[str | None, int]:
    """Smallest version that is >= some fix for every advisory, by naive numeric comparison.

    Returns (version or None, number of advisories with no published fix above `installed`).
    """
    floor = _vkey(installed)
    needed, unfixed = [], 0
    for r in advisories:
        fixes = [f for f in r["properties"].get("fixedVersions") or [] if _vkey(f) > floor]
        if fixes:
            needed.append(min(fixes, key=_vkey))
        else:
            unfixed += 1
    return (max(needed, key=_vkey) if needed else None), unfixed


def render_dependencies(w, dep_results: list) -> None:
    groups: "OrderedDict[tuple, list]" = OrderedDict()
    for r in dep_results:
        p = r["properties"]
        uri, line, _ = loc_of(r)
        groups.setdefault((p.get("ecosystem"), p.get("package"), p.get("version"), uri, line), []).append(r)

    def worst(rs):
        return min(SEVERITIES.index(r["properties"]["severity"]) for r in rs)

    ordered = sorted(groups.items(), key=lambda kv: (worst(kv[1]), -len(kv[1]), str(kv[0][1])))
    w(f"#### Vulnerable dependencies ({len(groups)} package versions, {len(dep_results)} advisories)")
    w("")
    for (eco, pkg, ver, uri, line), rs in ordered:
        rs = sorted(rs, key=lambda r: SEVERITIES.index(r["properties"]["severity"]))
        tools_used = sorted({t for r in rs for t in r["properties"]["sourceTools"]})
        conf = "/".join(sorted({r["properties"]["confidence"] for r in rs}))
        w(f"- **{pkg}@{ver}** ({eco}) — {where(uri, line)} — {sev_breakdown(rs)} "
          f"advisor{'y' if len(rs) == 1 else 'ies'} · {', '.join(tools_used)} · confidence {conf}")
        target, unfixed = suggested_upgrade(ver, rs)
        if target:
            fix = (f"upgrade to at least **{target}** (the lowest version that fixes every advisory with a "
                   f"published fix, by naive version comparison; check for breaking changes), then regenerate the "
                   f"lockfile")
            if unfixed:
                fix += f". {unfixed} advisor{'y has' if unfixed == 1 else 'ies have'} no published fix: replace or " \
                       "mitigate"
        else:
            fix = "no fixed version is published for these advisories: replace the package or mitigate"
        w(f"  - **Fix:** {fix}.")
        for r in rs[:MAX_ADVISORIES]:
            p = r["properties"]
            alias = f" ({p['aliases'][0]})" if p.get("aliases") else ""
            summary = ((r.get("message") or {}).get("text") or "").split(": ", 1)[-1]
            w(f"  - [{SEV_ABBR[p['severity']]}] {p.get('vulnId')}{alias} — {summary}")
        if len(rs) > MAX_ADVISORIES:
            w(f"  - …and {len(rs) - MAX_ADVISORIES} more (see `findings.sarif`)")
    w("")


def cell(s) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def code(s: str, limit: int = 240) -> str:
    s = " ⏎ ".join(line.strip() for line in str(s).splitlines() if line.strip())
    if len(s) > limit:
        s = s[:limit - 3] + "..."
    if not s:
        return ""
    run, longest = 0, 0
    for ch in s:
        run = run + 1 if ch == "`" else 0
        longest = max(longest, run)
    fence = "`" * (longest + 1)
    pad = " " if s.startswith("`") or s.endswith("`") else ""
    return f"{fence}{pad}{s}{pad}{fence}"


def loc_of(r: dict) -> tuple[str, int | None, str | None]:
    locs = r.get("locations") or []
    phys = (locs[0].get("physicalLocation") if locs else {}) or {}
    uri = (phys.get("artifactLocation") or {}).get("uri") or "(no location)"
    region = phys.get("region") or {}
    return uri, region.get("startLine"), (region.get("snippet") or {}).get("text")


def where(uri, line) -> str:
    return f"`{uri}:{line}`" if line else f"`{uri}`"


def sev_breakdown(results) -> str:
    counts = OrderedDict((s, 0) for s in SEVERITIES)
    for r in results:
        counts[r["properties"]["severity"]] += 1
    parts = [f"{n} {SEV_ABBR[s]}" for s, n in counts.items() if n]
    return f"{len(results)} ({', '.join(parts)})" if parts else "0"


def coverage_rows(run_info: dict, results: list, reviewed: dict):
    tools = run_info.get("tools") or {}
    rows = []
    for cat, name in CATEGORIES.items():
        ran, scopes = [], []
        for tname, t in tools.items():
            if t.get("status") not in ("ok", "partial"):
                continue
            cov = t.get("coverage") or {}
            if cat in cov:
                ran.append(tname + (" (partial)" if t["status"] == "partial" else ""))
                scopes.append(cov[cat])
        # Ingested tools have no declared coverage; credit them where they produced findings.
        for r in results:
            if r["properties"]["owasp2025"] == cat:
                for st in r["properties"]["sourceTools"]:
                    if st not in [x.split(" ")[0] for x in ran] and st != "agent-review":
                        ran.append(st)
        cat_results = [r for r in results if r["properties"]["owasp2025"] == cat]
        is_reviewed = cat in reviewed
        narrow = bool(scopes) and all(("only" in s or "narrow" in s) for s in scopes)
        if not ran and not is_reviewed:
            note = "**Not tested**" + (" — scanners are weak here; needs agent review" if cat in REVIEW_FIRST else "")
        elif not ran:
            note = "Agent review only"
        elif is_reviewed:
            note = "Scanners + agent review"
        elif narrow:
            note = "Minimal — " + "; ".join(scopes)
        else:
            all_tier0 = all(n.startswith("tier0-") for n in ran)
            note = "Partial — Tier 0 heuristics" if all_tier0 else "Scanner coverage"
            if cat in REVIEW_FIRST:
                note += "; not agent-reviewed"
        rows.append((cat, name, ran, is_reviewed, cat_results, note))
    return rows


def render(out: Path) -> str:
    sarif = load_json(out / "findings.sarif", default=None)
    if not sarif:
        raise SystemExit(f"{out / 'findings.sarif'} not found; run normalize.py first")
    run_info = load_json(out / "run.json", default={}) or {}
    srun = sarif["runs"][0]
    results = srun.get("results") or []
    rules = {r["id"]: r for r in srun["tool"]["driver"].get("rules") or []}
    props = srun.get("properties") or {}
    stats = props.get("stats") or {}
    reviewed = props.get("agentReviewed") or {}
    tools = run_info.get("tools") or {}

    L = []
    w = L.append
    w(f"# OWASP Top 10:2025 scan — {run_info.get('repo_name', 'repository')}")
    w("")
    w("> The OWASP Top 10 is an awareness document, not a compliance standard. This report shows what was "
      "tested and found; it does not certify the code as secure or \"OWASP compliant\".")
    w("")

    # ---- 1. Summary
    w("## 1. Summary")
    w("")
    w("| | |")
    w("|---|---|")
    w(f"| Repository | `{cell(run_info.get('repo', '?'))}` |")
    w(f"| Commit | `{run_info.get('commit') or 'unknown (not a git repo?)'}` |")
    w(f"| Scanned | {run_info.get('finished') or run_info.get('started') or '?'} |")
    tiers = ", ".join(f"Tier {t}" if t != "ingest" else "ingest" for t in run_info.get("tiers_run") or []) or "none"
    w(f"| Tiers run | {tiers}{' (offline: OSV lookup skipped)' if run_info.get('offline') else ''} |")
    tool_bits = []
    for n, t in tools.items():
        tool_bits.append(f"{n} ({t.get('status')})")
    w(f"| Tools | {cell(', '.join(tool_bits)) or 'none'} |")
    w(f"| Stacks detected | {cell(', '.join((run_info.get('recon') or {}).get('stacks') or []) or 'none')} |")
    w(f"| Agent-reviewed categories | {', '.join(sorted(reviewed)) or 'none'} |")
    w(f"| Findings | {len(results)} (from {stats.get('input_results', '?')} raw results after dedupe) |")
    w("")
    by_sev = stats.get("by_severity") or {}
    w("| Critical | High | Medium | Low | Info |")
    w("|---:|---:|---:|---:|---:|")
    w("| " + " | ".join(str(by_sev.get(s, 0)) for s in SEVERITIES) + " |")
    w("")
    m = stats.get("mapping") or {}
    if stats.get("cwe_map_entries", 0) == 0:
        w("> **Category mapping caveat:** `references/cwe-map.json` has no entries yet, so every category below "
          "comes from the scanner's own OWASP tag rather than the CWE map. "
          f"({m.get('tool-2025', 0)} via 2025 tags, {m.get('tool-2021', 0)} via remapped 2021 tags, "
          f"{m.get('unmapped', 0)} unmapped.)")
        w("")
    elif m:
        w(f"Category mapping: {m.get('cwe-map', 0)} via CWE map, {m.get('tool-2025', 0)} via tool 2025 tag, "
          f"{m.get('tool-2021', 0)} via remapped 2021 tag, {m.get('unmapped', 0)} unmapped"
          + (f"; {stats['disagreements']} where the tool's own tag disagreed with the CWE map"
             if stats.get("disagreements") else "") + ".")
        w("")

    # ---- 2. Coverage matrix
    w("## 2. Coverage matrix")
    w("")
    w("| Category | Tools that ran | Agent-reviewed | Findings | Coverage note |")
    w("|---|---|:---:|---:|---|")
    rows = coverage_rows(run_info, results, reviewed)
    for cat, name, ran, is_rev, cat_results, note in rows:
        w(f"| **{cat}** {cell(name)} | {cell(', '.join(ran)) or '—'} | {'yes' if is_rev else 'no'} | "
          f"{sev_breakdown(cat_results)} | {cell(note)} |")
    other = [r for r in results if r["properties"]["owasp2025"] == OTHER]
    if other:
        w(f"| Other / unmapped | — | — | {sev_breakdown(other)} | No category mapping for these CWEs/tags |")
    w("")
    w("What each tool checked:")
    w("")
    for n, t in tools.items():
        cov = t.get("coverage") or t.get("intended_coverage") or {}
        if cov:
            w(f"- **{n}**" + ("" if t.get("status") in ("ok", "partial") else f" — **{t.get('status')}**, did not "
                                                                                 "contribute coverage"))
            for c, scope in cov.items():
                w(f"  - {c}: {scope}")
        elif t.get("tier") == "ingest":
            w(f"- **{n}** — ingested ({', '.join(t.get('source_tools') or []) or t.get('status')})")
    if reviewed:
        w("- **agent-review**")
        for c in sorted(reviewed):
            r = reviewed[c]
            w(f"  - {c}: {r.get('checked') or 'reviewed'}" + (f" — {r['notes']}" if r.get("notes") else ""))
    w("")

    # ---- 3. Findings
    w("## 3. Findings")
    w("")
    if not results:
        w("No findings. Read this together with the coverage matrix: categories marked *Not tested* were not "
          "examined.")
        w("")
    cats = list(CATEGORIES) + [OTHER]
    for cat in cats:
        cat_results = [r for r in results if r["properties"]["owasp2025"] == cat]
        if not cat_results:
            continue
        title = CATEGORIES.get(cat, "Other / unmapped")
        w(f"### {cat if cat != OTHER else ''}{' – ' if cat != OTHER else ''}{title} ({len(cat_results)})")
        w("")
        dep_results = [r for r in cat_results if r["properties"].get("vulnId") and r["properties"].get("package")]
        if dep_results:
            render_dependencies(w, dep_results)
            cat_results = [r for r in cat_results if r not in dep_results]
        for sev in SEVERITIES:
            sev_results = [r for r in cat_results if r["properties"]["severity"] == sev]
            if not sev_results:
                continue
            w(f"#### {sev.capitalize()} ({len(sev_results)})")
            w("")
            groups: "OrderedDict[str, list]" = OrderedDict()
            for r in sev_results:
                groups.setdefault(r["ruleId"], []).append(r)
            for rid, group in groups.items():
                rule = rules.get(rid) or {}
                name = (rule.get("shortDescription") or {}).get("text") or rule.get("name") or rid
                first = group[0]["properties"]
                tools_used = sorted({t for r in group for t in r["properties"]["sourceTools"]})
                cwe = first.get("cwe") or "no CWE"
                remediation = first.get("remediation") or (rule.get("help") or {}).get("text") or ""
                meta = (f"{cwe} · rule `{rid}` · {', '.join(tools_used)} · confidence "
                        f"{'/'.join(sorted({r['properties']['confidence'] for r in group}))} · "
                        f"mapped by {first.get('owaspMappingSource')}")
                if len(group) >= GROUP_AT:
                    w(f"- **{name}** — {len(group)} locations")
                    w(f"  - {meta}")
                    if remediation:
                        w(f"  - **Fix:** {remediation}")
                    for r in group[:MAX_LOCATIONS]:
                        uri, line, snip = loc_of(r)
                        w(f"  - {where(uri, line)}" + (f" — {code(snip, 160)}" if snip else ""))
                    if len(group) > MAX_LOCATIONS:
                        w(f"  - …and {len(group) - MAX_LOCATIONS} more (see `findings.sarif`)")
                else:
                    for r in group:
                        uri, line, snip = loc_of(r)
                        msg = (r.get("message") or {}).get("text", "")
                        w(f"- **{name}** — {where(uri, line)}")
                        w(f"  - {meta}")
                        if msg and msg != name:
                            w(f"  - {msg}")
                        if snip:
                            w(f"  - Evidence: {code(snip)}")
                        rem = r["properties"].get("remediation") or remediation
                        if rem:
                            w(f"  - **Fix:** {rem}")
            w("")

    # ---- 4. Gaps
    w("## 4. Gaps and limitations")
    w("")
    gaps = []
    untested = [c for c, _, ran, rev, _, _ in rows if not ran and not rev]
    if untested:
        gaps.append(f"**Not tested at all:** {', '.join(untested)}. A clean result there means nothing.")
    unreviewed = [c for c, _, _, rev, _, _ in rows if c in REVIEW_FIRST and not rev]
    if unreviewed:
        gaps.append(f"**Not agent-reviewed:** {', '.join(unreviewed)} — scanners cover these poorly; manual review "
                    "against `references/checklists/` is the main source of signal.")
    for n, t in tools.items():
        if t.get("status") == "error":
            gaps.append(f"**{n} failed:** {t.get('error')}. Its categories "
                        f"({', '.join(t.get('intended_coverage') or {})}) lost that coverage.")
        elif t.get("status") == "skipped":
            gaps.append(f"**{n} skipped:** {t.get('error')}")
        if t.get("note"):
            gaps.append(f"**{n}:** {t['note']}")
    osv = (tools.get("tier0-osv") or {}).get("stats") or {}
    for u in osv.get("unresolved") or []:
        gaps.append(f"**Dependencies not checked:** `{u['file']}` — {u['count']} {u['ecosystem']} dependencies "
                    f"({u['reason']}).")
    for e in osv.get("parse_errors") or []:
        gaps.append(f"**Manifest parse error:** {e}")
    if osv and osv.get("dependencies") == 0:
        gaps.append("**No dependencies found** in any supported lockfile or manifest; A03 dependency coverage is "
                    "empty.")
    missing = [(n, t) for n, t in (run_info.get("not_run") or {}).items() if t.get("relevant")]
    if missing:
        lines = "; ".join(f"{n} (Tier {t['tier']}: {t['reason']})" for n, t in missing)
        gaps.append(f"**Tier 1/2 tools not run:** {lines}.")
    no_cl = (run_info.get("recon") or {}).get("stacks_without_checklist") or []
    if no_cl:
        gaps.append(f"**No review checklist** for detected stack(s): {', '.join(no_cl)}.")
    if stats.get("cwe_map_entries", 0) == 0:
        gaps.append("**CWE map empty:** category assignment relies on each tool's own OWASP tag.")
    gaps.append("**Secrets** are matched by pattern in the current working tree only, not git history; "
                "findings under test/example paths are lowered one severity level.")
    gaps.append("**Config heuristics** are line-based (no YAML/HCL parser) and can miss values set via "
                "templating, anchors or modules.")
    gaps.append("**DAST is out of scope:** nothing was run against a live application.")
    gaps.append("**HTML report** is not produced yet (milestone M3); this Markdown report and `findings.sarif` are "
                "the outputs.")
    for g in gaps:
        w(f"- {g}")
    w("")

    # ---- 5. Disclaimer
    w("## 5. Disclaimer")
    w("")
    w("The OWASP Top 10 is an awareness document describing the most critical web application security risks. "
      "It is not a standard to be compliant with, and this scan is not an attestation. Automated tools and "
      "agent review both produce false positives and false negatives; verify findings before acting on them, "
      "and treat untested categories as unknown, not safe.")
    w("")
    return "\n".join(L)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=".owasp-scan", help="output directory")
    args = ap.parse_args(argv)
    out = Path(args.out).resolve()
    text = render(out)
    (out / "report.md").write_text(text, encoding="utf-8")
    print(f"[render] wrote {out / 'report.md'}", file=sys.stderr)
    print("[render] report.html: not produced yet (M3)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
