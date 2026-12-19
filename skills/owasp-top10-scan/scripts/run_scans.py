#!/usr/bin/env python3
"""Run the available scanners against a repo and write raw SARIF to <out>/raw/.

    python3 scripts/run_scans.py --repo <path> [--out ./.owasp-scan] [--offline] [--ingest f.sarif ...]

M1 runs Tier 0 (stdlib) only; Tier 1/2 tools are detected and reported but not run yet.
Also writes <out>/run.json (what ran, how long, what failed) for normalize/render.
A scanner failing is recorded as a coverage gap; it does not stop the run.
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
import time
import traceback
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _lib import TOOL_VERSION, now_iso, sarif_log, write_json  # noqa: E402
import detect_tools  # noqa: E402
from tier0 import config_heuristics, osv_lookup, secrets  # noqa: E402

TIER0 = [
    (osv_lookup, "https://osv.dev"),
    (secrets, None),
    (config_heuristics, None),
]


def _run_tier0(module, info_uri, repo: Path, out: Path, exclude, offline: bool) -> dict:
    name = module.TOOL_NAME
    entry = {"tier": 0, "coverage": module.COVERAGE, "status": "ok", "raw": None}
    t0 = time.monotonic()
    try:
        if module is osv_lookup:
            rules, results, stats = module.scan(repo, exclude=exclude, offline=offline,
                                                cache_dir=out / "cache" / "osv")
            if offline:
                entry["status"] = "partial"
                entry["note"] = "--offline: dependencies inventoried but not looked up on OSV.dev"
        else:
            rules, results, stats = module.scan(repo, exclude=exclude)
        log = sarif_log(name, rules, results, repo=repo, info_uri=info_uri,
                        invocation={"executionSuccessful": True, "properties": {"stats": stats}})
        raw = out / "raw" / f"{name}.sarif"
        write_json(raw, log)
        entry.update(raw=str(raw.relative_to(out)), results=len(results), stats=stats)
    except Exception as exc:  # a failing scanner is a coverage gap, not a crash
        entry["status"] = "error"
        entry["error"] = f"{exc.__class__.__name__}: {exc}"
        entry["traceback"] = traceback.format_exc(limit=5)
        entry.pop("coverage", None)
        entry["intended_coverage"] = module.COVERAGE
    entry["seconds"] = round(time.monotonic() - t0, 2)
    return entry


def _ingest(files, out: Path) -> dict:
    tools = {}
    for f in files:
        p = Path(f)
        key = f"ingest:{p.name}"
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            tools[key] = {"tier": "ingest", "status": "error", "error": f"cannot read: {exc}"}
            continue
        if isinstance(data, dict) and str(data.get("version", "")).startswith("2.1") and "runs" in data:
            dest = out / "raw" / f"ingest-{p.stem}.sarif"
            shutil.copyfile(p, dest)
            names = sorted({r.get("tool", {}).get("driver", {}).get("name", "?") for r in data["runs"]})
            tools[key] = {"tier": "ingest", "status": "ok", "raw": str(dest.relative_to(out)),
                          "source_tools": names, "results": sum(len(r.get("results") or []) for r in data["runs"])}
        else:
            tools[key] = {"tier": "ingest", "status": "skipped",
                          "error": "not SARIF 2.1.0; native JSON exports (Sonar, Wiz, Burp, Xray) arrive in M2"}
    return tools


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", default=".", help="repository to scan (default: cwd)")
    ap.add_argument("--out", default=".owasp-scan", help="output directory (default: ./.owasp-scan)")
    ap.add_argument("--offline", action="store_true", help="no network: skip the OSV.dev lookup")
    ap.add_argument("--tier", type=int, default=2, choices=(0, 1, 2),
                    help="highest tier to use (M1 runs tier 0 only regardless)")
    ap.add_argument("--ingest", nargs="*", default=[], help="existing scanner exports (SARIF) to include")
    args = ap.parse_args(argv)

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        ap.error(f"not a directory: {repo}")
    out = Path(args.out).resolve()
    (out / "raw").mkdir(parents=True, exist_ok=True)
    # Keep the output out of git without touching the repo's own .gitignore.
    gi = out / ".gitignore"
    if not gi.exists():
        gi.write_text("*\n", encoding="utf-8")
    for old in (out / "raw").glob("*.sarif"):
        old.unlink()
    exclude = (out,)

    started = now_iso()
    print(f"[owasp-scan] recon + tool detection: {repo}", file=sys.stderr)
    det = detect_tools.detect(repo, exclude=exclude)

    tools = {}
    for module, info_uri in TIER0:
        print(f"[owasp-scan] running {module.TOOL_NAME} ...", file=sys.stderr)
        tools[module.TOOL_NAME] = _run_tier0(module, info_uri, repo, out, exclude, args.offline)
        t = tools[module.TOOL_NAME]
        print(f"[owasp-scan]   {t['status']}: {t.get('results', 0)} results in {t['seconds']}s"
              + (f" — {t['error']}" if t.get("error") else ""), file=sys.stderr)

    # Tier 1/2: detected, not run in M1.
    not_run = {}
    for name, info in det["tools"].items():
        if info["tier"] > args.tier:
            reason = f"excluded by --tier {args.tier}"
        elif info["available"]:
            reason = "available, but Tier 1/2 runners are not implemented yet (M2)"
        else:
            reason = f"not installed — {info['install_hint']}"
        not_run[name] = {"tier": info["tier"], "available": info["available"], "relevant": info["relevant"],
                         "categories": info["categories"], "reason": reason}

    tools.update(_ingest(args.ingest, out))

    run = {
        "tool": "owasp-top10-scan",
        "version": TOOL_VERSION,
        "milestone": "M1",
        "repo": str(repo),
        "repo_name": repo.name,
        "commit": det.get("commit"),
        "started": started,
        "finished": now_iso(),
        "offline": args.offline,
        "max_tier": args.tier,
        "tiers_run": sorted({str(t["tier"]) for t in tools.values() if t.get("status") in ("ok", "partial")}),
        "recon": det["recon"],
        "tools": tools,
        "not_run": not_run,
        "docker": det["docker"],
    }
    write_json(out / "run.json", run)
    print(f"[owasp-scan] wrote {out / 'run.json'} and {len(list((out / 'raw').glob('*.sarif')))} raw SARIF file(s)",
          file=sys.stderr)
    failed = [n for n, t in tools.items() if t.get("status") == "error"]
    if failed:
        print(f"[owasp-scan] WARNING: failed (coverage gap): {', '.join(failed)}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
