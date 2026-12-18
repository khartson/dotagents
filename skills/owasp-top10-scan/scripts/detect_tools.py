#!/usr/bin/env python3
"""Recon the target repo and report which scanner tiers are usable.

Prints JSON to stdout (or --json-out). Never installs anything.

    python3 scripts/detect_tools.py --repo <path>
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _lib import iter_files, read_text, rel, git_commit  # noqa: E402

# Tier 1/2 tools. Each entry: how to find it, what it covers, how to install it.
TOOLS = {
    "semgrep": {"tier": 1, "bins": ["semgrep"], "module": "semgrep", "categories": ["A01", "A05", "A10"],
                "install": "pipx install semgrep"},
    "bandit": {"tier": 1, "bins": ["bandit"], "module": "bandit", "categories": ["A02", "A04", "A05"],
               "install": "pipx install bandit", "stacks": ["python"]},
    "checkov": {"tier": 1, "bins": ["checkov"], "module": "checkov", "categories": ["A02", "A08"],
                "install": "pipx install checkov"},
    "zizmor": {"tier": 1, "bins": ["zizmor"], "module": None, "categories": ["A03", "A08"],
               "install": "pipx install zizmor", "stacks": ["github-actions"]},
    "trivy": {"tier": 2, "bins": ["trivy"], "docker_image": "aquasec/trivy", "categories": ["A02", "A03", "A04"],
              "install": "https://trivy.dev/latest/getting-started/installation/ (or use Docker)"},
    "gitleaks": {"tier": 2, "bins": ["gitleaks"], "docker_image": "zricethezav/gitleaks",
                 "categories": ["A04", "A07"], "install": "https://github.com/gitleaks/gitleaks#installing (or use Docker)"},
    "osv-scanner": {"tier": 2, "bins": ["osv-scanner"], "docker_image": "ghcr.io/google/osv-scanner",
                    "categories": ["A03"], "install": "https://google.github.io/osv-scanner/installation/ (or use Docker)"},
}

K8S_KIND_RE = re.compile(r"^kind:\s*\S+", re.M)
K8S_API_RE = re.compile(r"^apiVersion:\s*\S+", re.M)


def recon(repo: Path, exclude: tuple = ()) -> dict:
    """Find manifests and infer stacks. Paths are repo-relative."""
    manifests: dict[str, list[str]] = {}

    def add(kind: str, p: Path) -> None:
        manifests.setdefault(kind, []).append(rel(repo, p))

    for p in iter_files(repo, exclude=exclude, max_bytes=5_000_000):
        name = p.name
        lower = name.lower()
        r = rel(repo, p)
        if lower.endswith((".csproj", ".sln", ".fsproj", ".vbproj")) or name in ("packages.lock.json", "packages.config",
                                                                                "Directory.Packages.props"):
            add("dotnet", p)
        elif name == "package.json":
            add("node", p)
        elif name in ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"):
            add("node-lock", p)
        elif name in ("pyproject.toml", "setup.py", "setup.cfg", "Pipfile") or re.match(r"requirements.*\.txt$", lower):
            add("python", p)
        elif name in ("poetry.lock", "Pipfile.lock", "uv.lock"):
            add("python-lock", p)
        elif name in ("go.mod",):
            add("go", p)
        elif name in ("pom.xml", "build.gradle", "build.gradle.kts"):
            add("java", p)
        elif name in ("Gemfile", "Gemfile.lock"):
            add("ruby", p)
        elif name in ("Cargo.toml", "Cargo.lock"):
            add("rust", p)
        elif name in ("composer.json", "composer.lock"):
            add("php", p)
        elif lower.startswith("dockerfile") or lower.endswith(".dockerfile") or lower == "containerfile":
            add("dockerfile", p)
        elif name == "Chart.yaml":
            add("helm", p)
        elif lower.endswith(".tf"):
            add("terraform", p)
        elif re.match(r"\.github/workflows/[^/]+\.ya?ml$", r):
            add("github-actions", p)
        elif re.match(r"azure-pipelines.*\.ya?ml$", lower):
            add("azure-pipelines", p)
        elif lower in (".gitlab-ci.yml",):
            add("gitlab-ci", p)
        elif lower.endswith((".yaml", ".yml")):
            text = read_text(p) or ""
            if K8S_API_RE.search(text) and K8S_KIND_RE.search(text):
                add("kubernetes", p)

    stacks = []
    if "dotnet" in manifests:
        stacks.append("dotnet")
    if "node" in manifests or "node-lock" in manifests:
        stacks.append("typescript")
    if "python" in manifests or "python-lock" in manifests:
        stacks.append("python")
    for other in ("go", "java", "ruby", "rust", "php"):
        if other in manifests:
            stacks.append(other)
    if any(k in manifests for k in ("dockerfile", "helm", "terraform", "kubernetes", "github-actions",
                                    "azure-pipelines", "gitlab-ci")):
        stacks.append("iac-k8s-ci")

    checklist_dir = Path(__file__).resolve().parent.parent / "references" / "checklists"
    checklists = [f"references/checklists/{s}.md" for s in stacks if (checklist_dir / f"{s}.md").exists()]
    no_checklist = [s for s in stacks if not (checklist_dir / f"{s}.md").exists()]
    return {
        "manifests": {k: sorted(v) for k, v in sorted(manifests.items())},
        "stacks": stacks,
        "checklists": checklists,
        "stacks_without_checklist": no_checklist,
    }


def _version(cmd: list[str]) -> str | None:
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return None
    text = (out.stdout or out.stderr).strip().splitlines()
    return text[0][:120] if text else None


def docker_status() -> dict:
    path = shutil.which("docker")
    if not path:
        return {"available": False, "path": None, "daemon": False}
    try:
        out = subprocess.run([path, "info", "--format", "{{.ServerVersion}}"],
                             capture_output=True, text=True, timeout=10)
        daemon = out.returncode == 0 and bool(out.stdout.strip())
    except (OSError, subprocess.SubprocessError):
        daemon = False
    return {"available": True, "path": path, "daemon": daemon}


def detect_tools(stacks: list[str], manifests: dict, check_versions: bool = True) -> dict:
    docker = docker_status()
    tools = {}
    for name, spec in TOOLS.items():
        path = next((shutil.which(b) for b in spec["bins"] if shutil.which(b)), None)
        module = spec.get("module")
        module_ok = bool(module and importlib.util.find_spec(module))
        via = "binary" if path else ("python-module" if module_ok else None)
        if not via and spec.get("docker_image") and docker["daemon"]:
            via = "docker"
        relevant = True
        if spec.get("stacks"):
            relevant = any(s in stacks or s in manifests for s in spec["stacks"])
        entry = {
            "tier": spec["tier"],
            "available": via is not None,
            "via": via,
            "path": path,
            "categories": spec["categories"],
            "relevant": relevant,
            "install_hint": spec["install"],
        }
        if check_versions and path:
            entry["version"] = _version([path, "--version"])
        if via == "docker":
            entry["docker_image"] = spec["docker_image"]
        tools[name] = entry

    def tier_tools(t):
        return [n for n, e in tools.items() if e["tier"] == t and e["available"]]

    tiers = {
        "0": {"available": True, "tools": ["tier0-osv", "tier0-secrets", "tier0-config"],
              "note": "Python stdlib; tier0-osv needs HTTPS to api.osv.dev unless --offline"},
        "1": {"available": bool(tier_tools(1)), "tools": tier_tools(1),
              "note": "runners land in M2; detection only for now"},
        "2": {"available": bool(tier_tools(2)), "tools": tier_tools(2),
              "note": "runners land in M2; detection only for now"},
    }
    missing = {n: e["install_hint"] for n, e in tools.items() if not e["available"] and e["relevant"]}
    return {"python": sys.version.split()[0], "docker": docker, "tools": tools, "tiers": tiers, "missing": missing}


def detect(repo: Path, exclude: tuple = (), check_versions: bool = True) -> dict:
    r = recon(repo, exclude=exclude)
    d = detect_tools(r["stacks"], r["manifests"], check_versions=check_versions)
    return {"repo": str(repo.resolve()), "commit": git_commit(repo), "recon": r, **d}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", default=".", help="repository to inspect (default: cwd)")
    ap.add_argument("--out", default=None, help="output dir to exclude from recon (default: <cwd>/.owasp-scan)")
    ap.add_argument("--json-out", default=None, help="write JSON here instead of stdout")
    ap.add_argument("--no-versions", action="store_true", help="skip running `<tool> --version`")
    args = ap.parse_args(argv)
    repo = Path(args.repo)
    if not repo.is_dir():
        ap.error(f"not a directory: {repo}")
    out = Path(args.out) if args.out else Path.cwd() / ".owasp-scan"
    result = detect(repo, exclude=(out,), check_versions=not args.no_versions)
    text = json.dumps(result, indent=2)
    if args.json_out:
        Path(args.json_out).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
