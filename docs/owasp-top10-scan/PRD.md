# PRD: `owasp-top10-scan` agent skill

| | |
|---|---|
| Owner | Kyle Hartson |
| Status | Draft v0.1 |
| Target | Claude Code (and other agents via `sentry/dotagents`) |
| Standard | OWASP Top 10:2025 (web application list) |

## 1. Problem

Security findings for a codebase come from many tools (SAST, SCA, IaC/config scanners, secret scanners, commercial platforms), each with its own format, severity scale and taxonomy. Several categories of the OWASP Top 10 — access control logic, insecure design, logging, exception handling — are poorly covered by scanners at all. A developer or security champion ends up stitching results together by hand and still has blind spots they can't see.

## 2. Goal

An agent skill that, pointed at a repository, will:

1. Detect the stack and the scanning tools available.
2. Run the best available scanners.
3. Normalize every finding to SARIF and map it to an OWASP Top 10:2025 category.
4. Perform targeted manual review for the categories scanners cover poorly.
5. Produce a Markdown report, an HTML report, and a merged SARIF file — including an honest **coverage matrix** showing what was and wasn't tested.

### Success criteria

- Runs end to end on a repo with **only Python 3 (stdlib)** available.
- Uses Tier 1/2 tools automatically when present; never installs anything without the user opting in.
- Measured recall/precision per category against known-vulnerable apps (see §9), published in the README.
- Every finding in the report has: category, CWE, location, evidence, source tool, severity, and a remediation note.

### Non-goals (v1)

- **DAST.** No scanning of running applications. (Candidate for v2: opt-in ZAP baseline against a user-supplied localhost/staging URL.)
- Automatic code fixes. The report suggests remediation; it does not edit the repo.
- Compliance attestation. OWASP states the Top 10 is an awareness document, not a standard; the report must say so.
- The OWASP LLM / Agentic Top 10 lists (possible v2 module).

## 3. Users and triggers

- **Primary:** a developer or security champion running Claude Code in a repo.
- **Trigger phrases:** "OWASP scan", "security review this repo", "check for OWASP Top 10", "run SAST", "what vulns does this have", "triage these Sonar/Wiz/Burp findings against OWASP".
- **Inputs:** repo path (default: cwd); optional existing scanner exports (SARIF/JSON) to ingest; optional flags (`--offline`, `--tier`, `--out`).

## 4. Workflow

```
recon ──► detect tools ──► run scanners ──► normalize + map ──► manual review ──► report
```

1. **Recon.** Identify languages/frameworks from manifests: `*.csproj`/`*.sln`, `package.json`, `pyproject.toml`/`requirements*.txt`, `Dockerfile*`, Helm charts, `*.tf`, `.github/workflows/*`, `azure-pipelines*.yml`, Kubernetes manifests.
2. **Detect tools.** `scripts/detect_tools.py` reports which tiers are usable (binaries on PATH, `docker` available, Python packages importable). Output: JSON consumed by the agent.
3. **Run scanners.** `scripts/run_scans.py` runs each available tool with SARIF/JSON output into `<out>/raw/`. Docker runs mount the repo **read-only**.
4. **Normalize and map.** `scripts/normalize.py` converts every raw output to SARIF 2.1.0, maps CWE → A01–A10 using `references/cwe-map.json`, remaps any 2021 OWASP tags using `references/owasp-2021-to-2025.json`, normalizes severity, and dedupes.
5. **Manual review.** The agent reads code against `references/checklists/<stack>.md`, focused on A01, A06, A07, A09, A10. Agent findings are added to the SARIF with `tool = "agent-review"` and a confidence level.
6. **Report.** `scripts/render_report.py` writes `report.md`, `report.html` (single self-contained file) and `findings.sarif`.

## 5. Tool tiers

| Tier | Requirement | Tools | Primary categories |
|---|---|---|---|
| 0 | Python 3 stdlib (+ HTTPS to api.osv.dev unless `--offline`) | Lockfile parser + OSV API; secret regexes; Dockerfile/K8s/pipeline heuristics; agent review | A02, A03, A04, A07 + agent-reviewed categories |
| 1 | `pip`-installed, opt-in | Semgrep, Bandit, Checkov, zizmor | A01, A02, A05, A08, A10 |
| 2 | Docker or binary, opt-in | Trivy (fs + config), gitleaks, osv-scanner | A02, A03, A04 |
| Ingest | User-supplied files | SonarQube, Wiz, Burp, JFrog Xray, pentest exports (SARIF/JSON) | Any |

Rules:
- Use the highest tier available per category; don't double-run equivalent tools (e.g. skip Tier 0 OSV lookup if osv-scanner/Trivy ran).
- The report states which tier and tools ran for every category.
- Missing tools are listed with a one-line install hint; the skill never installs them unprompted.

## 6. Data model

- **Interchange format:** SARIF 2.1.0 throughout.
- **Category mapping:** `references/cwe-map.json` — `{ "CWE-79": "A05", ... }` built from the official OWASP 2025 category pages (248 CWEs). *Owner: Kyle.*
- **2021 remap:** `references/owasp-2021-to-2025.json` (mechanical, provided).
- **Unmapped findings** go to an "Other / unmapped" bucket, never dropped.
- **Severity:** normalize to `critical | high | medium | low | info` from each tool's native scale; mapping table lives in `normalize.py`.
- **Dedupe key:** `(cwe, file, start_line, normalized_rule_id)`; merged findings list all source tools.
- **Secrets:** values are redacted in all outputs (show file, line, secret type, first/last 2 chars at most).

## 7. Report

Both Markdown and HTML contain:

1. Summary: repo, commit SHA, date, tiers run, total findings by severity.
2. **Coverage matrix:** 10 rows (A01–A10) × columns: tools that ran, agent-reviewed (y/n), finding count, confidence note.
3. Findings grouped by category → severity, each with CWE, location, evidence snippet, source tool(s), remediation.
4. Gaps and limitations (tools missing, categories not covered, DAST out of scope).
5. Disclaimer that the Top 10 is an awareness document, not a compliance standard.

HTML: one self-contained file, no external assets, rendered with stdlib string templating (`assets/report.html.tmpl`).

## 8. Safety and constraints

- Read-only against the target repo. All output goes to `--out` (default `./.owasp-scan/`, which the skill suggests adding to `.gitignore`).
- Docker: `--rm`, repo mounted `:ro`.
- Only network call in Tier 0 is OSV.dev, and it sends package name + version only. `--offline` disables it.
- No exploit code, no attacks against running services.

## 9. Evaluation

| Target | Stack | Purpose |
|---|---|---|
| OWASP Juice Shop | TypeScript / Node / Angular | Broad A01–A10 coverage |
| OWASP WebGoat | Java | Cross-language sanity check |
| A deliberately vulnerable .NET app (TBD) | C# / ASP.NET Core | Primary-stack coverage |
| A small vulnerable Python API (TBD or self-built) | Python | Bandit/Semgrep path |
| A clean, well-maintained repo | any | False-positive baseline |

For each target, `evals/<case>/case.yaml` lists the expected findings (category + location). Metrics:

- Recall and precision **per category**.
- **Agent uplift:** findings from `agent-review` that no scanner produced, and how many were true positives.
- Tier comparison: Tier 0 only vs Tier 0+1 vs all tiers.

## 10. Repo layout

```
skills/owasp-top10-scan/
├── SKILL.md
├── scripts/
│   ├── detect_tools.py
│   ├── run_scans.py
│   ├── tier0/            # osv_lookup.py, secrets.py, config_heuristics.py
│   ├── normalize.py
│   └── render_report.py
├── references/
│   ├── cwe-map.json
│   ├── owasp-2021-to-2025.json
│   ├── categories.md      # one paragraph per category + what to look for
│   └── checklists/        # dotnet.md, python.md, typescript.md, iac-k8s-ci.md
├── assets/
│   └── report.html.tmpl
└── evals/
docs/owasp-top10-scan/PRD.md   # this file
```

## 11. Ownership

| Piece | Owner |
|---|---|
| CWE map, category notes, stack checklists | **Kyle** (hand-written; the security judgment) |
| Eval targets, expected findings, results write-up | **Kyle** |
| README / design rationale | **Kyle** (agent may draft) |
| Scripts, templates, Docker wrappers | Agent-built, Kyle-reviewed |
| SKILL.md | Co-written |

## 12. Milestones

1. **M1 — Tier 0 end to end:** detect, OSV lookup, secrets, heuristics, normalize, Markdown report.
2. **M2 — Tier 1/2 runners** + ingest of external SARIF/JSON.
3. **M3 — HTML report** + coverage matrix polish.
4. **M4 — Evals** against the targets in §9; publish numbers.
5. **M5 — Plugin packaging:** `/owasp-scan` command; optional Semgrep MCP; CI usage example (GitHub Actions + Azure DevOps).
6. **v2 candidates:** opt-in ZAP baseline DAST; OWASP Agentic Top 10 module.

## 13. Open questions

- Default output dir: `.owasp-scan/` vs `reports/`?
- Should agent-review findings below a confidence threshold be shown, or listed separately as "needs human review"?
- Which vulnerable .NET app to standardize on?
- Severity: trust tool severity, or re-score by category + context?
