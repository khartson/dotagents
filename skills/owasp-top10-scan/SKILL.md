---
name: owasp-top10-scan
description: >-
  Scan a code repository for OWASP Top 10:2025 risks by running the SAST, SCA,
  IaC and secret scanners that are available, mapping every finding to a
  category (A01-A10), reviewing the code for what scanners miss, and writing a
  Markdown + HTML report and merged SARIF. Use this whenever the user asks for
  a security review, vulnerability scan, SAST run, OWASP check, "is this repo
  secure", or wants scanner output (SonarQube, Wiz, Burp, Trivy, Semgrep,
  pentest findings) triaged or mapped to OWASP, even if they don't say
  "OWASP".
---

# OWASP Top 10:2025 scan

> Status: M1 (Tier 0 end to end). The scripts below exist and need only Python 3
> stdlib. Tier 1/2 tools are detected but not run yet (M2), and `report.html` is
> not produced yet (M3). If a step's script is missing or fails, say so and do
> that step by hand rather than skipping it. Run scripts from this skill's
> directory (paths below are relative to it).

Produce a security report for a repository, organized by the OWASP Top 10:2025. The reader is a developer or security champion who will act on it, so every finding needs a location, evidence and a fix, and the report has to be honest about what was *not* tested — a clean report from a scan that only covered two categories is worse than useless.

The Top 10 is an awareness document, not a compliance standard. Never describe a repo as "OWASP compliant".

## Categories

| ID | Name | Scanners are good at it? |
|---|---|---|
| A01 | Broken Access Control (includes SSRF) | Partly — authz logic needs review |
| A02 | Security Misconfiguration | Yes (IaC, config) |
| A03 | Software Supply Chain Failures | Yes (SCA, pipeline checks) |
| A04 | Cryptographic Failures | Partly |
| A05 | Injection | Yes |
| A06 | Insecure Design | No — review only |
| A07 | Authentication Failures | Partly |
| A08 | Software or Data Integrity Failures | Partly |
| A09 | Security Logging & Alerting Failures | No — review only |
| A10 | Mishandling of Exceptional Conditions | Partly |

Read `references/categories.md` for what each category covers and the CWEs that matter most.

## Ground rules

- Treat the target repo as read-only. Write everything to the output directory (default `./.owasp-scan/`) and suggest adding it to `.gitignore`.
- Never install a tool without asking. Use what's present and list what's missing with an install hint.
- Mount the repo read-only in any `docker run`.
- Never print a secret value. Report file, line and secret type only.
- Don't write exploit code or probe running services. DAST is out of scope.

## Workflow

### 1. Recon
Identify the stack from manifests (`*.csproj`, `package.json`, `pyproject.toml`, `requirements*.txt`, `Dockerfile*`, Helm charts, `*.tf`, `.github/workflows/`, `azure-pipelines*.yml`, Kubernetes YAML). Note entry points, auth middleware and where user input enters — you'll need them in step 5.

### 2. Detect tools
```bash
python3 scripts/detect_tools.py --repo <path>
```
Returns which tiers are usable. Tier 0 (Python stdlib) always is. Tell the user in one line which tiers will run and which tools are missing, then continue — don't wait for installs unless they want them.

If the user supplied existing scanner exports (SonarQube, Wiz, Burp, Xray, pentest), include them as ingest inputs.

### 3. Run scanners
```bash
python3 scripts/run_scans.py --repo <path> --out <out> [--offline] [--ingest <files...>]
```
Raw results land in `<out>/raw/`. A tool failing is a coverage gap to report, not a reason to stop.

### 4. Normalize and map
```bash
python3 scripts/normalize.py --out <out>
```
Produces `<out>/findings.sarif` with every finding mapped to A01–A10 via `references/cwe-map.json` (and `references/owasp-2021-to-2025.json` for tools still tagging 2021 IDs). Unmapped findings go in an "Other" bucket; never drop them.

### 5. Manual review
Scanners are weak on A01, A06, A07, A09 and A10, so review those yourself. Open the checklist for each detected stack in `references/checklists/` and work through it against the entry points from step 1. Prioritize:

- Every route/controller/handler: is authorization enforced server-side, per object, not just per route?
- Outbound requests built from user input (SSRF, now under A01).
- Catch blocks that swallow errors, fail open, or leak stack traces.
- Whether security-relevant events (login, authz failure, admin actions) are logged without logging secrets.

Record the review in `<out>/agent-review.json`; `normalize.py` merges it into the SARIF as tool `agent-review` (re-run steps 4 and 6 after writing it). List every category you reviewed under `reviewed`, even when you found nothing — that goes in the coverage matrix:

```json
{
  "reviewed": [
    {"category": "A01", "checked": "every Express route for authz middleware and per-object ownership checks", "notes": ""}
  ],
  "findings": [
    {"category": "A01", "cwe": "CWE-639", "title": "IDOR on GET /api/orders/:id",
     "file": "routes/orders.ts", "line": 42, "severity": "high", "confidence": "medium",
     "evidence": "Order.findById(req.params.id) with no owner check",
     "remediation": "Scope the query to the authenticated user's id."}
  ]
}
```

`severity` is `critical|high|medium|low|info`; `confidence` is `high|medium|low`. Never put a secret value in `evidence`.

### 6. Report
```bash
python3 scripts/render_report.py --out <out>
```
Writes `report.md` and keeps `findings.sarif` (`report.html` arrives in M3). Then reply with a short summary: counts by severity, the top 3 findings worth fixing first, and the categories with no or weak coverage.

## Report shape

1. Summary — repo, commit, date, tiers run, findings by severity
2. Coverage matrix — A01–A10 × tools run, agent-reviewed, finding count
3. Findings by category, then severity — CWE, location, evidence, source tool(s), remediation
4. Gaps and limitations
5. Disclaimer: awareness document, not a compliance standard
