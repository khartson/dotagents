"""Tier 0 pipeline tests. Standard library only.

    python3 -m unittest discover -s skills/owasp-top10-scan/tests

Set OWASP_SCAN_ONLINE=1 to also exercise the live OSV.dev lookup.
Secret-shaped fixture values are assembled at runtime so this file holds no literal secrets.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS))

from tier0 import config_heuristics, osv_lookup, secrets  # noqa: E402
import normalize  # noqa: E402

AWS_ID = "AKIA" + "Z7QX3RTY5W2PLMNB"
PASSWORD = "Tr0ub4dor" + "&3xyz!"
PEM = "-----BEGIN RSA " + "PRIVATE KEY-----"


def build_fixture(root: Path) -> None:
    files = {
        "package.json": json.dumps({"name": "app", "dependencies": {"lodash": "^4.17.0"}}),
        "package-lock.json": json.dumps({"lockfileVersion": 3, "packages": {
            "": {"name": "app"},
            "node_modules/lodash": {"version": "4.17.15"},
            "node_modules/@scope/pkg": {"version": "1.0.0"},
            "node_modules/linked": {"link": True},
        }}),
        "legacy/package.json": json.dumps({"dependencies": {"jsonwebtoken": "0.4.0", "express": "^4.0.0"}}),
        "requirements.txt": "django==2.2.0\nrequests>=2\n# comment\nflask[async]==2.0.1 ; python_version>'3'\n",
        "Dockerfile": textwrap.dedent("""\
            FROM node:20 AS build
            RUN npm ci
            FROM node:latest
            COPY --from=build /app /app
            ENV API_TOKEN=abcdef123456
            RUN curl -fsSL https://example.invalid/install.sh | bash
            EXPOSE 22
            """),
        "k8s/deploy.yaml": textwrap.dedent("""\
            apiVersion: apps/v1
            kind: Deployment
            metadata:
              name: web
            spec:
              template:
                spec:
                  hostNetwork: true
                  containers:
                    - name: web
                      image: nginx
                      securityContext:
                        privileged: true
                        capabilities:
                          add: ["SYS_ADMIN"]
            ---
            apiVersion: v1
            kind: Secret
            metadata:
              name: creds
            data:
              password: aHVudGVyMg==
            """),
        ".github/workflows/ci.yml": textwrap.dedent("""\
            name: ci
            on: pull_request_target
            jobs:
              build:
                runs-on: ubuntu-latest
                steps:
                  - uses: actions/checkout@v4
                    with:
                      ref: ${{ github.event.pull_request.head.sha }}
                  - uses: someone/action@v1
                  - uses: pinned/action@0123456789abcdef0123456789abcdef01234567
                  - run: |
                      echo "Title: ${{ github.event.pull_request.title }}"
            """),
        "infra/main.tf": textwrap.dedent("""\
            resource "aws_security_group" "web" {
              ingress {
                cidr_blocks = ["0.0.0.0/0"]
              }
              egress {
                cidr_blocks = ["0.0.0.0/0"]
              }
            }
            resource "aws_s3_bucket_acl" "b" {
              acl = "public-read"
            }
            """),
        "src/config.js": "\n".join([
            "const awsKey = '" + AWS_ID + "';",
            "const password = \"" + PASSWORD + "\";",
            "const apiKey = process.env.API_KEY;",
            "const token = config.auth.token;",
            "const passwordField = 'password';",
            "const key = `" + PEM + "`;",
        ]) + "\n",
        "tests/fixture.js": "const secret = '" + PASSWORD + "';\n",
        "node_modules/evil/index.js": "const password = '" + PASSWORD + "';\n",
    }
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")


def rule_ids(results):
    return [r["ruleId"] for r in results]


class UnitTests(unittest.TestCase):
    def test_cvss3(self):
        self.assertEqual(osv_lookup.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(osv_lookup.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"), 5.3)
        self.assertEqual(osv_lookup.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N"), 5.4)
        self.assertEqual(osv_lookup.cvss3_score("CVSS:3.0/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N"), 0.0)

    def test_redact_never_leaks(self):
        self.assertEqual(secrets.redact(AWS_ID), "AK…NB (len 20)")
        self.assertNotIn("abc", secrets.redact("abcdefgh"))

    def test_parsers(self):
        yarn = '"@babel/core@^7.0.0", "@babel/core@^7.1.0":\n  version "7.12.3"\n\nlodash@^4:\n  version "4.17.15"\n'
        self.assertEqual(osv_lookup._yarn_lock(yarn), [("@babel/core", "7.12.3"), ("lodash", "4.17.15")])
        pnpm = "lockfileVersion: '9.0'\npackages:\n  '@babel/core@7.0.0':\n    x: y\n  lodash@4.17.15:\n" \
               "    x: y\n  /left-pad/1.0.0:\n    x: y\n"
        self.assertEqual(osv_lookup._pnpm_lock(pnpm),
                         [("@babel/core", "7.0.0"), ("lodash", "4.17.15"), ("left-pad", "1.0.0")])
        self.assertEqual(osv_lookup._go_mod("module x\nrequire (\n  golang.org/x/text v0.3.7 // indirect\n)\n"),
                         [("golang.org/x/text", "v0.3.7")])
        self.assertEqual(osv_lookup._nuget_project('<PackageReference Include="Newtonsoft.Json" Version="12.0.1" />'
                                                   '<PackageReference Include="X" Version="$(V)" />'),
                         [("Newtonsoft.Json", "12.0.1")])
        self.assertEqual(osv_lookup._gemfile_lock("GEM\n  specs:\n    rails (6.0.0)\n      actionpack (= 6.0.0)\n"),
                         [("rails", "6.0.0")])

    def test_normalize_tag_parsing(self):
        self.assertEqual(normalize.norm_cwe("external/cwe/cwe-079"), "CWE-79")
        self.assertEqual(normalize.extract_owasp_tags({}, {"properties": {"tags": ["OWASP-A03:2021 - Injection"]}}),
                         (None, "A03:2021"))
        self.assertEqual(normalize.extract_owasp_tags({"properties": {"owasp2025": "A05"}}, {}), ("A05", None))


class EndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.repo = Path(cls.tmp.name) / "repo"
        cls.out = Path(cls.tmp.name) / "out"
        build_fixture(cls.repo)
        online = os.environ.get("OWASP_SCAN_ONLINE") == "1"
        cmds = [
            [sys.executable, str(SCRIPTS / "run_scans.py"), "--repo", str(cls.repo), "--out", str(cls.out)]
            + ([] if online else ["--offline"]),
        ]
        cls.online = online
        for c in cmds:
            subprocess.run(c, check=True, capture_output=True, text=True)
        (cls.out / "agent-review.json").write_text(json.dumps({
            "reviewed": [{"category": "A01", "checked": "all Express routes for authz middleware"}],
            "findings": [{"category": "A01", "cwe": "CWE-639", "title": "IDOR on GET /api/orders/:id",
                          "file": "src/config.js", "line": 3, "severity": "high", "confidence": "medium",
                          "evidence": "Order.findById(req.params.id) with no owner check",
                          "remediation": "Scope the query to req.user.id."}],
        }))
        for script in ("normalize.py", "render_report.py"):
            subprocess.run([sys.executable, str(SCRIPTS / script), "--out", str(cls.out)],
                           check=True, capture_output=True, text=True)
        cls.sarif = json.loads((cls.out / "findings.sarif").read_text())
        cls.results = cls.sarif["runs"][0]["results"]
        cls.report = (cls.out / "report.md").read_text()
        cls.run_info = json.loads((cls.out / "run.json").read_text())

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def ids(self):
        return set(rule_ids(self.results))

    def test_outputs_exist(self):
        for f in ("run.json", "findings.sarif", "report.md", "raw/tier0-secrets.sarif", ".gitignore"):
            self.assertTrue((self.out / f).exists(), f)
        self.assertEqual(self.sarif["version"], "2.1.0")

    def test_recon(self):
        stacks = self.run_info["recon"]["stacks"]
        for s in ("typescript", "python", "iac-k8s-ci"):
            self.assertIn(s, stacks)

    def test_secrets_found_and_redacted(self):
        ids = self.ids()
        self.assertIn("secrets/aws-access-key-id", ids)
        self.assertIn("secrets/generic-credential", ids)
        self.assertIn("secrets/private-key", ids)
        everything = (self.out / "findings.sarif").read_text() + self.report
        for raw in (self.out / "raw").glob("*.sarif"):
            everything += raw.read_text()
        self.assertNotIn(AWS_ID, everything)
        self.assertNotIn(PASSWORD, everything)
        self.assertNotIn("abcdef123456", everything)  # Dockerfile ENV value

    def test_secret_false_positives_suppressed(self):
        lines = {r["locations"][0]["physicalLocation"]["region"]["startLine"]
                 for r in self.results if r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                 == "src/config.js" and r["ruleId"].startswith("secrets/")}
        self.assertEqual(lines, {1, 2, 6})  # not the env/config/field-name lines

    def test_excluded_dirs_and_test_downgrade(self):
        uris = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in self.results}
        self.assertFalse(any(u.startswith("node_modules/") for u in uris))
        test_hits = [r for r in self.results
                     if r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "tests/fixture.js"]
        self.assertEqual(len(test_hits), 1)
        self.assertEqual(test_hits[0]["properties"]["severity"], "low")
        self.assertEqual(test_hits[0]["properties"]["confidence"], "low")

    def test_config_heuristics(self):
        ids = self.ids()
        for rid in ("config/docker-root-user", "config/docker-unpinned-base", "config/pipe-to-shell",
                    "config/docker-secret-env", "config/docker-ssh-exposed", "config/k8s-privileged",
                    "config/k8s-host-namespace", "config/k8s-dangerous-caps", "config/k8s-unpinned-image",
                    "config/k8s-secret-manifest", "config/gha-unpinned-action",
                    "config/gha-unpinned-action-first-party", "config/gha-script-injection",
                    "config/gha-prt-checkout", "config/gha-no-permissions", "config/tf-open-ingress",
                    "config/tf-public-bucket"):
            self.assertIn(rid, ids)
        # The build stage and the egress rule must not be flagged; the pinned action must not be flagged.
        docker = [r for r in self.results if r["ruleId"] == "config/docker-unpinned-base"]
        self.assertEqual(len(docker), 1)
        self.assertEqual(len([r for r in self.results if r["ruleId"] == "config/tf-open-ingress"]), 1)
        self.assertEqual(len([r for r in self.results if r["ruleId"] == "config/gha-unpinned-action"]), 1)

    def test_dependency_inventory(self):
        stats = self.run_info["tools"]["tier0-osv"]["stats"]
        self.assertEqual(stats["by_source"].get("lockfile"), 2)
        unresolved = {u["file"] for u in stats["unresolved"]}
        self.assertEqual(unresolved, {"legacy/package.json", "requirements.txt"})
        self.assertIn("deps/no-lockfile", self.ids())

    def test_every_finding_has_required_fields(self):
        for r in self.results:
            p = r["properties"]
            self.assertIn(p["owasp2025"], list(normalize.CATEGORIES) + ["Other"])
            self.assertIn(p["severity"], ("critical", "high", "medium", "low", "info"))
            self.assertTrue(p["sourceTools"])
            self.assertTrue(p.get("remediation"), r["ruleId"])
            self.assertTrue(r["locations"])

    def test_agent_review_merged(self):
        agent = [r for r in self.results if "agent-review" in r["properties"]["sourceTools"]]
        self.assertEqual(len(agent), 1)
        self.assertEqual(agent[0]["properties"]["owasp2025"], "A01")
        self.assertIn("| **A01** Broken Access Control |", self.report)
        self.assertRegex(self.report, r"\| \*\*A01\*\* Broken Access Control \|[^\n]*\| yes \|")

    def test_report_sections(self):
        for heading in ("## 1. Summary", "## 2. Coverage matrix", "## 3. Findings", "## 4. Gaps and limitations",
                        "## 5. Disclaimer"):
            self.assertIn(heading, self.report)
        self.assertIn("**Not tested**", self.report)  # A06/A10 have no Tier 0 coverage
        self.assertIn("not a compliance standard", self.report)

    @unittest.skipUnless(os.environ.get("OWASP_SCAN_ONLINE") == "1", "set OWASP_SCAN_ONLINE=1")
    def test_osv_online(self):
        osv = [r for r in self.results if r["ruleId"].startswith("osv/")]
        pkgs = {r["properties"]["package"] for r in osv}
        self.assertIn("lodash", pkgs)
        self.assertIn("jsonwebtoken", pkgs)
        self.assertIn("django", pkgs)


if __name__ == "__main__":
    unittest.main()
