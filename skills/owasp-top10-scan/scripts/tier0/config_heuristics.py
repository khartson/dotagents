"""Tier 0 configuration heuristics for Dockerfiles, Kubernetes/Helm YAML, CI pipelines
(GitHub Actions, Azure Pipelines, GitLab CI) and Terraform.

Line-oriented on purpose (no YAML/HCL parser in the stdlib). These are heuristics:
precision is traded for zero dependencies, and the Tier 1/2 tools (Checkov, Trivy
config, zizmor) supersede them when present.
"""
from __future__ import annotations

import re
from pathlib import Path

from _lib import iter_files, line_of, make_result, make_rule, read_text, rel
from tier0.secrets import redact

TOOL_NAME = "tier0-config"
# What each category's checks actually cover, so the report doesn't overstate coverage.
COVERAGE = {
    "A01": "world-writable chmod, public storage in Terraform (narrow)",
    "A02": "Dockerfile, Kubernetes, CI and Terraform misconfiguration",
    "A03": "unpinned base images, container images and CI actions",
    "A04": "IaC encryption/TLS settings, Kubernetes Secret manifests",
    "A05": "CI script injection only (not application code)",
    "A07": "secrets baked into Dockerfile ENV/ARG",
    "A08": "unverified remote downloads, pull_request_target checkout",
    "A09": "secrets echoed in CI logs only",
}
MAX_BYTES = 2_000_000

R = {}


def _r(rid, name, desc, cwe, owasp, sev, remediation):
    R[rid] = make_rule(f"config/{rid}", name, desc, cwe=cwe, owasp=owasp, severity=sev, remediation=remediation)


# ---- Dockerfile
_r("docker-root-user", "Container runs as root",
   "The final stage of the Dockerfile has no USER instruction (or sets root), so the process runs as UID 0.",
   "CWE-250", "A02", "medium",
   "Create an unprivileged user and add `USER <name>` (or a numeric UID) to the final stage.")
_r("docker-unpinned-base", "Base image not pinned",
   "FROM uses `:latest` or no tag, so builds pull whatever the registry serves at build time.",
   "CWE-1357", "A03", "low",
   "Pin the base image to a specific version tag, ideally with an `@sha256:` digest, and update it deliberately.")
_r("docker-add-remote", "ADD from remote URL",
   "ADD downloads a remote file at build time without integrity verification.",
   "CWE-494", "A08", "medium",
   "Download with RUN curl/wget, verify a pinned checksum or signature, or use `ADD --checksum=sha256:...`.")
_r("pipe-to-shell", "Remote script piped to a shell",
   "A remote script is downloaded and executed in one step without integrity verification.",
   "CWE-494", "A08", "medium",
   "Download to a file, verify a pinned checksum or signature, then execute; or use a package manager.")
_r("docker-secret-env", "Secret in image build configuration",
   "ENV/ARG sets a credential-looking variable to a literal; it is stored in the image layers/history.",
   "CWE-798", "A07", "medium",
   "Use BuildKit secrets (`RUN --mount=type=secret`) or inject at runtime; never bake secrets into images.")
_r("world-writable", "World-writable permissions",
   "chmod 777 / a+w grants write access to every user.",
   "CWE-732", "A01", "low",
   "Grant the minimum permissions needed (e.g. 755 for directories, 644 for files) to a specific owner.")
_r("docker-ssh-exposed", "SSH port exposed",
   "The image exposes port 22, suggesting an SSH daemon in the container.",
   "CWE-1327", "A02", "low",
   "Remove SSH from the image; use `docker exec`/`kubectl exec` for debugging.")

# ---- Kubernetes / Helm
_r("k8s-privileged", "Privileged container", "A container runs with `privileged: true` (full host access).",
   "CWE-250", "A02", "high", "Remove `privileged: true`; grant only the specific capabilities required.")
_r("k8s-priv-escalation", "Privilege escalation allowed",
   "`allowPrivilegeEscalation: true` lets processes gain more privileges than their parent.",
   "CWE-250", "A02", "medium", "Set `allowPrivilegeEscalation: false` in the container securityContext.")
_r("k8s-host-namespace", "Host namespace shared",
   "The pod shares the host network, PID or IPC namespace.",
   "CWE-250", "A02", "high", "Remove hostNetwork/hostPID/hostIPC unless the workload is a node agent that needs it.")
_r("k8s-hostpath", "hostPath volume", "The pod mounts a path from the node filesystem.",
   "CWE-250", "A02", "medium", "Use a PersistentVolumeClaim, emptyDir, ConfigMap or Secret instead of hostPath.")
_r("k8s-dangerous-caps", "Dangerous Linux capabilities added",
   "The container adds powerful capabilities (SYS_ADMIN, NET_ADMIN, ALL, ...).",
   "CWE-250", "A02", "high", "Drop ALL capabilities and add back only the minimal set the process needs.")
_r("k8s-run-as-root", "Container configured to run as root",
   "`runAsUser: 0` or `runAsNonRoot: false` is set.", "CWE-250", "A02", "medium",
   "Set `runAsNonRoot: true` and a non-zero `runAsUser`.")
_r("k8s-no-nonroot", "Workload does not enforce non-root",
   "The workload has no `runAsNonRoot: true`, so the container may run as root depending on the image.",
   "CWE-250", "A02", "low", "Add `securityContext.runAsNonRoot: true` (pod or container level).")
_r("k8s-no-limits", "No resource limits",
   "The workload sets no resource limits, so one pod can exhaust node CPU/memory.",
   "CWE-770", "A02", "low", "Set `resources.limits` (and requests) for every container.")
_r("k8s-unpinned-image", "Container image not pinned",
   "A container image uses `:latest` or no tag.", "CWE-1357", "A03", "low",
   "Pin images to a version tag and preferably an `@sha256:` digest.")
_r("k8s-secret-manifest", "Secret values in a manifest",
   "A Kubernetes Secret with inline data/stringData is committed (base64 is encoding, not encryption).",
   "CWE-312", "A04", "medium",
   "Keep secret values out of git: use External Secrets, Sealed Secrets, SOPS, or a CSI secret store.")

# ---- CI pipelines
_r("gha-unpinned-action", "Third-party action not pinned to a commit",
   "A third-party GitHub Action is referenced by tag/branch; the owner (or an attacker) can move the ref.",
   "CWE-829", "A03", "medium",
   "Pin to a full 40-character commit SHA (`uses: owner/repo@<sha> # vX.Y`) and update via Dependabot/Renovate.")
_r("gha-unpinned-action-first-party", "GitHub-owned action not pinned to a commit",
   "An actions/* or github/* action is referenced by tag rather than commit SHA.",
   "CWE-829", "A03", "low", "Pin to a full commit SHA and update via Dependabot/Renovate.")
_r("gha-script-injection", "Untrusted input interpolated into a script",
   "A `${{ github.event... }}` expression controlled by an outside contributor (title, body, branch name, ...) "
   "is expanded directly into a run step, allowing command injection.",
   "CWE-78", "A05", "high",
   "Pass the value through an environment variable (`env: TITLE: ${{ ... }}`) and reference it as \"$TITLE\".")
_r("gha-prt-checkout", "pull_request_target checks out untrusted code",
   "The workflow runs on `pull_request_target` (with secrets and a write token) and checks out the PR head.",
   "CWE-829", "A08", "high",
   "Use `pull_request` for building untrusted code, or never check out/execute the PR head under "
   "`pull_request_target`.")
_r("gha-write-all", "Workflow token has write-all permissions",
   "`permissions: write-all` grants the GITHUB_TOKEN write access to every scope.",
   "CWE-250", "A02", "medium", "Declare least-privilege `permissions:` per workflow or job (default `contents: read`).")
_r("gha-no-permissions", "Workflow does not restrict token permissions",
   "No `permissions:` block, so the GITHUB_TOKEN gets the repository default (often read/write).",
   "CWE-250", "A02", "low", "Add a top-level `permissions: contents: read` and widen per job only where needed.")
_r("gha-unsecure-commands", "ACTIONS_ALLOW_UNSECURE_COMMANDS enabled",
   "Re-enables deprecated set-env/add-path workflow commands that allow environment injection.",
   "CWE-77", "A02", "medium", "Remove ACTIONS_ALLOW_UNSECURE_COMMANDS; use $GITHUB_ENV / $GITHUB_PATH files.")
_r("ci-secret-echo", "Secret printed in CI logs",
   "A pipeline step echoes a secret variable, which can expose it in build logs.",
   "CWE-532", "A09", "medium", "Never print secrets; rely on masking only as a backstop.")

# ---- Terraform
_r("tf-open-ingress", "Ingress open to the internet",
   "A security group/firewall rule allows traffic from 0.0.0.0/0 or ::/0.",
   "CWE-284", "A02", "medium", "Restrict source ranges to known CIDRs or front the service with a load balancer/WAF.")
_r("tf-public-bucket", "Publicly readable storage",
   "A bucket/container ACL or access level grants public access.",
   "CWE-284", "A01", "high", "Make storage private and serve public content through a CDN with scoped access.")
_r("tf-encryption-disabled", "Encryption disabled",
   "A resource explicitly disables encryption at rest or in transit.",
   "CWE-311", "A04", "medium", "Enable encryption (and HTTPS-only / minimum TLS 1.2) on the resource.")
_r("tf-weak-tls", "Weak minimum TLS version", "A minimum TLS version below 1.2 is configured.",
   "CWE-326", "A04", "medium", "Set the minimum TLS version to 1.2 or higher.")
_r("tf-public-db", "Database publicly accessible", "A database instance is marked publicly accessible.",
   "CWE-284", "A02", "high", "Set `publicly_accessible = false` and reach the database through private networking.")

SECRET_NAME = re.compile(r"(?i)(passw(or)?d|secret|token|api_?key|access_?key|private_?key|credentials?)")
PIPE_SHELL = re.compile(r"(?i)\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b|iex\s*\(\s*(New-Object|iwr|Invoke-WebRequest)")
WORLD_WRITABLE = re.compile(r"\bchmod\s+(-R\s+)?(0?777|a\+w|o\+w)\b")


def _snip(text: str, line: int) -> str:
    lines = text.splitlines()
    s = lines[line - 1].strip() if 0 < line <= len(lines) else ""
    return s if len(s) <= 240 else s[:237] + "..."


class Ctx:
    def __init__(self, repo: Path):
        self.repo = repo
        self.results = []

    def hit(self, rid: str, path: str, text: str, line: int, msg: str, confidence: str = "medium",
            secrets: tuple = ()):
        rule = R[rid]
        snippet = _snip(text, line)
        for s in sorted(secrets, key=len, reverse=True):
            snippet = snippet.replace(s, f"[REDACTED {redact(s)}]")
        self.results.append(make_result(rule, msg, path, line, snippet=snippet,
                                        confidence=confidence, extra={"remediation": rule["help"]["text"]}))


# --------------------------------------------------------------------------- Dockerfile


def _unpinned_image(ref: str) -> bool:
    ref = ref.strip().strip('"\'')
    if not ref or ref == "scratch" or "@sha256:" in ref or "$" in ref or "{{" in ref:
        return False
    last = ref.rsplit("/", 1)[-1]
    return ":" not in last or last.endswith(":latest")


def check_dockerfile(ctx: Ctx, path: str, text: str):
    # Join line continuations but keep line numbers of the instruction start.
    instrs = []
    buf, start = "", 0
    for i, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if not buf and (not stripped or stripped.startswith("#")):
            continue
        if not buf:
            start = i
        buf += " " + stripped.rstrip("\\")
        if not stripped.endswith("\\"):
            instrs.append((start, buf.strip()))
            buf = ""
    if buf:
        instrs.append((start, buf.strip()))

    stages, last_user, last_from_line = set(), None, None
    for ln, ins in instrs:
        kw, _, args = ins.partition(" ")
        kw = kw.upper()
        if kw == "FROM":
            parts = [p for p in args.split() if not p.startswith("--")]
            image = parts[0] if parts else ""
            if len(parts) >= 3 and parts[1].lower() == "as":
                stages.add(parts[2].lower())
            if image.lower() not in stages and _unpinned_image(image):
                ctx.hit("docker-unpinned-base", path, text, ln, f"Base image `{image}` is not pinned")
            last_user, last_from_line = None, ln
        elif kw == "USER":
            last_user = (ln, args.strip())
        elif kw == "ADD":
            if re.search(r"https?://", args) and "--checksum" not in args:
                ctx.hit("docker-add-remote", path, text, ln, "ADD fetches a remote URL without a checksum")
        elif kw in ("ENV", "ARG"):
            found = []
            for m in re.finditer(r"([A-Za-z_][A-Za-z0-9_]*)\s*[= ]\s*(\"[^\"]+\"|'[^']+'|[^\s\"']+)", args):
                name, value = m.group(1), m.group(2).strip("\"'")
                if SECRET_NAME.search(name) and value and not value.startswith("$") and len(value) >= 4:
                    found.append((name, value))
            for name, _ in found:
                ctx.hit("docker-secret-env", path, text, ln, f"{kw} `{name}` is set to a literal value",
                        secrets=tuple(v for _, v in found))
        elif kw == "EXPOSE":
            if re.search(r"(^|\s)22(/tcp)?(\s|$)", args):
                ctx.hit("docker-ssh-exposed", path, text, ln, "Port 22 is exposed")
        if kw == "RUN" or kw == "CMD" or kw == "ENTRYPOINT":
            if PIPE_SHELL.search(args):
                ctx.hit("pipe-to-shell", path, text, ln, "Remote script piped to a shell")
            if WORLD_WRITABLE.search(args):
                ctx.hit("world-writable", path, text, ln, "chmod grants world-writable permissions")
    if last_from_line is not None:
        if last_user is None:
            ctx.hit("docker-root-user", path, text, last_from_line, "Final stage has no USER instruction")
        elif last_user[1].split(":")[0] in ("root", "0"):
            ctx.hit("docker-root-user", path, text, last_user[0], "Final stage sets USER root")


# --------------------------------------------------------------------------- Kubernetes


WORKLOAD_KINDS = {"Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "ReplicaSet",
                  "ReplicationController", "DeploymentConfig"}
DANGEROUS_CAPS = {"SYS_ADMIN", "NET_ADMIN", "ALL", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "NET_RAW",
                  "BPF", "SYS_RAWIO"}


def _documents(text: str):
    """Split YAML into (start_line, doc_text) on `---` separators."""
    docs, start, cur = [], 1, []
    for i, line in enumerate(text.splitlines(), 1):
        if re.match(r"^---\s*$", line):
            docs.append((start, "\n".join(cur)))
            start, cur = i + 1, []
        else:
            cur.append(line)
    docs.append((start, "\n".join(cur)))
    return [(s, d) for s, d in docs if d.strip()]


def check_k8s(ctx: Ctx, path: str, text: str):
    for base, doc in _documents(text):
        kind_m = re.search(r"^kind:\s*['\"]?(\w+)", doc, re.M)
        if not kind_m or not re.search(r"^apiVersion:", doc, re.M):
            continue
        kind = kind_m.group(1)

        def ln(idx):
            return base + line_of(doc, idx) - 1

        if kind == "Secret":
            m = re.search(r"^(data|stringData):\s*\n\s+\S+:\s*\S+", doc, re.M)
            if m:
                ctx.hit("k8s-secret-manifest", path, text, ln(m.start()), "Secret manifest contains inline values")
            continue
        if kind not in WORKLOAD_KINDS:
            continue
        for m in re.finditer(r"^\s*privileged:\s*true\b", doc, re.M):
            ctx.hit("k8s-privileged", path, text, ln(m.start()), "privileged: true")
        for m in re.finditer(r"^\s*allowPrivilegeEscalation:\s*true\b", doc, re.M):
            ctx.hit("k8s-priv-escalation", path, text, ln(m.start()), "allowPrivilegeEscalation: true")
        for m in re.finditer(r"^\s*(hostNetwork|hostPID|hostIPC):\s*true\b", doc, re.M):
            ctx.hit("k8s-host-namespace", path, text, ln(m.start()), f"{m.group(1)}: true")
        for m in re.finditer(r"^\s*hostPath:\s*$", doc, re.M):
            ctx.hit("k8s-hostpath", path, text, ln(m.start()), "hostPath volume mounted")
        for m in re.finditer(r"^(\s*)add:\s*(\[[^\]]*\]|\n(?:\1\s*-\s*\S+\s*\n?)+)", doc, re.M):
            caps = set(re.findall(r"[A-Z_]{2,}", m.group(2)))
            bad = sorted(c.replace("CAP_", "") for c in caps if c.replace("CAP_", "") in DANGEROUS_CAPS)
            if bad:
                ctx.hit("k8s-dangerous-caps", path, text, ln(m.start()), f"capabilities added: {', '.join(bad)}")
        for m in re.finditer(r"^\s*(runAsUser:\s*0\b|runAsNonRoot:\s*false\b)", doc, re.M):
            ctx.hit("k8s-run-as-root", path, text, ln(m.start()), m.group(1).strip())
        for m in re.finditer(r"^\s*-?\s*image:\s*['\"]?([^'\"\s#]+)", doc, re.M):
            if _unpinned_image(m.group(1)):
                ctx.hit("k8s-unpinned-image", path, text, ln(m.start()), f"image `{m.group(1)}` is not pinned")
        is_template = "{{" in doc
        if not re.search(r"runAsNonRoot:\s*true", doc) and not is_template:
            ctx.hit("k8s-no-nonroot", path, text, ln(kind_m.start()), f"{kind} does not set runAsNonRoot: true",
                    confidence="low")
        if not re.search(r"^\s*limits:", doc, re.M) and not is_template:
            ctx.hit("k8s-no-limits", path, text, ln(kind_m.start()), f"{kind} sets no resource limits",
                    confidence="low")


# --------------------------------------------------------------------------- CI


UNTRUSTED_CTX = re.compile(
    r"\$\{\{\s*(github\.event\.(issue\.(title|body)|pull_request\.(title|body|head\.ref|head\.label|"
    r"head\.repo\.default_branch)|comment\.body|review\.body|review_comment\.body|pages\.[^}]*page_name|"
    r"commits\.[^}]*\.(message|author\.(email|name))|head_commit\.(message|author\.(email|name))|"
    r"workflow_run\.(head_branch|head_commit\.message|display_title)|discussion\.(title|body))|"
    r"github\.head_ref)\s*\}\}")


def _run_blocks(text: str):
    """Yield (start_line, block_text) for each `run:` step value in a workflow."""
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        m = re.match(r"^(\s*)(-\s+)?run:\s*(.*)$", lines[i])
        if m:
            indent = len(m.group(1)) + (len(m.group(2)) if m.group(2) else 0)
            first = m.group(3)
            block = [first]
            j = i + 1
            if first.strip() in ("|", ">", "|-", ">-", "|+", ">+", ""):
                while j < len(lines) and (not lines[j].strip() or len(lines[j]) - len(lines[j].lstrip()) > indent):
                    block.append(lines[j])
                    j += 1
            yield i + 1, "\n".join(block)
            i = j
        else:
            i += 1


def check_github_actions(ctx: Ctx, path: str, text: str):
    for m in re.finditer(r"^\s*(?:-\s+)?uses:\s*['\"]?([^'\"\s#]+)", text, re.M):
        ref = m.group(1)
        if ref.startswith("./") or ref.startswith("docker://"):
            continue
        if "@" not in ref:
            continue
        action, version = ref.rsplit("@", 1)
        if re.fullmatch(r"[0-9a-f]{40}", version):
            continue
        owner = action.split("/", 1)[0].lower()
        rid = "gha-unpinned-action-first-party" if owner in ("actions", "github") else "gha-unpinned-action"
        ctx.hit(rid, path, text, line_of(text, m.start(1)), f"`{ref}` is not pinned to a commit SHA")

    for start, block in _run_blocks(text):
        for m in UNTRUSTED_CTX.finditer(block):
            ctx.hit("gha-script-injection", path, text, start + block.count("\n", 0, m.start()),
                    f"`{m.group(0)}` expanded inside a run step", confidence="high")
        for m in re.finditer(r"(?i)\b(echo|printf|write-host)\b[^\n]*\$\{\{\s*secrets\.", block):
            ctx.hit("ci-secret-echo", path, text, start + block.count("\n", 0, m.start()), "secret echoed in run step")
        for m in PIPE_SHELL.finditer(block):
            ctx.hit("pipe-to-shell", path, text, start + block.count("\n", 0, m.start()),
                    "Remote script piped to a shell")

    if re.search(r"^on:.*pull_request_target|^\s+pull_request_target:|^on:\s*\[[^\]]*pull_request_target",
                 text, re.M):
        for m in re.finditer(r"ref:\s*\$\{\{\s*github\.event\.pull_request\.head\.(sha|ref)|"
                             r"ref:\s*\$\{\{\s*github\.head_ref|refs/pull/", text):
            ctx.hit("gha-prt-checkout", path, text, line_of(text, m.start()),
                    "pull_request_target workflow checks out the PR head", confidence="high")
    m = re.search(r"^\s*permissions:\s*write-all\b", text, re.M)
    if m:
        ctx.hit("gha-write-all", path, text, line_of(text, m.start()), "permissions: write-all")
    elif not re.search(r"^permissions:", text, re.M) and not re.search(r"^\s+permissions:", text, re.M):
        ctx.hit("gha-no-permissions", path, text, 1, "No permissions: block", confidence="low")
    m = re.search(r"ACTIONS_ALLOW_UNSECURE_COMMANDS:\s*['\"]?true", text, re.I)
    if m:
        ctx.hit("gha-unsecure-commands", path, text, line_of(text, m.start()), "ACTIONS_ALLOW_UNSECURE_COMMANDS: true")


def check_other_ci(ctx: Ctx, path: str, text: str):
    for m in PIPE_SHELL.finditer(text):
        ctx.hit("pipe-to-shell", path, text, line_of(text, m.start()), "Remote script piped to a shell")
    for m in re.finditer(r"(?i)\b(echo|printf|write-host)\b[^\n]*\$\(\s*\w*(secret|password|token|key)\w*\s*\)", text):
        ctx.hit("ci-secret-echo", path, text, line_of(text, m.start()), "secret variable echoed in script",
                confidence="low")


# --------------------------------------------------------------------------- Terraform


def check_terraform(ctx: Ctx, path: str, text: str):
    for m in re.finditer(r"(cidr_blocks|ipv6_cidr_blocks|source_address_prefix(es)?|source_ranges|"
                         r"cidr_ipv4|cidr_ipv6)\s*=\s*\[?[^\n]*?(\"0\.0\.0\.0/0\"|\"::/0\"|\"\*\"|\"Internet\")", text):
        # Egress open to the world is normal; only flag blocks that look like ingress.
        window = text[max(0, m.start() - 600):m.start()]
        if re.search(r"egress|direction\s*=\s*\"Outbound\"", window[-300:], re.I):
            continue
        ctx.hit("tf-open-ingress", path, text, line_of(text, m.start()), "source range open to the internet")
    for m in re.finditer(r"\b(acl\s*=\s*\"public-read(-write)?\"|container_access_type\s*=\s*\"(blob|container)\"|"
                         r"allow_nested_items_to_be_public\s*=\s*true|block_public_acls\s*=\s*false|"
                         r"restrict_public_buckets\s*=\s*false)", text):
        ctx.hit("tf-public-bucket", path, text, line_of(text, m.start()), m.group(1))
    for m in re.finditer(r"\b((storage_)?encrypted\s*=\s*false|enable_https_traffic_only\s*=\s*false|"
                         r"https_only\s*=\s*false|encryption_enabled\s*=\s*false|"
                         r"infrastructure_encryption_enabled\s*=\s*false|ssl_enforcement_enabled\s*=\s*false|"
                         r"require_ssl\s*=\s*false)", text):
        ctx.hit("tf-encryption-disabled", path, text, line_of(text, m.start()), m.group(1))
    for m in re.finditer(r"\b(min(imum)?_tls_version\s*=\s*\"(TLS1_[01]|1\.[01]|TLSv1(\.1)?)\")", text):
        ctx.hit("tf-weak-tls", path, text, line_of(text, m.start()), m.group(1))
    for m in re.finditer(r"\bpublicly_accessible\s*=\s*true", text):
        ctx.hit("tf-public-db", path, text, line_of(text, m.start()), "publicly_accessible = true")


# --------------------------------------------------------------------------- driver


def scan(repo: Path, *, exclude=()):
    ctx = Ctx(repo)
    stats = {"dockerfiles": 0, "kubernetes": 0, "github_actions": 0, "other_ci": 0, "terraform": 0}
    for f in iter_files(repo, exclude=exclude, max_bytes=MAX_BYTES):
        name, lower = f.name, f.name.lower()
        rpath = rel(repo, f)
        kind = None
        if lower.startswith("dockerfile") or lower.endswith(".dockerfile") or lower == "containerfile":
            kind = "dockerfiles"
        elif re.match(r"\.github/workflows/[^/]+\.ya?ml$", rpath):
            kind = "github_actions"
        elif re.match(r"azure-pipelines.*\.ya?ml$", lower) or lower == ".gitlab-ci.yml" or \
                re.match(r"\.azure-pipelines/.+\.ya?ml$", rpath) or name == "Jenkinsfile":
            kind = "other_ci"
        elif lower.endswith(".tf"):
            kind = "terraform"
        elif lower.endswith((".yaml", ".yml")):
            kind = "kubernetes"
        if not kind:
            continue
        text = read_text(f)
        if text is None:
            continue
        if kind == "kubernetes":
            if not (re.search(r"^apiVersion:", text, re.M) and re.search(r"^kind:", text, re.M)):
                continue
            check_k8s(ctx, rpath, text)
        elif kind == "dockerfiles":
            check_dockerfile(ctx, rpath, text)
        elif kind == "github_actions":
            check_github_actions(ctx, rpath, text)
        elif kind == "other_ci":
            check_other_ci(ctx, rpath, text)
        elif kind == "terraform":
            check_terraform(ctx, rpath, text)
        stats[kind] += 1
    return list(R.values()), ctx.results, stats
