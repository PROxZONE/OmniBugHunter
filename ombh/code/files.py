"""Build, package, cloud and app files: Dockerfile, Kubernetes, Compose, GitHub Actions, Terraform, IAM, npm, pip, Android, iOS.

There is no YAML reader in the standard library, so YAML is read by line and indentation.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import PurePosixPath


@dataclass(frozen=True)
class Issue:
    id: str
    line: int
    title: str
    bug_class: str
    severity: str
    cwe: str
    text: str
    fix: str
    confidence: str = "likely"


def _line(text: str, position: int) -> int:
    return text.count("\n", 0, position) + 1


def _each(text: str, pattern: str, flags: int = re.M) -> list[tuple[int, str]]:
    return [(_line(text, m.start() + len(m.group()) - len(m.group().lstrip())), m.group().strip()) for m in re.finditer(pattern, text, flags)]


# --- containers ---------------------------------------------------------------------------------------------


def dockerfile(text: str) -> list[Issue]:
    out = []
    stages = _each(text, r"^\s*FROM\s+(?:--\S+\s+)?(\S+)[^\n]*", re.M | re.I)
    names = {m.group(1).lower() for m in re.finditer(r"^\s*FROM\s+[^\n]*\s+AS\s+(\S+)", text, re.M | re.I)}
    for line, found in stages:
        image = re.sub(r"(?i)^FROM\s+(?:--\S+\s+)?", "", found).split()[0]
        if image.lower() in names or image.lower() == "scratch" or "$" in image or "@sha256:" in image:
            continue
        if image.endswith(":latest") or ":" not in image.rsplit("/", 1)[-1]:
            out.append(Issue("docker-latest", line, "Base image without a fixed version", "supply_chain.unpinned", "low", "CWE-1357", found, "Name a version, better with its sha256 digest."))
    users = _each(text, r"^\s*USER\s+\S+", re.M | re.I)
    if stages and (not users or re.search(r"(?i)USER\s+(?:root|0)(?::|\s|$)", users[-1][1])):
        out.append(Issue("docker-root", users[-1][0] if users else stages[-1][0], "Program in the container runs as root", "cloud.container_root", "medium", "CWE-250", users[-1][1] if users else stages[-1][1], "Create a user and switch to it with USER."))
    for line, found in _each(text, r"^\s*(?:ENV|ARG)\s+\w*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_KEY)\w*[= ]\s*[\"']?[^\s\"'$]{6,}", re.M | re.I):
        out.append(Issue("docker-secret", line, "Secret is stored in the image", "exposure.secret", "high", "CWE-798", _mask(found), "Give the secret at run time or with a build secret (RUN --mount=type=secret), and replace it now."))
    for line, found in _each(text, r"^\s*ADD\s+(?:--\S+\s+)*https?://\S+[^\n]*", re.M | re.I):
        if "--checksum" not in found:
            out.append(Issue("docker-add-url", line, "File from the internet is added without a checksum", "supply_chain.unverified_download", "medium", "CWE-494", found, "Use ADD --checksum=sha256:... or check it in a RUN step."))
    return out


def _mask(text: str) -> str:
    return re.sub(r"([=:\s][\"']?)([^\s\"'=:]{3})[^\s\"'=:]{3,}([\"']?)$", r"\1\2…\3", text)


_CAPS = "ALL|SYS_ADMIN|SYS_PTRACE|SYS_MODULE|DAC_READ_SEARCH|SYS_RAWIO|BPF|NET_ADMIN"
_KUBERNETES = (
    ("k8s-privileged", r"^\s*(?:-\s*)?privileged\s*:\s*[\"']?true\b", "Container runs with full rights on the host (container escape)", "cloud.container_escape", "critical", "CWE-250", "Remove privileged and add only the single capability that is needed."),
    ("k8s-socket", r"^\s*(?:-\s*)?(?:path\s*:\s*|(?:source\s*:\s*)?)[\"']?(?:/var)?/run/(?:docker|containerd/containerd|crio/crio)\.sock\b[^\n]*", "Container can control the container engine of the host (container escape)", "cloud.container_escape", "critical", "CWE-250", "Do not mount the socket."),
    ("k8s-host-path", r"^\s*(?:path\s*:\s*[\"']?/(?:etc|root|proc|sys|var/lib/kubelet|boot|dev)?[\"']?\s*$|-\s*[\"']?/(?:etc|root|proc|sys|boot|var/lib/docker)?:/[^\n]*)", "Folder of the host is open inside the container", "cloud.container_escape", "high", "CWE-552", "Use a volume. If a host folder is needed, take the smallest one, read-only."),
    ("k8s-host-namespace", r"^\s*(?:hostPID|hostIPC|hostNetwork)\s*:\s*true\b|^\s*(?:pid|ipc|network_mode|userns_mode)\s*:\s*[\"']?host\b", "Container shares processes or network with the host", "cloud.container_escape", "high", "CWE-653", "Remove the host setting."),
    ("k8s-capability", rf"^\s*(?:-\s*[\"']?(?:CAP_)?(?:{_CAPS})[\"']?\s*$|(?:add|cap_add)\s*:\s*\[[^\]]*\b(?:CAP_)?(?:{_CAPS})\b[^\]]*\])", "Container has a capability that allows an escape", "cloud.container_escape", "high", "CWE-250", "Drop ALL and add only harmless capabilities."),
    ("k8s-escalation", r"^\s*allowPrivilegeEscalation\s*:\s*true\b", "Program in the container may get more rights", "cloud.container_root", "medium", "CWE-250", "Set allowPrivilegeEscalation to false."),
    ("k8s-root", r"^\s*(?:runAsUser\s*:\s*0\b|runAsNonRoot\s*:\s*false\b|user\s*:\s*[\"']?(?:root|0)\b)", "Program in the container runs as root", "cloud.container_root", "medium", "CWE-250", "Set runAsNonRoot to true and a user number above 0."),
    ("k8s-seccomp", r"^[^\n]*(?:seccomp|apparmor)\s*[:=]\s*[\"']?[Uu]nconfined\b[^\n]*", "Protection of the host kernel is turned off for the container", "cloud.container_escape", "high", "CWE-693", "Use the RuntimeDefault profile."),
    ("k8s-admin-binding", r"^\s*name\s*:\s*[\"']?cluster-admin\b", "Account gets all rights on the cluster", "cloud.excessive_permissions", "high", "CWE-269", "Bind a role that lists only the needed resources and verbs."),
    ("k8s-star-role", r"^\s*(?:-\s*)?(?:verbs|resources)\s*:\s*(?:\[\s*[\"']\*[\"']\s*\]|\n\s*-\s*[\"']\*[\"'])", "Role allows everything (*)", "cloud.excessive_permissions", "high", "CWE-269", "List the needed resources and verbs."),
    ("k8s-anonymous", r"^[^\n]*(?:--anonymous-auth=true|--insecure-port=[1-9]\d*|--authorization-mode=AlwaysAllow|--insecure-bind-address=0)[^\n]*", "Cluster control answers without login", "exposure.unauthenticated_service", "critical", "CWE-306", "Turn anonymous access off and use RBAC."),
    ("k8s-plain-secret", r"^\s*-\s*name\s*:\s*[\"']?\w*(?:PASSWORD|SECRET|TOKEN|API_?KEY)\w*[\"']?\s*\n\s*value\s*:\s*[\"']?[^\s\"'${]{6,}", "Secret is written in the deployment file", "exposure.secret", "high", "CWE-798", "Use a Secret with valueFrom, or an external secret store, and replace the value now."),
)


def kubernetes(text: str) -> list[Issue]:
    roles = re.search(r"^\s*kind\s*:\s*(?:Cluster)?Role\b", text, re.M)
    caps = re.search(r"capabilities\s*:|cap_add\s*:", text)
    out = []
    for ident, pattern, title, bug_class, severity, cwe, fix in _KUBERNETES:
        if (ident == "k8s-star-role" and not roles) or (ident == "k8s-capability" and not caps):
            continue
        for line, found in _each(text, pattern):
            if ident == "k8s-capability" and re.search(r"(?:drop|cap_drop)\s*:\s*(?:\n\s*-[^\n]*)*$", "\n".join(text.split("\n")[: line - 1])):
                continue
            if ident == "k8s-host-path" and found.startswith("path") and "hostPath" not in "\n".join(text.split("\n")[max(0, line - 4) : line]):
                continue
            out.append(Issue(ident, line, title, bug_class, severity, cwe, _mask(found) if ident == "k8s-plain-secret" else found, fix))
    return out


# --- pipelines ------------------------------------------------------------------------------------------------

_OUTSIDE = r"\$\{\{[^}]*\bgithub\.(?:event\.(?:issue|pull_request|comment|review|review_comment|discussion|pages|commits|head_commit|workflow_run)\b[^}]*\.(?:title|body|name|message|label|ref|email|page_name|head_branch|default_branch)|head_ref)\b[^}]*\}\}"


def workflow(text: str) -> list[Issue]:
    out = []
    lines = text.split("\n")
    target = re.search(r"\bpull_request_target\b|^\s*workflow_run\s*:", text, re.M)
    if target:
        for line, found in _each(text, r"^\s*(?:-\s*)?ref\s*:\s*[^\n]*(?:pull_request\.head|github\.head_ref|workflow_run\.head)[^\n]*|gh\s+pr\s+checkout[^\n]*"):
            out.append(Issue("ci-pwn-request", line, "Code of strangers runs with the secrets of this repository", "supply_chain.ci_code_execution", "critical", "CWE-829", found, "Use the pull_request event for code from forks. Never check out the head of a pull request in pull_request_target."))
    block: int | None = None  # indentation of an open "run:" block
    for number, line in enumerate(lines, 1):
        indent = len(line) - len(line.lstrip())
        if block is not None and line.strip() and indent <= block:
            block = None
        start = re.match(r"^(\s*(?:-\s*)?)(?:run|script)\s*:", line)
        if start:
            block = len(start.group(1))
        if block is not None or start:
            if re.search(_OUTSIDE, line):
                out.append(Issue("ci-injection", number, "Text of an issue or pull request becomes part of a shell command", "injection.command", "critical", "CWE-78", line.strip()[:300], "Put the value into env: and use it as \"$NAME\" in the script."))
            elif re.search(r"\b(?:echo|cat|printf|printenv)\b[^\n|>]*\$\{\{\s*secrets\.", line) or re.search(r"\bcurl\b[^\n]*\$\{\{\s*secrets\.[^\n]*https?://(?!api\.github\.com)", line):
                out.append(Issue("ci-secret-print", number, "Secret can end up in the build log", "supply_chain.secret_exposure", "medium", "CWE-532", line.strip()[:300], "Do not print secrets. Give them to one step with env:."))
    for line, found in _each(text, r"^\s*(?:-\s*)?uses\s*:\s*[\"']?[\w.-]+/[\w./-]+@[^\s\"'#]+"):
        owner, _, version = found.split("uses")[1].strip(" :\"'").partition("@")
        if not re.fullmatch(r"[0-9a-f]{40}", version) and owner.split("/")[0] not in ("actions", "github"):
            branch = version in ("main", "master", "latest", "dev", "develop")
            out.append(Issue("ci-unpinned", line, "Foreign build step can change without notice", "supply_chain.unpinned", "medium" if branch else "low", "CWE-829", found, "Use the full commit number (40 characters) instead of a tag or branch."))
    for line, found in _each(text, r"^\s*permissions\s*:\s*write-all\b"):
        out.append(Issue("ci-write-all", line, "Build job may write everything in the repository", "supply_chain.excessive_permissions", "medium", "CWE-250", found, "Start with permissions: contents: read and add single rights per job."))
    if re.search(r"^\s*(?:pull_request|pull_request_target)\b|\bon\s*:\s*\[?[^\n]*pull_request", text, re.M):
        for line, found in _each(text, r"^\s*runs-on\s*:\s*[^\n]*self-hosted[^\n]*"):
            out.append(Issue("ci-own-runner", line, "Pull requests run on the company's own build machine", "supply_chain.ci_code_execution", "high", "CWE-829", found, "Use throw-away machines for pull requests, or ask for approval first.", "heuristic"))
    for line, found in _each(text, r"ACTIONS_ALLOW_UNSECURE_COMMANDS\s*:\s*[\"']?true"):
        out.append(Issue("ci-old-commands", line, "Dangerous old build commands are allowed", "supply_chain.ci_code_execution", "medium", "CWE-78", found, "Remove the setting."))
    publish = re.search(r"\bnpm\s+publish\b|\btwine\s+upload\b|\bdocker\s+push\b|\bgh\s+release\s+(?:create|upload)\b|docker/build-push-action|gh-action-pypi-publish", text)
    if publish and not re.search(r"--provenance|cosign|attest|sigstore|gpg|slsa|trusted publish|id-token\s*:\s*write", text, re.I):
        out.append(Issue("ci-unsigned", _line(text, publish.start()), "Finished packages are published without a signature", "supply_chain.unsigned_artifact", "low", "CWE-353", publish.group(), "Sign the result (cosign, npm --provenance, trusted publishing) so that users can check it.", "heuristic"))
    return out


# --- cloud ------------------------------------------------------------------------------------------------------

_TERRAFORM = (
    ("tf-public-bucket", r"^\s*acl\s*=\s*\"public-read(?:-write)?\"|^\s*block_public_(?:acls|policy)\s*=\s*false|^\s*restrict_public_buckets\s*=\s*false|^\s*allow(?:_nested_items_to_be)?_?(?:blob)?_?public(?:_access)?\s*=\s*true|^\s*member(?:s)?\s*=\s*[^\n]*\"all(?:Authenticated)?Users\"", "Storage is open to everybody", "cloud.public_storage", "high", "CWE-732", "Block public access and share single files with signed links."),
    ("tf-public-database", r"^\s*publicly_accessible\s*=\s*true", "Database can be reached from the internet", "exposure.network_service", "high", "CWE-668", "Put it into a private network."),
    ("tf-unencrypted", r"^\s*(?:storage_encrypted|encrypted|enable_disk_encryption)\s*=\s*false", "Data is stored without encryption", "crypto.unencrypted_storage", "medium", "CWE-311", "Turn encryption on."),
    ("tf-metadata-v1", r"^\s*http_tokens\s*=\s*\"optional\"", "Machine hands out its cloud keys without a token (makes SSRF worse)", "cloud.metadata_v1", "medium", "CWE-918", "Set http_tokens to \"required\" (IMDSv2)."),
    ("tf-plain-secret", r"^\s*(?:\w*(?:password|secret|token|api_key|access_key|secret_key))\s*=\s*\"[^\"$\s]{6,}\"", "Secret is written in the infrastructure code", "exposure.secret", "high", "CWE-798", "Read it from a secret store, and replace the value now."),
)


def terraform(text: str) -> list[Issue]:
    out = [
        Issue(ident, line, title, bug_class, severity, cwe, _mask(found) if ident == "tf-plain-secret" else found, fix)
        for ident, pattern, title, bug_class, severity, cwe, fix in _TERRAFORM
        for line, found in _each(text, pattern)
    ]
    for match in re.finditer(r"ingress\s*(?:=\s*\[?)?\s*\{[^}]*\}|resource\s+\"(?:aws_security_group_rule|aws_vpc_security_group_ingress_rule)\"[^{]*\{[^}]*\}|resource\s+\"google_compute_firewall\"[^{]*\{(?:[^{}]|\{[^}]*\})*\}", text):
        block = match.group()
        world = re.search(r"\"(?:0\.0\.0\.0/0|::/0)\"", block)
        if not world or re.search(r"type\s*=\s*\"egress\"", block):
            continue
        low, high = re.search(r"from_port\s*=\s*(-?\d+)", block), re.search(r"to_port\s*=\s*(-?\d+)", block)
        ports = [int(p) for p in re.findall(r"ports\s*=\s*\[\s*\"(\d+)\"", block)]
        first, last = (int(low.group(1)), int(high.group(1))) if low and high else (min(ports), max(ports)) if ports else (0, 65535)
        everything = first <= 0 and last in (0, -1, 65535)
        risky = [p for p in (22, 3389, 445, 3306, 5432, 1433, 6379, 27017, 9200, 2375, 5984, 11211) if first <= p <= last]
        if everything or risky:
            what = "every port" if everything else "port " + ", ".join(map(str, risky[:4]))
            out.append(Issue("tf-open-port", _line(text, match.start() + (world.start() if world else 0)), f"Firewall opens {what} to the whole internet", "exposure.network_service", "high", "CWE-668", re.sub(r"\s+", " ", block)[:300], "Allow only the addresses that need it, or use a VPN."))
    return out + iam(text)


def iam(text: str) -> list[Issue]:
    """Rights in AWS policies, written as JSON, YAML or Terraform."""
    out = []
    for match in re.finditer(r"\{[^{}]*(?:\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}[^{}]*)*\}", text):
        block = match.group()
        if not re.search(r"[\"']?(?i:effect)[\"']?\s*[:=]\s*[\"']Allow[\"']", block) or len(re.findall(r"(?i:\beffect\b)", block)) != 1:
            # several statements in one block: look at the inner ones
            inner = text[match.start() + 1 : match.end() - 1]
            if len(re.findall(r"(?i:\beffect\b)", block)) > 1:
                out += [Issue(i.id, i.line + text.count("\n", 0, match.start() + 1), i.title, i.bug_class, i.severity, i.cwe, i.text, i.fix, i.confidence) for i in iam(inner)]
            continue
        line, short = _line(text, match.start()), re.sub(r"\s+", " ", block)[:300]
        actions = " ".join(re.findall(r"[\"']?(?i:actions?)[\"']?\s*[:=]\s*(\[[^\]]*\]|[\"'][^\"']*[\"'])", block))
        resources = " ".join(re.findall(r"[\"']?(?i:resources?)[\"']?\s*[:=]\s*(\[[^\]]*\]|[\"'][^\"']*[\"'])", block))
        any_resource = bool(re.search(r"[\"']\*[\"']", resources))
        if re.search(r"[\"']\*(?::\*)?[\"']", actions) and any_resource:
            out.append(Issue("iam-star", line, "Account may do everything (Action * on Resource *)", "cloud.excessive_permissions", "critical", "CWE-269", short, "List only the needed actions and resources."))
        elif any_resource and re.search(r"iam:(?:\*|PassRole|CreateAccessKey|CreatePolicyVersion|SetDefaultPolicyVersion|AttachUserPolicy|AttachRolePolicy|PutUserPolicy|PutRolePolicy|UpdateAssumeRolePolicy|CreateLoginProfile|AddUserToGroup)|sts:AssumeRole|lambda:UpdateFunctionCode", actions):
            out.append(Issue("iam-escalation", line, "Account can give itself more rights (privilege escalation)", "cloud.privilege_escalation", "high", "CWE-269", short, "Limit these actions to single roles, and add a permissions boundary."))
        elif any_resource and re.search(r"[\"'](?:s3|ec2|lambda|dynamodb|secretsmanager|kms|rds|sqs|sns|ecr|ssm):\*[\"']", actions):
            out.append(Issue("iam-service-star", line, "Account may do everything with a whole service", "cloud.excessive_permissions", "medium", "CWE-269", short, "List only the needed actions and resources."))
        if re.search(r"[\"']?(?i:principals?)[\"']?\s*[:=]?\s*(?:[\"']\*[\"']|\{[^{}]*[\"']\*[\"'][^{}]*\})", block) and not re.search(r"(?i:condition)", block):
            out.append(Issue("iam-public", line, "Rule gives access to everybody (Principal *)", "cloud.public_storage", "high", "CWE-732", short, "Name the accounts that need access, or add a condition."))
    return out


# --- packages -------------------------------------------------------------------------------------------------------

_POPULAR = {
    "npm": """react react-dom lodash express axios chalk commander debug moment request async uuid dotenv typescript webpack eslint prettier jest mocha vue next
        cross-env body-parser mongoose mongodb jsonwebtoken bcrypt bcryptjs socket.io redux classnames underscore bluebird yargs inquirer glob rimraf semver minimist mkdirp
        fs-extra node-fetch ws cors helmet morgan nodemon passport sequelize pg mysql mysql2 redis ioredis sharp puppeteer playwright cheerio jquery bootstrap tailwindcss postcss
        autoprefixer babel-core babel-loader css-loader style-loader rollup vite esbuild electron ethers web3 discord.js colors event-stream ua-parser-js nodemailer winston handlebars""".split(),
    "PyPI": """requests urllib3 numpy pandas scipy matplotlib django flask fastapi pydantic sqlalchemy setuptools boto3 botocore cryptography pyyaml jinja2 click colorama
        beautifulsoup4 selenium pytest tensorflow torch transformers scikit-learn pillow opencv-python psycopg2 psycopg2-binary pymongo redis celery gunicorn uvicorn httpx aiohttp
        python-dateutil python-dotenv paramiko openai anthropic langchain tqdm rich typer black pylint mypy virtualenv pipenv poetry werkzeug lxml certifi charset-normalizer idna discord.py web3""".split(),
}
_REAL = {  # real packages with names close to a popular one
    "npm": {"preact", "tslint", "stylelint", "jslint", "gulp", "grunt", "reactn", "expres", "lodash-es", "chalk-cli", "jest-cli", "mocha-cli", "yargs-parser", "vuex", "nuxt", "cors-anywhere", "semver-regex", "mysqljs", "asyncc", "color", "nextra", "glob-all", "nock", "vitest", "wsl", "uid", "jose", "pug", "pgp", "got", "nest", "jsdom", "co", "ms", "qs", "bl", "pi", "ip", "vitepress", "bcryptjs", "sharp-cli", "request-promise", "knex", "redis-om", "rollup-plugin", "electrons", "mongod"},
    "PyPI": {"request", "flasks", "black-it", "types-requests", "httpx2", "pytest-mypy", "django2", "clickhouse", "numba", "scapy", "fastapi-cli", "torchx", "rich-cli", "typed", "ty", "pandas-ta", "redis-om", "boto", "openapi", "pytest-cov", "poetry-core", "polars", "tqdm-loggable", "pymongoarrow", "httpcore", "httpie", "attrs", "aiohttps", "pillow-simd", "jinja2-cli", "typeguard", "torchvision", "torchaudio", "mypyc"},
}


def _near(a: str, b: str) -> bool:
    """One letter changed, added, removed or swapped with its neighbour."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]:
        i += 1
    return a[i:] == b[i + 1 :] or a[i + 1 :] == b[i:] or a[i + 1 :] == b[i + 1 :] or (a[i : i + 2] == b[i : i + 2][::-1] and a[i + 2 :] == b[i + 2 :])


def looks_like(name: str, ecosystem: str) -> str:
    """The popular package this name could be a trap for."""
    low = name.lower().replace("_", "-")
    popular = _POPULAR.get(ecosystem, [])
    if low in popular or low in _REAL.get(ecosystem, ()) or len(low) < 5:
        return ""
    for known in popular:
        if len(known) >= 5 and (_near(low, known) or (low.replace("-", "") == known.replace("-", "").replace(".", "") and low != known) or low in (f"{known}-js", f"{known}js", f"python-{known}", f"{known}-python") and known in ("requests", "axios", "lodash", "express", "colors", "discord.js")):
            return known
    return ""


def package_json(text: str, siblings: set[str]) -> list[Issue]:
    try:
        data = json.loads(text)
    except ValueError:
        return []
    if not isinstance(data, dict):
        return []
    out = []

    def where(key: str) -> int:
        found = re.search(rf"\"{re.escape(key)}\"\s*:", text)
        return _line(text, found.start()) if found else 1

    for name, command in (data.get("scripts") or {}).items() if isinstance(data.get("scripts"), dict) else ():
        if name in ("preinstall", "install", "postinstall", "prepare", "preprepare") and isinstance(command, str):
            if re.search(r"\b(?:curl|wget|nc|powershell|certutil)\b|https?://|base64|\beval\b|node\s+-e|\bbash\s+-c|/dev/tcp", command):
                out.append(Issue("npm-install-script", where(name), "Installing this package downloads or runs foreign code", "supply_chain.install_script", "high", "CWE-506", f"{name}: {command[:200]}", "Remove the script. Ship what is needed inside the package, and install with --ignore-scripts."))
    kinds = [k for k in ("dependencies", "devDependencies", "optionalDependencies") if isinstance(data.get(k), dict)]
    for kind in kinds:
        for name, version in data[kind].items():
            known = looks_like(name, "npm")
            if known:
                out.append(Issue("typosquat", where(name), f"Package name '{name}' is very close to '{known}' (typosquatting)", "supply_chain.typosquatting", "high", "CWE-1357", f"{name}: {version}", f"Check the name. If you meant {known}, remove {name} at once and look at what it did.", "heuristic"))
            if not isinstance(version, str):
                continue
            if version.strip() in ("*", "latest", "x", ""):
                out.append(Issue("npm-any-version", where(name), "Any future version of a package is accepted", "supply_chain.unpinned", "medium", "CWE-1357", f"{name}: {version}", "Name a version and commit the lock file."))
            elif re.match(r"(?:git\+)?http://|git://", version):
                out.append(Issue("npm-plain-http", where(name), "Package is loaded without encryption", "supply_chain.unverified_download", "high", "CWE-494", f"{name}: {version}", "Use the registry or https with a commit number."))
    if any(data.get(k) for k in kinds) and not siblings & {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json", "bun.lockb", "bun.lock"}:
        out.append(Issue("npm-no-lock", 1, "No lock file: every install can bring other code", "supply_chain.unpinned", "low", "CWE-1357", "package.json without a lock file next to it", "Commit package-lock.json and install with npm ci.", "heuristic"))
    return out


def requirements(text: str) -> list[Issue]:
    out, loose = [], []
    for number, raw in enumerate(text.split("\n"), 1):
        line = raw.split(" #")[0].strip()
        match = re.match(r"^([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*(.*)$", line)
        if not match or line.startswith(("-", "#")):
            if re.search(r"(?:^|\s)(?:git\+)?http://", line):
                out.append(Issue("pip-plain-http", number, "Package is loaded without encryption", "supply_chain.unverified_download", "high", "CWE-494", line, "Use https and a fixed commit or version."))
            continue
        name, rest = match.groups()
        known = looks_like(name, "PyPI")
        if known:
            out.append(Issue("typosquat", number, f"Package name '{name}' is very close to '{known}' (typosquatting)", "supply_chain.typosquatting", "high", "CWE-1357", line, f"Check the name. If you meant {known}, remove {name} at once and look at what it did.", "heuristic"))
        if "==" not in rest and "@" not in rest and "~=" not in rest:
            loose.append((number, line))
    if loose:
        out.append(Issue("pip-unpinned", loose[0][0], f"{len(loose)} packages without a fixed version", "supply_chain.unpinned", "low", "CWE-1357", ", ".join(x for _, x in loose[:8]), "Use a lock file or fixed versions with hashes (pip install --require-hashes).", "heuristic"))
    return out


def setup_py(text: str) -> list[Issue]:
    if not re.search(r"\bsetup\s*\(", text):
        return []
    return [
        Issue("setup-runs-code", line, "Installing this package runs commands or opens network connections", "supply_chain.install_script", "high", "CWE-506", found, "Installing must only copy and build files.", "heuristic")
        for line, found in _each(text, r"^[^\n]*(?:\bos\.(?:system|popen)|\burlopen|\burlretrieve|\brequests\.(?:get|post)|\bsocket\.socket|\bexec\s*\(\s*(?:base64|zlib|codecs|bytes)|\bbase64\.b64decode)\s*\(?[^\n]*")
    ]


def npmrc(text: str) -> list[Issue]:
    out = [Issue("npmrc-token", line, "Token for the package registry is in the repository", "exposure.secret", "critical", "CWE-798", _mask(found), "Revoke the token and read it from an environment variable.") for line, found in _each(text, r"^[^\n]*(?:_authToken|_auth|_password)\s*=\s*(?!\$\{)[^\s$]{8,}")]
    return out + [Issue("npmrc-http", line, "Packages are loaded without encryption", "supply_chain.unverified_download", "high", "CWE-494", found, "Use https.") for line, found in _each(text, r"^\s*(?:@[\w-]+:)?registry\s*=\s*http://(?!localhost|127\.)\S+")]


# --- apps ---------------------------------------------------------------------------------------------------------------


def android_manifest(text: str) -> list[Issue]:
    out = []
    for ident, pattern, title, bug_class, severity, cwe, fix in (
        ("android-debuggable", r"android:debuggable\s*=\s*\"true\"", "App can be opened with a debugger", "mobile.debuggable", "high", "CWE-489", "Remove the setting for releases."),
        ("android-backup", r"android:allowBackup\s*=\s*\"true\"", "Private data of the app can be copied with a backup", "mobile.backup", "low", "CWE-530", "Set allowBackup to false or exclude private files."),
        ("android-cleartext", r"android:usesCleartextTraffic\s*=\s*\"true\"", "App may send data without encryption", "mobile.cleartext", "medium", "CWE-319", "Set usesCleartextTraffic to false."),
    ):
        out += [Issue(ident, line, title, bug_class, severity, cwe, found, fix) for line, found in _each(text, pattern)]
    for match in re.finditer(r"<(activity|service|receiver|provider)\b([^>]*?)(/>|>(.*?)</\1>)", text, re.S):
        kind, attributes, inner = match.group(1), match.group(2), match.group(4) or ""
        line = _line(text, match.start())
        name = next(iter(re.findall(r"android:name\s*=\s*\"([^\"]+)\"", attributes)), kind)
        main = "android.intent.action.MAIN" in inner
        if re.search(r"android:exported\s*=\s*\"true\"", attributes) and "android:permission" not in attributes and not main:
            deep = "android.intent.category.BROWSABLE" in inner
            out.append(Issue("android-exported", line, f"Other apps{' and web pages' if deep else ''} can start {name}", "mobile.exported_component", "high" if kind == "provider" else "medium", "CWE-926", re.sub(r"\s+", " ", match.group()[: match.group().find(">") + 1])[:300], "Set exported to false, or ask for a permission of signature level.", "heuristic"))
        for scheme in re.finditer(r"<intent-filter([^>]*)>(.*?)</intent-filter>", inner, re.S):
            names = [s for s in re.findall(r"android:scheme\s*=\s*\"([^\"]+)\"", scheme.group(2)) if s not in ("http", "https", "mailto", "tel", "file", "content")]
            if names and "BROWSABLE" in scheme.group(2):
                out.append(Issue("android-scheme", line, f"Any app can also claim the links {names[0]}:// (link hijacking)", "mobile.url_scheme", "medium", "CWE-939", f"{name}: scheme {', '.join(names)}", "Use App Links (https with autoVerify) for logins and payments.", "heuristic"))
            elif re.search(r"android:scheme\s*=\s*\"https?\"", scheme.group(2)) and "autoVerify" not in scheme.group(1):
                out.append(Issue("android-applink", line, "Web links of the app are not verified", "mobile.url_scheme", "low", "CWE-939", name, "Add android:autoVerify=\"true\" and the assetlinks.json file.", "heuristic"))
    return out


def info_plist(text: str) -> list[Issue]:
    out = [Issue("ios-cleartext", line, "App may send data without encryption", "mobile.cleartext", "medium", "CWE-319", re.sub(r"\s+", " ", found), "Remove NSAllowsArbitraryLoads and list single exceptions.") for line, found in _each(text, r"<key>NSAllowsArbitraryLoads</key>\s*<true/>")]
    for match in re.finditer(r"<key>CFBundleURLSchemes</key>\s*<array>(.*?)</array>", text, re.S):
        names = re.findall(r"<string>([^<]+)</string>", match.group(1))
        out.append(Issue("ios-scheme", _line(text, match.start()), f"Any app can also claim the links {names[0] if names else '...'}:// (link hijacking)", "mobile.url_scheme", "medium", "CWE-939", f"schemes: {', '.join(names)}", "Use universal links for logins and payments.", "heuristic"))
    return out


def check_file(path: str, text: str, language: str, siblings: set[str]) -> list[Issue]:
    """``text`` must already be without comments."""
    name = PurePosixPath(path).name.lower()
    if language == "dockerfile":
        return dockerfile(text)
    if language == "yaml":
        out = []
        if re.search(r"(?:^|/)\.(?:github/workflows|gitea/workflows|forgejo/workflows)/", path) or name in ("action.yml", "action.yaml"):
            return workflow(text)
        if re.search(r"^\s*(?:apiVersion|services|securityContext|containers|kind)\s*:", text, re.M):
            out += kubernetes(text)
        if re.search(r"AWSTemplateFormatVersion|Type\s*:\s*[\"']?AWS::", text):
            out += _cloudformation(text)
        return out
    if language == "terraform":
        return terraform(text)
    if name == "package.json":
        return package_json(text, siblings)
    if language == "json":
        return iam(text) if re.search(r"\"Effect\"\s*:", text) else []
    if name == "setup.py":
        return setup_py(text)
    if name == ".npmrc":
        return npmrc(text)
    if re.fullmatch(r"requirements[\w.-]*\.(?:txt|in)", name):
        return requirements(text)
    if name == "androidmanifest.xml":
        return android_manifest(text)
    if name.endswith(".plist"):
        return info_plist(text)
    return []


def _cloudformation(text: str) -> list[Issue]:
    out = []
    for pattern, title, bug_class, severity, cwe, fix in (
        (r"^\s*AccessControl\s*:\s*[\"']?PublicRead(?:Write)?\b", "Storage is open to everybody", "cloud.public_storage", "high", "CWE-732", "Block public access."),
        (r"^\s*PubliclyAccessible\s*:\s*[\"']?true\b", "Database can be reached from the internet", "exposure.network_service", "high", "CWE-668", "Put it into a private network."),
        (r"^\s*-?\s*Action\s*:\s*(?:[\"']\*[\"']|\n\s*-\s*[\"']\*[\"'])(?=[^\n]*\n(?:[^\n]*\n){0,3}?\s*Resource\s*:\s*(?:\n\s*-\s*)?[\"']\*[\"'])", "Account may do everything (Action * on Resource *)", "cloud.excessive_permissions", "critical", "CWE-269", "List only the needed actions and resources."),
    ):
        out += [Issue("cfn-" + bug_class.rsplit(".", 1)[-1], line, title, bug_class, severity, cwe, re.sub(r"\s+", " ", found), fix) for line, found in _each(text, pattern)]
    return out
