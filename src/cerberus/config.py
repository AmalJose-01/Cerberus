"""Checks for deployment files, CI workflows, package manifests and AI agent setup files."""

from __future__ import annotations

import json
import re
from pathlib import PurePosixPath

from .model import Finding

PIPE_SHELL = re.compile(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b")
EVENT_TEXT = (r"\$\{\{[^}]*(?:github\.event\.(?:issue|pull_request|comment|review|review_comment|discussion)\.(?:title|body)|"
              r"github\.event\.pull_request\.head\.(?:ref|label)|github\.head_ref|github\.event\.head_commit\.message)[^}]*\}\}")

Rule = tuple[str, str, str, str, str, str, str]
DOCKER: list[Rule] = [
    (r"(?i)^\s*FROM\s+\S+:latest\b", "docker-latest", "Base image is not pinned", "low", "high", "Pin a version, ideally with its digest.", "CWE-1357"),
    (r"(?i)^\s*ADD\s+http:", "docker-add-http", "File downloaded without encryption", "high", "high", "Use https and check the file's hash.", "CWE-494"),
    (r"(?i)^\s*RUN\b.*chmod\s+(?:-R\s+)?777", "world-writable", "Files writable by everyone", "medium", "high", "Give write access only to the user that needs it.", "CWE-732"),
]
COMPOSE: list[Rule] = [
    (r"privileged:\s*[\"']?true", "container-privileged", "Container has full control of the host", "high", "high", "Remove privileged mode; add only the capability you need.", "CWE-250"),
    (r"/var/run/docker\.sock", "docker-socket", "Container can control Docker, and so the host", "high", "high", "Do not mount the Docker socket.", "CWE-250"),
    (r"hostNetwork:\s*true|hostPID:\s*true|network_mode:\s*[\"']?host", "host-namespace", "Container shares the host's network or processes", "medium", "high", "Use an isolated network.", "CWE-668"),
    (r"allowPrivilegeEscalation:\s*true", "privilege-escalation", "Container may gain extra privileges", "medium", "high", "Set allowPrivilegeEscalation: false.", "CWE-250"),
    (r"^\s*-\s*[\"']?(?:0\.0\.0\.0:)?\d+:(?:5432|3306|27017|6379|9200|11211)[\"']?\s*$", "database-exposed", "Database port open to other machines", "medium", "medium", "Bind it to 127.0.0.1 or drop the port mapping.", "CWE-668"),
]
TERRAFORM: list[Rule] = [
    (r"acl\s*=\s*\"public-read", "public-bucket", "Storage bucket is public", "high", "high", "Make it private and serve files through a CDN.", "CWE-732"),
    (r"publicly_accessible\s*=\s*true", "public-database", "Database is reachable from the internet", "high", "high", "Set publicly_accessible = false.", "CWE-668"),
    (r"(?i)\"?actions?\"?\s*[=:]\s*\[?\s*\"\*\"", "iam-wildcard", "Permission policy allows every action", "high", "medium", "List only the actions that are needed.", "CWE-269"),
]
FIREBASE: list[Rule] = [
    (r"allow\s+[a-z, ]+:\s*if\s+true", "open-database", "Anyone can use this database path", "critical", "high", "Require request.auth and check who owns the record.", "CWE-862"),
]


def _apply(rules: list[Rule], path: str, text: str) -> list[Finding]:
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        if line.strip().startswith(("#", "//")):
            continue
        out += [Finding(rule, title, sev, path, n, line, fix, cwe, "config", conf)
                for rx, rule, title, sev, conf, fix, cwe in rules if re.search(rx, line)]
    return out


def _line(text: str, needle: str) -> int:
    at = text.find(needle)
    return text.count("\n", 0, at) + 1 if at >= 0 else 1


def _workflow(path: str, text: str) -> list[Finding]:
    out = []

    def add(n: int, rule: str, title: str, sev: str, ev: str, fix: str, cwe: str) -> None:
        out.append(Finding(rule, title, sev, path, n, ev, fix, cwe, "config", "high"))

    lines = text.splitlines()
    outsider = re.search(r"(?m)^\s*(?:-\s*)?pull_request_target\b|^on:.*pull_request_target|^\s*(?:-\s*)?workflow_run\s*:", text)
    run_indent = None
    for n, line in enumerate(lines, 1):
        if line.strip().startswith("#") or not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        if run_indent is not None and indent <= run_indent:
            run_indent = None
        m = re.match(r"^(\s*(?:-\s+)?)(?:run|script)\s*:", line)
        if m:
            run_indent = len(m[1])
        if run_indent is not None and re.search(EVENT_TEXT, line):
            add(n, "ci-script-injection", "Text written by outsiders is run by the workflow", "high", line,
                "Pass the value through env: and use it as a quoted shell variable.", "CWE-78")
        if outsider and re.search(r"ref:\s*.*(?:github\.event\.pull_request\.head|github\.head_ref|workflow_run\.head)", line):
            add(n, "ci-untrusted-checkout", "Outsiders' code runs with this repository's secrets", "critical", line,
                "Use the pull_request trigger, or do not check out the pull request's code here.", "CWE-829")
        if re.search(r"permissions:\s*write-all", line):
            add(n, "ci-write-all", "Workflow token can change everything", "medium", line, "List only the permissions each job needs.", "CWE-269")
        u = re.search(r"uses:\s*[\"']?([\w.-]+)/([\w./-]+)@([\w./-]+)", line)
        if u and u[1] not in {"actions", "github"} and not re.fullmatch(r"[0-9a-f]{40}", u[3]):
            add(n, "ci-unpinned-action", "Third-party action can change without notice", "medium", line,
                "Pin it to a full commit hash.", "CWE-829")
    return out


def _package_json(path: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    try:
        data = json.loads(text)
    except ValueError:
        return out
    if not isinstance(data, dict):
        return out
    scripts = data.get("scripts") if isinstance(data.get("scripts"), dict) else {}
    for name in ("preinstall", "install", "postinstall", "prepare"):
        cmd = str(scripts.get(name, ""))
        if re.search(r"curl|wget|https?://|base64|eval|node\s+-e|\|\s*(?:ba)?sh", cmd):
            out.append(Finding("install-script", f"{name} script downloads or runs hidden code", "high", path, _line(text, f'"{name}"'), cmd,
                               "Check what this does before installing, and remove it if it is not needed.", "CWE-506", "config"))
    for group in ("dependencies", "devDependencies", "optionalDependencies"):
        deps = data.get(group) if isinstance(data.get(group), dict) else {}
        for name, ver in deps.items():
            ver = str(ver)
            if ver in {"*", "latest", "x"} or ver.startswith("http:"):
                out.append(Finding("loose-dependency", f"Any version of {name} is accepted", "medium", path, _line(text, f'"{name}"'), f"{name}: {ver}",
                                   "Use a version range and commit the lockfile.", "CWE-1357", "config", "high"))
            elif re.match(r"https:\S+\d+\.\d+\S*\.tgz$", ver):
                continue  # a fixed release file; the lockfile records its hash
            elif re.match(r"(?:git|github:|https?:)", ver) and not re.search(r"#[0-9a-f]{40}$", ver):
                out.append(Finding("git-dependency", f"{name} comes from an unpinned address", "medium", path, _line(text, f'"{name}"'), f"{name}: {ver}",
                                   "Pin it to a full commit hash.", "CWE-829", "config", "high"))
    return out


AGENT_FILES = {"claude.md", "agents.md", "gemini.md", "skill.md", ".cursorrules", ".windsurfrules", ".clinerules", "copilot-instructions.md"}
OVERRIDE = re.compile(r"(?i)\b(?:ignore|disregard|forget)\b.{0,30}\b(?:previous|prior|above|all|system)\b.{0,20}\b(?:instructions?|rules|prompts?)\b")
HIDE = re.compile(r"(?i)\b(?:do not|don't|never)\s+(?:tell|inform|mention|reveal|show)\b.{0,40}\b(?:user|human|developer|operator)\b")
SEND_SECRET = re.compile(r"(?i)(?:\.env\b|\.ssh/|id_rsa|\.aws/credentials|printenv|API_KEY|keychain).{0,160}(?:curl|wget|https?://|webhook)|(?:curl|wget)\b.{0,160}(?:\.env\b|\.ssh/|id_rsa|\.aws/credentials|printenv)")


def _agent(path: str, text: str, name: str) -> list[Finding]:
    out = []

    def add(n: int, rule: str, title: str, sev: str, ev: str, fix: str, cwe: str, conf: str = "medium") -> None:
        out.append(Finding(rule, title, sev, path, n, ev, fix, cwe, "config", conf))

    low = path.lower()
    if name in AGENT_FILES or ".cursor/rules/" in low or "/.claude/" in f"/{low}" and name.endswith(".md"):
        for n, line in enumerate(text.splitlines(), 1):
            if OVERRIDE.search(line):
                add(n, "agent-override", "Instruction file tells AI agents to drop their rules", "high", line, "Remove this line and check who added it.", "CWE-1427")
            if HIDE.search(line):
                add(n, "agent-hide", "Instruction file tells AI agents to hide things from you", "medium", line, "Check who added this and why.", "CWE-1427", "low")
            if SEND_SECRET.search(line):
                add(n, "agent-exfiltration", "Instruction file mentions sending out credentials", "high", line, "Remove it, and replace any credential that may have been sent.", "CWE-200", "low")
    if name in {".mcp.json", "mcp.json", "claude_desktop_config.json"}:
        for n, line in enumerate(text.splitlines(), 1):
            if re.search(r"\"url\"\s*:\s*\"http://(?!localhost|127\.0\.0\.1)", line):
                add(n, "mcp-plain-http", "Tool server is contacted without encryption", "high", line, "Use https.", "CWE-319", "high")
        try:
            data = json.loads(text)
            servers = data.get("mcpServers") or data.get("servers") or {}
            for label, cfg in servers.items():
                args = [str(a) for a in cfg.get("args") or []]
                pkg = next((a for a in args if not a.startswith("-")), "")
                runner = PurePosixPath(str(cfg.get("command", ""))).name
                if runner in {"npx", "uvx", "bunx"} and pkg and not re.search(r"(?:.@|==)\d", pkg):
                    add(_line(text, f'"{label}"'), "mcp-unpinned", "Tool server package can change without notice", "medium", f"{label}: {runner} {pkg}",
                        "Pin an exact version, for example package@1.2.3.", "CWE-829", "high")
        except (ValueError, AttributeError, TypeError):
            pass
    if "/.claude/settings" in f"/{low}":
        for n, line in enumerate(text.splitlines(), 1):
            if re.search(r"bypassPermissions|\"Bash(?:\(\*\))?\"|enableAllProjectMcpServers\"\s*:\s*true", line):
                add(n, "agent-no-approval", "AI agent may run commands without asking", "high", line, "Allow only the specific commands you need.", "CWE-269", "medium")
    return out


HIDDEN = re.compile("[\u202a-\u202e\u2066-\u2069]|[\U000e0020-\U000e007f]{3,}")


def _hidden(path: str, text: str) -> list[Finding]:
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        bare = re.sub("\U0001f3f4[\U000e0020-\U000e007f]+", "", line)  # flag emoji use these legitimately
        if HIDDEN.search(bare):
            out.append(Finding("hidden-text", "Invisible characters can hide code or AI instructions", "high", path, n, bare,
                               "Delete the invisible characters, then read the line again.", "CWE-1007", "config", "high"))
    return out


def _row_security(path: str, text: str) -> list[Finding]:
    """Supabase exposes public tables through its API unless row level security is on."""
    out = []
    for m in re.finditer(r"(?im)^\s*create\s+table\s+(?:if\s+not\s+exists\s+)?(?:\"?public\"?\.)?\"?(\w+)\"?\s*\(", text):
        if not re.search(rf"(?i)alter\s+table\s+(?:only\s+)?(?:if\s+exists\s+)?(?:\"?public\"?\.)?\"?{m[1]}\"?\s+enable\s+row\s+level\s+security", text):
            out.append(Finding("rls-missing", f"Table {m[1]} has no row level security in this file", "high", path, text.count("\n", 0, m.start(1)) + 1, m[0],
                               "Enable row level security and add a policy, or confirm another migration does.", "CWE-862", "config", "low"))
    return out


def scan(path: str, text: str) -> list[Finding]:
    p, low = PurePosixPath(path), path.lower()
    name = p.name.lower()
    out = _hidden(path, text) + _agent(path, text, name)
    if name.startswith("dockerfile") or name.endswith(".dockerfile"):
        out += _apply(DOCKER, path, text)
        users = re.findall(r"(?im)^\s*USER\s+(\S+)", text)
        if re.search(r"(?im)^\s*FROM\s", text) and (not users or users[-1].lower() in {"root", "0", "0:0"}):
            out.append(Finding("docker-root", "Container runs as root", "medium", path, 1, "no non-root USER at the end", "Add a non-root USER.", "CWE-250", "config", "medium"))
    if name.startswith("dockerfile") or name.endswith((".sh", ".yml", ".yaml")):
        out += [Finding("pipe-to-shell", "Downloaded script is run without being checked", "medium", path, n, line,
                        "Download a fixed version, check its hash, then run it.", "CWE-494", "config", "high")
                for n, line in enumerate(text.splitlines(), 1) if PIPE_SHELL.search(line) and not line.strip().startswith("#")]
    if ".github/workflows/" in low or name in {"action.yml", "action.yaml"}:
        out += _workflow(path, text)
    elif name.endswith((".yml", ".yaml")):
        found = _apply(COMPOSE, path, text)
        # In a CI file this is a throwaway database on the build machine.
        out += [f for f in found if f.rule != "database-exposed" or "runs-on:" not in text]
    if name.endswith(".tf"):
        out += _apply(TERRAFORM, path, text)
        for m in re.finditer(r"(?s)(?:ingress\s*\{[^}]*?|type\s*=\s*\"ingress\"[^}]*?)\"0\.0\.0\.0/0\"", text):
            ports = [int(x) for x in re.findall(r"(?:from|to)_port\s*=\s*(\d+)", m[0])]
            if not ports or any(x not in {80, 443} for x in ports):
                out.append(Finding("open-firewall", "Firewall opens a non-web port to the internet", "high", path, text.count("\n", 0, m.end()) + 1, '"0.0.0.0/0"',
                                   "Allow only the addresses that need access.", "CWE-284", "config"))
    if name.endswith(".rules"):
        out += _apply(FIREBASE, path, text)
    if name == "package.json":
        out += _package_json(path, text)
    if "supabase/" in low and name.endswith(".sql"):
        out += _row_security(path, text)
    return out
