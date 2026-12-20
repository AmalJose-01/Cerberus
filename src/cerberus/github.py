"""Check the settings of a project's GitHub repository. It only reads, through the user's own `gh` sign-in."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from urllib.parse import quote, urlsplit

from . import files
from .model import Finding, Result, clean

REMOTE = re.compile(r"(?:https://(?:[^/@\s]+@)?github\.com/|(?:ssh://)?git@github\.com[:/])([\w-]+)/([\w.-]+?)(?:\.git)?/?", re.ASCII)
SKIPPED = "GitHub settings were NOT checked: "


class Failed(Exception):
    """GitHub gave no usable answer."""


class SignedOut(Failed):
    """`gh` has no sign-in to use."""


def repository(root: Path) -> tuple[str, str] | None:
    """Owner and name, if the project's `origin` is on github.com."""
    if not files.has_git(root):
        return None
    p = subprocess.run([*files.GIT, "-C", str(root), "config", "--get", "remote.origin.url"], capture_output=True, check=False, env=files.git_env())
    m = REMOTE.fullmatch(p.stdout.decode("utf-8", "replace").strip())
    return (m[1], m[2]) if m and m[2] not in {".", ".."} else None


def _program(root: Path) -> str | None:
    """Where `gh` is. Never one from the scanned project, which Windows could otherwise pick."""
    found = shutil.which("gh")
    if not found:
        return None
    path = Path(found).resolve()
    return None if path.is_relative_to(root.resolve()) else str(path)


def _get(gh: str, path: str) -> tuple[int, object]:
    """One GET request. Returns the status and the decoded answer."""
    cmd = [gh, "api", "--hostname", "github.com", "--method", "GET", "--include", path]
    env = {k: v for k, v in os.environ.items() if k not in {"GH_DEBUG", "DEBUG"}} | {"GH_PROMPT_DISABLED": "1", "NO_COLOR": "1"}
    try:
        p = subprocess.run(cmd, capture_output=True, check=False, timeout=30, env=env, cwd=Path.home(), stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        raise Failed("GitHub took too long to answer") from None
    except OSError as e:
        raise Failed(f"gh could not start ({e.strerror})") from None
    head, _, body = p.stdout.decode("utf-8", "replace").replace("\r\n", "\n").partition("\n\n")
    m = re.match(r"HTTP/[\d.]+ (\d{3})", head)
    if not m and p.returncode == 4:  # how gh says that nobody is signed in
        raise SignedOut("you are not signed in to GitHub")
    if not m:
        raise Failed("no answer from GitHub")
    try:
        return int(m[1]), json.loads(body) if body.strip() else None
    except ValueError:
        raise Failed("GitHub's answer could not be read") from None


def _message(data: object) -> str:
    return str(data.get("message", "")) if isinstance(data, dict) else ""


def check(root: Path, res: Result) -> None:
    """Add findings to `res`. Anything that could not be checked becomes a note or an error, never silence."""
    repo = repository(root)
    if not repo:
        res.notes.append(SKIPPED + "this project's origin is not on github.com")
        return
    gh = _program(root)
    if not gh:
        res.notes.append(SKIPPED + "install GitHub's free tool from https://cli.github.com, then run: gh auth login")
        return
    try:
        status, info = _get(gh, f"repos/{repo[0]}/{repo[1]}")
    except SignedOut:
        res.notes.append(SKIPPED + "sign in first by running: gh auth login")
        return
    except Failed as e:
        res.errors.append(f"{SKIPPED}{e}")
        return
    if status == 401:
        res.notes.append(SKIPPED + "your GitHub sign-in has ended. Run: gh auth login")
        return
    if status == 404:
        res.notes.append(SKIPPED + f"your GitHub account cannot see {repo[0]}/{repo[1]}")
        return
    full = info.get("full_name") if status == 200 and isinstance(info, dict) else None
    if not isinstance(full, str) or not re.fullmatch(r"[\w-]+/[\w.-]+", full, re.ASCII):
        res.errors.append(f"{SKIPPED}unexpected answer from GitHub ({status})")
        return
    if not (info.get("permissions") or {}).get("admin"):
        res.notes.append(SKIPPED + f"only an admin of {full} can read them")
        return
    _Check(gh, full, info, res).run()


class _Check:
    def __init__(self, gh: str, full: str, info: dict, res: Result) -> None:
        self.gh, self.full, self.info, self.res = gh, full, info, res
        self.public = info.get("private") is False

    def add(self, rule: str, title: str, severity: str, page: str, evidence: str, fix: str) -> None:
        self.res.findings.append(Finding(rule, title, severity, f"https://github.com/{self.full}/{page}".rstrip("/"), 0, evidence, fix, head="github", confidence="high"))

    def get(self, path: str) -> tuple[int, object]:
        return _get(self.gh, f"repos/{self.full}/{path}")

    def listing(self, path: str) -> list[dict]:
        """Up to 100 entries, which is plenty for the settings read here."""
        status, data = self.get(f"{path}{'&' if '?' in path else '?'}per_page=100")
        if status != 200 or not isinstance(data, list):
            raise Failed(f"GitHub answered {status}")
        return [x for x in data if isinstance(x, dict)]

    def run(self) -> None:
        checks = [("who has access", self.people), ("Dependabot alerts", self.dependabot), ("secret scanning", self.secrets), ("branch protection", self.branch),
                  ("workflow permissions", self.workflows), ("deploy keys", self.keys), ("webhooks", self.hooks), ("self-hosted runners", self.runners)]
        self.others = 0
        done = 0
        for name, check in checks:
            try:
                check()
                done += 1
            except (Failed, AttributeError, KeyError, TypeError, ValueError) as e:
                self.res.errors.append(f"GitHub {name} could not be checked ({e if isinstance(e, Failed) else 'unexpected answer'})")
        self.res.notes.append(f"Checked {done} of {len(checks)} kinds of GitHub settings for {self.full}, which is {'public' if self.public else 'private'}")

    def people(self) -> None:
        owner = str(self.info["owner"]["login"])
        people = [p for p in self.listing("collaborators") if p.get("login") != owner]
        able = [str(p["login"]) for p in people if (p.get("permissions") or {}).get("push")]
        self.others = len(able)
        if able:
            self.add("github-access", f"Other people who can change this repository: {len(able)}", "info", "settings/access",
                     ", ".join(able), "Remove anyone who no longer needs access.")

    def dependabot(self) -> None:
        status, data = self.get("vulnerability-alerts")
        if status == 404 and "disabled" in _message(data):
            self.add("github-dependabot-off", "Dependabot alerts are off", "medium", "settings/security_analysis", "Dependabot alerts: off", "Turn on Dependabot alerts.")
        elif status != 204:
            raise Failed(f"GitHub answered {status}")

    def secrets(self) -> None:
        # hide_secret keeps the secret itself out of the answer
        status, data = self.get("secret-scanning/alerts?state=open&hide_secret=true&per_page=100")
        if status == 200 and isinstance(data, list):
            if data:
                kinds = sorted({str(x.get("secret_type_display_name") or x.get("secret_type")) for x in data})
                self.add("github-secret-alerts", f"GitHub found passwords or keys in this repository: {len(data)}{'+' if len(data) == 100 else ''}", "high",
                         "security/secret-scanning", ", ".join(kinds), "Make new keys and turn off the old ones.")
        elif not (status in {403, 404} and "disabled" in _message(data)):
            raise Failed(f"GitHub answered {status}")
        elif self.public:  # for private repositories this is a paid extra
            self.add("github-secret-scanning-off", "GitHub secret scanning is off", "medium", "settings/security_analysis", "secret scanning: off", "Turn on Secret Protection.")
        push = ((self.info.get("security_and_analysis") or {}).get("secret_scanning_push_protection") or {}).get("status")
        if self.public and status == 200 and push == "disabled":
            self.add("github-push-protection-off", "GitHub does not stop you from pushing passwords", "low", "settings/security_analysis", "push protection: off", "Turn on Push protection.")

    def branch(self) -> None:
        name = str(self.info["default_branch"])
        place = quote(name, safe="")
        status, data = self.get(f"branches/{place}/protection")
        if status == 403 and "Upgrade" in _message(data):
            self.add("github-branch-plan", f"The {clean(name, 60)} branch cannot be protected on your GitHub plan", "info", "settings/branches", "branch protection: not available",
                     "GitHub offers this for private repositories only on a paid plan. Until then, check your changes before you push.")
            return
        rules: set[str] = set()
        if status == 200:
            for key, rule in (("allow_force_pushes", "non_fast_forward"), ("allow_deletions", "deletion")):
                if not data[key]["enabled"]:
                    rules.add(rule)
        elif status != 404 or "not protected" not in _message(data):  # an empty repository has no branch yet
            if status == 404 and "Branch not found" in _message(data):
                return
            raise Failed(f"GitHub answered {status}")
        status, data = self.get(f"rules/branches/{place}?per_page=100")
        if status != 200 or not isinstance(data, list):
            raise Failed(f"GitHub answered {status}")
        rules |= {str(x.get("type")) for x in data}
        if missing := {"non_fast_forward", "deletion"} - rules:
            what = " or ".join(text for rule, text in (("non_fast_forward", "overwritten"), ("deletion", "deleted")) if rule in missing)
            self.add("github-branch-open", f"The {clean(name, 60)} branch can be {what}", "medium" if self.others else "low", "settings/rules",
                     "missing rules: " + ", ".join(sorted(missing)), "Add a rule that blocks force pushes and deletion.")

    def workflows(self) -> None:
        status, data = self.get("actions/permissions")
        if status != 200:
            raise Failed(f"GitHub answered {status}")
        if not data["enabled"]:
            return
        status, data = self.get("actions/permissions/workflow")
        if status != 200:
            raise Failed(f"GitHub answered {status}")
        if data["default_workflow_permissions"] != "read":
            self.add("github-workflow-write", "Workflows can change your repository by default", "medium", "settings/actions", "default workflow permissions: write",
                     "Choose read-only workflow permissions.")
        if data["can_approve_pull_request_reviews"]:
            self.add("github-workflow-approve", "Workflows can approve pull requests", "low", "settings/actions", "workflows can approve pull requests",
                     "Untick \"Allow GitHub Actions to create and approve pull requests\", unless you need it.")

    def keys(self) -> None:
        writable = [str(k.get("title")) for k in self.listing("keys") if not k["read_only"]]
        if writable:
            self.add("github-deploy-key", f"Deploy keys that can change your code: {len(writable)}", "medium", "settings/keys", ", ".join(writable),
                     "Delete keys you do not use. Replace the others with read-only keys if possible.")

    def hooks(self) -> None:
        for hook in self.listing("hooks"):
            config = hook["config"]
            if not hook.get("active", True) or not config.get("url"):
                continue
            url = urlsplit(str(config["url"]))
            host = clean(url.hostname or "unknown", 100)  # the rest of the address can hold a token
            if url.scheme != "https" or str(config.get("insecure_ssl", "0")) == "1":
                self.add("github-hook-insecure", f"Webhook to {host} is not sent safely", "medium", "settings/hooks", f"webhook {hook.get('id')} to {host}",
                         "Use an https address and turn on SSL verification.")
            if not config.get("secret"):
                self.add("github-hook-unsigned", f"Webhook to {host} has no secret", "low", "settings/hooks", f"webhook {hook.get('id')} to {host}",
                         "Set a secret, and check the signature in the app that receives it.")

    def runners(self) -> None:
        status, data = self.get("actions/runners")
        if status != 200:
            raise Failed(f"GitHub answered {status}")
        if data["total_count"] and self.public:
            self.add("github-public-runner", "A public repository runs workflows on your own computer", "high", "settings/actions/runners", f"self-hosted runners: {data['total_count']}",
                     "Remove your own runners and use GitHub's.")
