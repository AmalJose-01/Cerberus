"""Turn raw findings into a short list of things to do, in plain words."""

from __future__ import annotations

import os
import re
import shlex
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from .model import Finding, Result
from .secrets import TEST_PATH

SECTIONS = [("FIX FIRST", {"critical", "high"}), ("FIX SOON", {"medium"}), ("WHEN YOU HAVE TIME", {"low"}), ("GOOD TO KNOW", {"info"})]
SURE = {"high": "Yes, very likely real", "medium": "Probably real, but check it", "low": "Not sure, this may be a false alarm"}

WHY = {
    "secret": "Anyone who can see this code can copy the password or key and use it.",
    "secret-in-history": "The key was deleted, but anyone with the repository can still find it in old commits.",
    "secret-in-browser": "Every visitor to the site can read this key.",
    "sql-injection": "An attacker could type database commands into your app to read, change or delete data.",
    "sql-error": "An attacker could probably read or change your database through this page.",
    "nosql-injection": "An attacker could send a special value to skip checks, such as logging in without a password.",
    "command-injection": "An attacker could run their own commands on your server.",
    "code-injection": "An attacker could make your app run their own code.",
    "template-injection": "An attacker could make your server run their own code through the page template.",
    "file-inclusion": "An attacker could make your server load and run a file they choose.",
    "unsafe-deserialization": "Specially made data could run an attacker's code when it is loaded.",
    "unsafe-yaml": "A specially made YAML file could run an attacker's code.",
    "ssrf": "An attacker could use your server to reach private systems behind it.",
    "path-traversal": "An attacker could reach files they should not, such as your settings.",
    "open-redirect": "A link to your site could send people to a fake login page.",
    "xss": "If the text comes from a user, they could run a script in other people's browsers.",
    "reflected-xss": "A link to your site could run an attacker's script in a visitor's browser.",
    "mass-assignment": "A user could change fields they should not, such as making themselves an admin.",
    "jwt-unverified": "An attacker could make a fake login token and act as any user.",
    "weak-random": "An attacker may be able to guess this value.",
    "weak-password-hash": "If the database leaks, these passwords can be cracked quickly.",
    "tls-off": "Someone on the network could read or change this traffic.",
    "bad-certificate": "Visitors will see a warning, and cannot be sure the site is yours.",
    "no-https": "Someone on the network could read passwords and change pages.",
    "cors-any": "Another website could read data from yours while your user is logged in.",
    "debug-on": "Debug mode shows internal details, and can let an attacker run code.",
    "cookie-flags": "The login cookie is easier to steal.",
    "token-storage": "If a bad script ever gets into your page, it can copy the login token.",
    "electron-unsafe": "A bad script in the window could take over the computer.",
    "exposed-file": "Anyone on the internet can open this file.",
    "source-map": "Anyone can read your original source code.",
    "directory-listing": "Anyone can browse the files in this folder.",
    "ci-script-injection": "A stranger could run commands in your GitHub workflow by writing a special title or comment.",
    "ci-untrusted-checkout": "A stranger's pull request could steal your repository's secrets.",
    "ci-unpinned-action": "If the action's owner is hacked, the attacker's code runs in your workflow and can read its secrets.",
    "ci-write-all": "If one step is hacked, the attacker can change your whole repository.",
    "pipe-to-shell": "If that website is hacked, its script runs on your machine.",
    "docker-root": "If the app is hacked, the attacker has full control inside the container.",
    "docker-socket": "If the app is hacked, the attacker can take over the whole server.",
    "container-privileged": "If the app is hacked, the attacker can take over the whole server.",
    "database-exposed": "Other computers may be able to connect to your database.",
    "public-database": "Anyone on the internet can try to log in to your database.",
    "public-bucket": "Anyone on the internet can open the files in this storage.",
    "open-firewall": "Anyone on the internet can try to connect to this service.",
    "open-database": "Anyone can read or change this data without logging in.",
    "rls-missing": "Anyone with your app's public key may be able to read every row.",
    "iam-wildcard": "If this account is hacked, the attacker can do everything.",
    "install-script": "This runs by itself when someone installs the project.",
    "loose-dependency": "A new, possibly harmful version could be installed without you noticing.",
    "git-dependency": "The code at that address could change without you noticing.",
    "mcp-unpinned": "A new, possibly harmful version could run on your computer without you noticing.",
    "mcp-plain-http": "Someone on the network could read or change what your AI agent sees.",
    "agent-override": "Someone may be trying to take control of AI tools that read this project.",
    "agent-hide": "Someone may be trying to make AI tools act without you knowing.",
    "agent-exfiltration": "An AI tool that follows this could send your passwords to someone else.",
    "agent-no-approval": "A mistake or a trick could make the AI agent run a harmful command.",
    "hidden-text": "The code may do something different from what you see on screen.",
    "github-access": "Each of these accounts can change your code. If one is hacked, so is your project.",
    "github-dependabot-off": "GitHub will not warn you when a package you use becomes unsafe.",
    "github-secret-alerts": "Anyone who can see the repository can copy them and use them.",
    "github-secret-scanning-off": "GitHub will not warn you when a password or key is in your code.",
    "github-push-protection-off": "A password can become public before you notice.",
    "github-branch-plan": "A mistaken push can overwrite your main code.",
    "github-branch-open": "A mistake or a hacked account could wipe out your main code.",
    "github-workflow-write": "If one workflow step is hacked, the attacker can change your code.",
    "github-workflow-approve": "A hacked workflow could approve its own harmful change.",
    "github-deploy-key": "Anyone who gets a copy of the key can change your code.",
    "github-hook-insecure": "Someone on the network could read or change what GitHub sends there.",
    "github-hook-unsigned": "Anyone could send fake messages that look like they come from GitHub.",
    "github-public-runner": "A stranger's pull request could run commands on that computer.",
    "malicious-package": "This package is known to be harmful. It may already have stolen passwords from this computer.",
}

# What to do, step by step. {fix} is the advice for that exact line. Rules not listed here show only that advice.
STEPS = {
    "secret": ["Check if the value is real. If it is only an example, change it to something like <your-password>.",
               "If it is real, make a new one now and turn off the old one. Deleting the line is not enough.", "Keep the new one in a .env file that git ignores."],
    "secret-in-history": ["Make a new key now and turn off the old one.", "Keep the new one in a .env file that git ignores.", "You do not need to rewrite git history once the old key is off."],
    "secret-in-browser": ["Make a new key and turn off the old one.", "Use the new key only in server code.", "Let the browser ask your server, not the other service."],
    "sql-injection": ["Take the value out of the SQL text.", "{fix}", "Test it by typing a single quote (') in that field. It should not cause an error."],
    "sql-error": ["Find the query behind this page.", "{fix}", "Run this scan again."],
    "nosql-injection": ["{fix}", "Reject anything that is not plain text or a number."],
    "command-injection": ["{fix}", "Accept only values you expect, such as names from a fixed list."],
    "ssrf": ["Make a list of the sites your server may contact.", "Refuse every other address.", "{fix}"],
    "path-traversal": ["{fix}", "Refuse names that contain .. or start with /."],
    "xss": ["Check if this text can come from a user.", "{fix}"],
    "mass-assignment": ["List the fields a user may change.", "{fix}"],
    "cors-any": ["{fix}", "Do not use * together with login cookies."],
    "token-storage": ["Have the server send the token in a cookie with HttpOnly, Secure and SameSite.", "Remove the localStorage lines.", "Protect forms against requests from other sites (CSRF)."],
    "cookie-flags": ["{fix}", "Log in again and check that it still works."],
    "exposed-file": ["{fix}", "Open the address again. It should show \"not found\"."],
    "ci-unpinned-action": ["Open the action's page on GitHub and find the version you use.", "Copy its full commit hash (40 characters).", "Replace the version with it: uses: owner/action@HASH"],
    "ci-script-injection": ["Put the value in env: for that step.", "Use it in the command as \"$NAME\", with the quotes."],
    "docker-root": ["Add a user in the Dockerfile: RUN useradd -m app", "Add this before the last command: USER app", "Build and run it again to check file access."],
    "database-exposed": ["Change the port line to 127.0.0.1:PORT:PORT.", "Start the containers again."],
    "rls-missing": ["Run: alter table NAME enable row level security;", "Add a policy so people see only their own rows.", "Log in as two users and check that each sees only their own data."],
    "github-dependabot-off": ["Open the page shown under Where.", "Next to \"Dependabot alerts\", click Enable. It is free."],
    "github-secret-alerts": ["Open the page shown under Where to see them.", "{fix}", "Close each alert as revoked."],
    "github-secret-scanning-off": ["Open the page shown under Where.", "Next to \"Secret Protection\", click Enable. It is free for public repositories."],
    "github-push-protection-off": ["Open the page shown under Where.", "Next to \"Push protection\", click Enable."],
    "github-branch-open": ["Open the page shown under Where and add a branch ruleset.", "Set it to Active and choose the default branch.", "Tick \"Restrict deletions\" and \"Block force pushes\", then save."],
    "github-workflow-write": ["Open the page shown under Where.", "Under \"Workflow permissions\", choose the read-only option and save.", "If a workflow then fails, give only that one the permission it needs."],
    "malicious-package": ["Remove the package now.", "Change every password and key used on this computer.", "Check your accounts for activity you do not know."],
}


@dataclass
class Item:
    severity: str
    title: str
    why: str
    fix: str
    confidence: str
    findings: list[Finding] = field(default_factory=list)
    command: str = ""
    places: list[str] = field(default_factory=list)
    steps: list[str] = field(default_factory=list)


def where(f: Finding) -> str:
    return f"{f.path}:{f.line}" if f.line and f.head != "dependency" else f.path


def _steps(found: list[Finding]) -> list[str]:
    f = found[0]
    if f.head == "code" and all(TEST_PATH.search(x.path) for x in found):
        if f.rule == "secret":
            return ["If it was made up for testing, there is nothing to do.", "If it is real, make a new one now and turn off the old one."]
        return ["This is test code, so it is not urgent.", f.fix]
    return [s.replace("{fix}", f.fix) for s in STEPS.get(f.rule, ["{fix}"])]


def _version(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", re.split(r"[-+]", v)[0]))


def _target(found: list[Finding]) -> tuple[str, bool]:
    """The lowest version that fixes every problem which has a fix, and whether all have one."""
    best, complete = "", True
    for f in found:
        now = _version(f.package_version)
        newer = [v for v in f.fixed_in if _version(v) > now]
        stable = [v for v in newer if not re.search(r"-|\d[a-z]", v)] or newer
        if not stable:
            complete = False
            continue
        first = min(stable, key=_version)
        if not best or _version(first) > _version(best):
            best = first
    return best, complete


def _command(path: str, package: str = "", version: str = "") -> str:
    """A command to copy. Names come from the scanned project, so anything unusual gets no command."""
    p = PurePosixPath(path)
    if not re.fullmatch(r"(?:@?[\w.-]+(?:/[\w.-]+)?)?", package) or package.startswith("-") or not re.fullmatch(r"[\w.+-]*", version):
        return ""
    place = str(p.parent)
    if os.name == "nt":  # Command Prompt knows only double quotes
        if not re.fullmatch(r"[\w./ -]+", place):
            return ""
        quoted = f'"{place}"' if " " in place else place
    else:
        quoted = shlex.quote(place)
    folder = f"cd {quoted} && " if place != "." else ""
    if p.name == "package-lock.json":
        return folder + (f"npm install {package}@{version}" if package else "npm audit fix")
    if p.name == "yarn.lock" and package:
        return folder + f"yarn upgrade {package}@{version}"
    if p.name == "pnpm-lock.yaml":
        return folder + (f"pnpm update {package}@{version}" if package else "pnpm audit --fix")
    return ""


def _problems(n: int) -> str:
    return "1 known security problem" if n == 1 else f"{n} known security problems"


def _dependency(found: list[Finding]) -> Item:
    f = max(found, key=lambda x: x.rank)
    version, complete = _target(found)
    title = f"Old package: {f.package} {f.package_version}"
    why = f"It has {_problems(len(found))} that attackers can look up."
    if not version and f.package == "xlsx":
        return Item(f.severity, title, why, "Install it from the maker's site.", "high", found,
                    steps=["The fixed version is not on npm. Open https://cdn.sheetjs.com and follow the install steps there (0.20.2 or newer).", "Test reading a spreadsheet."])
    if not version:
        return Item(f.severity, title, why, "No fixed version is listed.", "high", found,
                    steps=["No fixed version is listed here. Check the maker's website for one.", "If there is none, change to another package."])
    big = _version(version)[:1] != _version(f.package_version)[:1]
    steps = [f"Update to {version} or newer.", "This is a big version change, so read its upgrade notes and test your app." if big else "Test your app."]
    if not complete:
        steps.append("Some of the problems have no fix yet, so check again later.")
    return Item(f.severity, title, why, steps[0], "high", found, _command(f.path, f.package, version), steps=steps)


def _indirect(path: str, found: list[Finding]) -> Item:
    found = sorted(found, key=lambda x: -x.rank)
    names = list(dict.fromkeys(f.package for f in found))
    shown = ", ".join(names[:8]) + (f" and {len(names) - 8} more" if len(names) > 8 else "")
    many = len(names) != 1
    return Item(found[0].severity, f"{len(names)} old background package{'s' if many else ''}",
                f"Your other packages brought {'these' if many else 'this'} in: {shown}. Together: {_problems(len(found))}.",
                "Update them.", "high", found, _command(path), [path], ["Remove packages you do not use.", "Update the rest with your package manager's fix command.", "Test your app."])


def items(r: Result) -> list[Item]:
    packages: dict[tuple, list[Finding]] = {}
    indirect: dict[str, list[Finding]] = {}
    groups: dict[tuple, list[Finding]] = {}
    hidden: list[Finding] = []
    for f in r.findings:
        if f.rule == "vulnerable-dependency" and f.package:
            if f.direct:
                packages.setdefault((f.path, f.package, f.package_version), []).append(f)
            else:
                indirect.setdefault(f.path, []).append(f)
        elif f.rule == "secret" and f.severity == "info":
            hidden.append(f)
        else:
            groups.setdefault((f.rule, f.title, f.severity, f.fix, f.confidence), []).append(f)
    out = []
    for g in groups.values():
        why, steps = WHY.get(g[0].rule, ""), _steps(g)
        if g[0].rule == "ai-review" and " Fix: " in g[0].fix:
            why, _, fix = g[0].fix.rpartition(" Fix: ")
            steps = [fix]
        out.append(Item(g[0].severity, g[0].title, why, g[0].fix, g[0].confidence, g, steps=steps))
    out += [_dependency(g) for g in packages.values()] + [_indirect(p, g) for p, g in indirect.items()]
    if hidden:
        paths = list(dict.fromkeys(f.path for f in hidden))
        out.append(Item("info", f"{len(hidden)} secrets are in files that git ignores", "This is the right place for them. They are not uploaded with your code.",
                        "Nothing to do. Never share these files.", "high", hidden, places=paths))
    for i in out:
        i.steps = i.steps or [i.fix]
        i.places = i.places or list(dict.fromkeys(where(f) for f in i.findings))
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    return sorted(out, key=lambda i: (rank[i.severity], i.findings[0].rule == "vulnerable-dependency", {"high": 0, "medium": 1, "low": 2}[i.confidence]))


def sections(r: Result) -> list[tuple[str, list[tuple[int, Item]]]]:
    numbered = list(enumerate(items(r), 1))
    return [(name, part) for name, levels in SECTIONS if (part := [(n, i) for n, i in numbered if i.severity in levels])]
