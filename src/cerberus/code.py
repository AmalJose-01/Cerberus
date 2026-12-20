"""Head 1: scan a project folder."""

from __future__ import annotations

import re
import urllib.error
from pathlib import Path

from . import config, deps, files, github, patterns, pycode, secrets
from .model import Finding, Result

IGNORE = re.compile(r"cerberus:\s*ignore\[([\w, -]+)\]")


def run(root: Path, exclude: list[str], online: bool = False, history: bool = False, settings: bool = True) -> Result:
    res = Result(str(root))
    base = root.parent if root.is_file() else root
    packages: dict[deps.Package, str] = {}
    texts: dict[str, list[str]] = {}
    own: dict[str, set[tuple[str, str]] | None] = {}
    skipped: list[str] = []
    for path, text in files.walk(root, exclude, skipped):
        res.files_scanned += 1
        name = path.rsplit("/", 1)[-1].lower()
        env_file = name == ".env" or name.startswith(".env.") or name.endswith(".env")
        template = env_file and name.endswith((".example", ".sample", ".template", ".dist"))
        lockfile = name.endswith((".lock", "-lock.json", "-lock.yaml", "go.sum"))
        found: list[Finding] = []
        if not lockfile:
            found += secrets.scan(path, text, env_file and not template)
            found += patterns.scan(path, text)
            found += config.scan(path, text)
        if name.endswith(".py"):
            try:
                found += pycode.scan(path, text)
            except (SyntaxError, ValueError, RecursionError) as e:
                res.errors.append(f"{path}: Python checks could not run ({type(e).__name__})")
        try:
            for pkg in deps.parse(path, text):
                packages.setdefault(pkg, path)
            own[path] = deps.direct(path, text)
        except (ValueError, AttributeError, TypeError, KeyError) as e:
            res.errors.append(f"{path}: dependencies could not be read ({type(e).__name__})")
        if secrets.TEST_PATH.search(path):
            for f in found:
                if f.head == "code" and f.rule != "secret":  # test code is not deployed
                    f.severity, f.confidence = "low", "low"
        if found:
            texts[path] = text.splitlines()
        res.findings += found

    # A secret in a file git ignores is where it belongs, so report it only as information.
    for path in files.ignored(base, sorted({f.path for f in res.findings if f.rule == "secret"})):
        for f in res.findings:
            if f.rule == "secret" and f.path == path:
                f.severity, f.fix = "info", "This file is ignored by git, so the secret is not published. Keep it that way."

    if history:
        if files.has_git(base):
            seen: set[str] = set()
            try:
                for commit, path, line in files.history_lines(base):
                    for name, sev, conf, value in secrets.find(line):
                        if conf == "high" and value not in seen:
                            seen.add(value)
                            res.findings.append(Finding("secret-in-history", f"{name} in an old commit", sev, path, 0, f"commit {commit[:12]}: {secrets.mask(value)}",
                                                        "Revoke it: deleting the file does not remove it from git history.", "CWE-798", confidence=conf))
            except RuntimeError as e:
                res.errors.append(str(e))
        else:
            res.errors.append("History was requested, but this is not a git repository")

    if online:
        try:
            res.findings += deps.lookup(packages, res.notes, own)
            res.notes.append(f"Checked {len(packages)} dependencies against osv.dev")
        except (OSError, ValueError, KeyError, urllib.error.URLError) as e:
            res.errors.append(f"Dependency lookup failed: {e}")
        if settings:
            github.check(base, res)
    elif packages:
        res.notes.append(f"{len(packages)} dependencies were not checked for known vulnerabilities (add --online)")

    kept = []
    for f in res.findings:
        lines = texts.get(f.path, [])
        marker = IGNORE.search(lines[f.line - 1]) if 0 < f.line <= len(lines) else None
        if marker and f.rule in {x.strip() for x in marker[1].split(",")}:
            res.suppressed += 1
        else:
            f.evidence = secrets.redact(f.evidence)
            kept.append(f)
    res.findings = kept
    res.errors += skipped
    res.sort()
    return res
