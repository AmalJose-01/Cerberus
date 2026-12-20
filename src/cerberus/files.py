"""Reading a project that may be hostile: no symlinks, no repo-controlled programs."""

from __future__ import annotations

import os
import shutil
import subprocess
from collections.abc import Iterator
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "dist", "build", ".next", "__pycache__", "vendor", "target",
             ".tox", ".mypy_cache", ".pytest_cache", ".ruff_cache", "coverage", "Pods", ".gradle", "site-packages"}
MAX_BYTES = 2_000_000

# A repository's own .git/config can name programs for git to run. Turn those off.
GIT = ["git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "log.showSignature=false",
       "-c", "core.pager=cat", "-c", "protocol.allow=never"]


def git_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    return env | {"GIT_NO_LAZY_FETCH": "1", "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0"}


def has_git(root: Path) -> bool:
    if not shutil.which("git"):
        return False
    p = subprocess.run([*GIT, "-C", str(root), "rev-parse", "--is-inside-work-tree"], capture_output=True, check=False, env=git_env())
    return p.returncode == 0


def ignored(root: Path, paths: list[str]) -> set[str]:
    """Which of these paths git ignores (and so would not publish)."""
    if not paths or not has_git(root):
        return set()
    p = subprocess.run([*GIT, "-C", str(root), "check-ignore", "-z", "--stdin"], input="\0".join(paths).encode(),
                       capture_output=True, check=False, env=git_env())
    return {os.fsdecode(x) for x in p.stdout.split(b"\0") if x}


def walk(root: Path, exclude: list[str], skipped: list[str]) -> Iterator[tuple[str, str]]:
    """Yield (relative path, text). Files that cannot be covered are added to `skipped`."""
    if root.is_file():
        entries = [(str(root.parent), [], [root.name])]
        base = root.parent
    else:
        entries = os.walk(root, followlinks=False, onerror=lambda e: skipped.append(f"{e.filename}: unreadable"))
        base = root
    for folder, dirs, names in entries:
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not (Path(folder) / d).is_symlink())
        for name in sorted(names):
            full = Path(folder) / name
            rel = full.relative_to(base).as_posix()
            if any(Path(rel).match(g) or rel.startswith(g.rstrip("/") + "/") for g in exclude):
                continue
            if full.is_symlink() or not full.is_file():
                continue
            try:
                if full.stat().st_size > MAX_BYTES:
                    if not name.endswith((".png", ".jpg", ".jpeg", ".gif", ".webp", ".pdf", ".mp4", ".zip", ".woff2", ".ico", ".svg")):
                        skipped.append(f"{rel}: larger than {MAX_BYTES // 1_000_000} MB")
                    continue
                data = full.read_bytes()
            except OSError as e:
                skipped.append(f"{rel}: {e.strerror}")
                continue
            if b"\0" in data[:8192]:
                continue
            yield rel, data.decode("utf-8", "replace")


def history_lines(root: Path) -> Iterator[tuple[str, str, str]]:
    """Yield (commit, path, added line) for every commit reachable from any ref."""
    cmd = [*GIT, "-C", str(root), "log", "--all", "-p", "-U0", "--no-color", "--no-ext-diff", "--no-textconv",
           "--format=commit %H"]
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=git_env()) as p:
        commit = path = ""
        assert p.stdout
        in_hunk = False
        for raw in p.stdout:
            line = raw.decode("utf-8", "replace").rstrip("\n")
            if line.startswith("commit ") and len(line) == 47:
                commit, in_hunk = line[7:], False
            elif line.startswith("diff --git "):
                in_hunk = False
            elif line.startswith("@@"):
                in_hunk = True
            elif not in_hunk and line.startswith("+++ b/"):
                path = line[6:]
            elif in_hunk and line.startswith("+"):
                yield commit, path, line[1:]
    if p.returncode:
        raise RuntimeError("git log failed, so history was not fully scanned")
