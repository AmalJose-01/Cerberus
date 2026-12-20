"""Known vulnerabilities in dependencies, looked up at osv.dev.

Sends package names and versions, never source code. Runs only with --online.
"""

from __future__ import annotations

import json
import re
import tomllib
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import PurePosixPath

from .model import Finding

Package = tuple[str, str, str]  # ecosystem, name, version
API = "https://api.osv.dev/v1"
MAX_DETAILS = 1500
# Fixed only on the maker's own site, which the advisory says in its text but not in its version data.
FIXED_ELSEWHERE = {"GHSA-4r6h-8v6p-xvw6": (0, 19, 3), "GHSA-5pgg-2g8v-p4x9": (0, 20, 2)}


def parse(path: str, text: str) -> list[Package]:
    """Raises ValueError (including JSON and TOML errors) for a broken lockfile."""
    name = PurePosixPath(path).name
    out: list[Package] = []
    if name == "package-lock.json":
        data = json.loads(text)
        for key, info in (data.get("packages") or {}).items():
            if "node_modules/" in key and info.get("version") and not info.get("link"):
                out.append(("npm", info.get("name") or key.rsplit("node_modules/", 1)[1], info["version"]))
        if not out:
            stack = [data.get("dependencies") or {}]
            while stack:
                for pkg, info in stack.pop().items():
                    if info.get("version"):
                        out.append(("npm", pkg, info["version"]))
                    stack.append(info.get("dependencies") or {})
    elif name == "pnpm-lock.yaml":
        out += [("npm", m[1], m[2]) for m in re.finditer(r"(?m)^  ['\"]?/?((?:@[^/@\s]+/)?[^/@\s'\"]+)[@/](\d[\w.+-]*)", text)]
    elif name == "yarn.lock":
        out += [("npm", m[1], m[2]) for m in re.finditer(r"(?m)^\"?((?:@[^/@\s]+/)?[^@\s\"]+)@[^\n]*:\n  version:? \"?([^\s\"]+)", text)]
    elif name in {"poetry.lock", "uv.lock", "Cargo.lock"}:
        eco = "crates.io" if name == "Cargo.lock" else "PyPI"
        out += [(eco, p["name"], p["version"]) for p in tomllib.loads(text).get("package", []) if "version" in p]
    elif re.fullmatch(r"requirements.*\.txt", name):
        out += [("PyPI", m[1], m[2]) for m in re.finditer(r"(?m)^\s*([A-Za-z0-9._-]+)(?:\[[^\]]*\])?\s*==\s*([\w.+!-]+)", text)]
    elif name == "go.mod":
        out += [("Go", m[1], m[2]) for m in re.finditer(r"(?m)^\s*(?:require\s+)?([\w.-]+\.[\w./-]+)\s+v([\w.+-]+)", text)]
    return out


def direct(path: str, text: str) -> set[tuple[str, str]] | None:
    """(name, version) of packages the project asks for itself. None if the file does not say."""
    if PurePosixPath(path).name != "package-lock.json":
        return None
    packages = json.loads(text).get("packages") or {}
    if "" not in packages:
        return None
    out = set()
    for key, info in packages.items():
        if "node_modules/" in key:
            continue  # only the project itself and its workspaces
        for group in ("dependencies", "devDependencies", "optionalDependencies"):
            for name in info.get(group) or {}:
                at = packages.get(f"{key}/node_modules/{name}") or packages.get(f"node_modules/{name}") or {}
                out.add((name, at.get("version", "")))
    return out


def _call(url: str, body: dict | None = None) -> dict:
    req = urllib.request.Request(url, json.dumps(body).encode() if body else None, {"Content-Type": "application/json", "User-Agent": "cerberus-scanner"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def lookup(packages: dict[Package, str], notes: list[str], own: dict[str, set[tuple[str, str]] | None] | None = None) -> list[Finding]:
    """`packages` maps each package to the file that listed it. Network errors are raised."""
    items = list(packages)
    hits: list[tuple[Package, str]] = []
    for i in range(0, len(items), 500):
        chunk = items[i: i + 500]
        queries = [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in chunk]
        for pkg, res in zip(chunk, _call(f"{API}/querybatch", {"queries": queries})["results"], strict=True):
            if res.get("next_page_token"):
                notes.append(f"{pkg[1]} {pkg[2]} has more advisories than were listed")
            hits += [(pkg, v["id"]) for v in res.get("vulns") or []]
    ids = sorted({i for _, i in hits})
    if len(ids) > MAX_DETAILS:
        notes.append(f"Details were fetched for {MAX_DETAILS} of {len(ids)} advisories; the rest are rated medium")
    with ThreadPoolExecutor(8) as pool:
        details = dict(zip(ids, pool.map(lambda i: _call(f"{API}/vulns/{i}"), ids[:MAX_DETAILS]), strict=False))
    out, seen = [], set()
    for pkg, vid in hits:
        eco, name, ver = pkg
        d = details.get(vid, {})
        if d.get("withdrawn"):
            continue
        if vid in FIXED_ELSEWHERE and tuple(int(x) for x in re.findall(r"\d+", ver)[:3]) >= FIXED_ELSEWHERE[vid]:
            continue
        names = {vid, *d.get("aliases", [])}
        if any((pkg, x) in seen for x in names):
            continue
        seen |= {(pkg, x) for x in names}
        level = str((d.get("database_specific") or {}).get("severity", "")).lower()
        sev = {"low": "low", "moderate": "medium", "medium": "medium", "high": "high", "critical": "critical"}.get(level, "medium")
        malware = vid.startswith("MAL-")
        fixed = sorted({e["fixed"] for a in d.get("affected", []) if a.get("package", {}).get("name", "").lower() == name.lower()
                        for r in a.get("ranges", []) if r.get("type") != "GIT" for e in r.get("events", []) if "fixed" in e})
        out.append(Finding("malicious-package" if malware else "vulnerable-dependency",
                           f"{name} {ver}: {d.get('summary') or vid}", "critical" if malware else sev, packages[pkg], 1,
                           f"{eco} {name} {ver} ({', '.join(sorted(names)[:3])})",
                           "Remove it and treat this machine's credentials as stolen." if malware else
                           (f"Update it. Fixed in: {', '.join(fixed[:5])}." if fixed else "No fixed version is listed; consider another package."),
                           "CWE-506" if malware else "CWE-1395", "dependency", "high", name, ver, fixed,
                           (own or {}).get(packages[pkg]) is None or (name, ver) in own[packages[pkg]]))
    return out
