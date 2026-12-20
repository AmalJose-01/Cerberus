"""Terminal, JSON, SARIF and Markdown output."""

from __future__ import annotations

import json
from collections import Counter
from urllib.parse import quote

from . import __version__
from .model import SEVERITIES, Result

COLOR = {"critical": "\033[97;41m", "high": "\033[91m", "medium": "\033[93m", "low": "\033[94m", "info": "\033[90m"}


def where(f) -> str:
    return f"{f.path}:{f.line}" if f.line else f.path


def counts(r: Result) -> str:
    c = Counter(f.severity for f in r.findings)
    return ", ".join(f"{c[s]} {s}" for s in reversed(SEVERITIES) if c[s]) or "no findings"


def terminal(r: Result, color: bool) -> str:
    out = []
    for f in r.findings:
        sev = f.severity.upper()
        out.append(f"{COLOR[f.severity]} {sev} \033[0m {f.title}" if color else f"[{sev}] {f.title}")
        out.append(f"    {where(f)}  ({f.rule}, {f.confidence} confidence)")
        out += [f"    > {f.evidence}", f"    Fix: {f.fix}", ""]
    out.append(f"Cerberus: {counts(r)}. {r.files_scanned} files or pages scanned" + (f", {r.suppressed} suppressed." if r.suppressed else "."))
    out += [f"  Note: {n}" for n in r.notes] + [f"  INCOMPLETE: {e}" for e in r.errors]
    return "\n".join(out)


def as_json(r: Result) -> str:
    return json.dumps({"tool": "cerberus", "version": __version__, "target": r.target, "complete": not r.errors, "files_scanned": r.files_scanned,
                       "suppressed": r.suppressed, "notes": r.notes, "errors": r.errors, "findings": [f.to_dict() for f in r.findings]}, indent=2)


def sarif(r: Result) -> str:
    score = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    rules = {}
    for f in r.findings:
        worst = rules.get(f.rule)
        if worst is None or float(score[f.severity]) > float(worst["properties"]["security-severity"]):
            rules[f.rule] = {"id": f.rule, "shortDescription": {"text": f.rule.replace("-", " ")},
                             "properties": {"security-severity": score[f.severity], "tags": ["security", *([f"external/cwe/{f.cwe.lower()}"] if f.cwe else [])]}}
    results = [{"ruleId": f.rule, "level": level[f.severity], "message": {"text": f"{f.title}. {f.fix}"},
                "partialFingerprints": {"cerberus/v1": f.fingerprint},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.path if "://" in f.path else quote(f.path)},
                                                    "region": {"startLine": max(1, f.line)}}}]} for f in r.findings]
    run = {"tool": {"driver": {"name": "Cerberus", "version": __version__, "rules": list(rules.values())}}, "results": results,
           "invocations": [{"executionSuccessful": not r.errors, "toolExecutionNotifications": [{"level": "warning", "message": {"text": e}} for e in r.errors]}]}
    return json.dumps({"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [run]}, indent=2)


def markdown(r: Result) -> str:
    def code(s: str) -> str:
        return "`" + s.replace("`", "'") + "`"

    def text(s: str) -> str:
        return "".join("\\" + c if c in "\\`*_[]<>|#!" else c for c in s)

    out = ["# Cerberus report", "", f"Target: {code(r.target)}", "", f"**{counts(r)}**", ""]
    if r.errors:
        out += ["> This scan is incomplete:", *[f"> - {text(e)}" for e in r.errors], ""]
    for f in r.findings:
        out += [f"## {f.severity.upper()}: {text(f.title)}", "", f"- Where: {code(where(f))}", f"- Rule: {code(f.rule)} {f.cwe}", f"- Confidence: {f.confidence}",
                f"- Evidence: {code(f.evidence)}", f"- Fix: {text(f.fix)}", ""]
    return "\n".join(out + [f"- {text(n)}" for n in r.notes]) + "\n"


FORMATS = {"json": as_json, "sarif": sarif, "md": markdown}
