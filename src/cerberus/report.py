"""Terminal, JSON, SARIF and Markdown output."""

from __future__ import annotations

import json
import textwrap
from collections import Counter
from urllib.parse import quote

from . import __version__, simple
from .model import SEVERITIES, Result
from .simple import where

COLOR = {"critical": "\033[97;41m", "high": "\033[91m", "medium": "\033[93m", "low": "\033[94m", "info": "\033[90m"}


def counts(r: Result) -> str:
    c = Counter(f.severity for f in r.findings)
    return ", ".join(f"{c[s]} {s}" for s in reversed(SEVERITIES) if c[s]) or "no findings"


def details(r: Result, color: bool) -> str:
    """Every raw finding."""
    out = []
    for f in r.findings:
        sev = f.severity.upper()
        out.append(f"{COLOR[f.severity]} {sev} \033[0m {f.title}" if color else f"[{sev}] {f.title}")
        out += [f"    {where(f)}  ({f.rule}, {f.confidence} confidence)", f"    > {f.evidence}", f"    Fix: {f.fix}", ""]
    return "\n".join([*out, *_footer(r)])


def _footer(r: Result) -> list[str]:
    out = [f"Checked {r.files_scanned} files or pages." + (f" {r.suppressed} findings were hidden by ignore comments." if r.suppressed else "")]
    return out + [f"  Note: {n}" for n in r.notes] + [f"  INCOMPLETE: {e}" for e in r.errors]


def _places(i: simple.Item) -> str:
    return ", ".join(i.places[:4]) + (f" and {len(i.places) - 4} more" if len(i.places) > 4 else "")


def _solution(i: simple.Item) -> list[str]:
    return [f"{n}. {s}" for n, s in enumerate(i.steps, 1)] if len(i.steps) > 1 else i.steps


def one(n: int, i: simple.Item, color: bool) -> str:
    def wrap(label: str, text: str) -> str:
        return textwrap.fill(text, 100, initial_indent=f"   {label:<13}", subsequent_indent=" " * 16, break_long_words=False, break_on_hyphens=False)

    title = f"{n}. {i.title}"
    out = [f"\033[1m{title}\033[0m {COLOR[i.severity]} {i.severity.upper()} \033[0m" if color else f"{title} [{i.severity.upper()}]", wrap("Where:", _places(i))]
    if i.why:
        out.append(wrap("What it is:", i.why))
    if i.findings[0].head in {"code", "config", "ai", "live"} and i.severity != "info":
        out.append(f"   {'Found:':<13}{i.findings[0].evidence[:120]}")
    for k, line in enumerate(_solution(i)):
        out.append(wrap("Solution:" if k == 0 else "", line))
    if i.command:
        out.append(f"   {'Run:':<13}{i.command}")
    if i.confidence != "high":
        out.append(f"   {'Is it real?':<13}{simple.SURE[i.confidence]}")
    return "\n".join(out) + "\n"


def summary(r: Result) -> list[str]:
    parts = simple.sections(r)
    todo = [(name, len(part)) for name, part in parts if name != "GOOD TO KNOW"]
    if not todo:
        return ["No problems found." if not r.errors else "No problems found, but the scan is incomplete (see the end)."]
    total = sum(n for _, n in todo)
    return [f"{total} thing{'s' if total > 1 else ''} to fix: " + ", ".join(f"{n} {name.lower()}" for name, n in todo) + "."]


HEADS = ["#", "How serious", "Problem", "Where", "Solution"]
DOUBT = {"high": "", "medium": " Probably real, but check it.", "low": " May be a false alarm."}


def _rows(r: Result) -> list[tuple[simple.Item, list[str]]]:
    return [(i, [str(n), i.severity.upper(), f"{i.title}\n{i.why}{DOUBT[i.confidence]}".strip(), "\n".join(i.places[:3]) + (f"\nand {len(i.places) - 3} more" if len(i.places) > 3 else ""),
                 "\n".join(_solution(i) + ([f"Run: {i.command}"] if i.command else []))])
            for _, part in simple.sections(r) for n, i in part]


def _wrap(cell: str, width: int) -> list[str]:
    out: list[str] = []
    for line in cell.split("\n"):
        if "/" in line and " " not in line:  # break a path after a folder, not in the middle of a name
            now = ""
            for part in line.replace("/", "/\0").split("\0"):
                if now and len(now) + len(part) > width:
                    out.append(now)
                    now = ""
                now += part
                while len(now) > width:
                    out.append(now[:width])
                    now = now[width:]
            out.append(now)
        else:
            step = "   " if line[:1].isdigit() and line[1:3] == ". " else ""
            out += textwrap.wrap(line, width, break_on_hyphens=False, subsequent_indent=step) or [""]
    return out


def table(r: Result, color: bool, width: int) -> str:
    rows = _rows(r)
    width = max(80, min(width, 160))
    room = width - 16 - 3 - 11  # borders and the two fixed columns
    sizes = [3, 11, room * 33 // 100, room * 22 // 100]
    sizes.append(room - sizes[2] - sizes[3])

    def rule(left: str, mid: str, right: str) -> str:
        return left + mid.join("─" * (n + 2) for n in sizes) + right

    def row(cells: list[str], paint: str = "") -> list[str]:
        wrapped = [_wrap(c, n) for c, n in zip(cells, sizes, strict=True)]
        title = len(_wrap(cells[2].split("\n")[0], sizes[2]))
        out = []
        for k in range(max(map(len, wrapped))):
            parts = [(w[k] if k < len(w) else "").ljust(n) for w, n in zip(wrapped, sizes, strict=True)]
            if color and paint and k == 0:
                parts[1] = f"{paint}{parts[1]}\033[0m"
            if color and k < title:
                parts[2] = f"\033[1m{parts[2]}\033[0m"
            out.append("│ " + " │ ".join(parts) + " │")
        return out

    out = [rule("┌", "┬", "┐"), *row(HEADS)]
    for i, cells in rows:
        out += [rule("├", "┼", "┤"), *row(cells, COLOR[i.severity])]
    return "\n".join([*out, rule("└", "┴", "┘")])


def _commands(r: Result) -> list[tuple[int, str]]:
    return [(n, i.command) for _, part in simple.sections(r) for n, i in part if i.command]


def terminal(r: Result, color: bool, width: int = 120) -> str:
    """One table, most urgent first, then the commands to copy."""
    out = ["", *summary(r), ""]
    if r.findings:
        out += [table(r, color, width), ""]
    if commands := _commands(r):
        out += ["Commands to copy (run them from your project folder):", "", *[f"  {n:>2}.  {c}" for n, c in commands], ""]
    return "\n".join(out + _footer(r))


def step(r: Result, color: bool) -> None:
    """Show one item at a time."""
    print("\n" + "\n".join(summary(r)) + "\n")
    todo = [(name, n, i) for name, part in simple.sections(r) for n, i in part]
    for at, (name, n, i) in enumerate(todo):
        print(f"--- {name} ({n} of {len(todo)}) ---\n\n" + one(n, i, color))
        if at + 1 < len(todo) and input("Press Enter for the next one, or q to stop: ").strip().lower() == "q":
            break
        print()
    print("\n".join(_footer(r)))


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

    out = ["# Cerberus report", "", f"Target: {code(r.target)}", "", *[f"**{x}**" for x in summary(r)], ""]
    if r.errors:
        out += ["> This scan is incomplete:", *[f"> - {text(e)}" for e in r.errors], ""]
    if r.findings:
        out += ["| " + " | ".join(HEADS) + " |", "|" + "---|" * len(HEADS)]
        for i, (n, severity, *_) in _rows(r):
            spots = "<br>".join(code(p.replace("|", "/")) for p in i.places)
            fix = "<br>".join([*map(text, _solution(i)), *([f"Run: {code(i.command)}"] if i.command else [])])
            out.append(f"| {n} | {severity} | **{text(i.title)}**<br>{text(i.why)}{DOUBT[i.confidence]} | {spots} | {fix} |")
        out.append("")
    if commands := _commands(r):
        out += ["## Commands to copy", "", "Run these from your project folder.", "", *[f"{n}. {code(c)}" for n, c in commands], ""]
    return "\n".join(out + [f"- {text(n)}" for n in r.notes]) + "\n"


FORMATS = {"json": as_json, "sarif": sarif, "md": markdown}
