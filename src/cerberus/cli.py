"""Command line."""

from __future__ import annotations

import argparse
import importlib.util
import os
import shutil
import sys
from pathlib import Path

from . import __version__, ai, audit, code, live, pdf, report, scope
from .model import SEVERITIES, Result


def _positive(kind):
    def parse(value: str):
        number = kind(value)
        if not 0 < number < 10**9:
            raise argparse.ArgumentTypeError("must be greater than zero")
        return number
    return parse


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="cerberus", description="Find security problems in your own code and websites.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    out = argparse.ArgumentParser(add_help=False)
    out.add_argument("--format", choices=["text", *report.FORMATS], default="text")
    look = out.add_mutually_exclusive_group()
    look.add_argument("--step", action="store_true", help="show one problem at a time")
    look.add_argument("--details", action="store_true", help="show every raw finding instead of the table")
    out.add_argument("-o", "--output", type=Path, help="write the report to this file")
    out.add_argument("--pdf", action=argparse.BooleanOptionalAction, default=None,
                     help="save a PDF in your Downloads folder (done by itself when you run Cerberus in a terminal)")
    out.add_argument("--fail-on", choices=[*SEVERITIES, "never"], default="high", help="exit with code 1 at this severity or above (default: high)")

    s = sub.add_parser("scan", parents=[out], help="scan a project folder")
    s.add_argument("path", type=Path)
    s.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="skip matching paths; may be repeated")
    s.add_argument("--online", action="store_true", help="check packages at osv.dev (sends names and versions) and, with your gh sign-in, the project's GitHub settings")
    s.add_argument("--no-github", action="store_true", help="with --online, do not check GitHub settings")
    s.add_argument("--history", action="store_true", help="also look for secrets in old git commits")
    s.add_argument("--ai", action="store_true", help="let Claude review the code (sends source code, without secrets, to the Claude API)")
    s.add_argument("--ai-preview", action="store_true", help="show which files --ai could send, and stop")
    s.add_argument("--model", default=ai.MODEL, help="Claude model for --ai (default: %(default)s)")
    s.add_argument("--max-tokens", type=_positive(int), default=2_000_000, help="stop the AI review after about this many tokens (default: %(default)s)")

    w = sub.add_parser("site", parents=[out], help="check a running website that you control")
    w.add_argument("url")
    w.add_argument("--active", action="store_true", help="also send harmless test values to GET parameters")
    w.add_argument("--allow-private", action="store_true", help="allow addresses on a private network")
    w.add_argument("--max-pages", type=_positive(int), default=25)
    w.add_argument("--rate", type=_positive(float), default=5, help="requests per second (default: 5)")

    sub.add_parser("proof", help="show the ownership file for a website").add_argument("url")
    sub.add_parser("audit", help="check that an audit log was not changed").add_argument("log", type=Path)
    return p


def _finish(res: Result, a: argparse.Namespace, log: audit.Audit) -> int:
    a.output = a.output.expanduser() if a.output else None
    color = a.output is None and sys.stdout.isatty() and "NO_COLOR" not in os.environ and (os.name != "nt" or "WT_SESSION" in os.environ)
    stepping = a.step and a.format == "text" and a.output is None and sys.stdin.isatty()
    if a.format == "text":
        text = report.details(res, color) if a.details else report.terminal(res, color, shutil.get_terminal_size((120, 24)).columns)
    else:
        text = report.FORMATS[a.format](res)
    if stepping:
        try:
            report.step(res, color)
        except (EOFError, KeyboardInterrupt):
            print()
    elif a.output:
        a.output.write_text(text, encoding="utf-8")
        print(f"Cerberus: {report.counts(res)}. Report: {a.output}", file=sys.stderr)
        for e in res.errors:
            print(f"  INCOMPLETE: {e}", file=sys.stderr)
    else:
        print(text)
    shown = a.format == "text" and a.output is None and sys.stdout.isatty() and "CI" not in os.environ
    if a.pdf or (a.pdf is None and shown):
        try:
            print(f"PDF saved: {pdf.save(res)}", file=sys.stderr)
        except OSError as e:
            print(f"The PDF could not be saved in your Downloads folder: {e}", file=sys.stderr)
    log.log("run.end", findings=len(res.findings), errors=len(res.errors))
    print(f"Audit log: {log.path}", file=sys.stderr)
    if a.fail_on != "never" and any(f.rank >= SEVERITIES.index(a.fail_on) for f in res.findings):
        return 1
    return 3 if res.errors else 0


def main(argv: list[str] | None = None) -> int:
    """Exit codes: 0 clean, 1 findings, 2 could not run, 3 nothing serious found but the scan is incomplete."""
    a = parser().parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):  # Windows may otherwise fail on the table's lines
            stream.reconfigure(encoding="utf-8", errors="replace")
    try:
        if a.cmd == "proof":
            print(f"Create {scope.base(scope.origin(a.url))}{scope.PROOF_PATH} containing exactly:\n\n{scope.proof(a.url)}")
            return 0
        if a.cmd == "audit":
            good, message = audit.verify(a.log.expanduser())
            print(message)
            return 0 if good else 1
        if a.cmd == "site":
            log = audit.Audit()
            log.log("run.start", command="site", target=a.url.split("?")[0], active=a.active)
            return _finish(live.run(a.url, log, a.active, a.allow_private, a.max_pages, a.rate), a, log)
        root = a.path.expanduser().resolve()  # Windows does not expand ~ itself
        if not root.exists():
            print(f"cerberus: {a.path} does not exist", file=sys.stderr)
            return 2
        if a.ai_preview:
            print(ai.preview(root, a.exclude))
            return 0
        if a.ai and importlib.util.find_spec("anthropic") is None:
            print("cerberus: --ai needs the Claude SDK. In the Cerberus folder, run: pip install \".[ai]\"", file=sys.stderr)
            return 2
        log = audit.Audit()
        log.log("run.start", command="scan", target=str(root), online=a.online, github=a.online and not a.no_github, ai=a.ai, history=a.history)
        res = code.run(root, a.exclude, a.online, a.history, not a.no_github)
        if a.ai:
            print(f"Sending redacted source code to the Claude API ({a.model})...", file=sys.stderr)
            extra = ai.run(root, a.exclude, log, a.model, max_tokens=a.max_tokens)
            res.findings += extra.findings
            res.notes += extra.notes
            res.errors += extra.errors
            res.sort()
        return _finish(res, a, log)
    except (scope.ScopeError, OSError) as e:
        print(f"cerberus: {e}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("cerberus: stopped", file=sys.stderr)
        return 2
