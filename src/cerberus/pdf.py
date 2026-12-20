"""The results table as a PDF, written without any other package."""

from __future__ import annotations

import os
import re
from datetime import datetime
from pathlib import Path

from . import report, simple
from .model import Result

W, H, EDGE = 842, 595, 36  # A4 on its side, in points
SIZE, LEAD, PAD = 8.5, 11.5, 5
COLUMNS = [22, 62, 250, 170, 266]
PAINT = {"CRITICAL": "0.72 0.07 0.07", "HIGH": "0.86 0.24 0.12", "MEDIUM": "0.75 0.47 0", "LOW": "0.15 0.40 0.75", "INFO": "0.42 0.42 0.42"}

# Letter widths of the two built-in fonts, from space to ~, in thousandths of the font size.
_PLAIN = [int(x) for x in (
    "278 278 355 556 556 889 667 191 333 333 389 584 278 333 278 278 556 556 556 556 556 556 556 556 556 556 278 278 584 584 584 556 1015 "
    "667 667 722 722 667 611 778 722 278 500 667 556 833 722 778 667 778 722 667 611 722 667 944 667 667 611 278 278 278 469 556 333 "
    "556 556 500 556 556 278 556 556 222 222 500 222 833 556 556 556 556 333 500 278 556 500 722 500 500 500 334 260 334 584").split()]
_BOLD = [int(x) for x in (
    "278 333 474 556 556 889 722 238 333 333 389 584 278 333 278 278 556 556 556 556 556 556 556 556 556 556 333 333 584 584 584 611 975 "
    "722 722 722 722 667 611 778 722 278 556 722 611 833 722 778 667 778 722 667 611 722 667 944 667 667 611 333 278 333 584 556 333 "
    "556 611 556 611 556 333 611 611 278 278 556 278 889 611 611 611 611 389 556 333 611 556 778 556 556 500 389 280 389 584").split()]


def width(text: str, bold: bool = False, size: float = SIZE) -> float:
    table = _BOLD if bold else _PLAIN
    return sum(table[ord(c) - 32] if 32 <= ord(c) < 127 else 700 for c in text) * size / 1000


def wrap(text: str, room: float, bold: bool = False) -> list[str]:
    """Split into lines that fit. Long paths break after a slash."""
    indent = "    " if re.match(r"\d+\. ", text) else ""
    out, now = [], ""
    for word in re.findall(r"[^\s/]*/|[^\s/]+\s*|\s+", text):
        if now.strip() and width((now + word).rstrip(), bold) > room:
            out.append(now.rstrip())
            now = indent
        now += word
        while width(now.rstrip(), bold) > room:
            cut = len(now)
            while cut > 1 and width(now[:cut], bold) > room:
                cut -= 1
            out.append(now[:cut])
            now = now[cut:]
    return [*out, now.rstrip()] if now.strip() or not out else out


def _escape(text: str) -> bytes:
    raw = text.encode("cp1252", "replace")
    return raw.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)")


class _Doc:
    def __init__(self) -> None:
        self.pages: list[list[bytes]] = []
        self.new_page()

    def new_page(self) -> None:
        self.pages.append([])
        self.box(0, 0, W, H, "1 1 1")  # without this, some viewers show a dark page
        self.y = float(H - EDGE)

    def text(self, x: float, y: float, text: str, bold: bool = False, size: float = SIZE, paint: str = "0.13 0.13 0.13") -> None:
        self.pages[-1].append(b"BT %s rg /F%d %.1f Tf %.1f %.1f Td (%s) Tj ET" % (paint.encode(), 2 if bold else 1, size, x, y, _escape(text)))

    def box(self, x: float, y: float, w: float, h: float, paint: str) -> None:
        self.pages[-1].append(f"{paint} rg {x:.1f} {y:.1f} {w:.1f} {h:.1f} re f".encode())

    def line(self, x1: float, y1: float, x2: float, y2: float) -> None:
        self.pages[-1].append(f"0.80 0.80 0.80 RG 0.5 w {x1:.1f} {y1:.1f} m {x2:.1f} {y2:.1f} l S".encode())

    def paragraph(self, text: str, bold: bool = False, size: float = SIZE, paint: str = "0.13 0.13 0.13") -> None:
        for line in wrap(text, (W - 2 * EDGE) * SIZE / size, bold):
            if self.y - size * 1.4 < EDGE + 12:
                self.new_page()
            self.y -= size * 1.4
            self.text(EDGE, self.y, line, bold, size, paint)

    def build(self) -> bytes:
        for n, page in enumerate(self.pages, 1):
            foot = f"Cerberus report, page {n} of {len(self.pages)}. Private: this lists security problems, so share it with care."
            page.append(b"BT 0.45 0.45 0.45 rg /F1 7.5 Tf %d 20 Td (%s) Tj ET" % (EDGE, _escape(foot)))
        objects = [b"<< /Type /Catalog /Pages 2 0 R >>", b"",
                   b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
                   b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"]
        kids = []
        for page in self.pages:
            body = b"\n".join(page)
            objects.append(b"<< /Length %d >>\nstream\n%s\nendstream" % (len(body), body))
            objects.append(b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %d %d] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents %d 0 R >>"
                           % (W, H, len(objects)))
            kids.append(b"%d 0 R" % len(objects))
        objects[1] = b"<< /Type /Pages /Kids [%s] /Count %d >>" % (b" ".join(kids), len(kids))
        out, offsets = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"), []
        for n, obj in enumerate(objects, 1):
            offsets.append(len(out))
            out += b"%d 0 obj\n%s\nendobj\n" % (n, obj)
        start = len(out)
        out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1) + b"".join(b"%010d 00000 n \n" % o for o in offsets)
        return bytes(out + b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objects) + 1, start))


def _header(doc: _Doc) -> None:
    doc.y -= 18
    doc.box(EDGE, doc.y, W - 2 * EDGE, 18, "0.16 0.20 0.28")
    x = EDGE
    for name, w in zip(report.HEADS, COLUMNS, strict=True):
        doc.text(x + PAD, doc.y + 5.5, name, True, SIZE, "1 1 1")
        x += w


def _row(doc: _Doc, number: str, severity: str, item: simple.Item) -> None:
    title = [(x, True) for x in wrap(item.title, COLUMNS[2] - 2 * PAD, True)]
    about = [(x, False) for x in wrap((item.why + report.DOUBT[item.confidence]).strip(), COLUMNS[2] - 2 * PAD)]
    spots = item.places[:8] + ([f"and {len(item.places) - 8} more"] if len(item.places) > 8 else [])
    places = [(x, False) for p in spots for x in wrap(p, COLUMNS[3] - 2 * PAD)]
    fix = [(x, False) for s in report.solution(item) for x in wrap(s, COLUMNS[4] - 2 * PAD)]
    fix += [(x, True) for x in wrap(f"Run: {item.command}", COLUMNS[4] - 2 * PAD, True)] if item.command else []
    cells = [[(number, True)], [], title + about, places, fix]
    left = max(map(len, cells))
    first = True
    while left:
        fits = int((doc.y - EDGE - 12 - 2 * PAD) // LEAD)
        if fits < min(left, 20):  # keep a row together unless it is very tall
            doc.new_page()
            _header(doc)
            continue
        take = min(left, fits)
        height = take * LEAD + 2 * PAD
        x = EDGE
        for k, (cell, w) in enumerate(zip(cells, COLUMNS, strict=True)):
            if k == 1 and first:
                doc.box(x + 3, doc.y - PAD - LEAD + 0.5, w - 8, 12, PAINT[severity])
                doc.text(x + 3 + (w - 8 - width(severity, True, 7.5)) / 2, doc.y - PAD - LEAD + 4, severity, True, 7.5, "1 1 1")
            for n, (line, bold) in enumerate(cell[:take]):
                doc.text(x + PAD, doc.y - PAD - (n + 1) * LEAD + 3, line, bold)
            x += w
        cells = [c[take:] for c in cells]
        doc.y -= height
        doc.line(EDGE, doc.y, W - EDGE, doc.y)
        left, first = left - take, False


def _name(r: Result) -> str:
    return r.target.split("://", 1)[1].split("/")[0] if "://" in r.target else Path(r.target).name or "project"


def build(r: Result, now: datetime) -> bytes:
    doc = _Doc()
    doc.paragraph("Cerberus security report", True, 18)
    doc.paragraph(f"{_name(r)}, {now:%d %B %Y, %H:%M}", size=10, paint="0.40 0.40 0.40")
    doc.y -= 4
    for line in report.summary(r):
        doc.paragraph(line, True, 11)
    for e in r.errors:
        doc.paragraph(f"INCOMPLETE: {e}", paint="0.72 0.07 0.07")
    doc.y -= 8
    if r.findings:
        _header(doc)
        for _, part in simple.sections(r):
            for n, i in part:
                _row(doc, str(n), i.severity.upper(), i)
        doc.y -= 8
    doc.paragraph(f"Checked {r.files_scanned} files or pages.")
    for n in r.notes:
        doc.paragraph(n)
    doc.paragraph("A clean result does not mean that a project is secure.", paint="0.40 0.40 0.40")
    return doc.build()


def save(r: Result, folder: Path | None = None) -> Path:
    """Write a new file, readable only by this user, and never over an old one."""
    folder, now = folder or Path.home() / "Downloads", datetime.now()
    safe = re.sub(r"[^\w.-]+", "-", _name(r)).strip(".-") or "project"
    data = build(r, now)
    for n in range(1, 1000):
        path = folder / f"cerberus-{safe}-{now:%Y-%m-%d-%H%M}{f'-{n}' if n > 1 else ''}.pdf"
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            continue
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        return path
    raise OSError("too many reports with the same name")
