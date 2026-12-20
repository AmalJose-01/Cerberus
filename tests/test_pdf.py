import os
import re
import sys
from pathlib import Path

import pytest

from cerberus import cli, pdf
from cerberus.model import Finding, Result


@pytest.fixture
def downloads(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    (tmp_path / "Downloads").mkdir()
    return tmp_path / "Downloads"


def many(n, **kw):
    return Result("/x/my app", [Finding("ai-review", f"Problem {k} (a\\b) \u4f60", "high", f"src/{'deep/' * 30}f{k}.py", k, "e", "why Fix: " + "do this " * 40, **kw) for k in range(n)])


def test_file_is_well_formed_private_and_never_overwritten(downloads):
    first, second = pdf.save(many(60)), pdf.save(many(1))
    assert first != second and first.parent == downloads and first.name.startswith("cerberus-my-app-")
    assert os.name == "nt" or first.stat().st_mode & 0o077 == 0
    data = first.read_bytes()
    assert int(re.search(rb"/Count (\d+)", data)[1]) > 3
    start = int(re.search(rb"startxref\n(\d+)", data)[1])
    offsets = [int(x) for x in re.findall(rb"(\d{10}) 00000 n", data[start:])]
    assert all(data[o:].startswith(b"%d 0 obj" % n) for n, o in enumerate(offsets, 1))
    for length, body in re.findall(rb"/Length (\d+) >>\nstream\n(.*?)\nendstream", data, re.S):
        assert int(length) == len(body)


def test_lines_fit_their_column():
    for text in ("a/" * 200, "w" * 300, "1. some words " * 30, ""):
        lines = pdf.wrap(text, 150)
        assert lines and all(pdf.width(x) <= 150 for x in lines)


def test_text_stays_on_the_page():
    doc = pdf.build(many(40), pdf.datetime.now())
    assert all(18 <= float(y) <= pdf.H and 0 <= float(x) < pdf.W for x, y in re.findall(rb"Tf ([\d.-]+) ([\d.-]+) Td", doc))


@pytest.mark.parametrize("terminal,args,count", [(True, [], 1), (True, ["--no-pdf"], 0), (False, [], 0), (False, ["--pdf"], 1)])
def test_saved_by_itself_only_in_a_terminal(downloads, project, monkeypatch, terminal, args, count):
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: terminal, raising=False)
    cli.main(["scan", str(project({"a.py": "eval(x)\n"})), *args])
    assert len(list(downloads.iterdir())) == count


def test_missing_downloads_folder_does_not_stop_the_scan(tmp_path, project, monkeypatch, capsys):
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "none")
    assert cli.main(["scan", str(project({"a.py": "x = 1\n"})), "--pdf"]) == 0
    assert "could not be saved" in capsys.readouterr().err
