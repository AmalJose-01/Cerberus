from types import SimpleNamespace as NS

import pytest

pytest.importorskip("anthropic")
from cerberus import ai, audit

AWS = "AKIA" + "Z7QK4M2XW9PLR3TB"


class Fake:
    """Plays back a fixed list of model turns and records what was sent."""

    def __init__(self, *turns):
        self.turns, self.sent = list(turns), []
        self.beta = NS(messages=NS(create=self.create))

    def create(self, **kw):
        self.sent.append(list(kw["messages"]))
        calls, stop = self.turns.pop(0)
        content = [NS(type="tool_use", id=f"t{i}", name=n, input=a) for i, (n, a) in enumerate(calls)]
        return NS(content=content, stop_reason=stop, model="fake",
                  usage=NS(input_tokens=1, output_tokens=1, cache_creation_input_tokens=None, cache_read_input_tokens=None))

    def results(self):
        return [r for m in self.sent[-1] if m["role"] == "user" and isinstance(m["content"], list) for r in m["content"]]


def report(**kw):
    return ("report_finding", {"path": "a.py", "line": 2, "quote": "return db.get(id)", "title": "No owner check", "severity": "high",
                               "why": "Any user can read any record.", "fix": "Check the owner.", "cwe": "CWE-639", **kw})


def run(root, *turns, **kw):
    fake = Fake(*turns)
    return ai.run(root, [], audit.Audit(), client=fake, **kw), fake


def test_real_quote_kept_and_invented_quote_rejected(project):
    root = project({"a.py": "def f(id):\n    return db.get(id)\n"})
    res, fake = run(root, ([report(), report(quote="os.system(id)"), report(path="/etc/passwd")], "tool_use"), ([], "end_turn"))
    assert [f.line for f in res.findings] == [2] and not res.errors
    assert [r["is_error"] for r in fake.results()] == [False, True, True]


def test_secrets_and_outside_files_never_sent(project, tmp_path):
    (tmp_path / "outside.txt").write_text("outside-content")
    root = project({"a.py": f'K = "{AWS}"\n', ".env": "X=hidden-value\n", "certs/server.key": "hidden-value"})
    reads = [("read_file", {"path": p, "start_line": 1}) for p in ("a.py", ".env", "certs/server.key", "../outside.txt", str(tmp_path / "outside.txt"))]
    _, fake = run(root, ([*reads, ("search", {"text": "AKIA"}), ("search", {"text": "hidden"})], "tool_use"), ([], "end_turn"))
    sent = str(fake.sent)
    assert AWS not in sent and "hidden-value" not in sent and "outside-content" not in sent


def test_unknown_tools_and_bad_arguments_do_nothing(project):
    root = project({"a.py": "x = 1\n"})
    calls = [("bash", {"command": "id"}), ("read_file", {"path": "a.py"}), ("locate", {}), ("read_file", {"path": "a.py", "start_line": "1"})]
    _, fake = run(root, (calls, "tool_use"), ([], "end_turn"))
    assert all(r["is_error"] for r in fake.results())


@pytest.mark.parametrize("stop", ["refusal", "max_tokens"])
def test_stopped_review_is_incomplete_and_tools_do_not_run(project, stop):
    res, _ = run(project({"a.py": "def f(id):\n    return db.get(id)\n"}), ([report()], stop))
    assert res.errors and not res.findings


def test_limits(project):
    root = project({"a.py": "x = 1\n"})
    loop = [([("list_files", {})], "tool_use")] * 5
    assert run(root, *loop, max_turns=3)[0].errors
    assert len(run(root, *loop, max_tokens=3)[1].sent) == 2
