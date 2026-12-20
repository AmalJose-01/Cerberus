import json
import subprocess

import pytest

from cerberus import cli, github, report
from cerberus.model import Result

GOOD = {
    "": (200, {"full_name": "me/new-name", "private": True, "default_branch": "main", "owner": {"login": "me"}, "permissions": {"admin": True}}),
    "collaborators": (200, [{"login": "me", "permissions": {"push": True}}]),
    "vulnerability-alerts": (204, None),
    "secret-scanning/alerts": (404, {"message": "Secret scanning is disabled on this repository."}),
    "branches/main/protection": (404, {"message": "Branch not protected"}),
    "rules/branches/main": (200, [{"type": "deletion"}, {"type": "non_fast_forward"}]),
    "actions/permissions": (200, {"enabled": True}),
    "actions/permissions/workflow": (200, {"default_workflow_permissions": "read", "can_approve_pull_request_reviews": False}),
    "keys": (200, [{"title": "ci", "read_only": True}]),
    "hooks": (200, []),
    "actions/runners": (200, {"total_count": 0}),
}
PUBLIC = (200, {**GOOD[""][1], "private": False, "security_and_analysis": {"secret_scanning_push_protection": {"status": "disabled"}}})


@pytest.fixture
def ask(project, monkeypatch):
    """Scan a project whose origin is on GitHub, with made-up answers."""
    root = project({"a.txt": "x"})
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    subprocess.run(["git", "-C", str(root), "remote", "add", "origin", "https://github.com/me/old-name.git"], check=True)
    monkeypatch.setattr(github, "_program", lambda r: "gh-not-real")

    def run(**changes):
        answers = GOOD | {k.replace("__", "/").replace("_", "-") if k != "repo" else "": v for k, v in changes.items()}

        def get(gh, path):
            name = path.split("?")[0].removeprefix("repos/me/old-name").removeprefix("repos/me/new-name").strip("/")
            answer = answers[name]
            if isinstance(answer, Exception):
                raise answer
            return answer
        monkeypatch.setattr(github, "_get", get)
        res = Result(str(root))
        github.check(root, res)
        return res
    return run


def rules(res):
    return {f.rule: f.severity for f in res.findings}


def test_good_settings_give_no_findings(ask):
    res = ask()
    assert not res.findings and not res.errors
    assert "8 of 8" in res.notes[0] and "me/new-name" in res.notes[0]


@pytest.mark.parametrize("changes,expected", [
    ({"vulnerability_alerts": (404, {"message": "Vulnerability alerts are disabled."})}, {"github-dependabot-off": "medium"}),
    ({"branches__main__protection": (403, {"message": "Upgrade to GitHub Pro or make this repository public to enable this feature."})}, {"github-branch-plan": "info"}),
    ({"rules__branches__main": (200, [{"type": "deletion"}])}, {"github-branch-open": "low"}),
    ({"rules__branches__main": (200, []), "collaborators": (200, [{"login": "you", "permissions": {"push": True}}])}, {"github-branch-open": "medium", "github-access": "info"}),
    ({"rules__branches__main": (200, []), "branches__main__protection": (200, {"allow_force_pushes": {"enabled": False}, "allow_deletions": {"enabled": False}})}, {}),
    ({"actions__permissions__workflow": (200, {"default_workflow_permissions": "write", "can_approve_pull_request_reviews": True})},
     {"github-workflow-write": "medium", "github-workflow-approve": "low"}),
    ({"keys": (200, [{"title": "x", "read_only": False}])}, {"github-deploy-key": "medium"}),
    ({"actions__runners": (200, {"total_count": 1})}, {}),
    ({"repo": PUBLIC, "actions__runners": (200, {"total_count": 1})}, {"github-public-runner": "high", "github-secret-scanning-off": "medium"}),
    ({"repo": PUBLIC, "secret_scanning__alerts": (200, [{"secret_type": "aws"}])}, {"github-secret-alerts": "high", "github-push-protection-off": "low"}),
])
def test_each_problem_is_found(ask, changes, expected):
    res = ask(**changes)
    assert rules(res) == expected and not res.errors
    for f in res.findings:
        assert f.path.startswith("https://github.com/me/new-name/")
    assert all(form(res) for form in report.FORMATS.values())


def test_webhook_address_is_not_shown(ask):
    res = ask(hooks=(200, [{"id": 1, "active": True, "config": {"url": "http://hooks.example.com/TOKEN123?key=abc", "insecure_ssl": "0"}}]))
    assert rules(res) == {"github-hook-insecure": "medium", "github-hook-unsigned": "low"}
    assert "TOKEN123" not in json.dumps([f.to_dict() for f in res.findings])


@pytest.mark.parametrize("answer", [(500, None), (403, {"message": "Resource not accessible"}), (200, "odd"), github.Failed("GitHub took too long to answer")])
def test_a_check_that_fails_is_never_reported_as_safe(ask, answer):
    for name in ("collaborators", "vulnerability_alerts", "secret_scanning__alerts", "branches__main__protection", "rules__branches__main", "keys", "hooks", "actions__runners", "actions__permissions"):
        res = ask(**{name: answer})
        assert len(res.errors) == 1 and "could not be checked" in res.errors[0], name
        assert "7 of 8" in res.notes[-1]


@pytest.mark.parametrize("answer,words", [
    (github.SignedOut(), "gh auth login"), ((401, {}), "sign-in has ended"), ((404, {}), "cannot see"),
    ((200, {**GOOD[""][1], "permissions": {"admin": False}}), "only an admin"),
])
def test_no_access_is_explained(ask, answer, words):
    res = ask(repo=answer)
    assert not res.findings and "NOT checked" in res.notes[0] and words in res.notes[0]


@pytest.mark.parametrize("url,expected", [
    ("https://github.com/a/b.git", ("a", "b")), ("git@github.com:a/b.c.git", ("a", "b.c")), ("ssh://git@github.com/a/b", ("a", "b")),
    ("https://user:pw@github.com/a/b", ("a", "b")), ("https://github.com.evil.test/a/b", None), ("https://evil.test/github.com/a/b", None),
    ("https://github.com/a/..", None), ("https://github.com/a/b?x=1", None), ("https://github.com/a/b/c", None), ("--help", None),
])
def test_only_github_addresses_are_accepted(project, url, expected):
    root = project({"a.txt": "x"})
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    subprocess.run(["git", "-C", str(root), "config", "remote.origin.url", url], check=True)
    assert github.repository(root) == expected


def test_gh_from_the_scanned_project_is_never_run(project, monkeypatch):
    root = project({"gh": "#!/bin/sh"})
    monkeypatch.setattr(github.shutil, "which", lambda name: str(root / "gh"))
    assert github._program(root) is None


def test_answer_is_parsed_and_only_get_is_used(monkeypatch):
    seen = []

    def run(cmd, **kw):
        seen.append(cmd)
        return subprocess.CompletedProcess(cmd, 1, b'HTTP/2.0 404 Not Found\r\nX: y\r\n\r\n{"message": "no"}')
    monkeypatch.setattr(github.subprocess, "run", run)
    assert github._get("gh", "repos/a/b") == (404, {"message": "no"})
    assert seen[0][seen[0].index("--method") + 1] == "GET"
    monkeypatch.setattr(github.subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, b"", b"try again"))
    with pytest.raises(github.Failed):
        github._get("gh", "repos/a/b")
    monkeypatch.setattr(github.subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 4, b"", b"set the GH_TOKEN environment variable"))
    with pytest.raises(github.SignedOut):
        github._get("gh", "repos/a/b")


@pytest.mark.parametrize("args,called", [([], 0), (["--online"], 1), (["--online", "--no-github"], 0)])
def test_only_online_scans_ask_github(project, monkeypatch, args, called):
    calls = []
    monkeypatch.setattr(github, "check", lambda root, res: calls.append(root))
    cli.main(["scan", str(project({"a.txt": "x"})), *args])
    assert len(calls) == called
