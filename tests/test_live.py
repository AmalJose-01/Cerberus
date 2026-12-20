import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import ClassVar
from urllib.parse import parse_qs, urlsplit

import pytest

from cerberus import audit, live, scope


class Site(BaseHTTPRequestHandler):
    safe = False
    hits: ClassVar[list] = []
    server_version, sys_version = "test", ""

    def log_message(self, *a):
        pass

    def do_GET(self):
        u = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        type(self).hits.append(self.path)
        status, body, headers = 200, "", {"Content-Type": "text/html"}
        if self.safe:
            headers |= {"Content-Security-Policy": "default-src 'self'; frame-ancestors 'self'", "X-Content-Type-Options": "nosniff",
                        "Set-Cookie": "session=1; HttpOnly; SameSite=Lax"}
            body = "<p>hello</p>"  # also answers 200 for every path, like many single-page apps
        elif u.path == "/":
            headers |= {"Set-Cookie": "session=1", "Access-Control-Allow-Origin": self.headers.get("Origin", ""), "Access-Control-Allow-Credentials": "true"}
            body = '<a href="/search?q=a">s</a><a href="/item?id=1">i</a><a href="/go?next=/">g</a><a href="/logout?x=1">l</a><script src="/app.js"></script>'
        elif u.path == "/search":
            body = f"Results for {q.get('q')}"
        elif u.path == "/item":
            body = "sqlite3.OperationalError: near" if q["id"].count("'") % 2 else "item"
        elif u.path == "/go":
            status, headers["Location"] = 302, q["next"]
        elif u.path == "/.env":
            body = "DB_HOST=x\n"
        elif u.path == "/app.js":
            headers["Content-Type"], body = "text/javascript", "const k='" + "AKIA" + "Z7QK4M2XW9PLR3TB'"
        else:
            status = 404
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body.encode())


@pytest.fixture(params=[False])
def site(request):
    handler = type("S", (Site,), {"safe": request.param, "hits": []})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}/", handler
    server.shutdown()
    server.server_close()


def test_vulnerable_site(site):
    url, handler = site
    found = {f.rule for f in live.run(url, audit.Audit(), active=True, rate=1000).findings}
    assert {"reflected-xss", "sql-error", "open-redirect", "exposed-file", "secret-in-browser", "cors-any", "cookie-flags"} <= found
    assert not any("logout" in h for h in handler.hits)


def test_passive_by_default(site):
    url, handler = site
    found = {f.rule for f in live.run(url, audit.Audit(), rate=1000).findings}
    assert "reflected-xss" not in found and not any(live.MARK in h for h in handler.hits)


@pytest.mark.parametrize("site", [True], indirect=True)
def test_safe_site_is_clean(site):
    res = live.run(site[0], audit.Audit(), active=True, rate=1000)
    assert res.findings == [] and res.errors == []


def fake_dns(monkeypatch, *ips):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", (ip, 0)) for ip in ips])


@pytest.mark.parametrize("ip", ["169.254.169.254", "127.0.0.1", "10.0.0.5", "::ffff:169.254.169.254", "0.0.0.0", "fd00:ec2::254"])
def test_dangerous_addresses_refused(monkeypatch, ip):
    fake_dns(monkeypatch, ip)
    with pytest.raises(scope.ScopeError):
        scope.Client("https://example.com", audit.Audit())


def test_one_bad_address_among_good_ones_is_refused(monkeypatch):
    fake_dns(monkeypatch, "93.184.215.14", "169.254.169.254")
    with pytest.raises(scope.ScopeError):
        scope.Client("https://example.com", audit.Audit(), allow_private=True)


def test_ownership(monkeypatch):
    fake_dns(monkeypatch, "93.184.215.14")
    c = scope.Client("https://example.com", audit.Audit())
    with pytest.raises(scope.ScopeError, match="not been authorised"):
        c.request("https://example.com/")
    answer = scope.Response("", 200, [], b"cerberus-verify=wrong")
    monkeypatch.setattr(c, "_send", lambda *a: answer)
    with pytest.raises(scope.ScopeError, match="not proven"):
        c.authorise()
    answer.body = scope.proof("https://example.com/any").encode()
    c.authorise()
    assert c.authorised
    assert scope.proof("https://example.com") != scope.proof("https://example.com:8443")


def test_scope_limits(site):
    url, handler = site
    c = scope.Client(url, audit.Audit(), rate=1000, limit=2)
    c.authorise()
    for bad in ("http://example.com/", "http://127.0.0.1:1/", url.replace("http", "https"), url.replace("127.0.0.1", "user@127.0.0.1")):
        with pytest.raises(scope.ScopeError):
            c.request(bad)
    with pytest.raises(scope.ScopeError, match="could change data"):
        c.request(url, "POST")
    res = c.request(url + "go?next=http://169.254.169.254/", follow=5)
    assert res.status == 302  # returned, not followed
    c.request(url)
    with pytest.raises(scope.Budget):
        c.request(url)
    assert len(handler.hits) == 2


def test_audit_detects_changes():
    log = audit.Audit()
    log.log("run.start", a=1)
    log.log("http", url="x")
    log.log("run.end")
    assert audit.verify(log.path)[0]
    lines = log.path.read_text().splitlines()
    for changed in ([lines[0], lines[2]], lines[:2], [lines[0], lines[1].replace('"x"', '"y"'), lines[2]]):
        log.path.write_text("\n".join(changed) + "\n")
        assert not audit.verify(log.path)[0]
