"""Head 2: check a running website that the user controls."""

from __future__ import annotations

import http.client
import re
import ssl
from collections.abc import Callable
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from . import secrets
from .audit import Audit
from .model import Finding, Result
from .scope import Budget, Client, Response, ScopeError

# path, title, severity, test on the body, fix
EXPOSED: list[tuple[str, str, str, Callable[[Response], bool], str]] = [
    ("/.env", "Environment file is public", "critical", lambda r: bool(re.search(r"(?m)^[A-Z][A-Z0-9_]{2,}=", r.text)) and "<html" not in r.text.lower(), "Remove it from the web root and replace every secret in it."),
    ("/.git/HEAD", "Git repository is public", "high", lambda r: bool(re.match(r"ref: refs/|[0-9a-f]{40}\s*$", r.text)), "Block access to .git and stop deploying it."),
    ("/.DS_Store", "Folder listing file is public", "low", lambda r: r.body[4:8] == b"Bud1", "Delete it and block dotfiles."),
    ("/backup.sql", "Database backup is public", "critical", lambda r: bool(re.search(r"(?i)create table|insert into", r.text)), "Remove it and treat its data as leaked."),
    ("/dump.sql", "Database backup is public", "critical", lambda r: bool(re.search(r"(?i)create table|insert into", r.text)), "Remove it and treat its data as leaked."),
    ("/phpinfo.php", "Server details page is public", "medium", lambda r: "phpinfo()" in r.text, "Delete it."),
    ("/server-status", "Server activity page is public", "medium", lambda r: "Apache Server Status" in r.text, "Limit it to your own address."),
    ("/actuator/env", "Application settings are public", "high", lambda r: '"propertySources"' in r.text, "Require login for actuator endpoints."),
    ("/actuator/heapdump", "Memory dump is public", "critical", lambda r: r.body.startswith(b"JAVA PROFILE"), "Disable this endpoint and replace all secrets."),
    ("/debug/pprof/", "Go profiler is public", "medium", lambda r: "profiles:" in r.text.lower() and "goroutine" in r.text, "Serve it only on localhost."),
    ("/openapi.json", "API description is public", "info", lambda r: '"openapi"' in r.text[:3000], "Fine for a public API; otherwise require login."),
]
SQL_ERROR = re.compile(r"(?i)you have an error in your sql syntax|unclosed quotation mark|pg_query\(\)|syntax error at or near|sqlite3?\.OperationalError|SQLITE_ERROR|ORA-\d{5}|SQLSTATE\[")
RISKY_LINK = re.compile(r"(?i)log-?out|sign-?out|delete|remove|destroy|unsubscribe|cancel|confirm|approve|purchase|checkout|pay\b|reset|revoke|disable")
MARK = "cbz7q"


class Links(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.pages: list[str] = []
        self.scripts: list[tuple[str, bool]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.pages.append(a["href"] or "")
        elif tag == "form" and (a.get("method") or "get").lower() == "get":
            self.pages.append(a.get("action") or "")
        elif tag == "script" and a.get("src"):
            self.scripts.append((a["src"] or "", "integrity" in a))


def _links(res: Response) -> Links:
    parser = Links()
    if "html" in res.get("content-type"):
        parser.feed(res.text)
    return parser


def _page(res: Response, https: bool) -> list[Finding]:
    out: list[Finding] = []

    def add(rule: str, title: str, sev: str, ev: str, fix: str, cwe: str, conf: str = "high") -> None:
        out.append(Finding(rule, title, sev, res.url, 0, ev, fix, cwe, "live", conf))

    csp = res.get("content-security-policy")
    if not csp:
        add("header-csp", "No content security policy", "low", "Content-Security-Policy is missing", "Add a policy to limit where scripts may come from.", "CWE-693")
    elif re.search(r"script-src[^;]*'unsafe-inline'", csp) and not re.search(r"'nonce-|'sha\d{3}-|strict-dynamic", csp):
        add("header-csp-weak", "Content security policy allows inline scripts", "low", csp, "Use nonces instead of 'unsafe-inline'.", "CWE-693")
    if "frame-ancestors" not in csp and not res.get("x-frame-options"):
        add("header-frame", "Other sites can put this page in a frame", "low", "No frame-ancestors or X-Frame-Options", "Add frame-ancestors 'self'.", "CWE-1021")
    if res.get("x-content-type-options").lower() != "nosniff":
        add("header-nosniff", "Browser may guess file types", "info", "X-Content-Type-Options is missing", "Send X-Content-Type-Options: nosniff.", "CWE-693")
    if https and not res.get("strict-transport-security"):
        add("header-hsts", "Browser is not told to always use https", "low", "Strict-Transport-Security is missing", "Send Strict-Transport-Security: max-age=31536000.", "CWE-319")
    for name in ("server", "x-powered-by"):
        if re.search(r"\d+\.\d", res.get(name)):
            add("version-leak", "Server shows its exact version", "info", f"{name}: {res.get(name)}", "Remove the version number.", "CWE-200")
    for raw in res.all("set-cookie"):
        name, low = raw.split("=", 1)[0], raw.lower()
        if not re.search(r"(?i)sess|auth|token|jwt|sid|login", name):
            continue
        missing = [label for label, test in (("HttpOnly", "httponly"), ("SameSite", "samesite")) if test not in low]
        if https and "secure" not in low.split(";", 1)[-1]:
            missing.append("Secure")
        if missing:
            add("cookie-flags", f"Login cookie is missing {', '.join(missing)}", "medium", f"Set-Cookie: {name}=[hidden]", "Add the missing flags.", "CWE-1004", "medium")
    return out


def _active(client: Client, url: str) -> list[Finding]:
    """Harmless GET probes: a marker for reflection, one quote for SQL errors, one redirect."""
    out: list[Finding] = []
    parts = urlsplit(url)
    params = parse_qsl(parts.query, keep_blank_values=True)

    def put(i: int, value: str) -> Response:
        changed = [(k, value if j == i else v) for j, (k, v) in enumerate(params)]
        return client.request(urlunsplit((*parts[:3], urlencode(changed), "")))

    for i, (key, value) in enumerate(params):
        where = f"{urlunsplit((*parts[:3], '', ''))}?{key}="
        res = put(i, f"{MARK}<b>\"'")
        if "html" in res.get("content-type") and f"{MARK}<b>" in res.text:
            out.append(Finding("reflected-xss", f"Parameter '{key}' is printed as HTML", "high", where, 0, f"{MARK}<b> came back unescaped",
                               "Escape it when printing.", "CWE-79", "live", "high"))
        broken = put(i, value + "'")
        if SQL_ERROR.search(broken.text) and not SQL_ERROR.search(put(i, value + "''").text):
            out.append(Finding("sql-error", f"A quote in '{key}' breaks the database query", "critical", where, 0, "Database error after adding one quote",
                               "Use query parameters.", "CWE-89", "live", "high"))
        if re.search(r"(?i)url|next|redirect|return|dest|continue|target", key):
            bounced = put(i, "https://cerberus.invalid/")
            if bounced.status in {301, 302, 303, 307, 308} and re.match(r"https://cerberus\.invalid", bounced.get("location")):
                out.append(Finding("open-redirect", f"Parameter '{key}' redirects anywhere", "medium", where, 0, f"Location: {bounced.get('location')}",
                                   "Allow only relative paths.", "CWE-601", "live", "high"))
    return out


def run(target: str, audit: Audit, active: bool = False, allow_private: bool = False, max_pages: int = 25, rate: float = 5) -> Result:
    res = Result(target)
    client = Client(target, audit, allow_private, rate)
    https = client.origin[0] == "https"
    try:
        client.authorise()
        start = client.request(target, follow=3)
        if 300 <= start.status < 400:
            res.errors.append(f"The site redirects to {start.get('location')}, which is outside the scan. Scan that address instead.")
        res.findings += _page(start, https)
        if not https and not client.local:
            res.findings.append(Finding("no-https", "Site is served without encryption", "high", target, 0, "http://", "Serve the site over https only.", "CWE-319", "live", "high"))

        for probe in ("https://cerberus.invalid", "null"):
            r = client.request(start.url, headers={"Origin": probe})
            if r.get("access-control-allow-origin") == probe:
                creds = r.get("access-control-allow-credentials").lower() == "true"
                res.findings.append(Finding("cors-any", "Any website can read responses" + (" of logged-in users" if creds else ""), "high" if creds else "low",
                                            start.url, 0, f"Access-Control-Allow-Origin: {probe}", "Allow only the origins you use.", "CWE-942", "live", "high"))
                break

        for path, title, sev, test, fix in EXPOSED:
            r = client.request(client.base + path)
            if r.status == 200 and test(r):
                res.findings.append(Finding("exposed-file", title, sev, client.base + path, 0, f"HTTP 200, {len(r.body)} bytes", fix, "CWE-538", "live", "high"))

        queue, seen, scripts, probed = [start], {start.url.split("#")[0]}, set(), set()
        while queue and res.files_scanned < max_pages:
            page = queue.pop(0)
            res.files_scanned += 1
            for name, sev, conf, value in secrets.find(page.text[:200_000]) if "html" in page.get("content-type") else []:
                res.findings.append(Finding("secret-in-browser", f"{name} in a public page", sev, page.url, 0, secrets.mask(value), "Replace the key and use it only on the server.", "CWE-200", "live", conf))
            if re.search(r"<title>Index of /", page.text):
                res.findings.append(Finding("directory-listing", "Folder contents are listed", "medium", page.url, 0, "Index of /", "Turn off directory listing.", "CWE-548", "live", "high"))
            found = _links(page)
            for src, integrity in found.scripts:
                url = urljoin(page.url, src)
                if not client.allows(url):
                    if not integrity and url not in scripts:
                        scripts.add(url)
                        res.findings.append(Finding("no-integrity", "Outside script is loaded without a hash check", "info", page.url, 0, url, "Add an integrity attribute, or host it yourself.", "CWE-353", "live"))
                    continue
                if url in scripts or len(scripts) > 40:
                    continue
                scripts.add(url)
                js = client.request(url)
                for line in js.text.splitlines():
                    for name, sev, conf, value in secrets.find(line):
                        res.findings.append(Finding("secret-in-browser", f"{name} in a public script", sev, url, 0, secrets.mask(value), "Replace the key and use it only on the server.", "CWE-200", "live", conf))
                m = re.search(r"//# sourceMappingURL=(?!data:)(\S+)\s*$", js.text)
                if m and client.allows(urljoin(url, m[1])):
                    src_map = client.request(urljoin(url, m[1]))
                    if src_map.status == 200 and '"sourcesContent"' in src_map.text:
                        res.findings.append(Finding("source-map", "Original source code is public", "low", src_map.url, 0, "source map with sourcesContent", "Do not deploy source maps.", "CWE-540", "live", "high"))
            for href in found.pages:
                url = urljoin(page.url, href).split("#")[0]
                if not client.allows(url) or RISKY_LINK.search(url):
                    continue
                shape = (urlsplit(url).path, tuple(k for k, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)))
                if active and shape[1] and shape not in probed:
                    probed.add(shape)
                    res.findings += _active(client, url)
                if url not in seen and len(seen) < max_pages:
                    seen.add(url)
                    queue.append(client.request(url, follow=2))
        if not active:
            res.notes.append("Input probes were not sent (add --active)")
    except Budget as e:
        res.errors.append(str(e))
    except ssl.SSLCertVerificationError as e:
        res.findings.append(Finding("bad-certificate", "Browsers will not trust this site's certificate", "high", target, 0, e.verify_message, "Install a valid certificate.", "CWE-295", "live", "high"))
        res.errors.append("The site was not scanned because its certificate is not valid")
    except ScopeError:
        raise
    except (OSError, http.client.HTTPException) as e:
        res.errors.append(f"Connection problem, scan stopped early: {e}")
    for f in res.findings:
        f.evidence = secrets.redact(f.evidence)
    res.notes.append(f"{client.used} requests sent")
    res.sort()
    return res
