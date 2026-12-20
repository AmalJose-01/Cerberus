"""The only way Cerberus reaches a website. The limits live here, in code.

* Only the exact scheme, host and port the user named.
* Anything that is not this computer must first prove that the user controls it.
* The name is resolved once, checked, and the connection goes to that address.
* Only GET, HEAD and OPTIONS, with a request limit and a speed limit.
"""

from __future__ import annotations

import hashlib
import hmac
import http.client
import ipaddress
import socket
import ssl
import time
from dataclasses import dataclass
from urllib.parse import quote, urljoin, urlsplit

from .audit import Audit, local_key

PROOF_PATH = "/.well-known/cerberus-verify.txt"
MAX_BODY = 1_000_000
NEVER = [ipaddress.ip_network(n) for n in
         ("169.254.0.0/16", "fe80::/10", "fd00:ec2::254/128", "100.100.100.200/32", "192.0.0.192/32", "0.0.0.0/8", "::/128", "224.0.0.0/4", "ff00::/8")]


class ScopeError(Exception):
    """The action is outside what the user authorised."""


class Budget(ScopeError):
    """The request limit was reached."""


@dataclass
class Response:
    url: str
    status: int
    headers: list[tuple[str, str]]
    body: bytes

    def get(self, name: str) -> str:
        return ", ".join(v for k, v in self.headers if k.lower() == name.lower())

    def all(self, name: str) -> list[str]:
        return [v for k, v in self.headers if k.lower() == name.lower()]

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")


def origin(url: str) -> tuple[str, str, int]:
    u = urlsplit(url)
    if u.scheme not in {"http", "https"} or not u.hostname:
        raise ScopeError(f"Not a web address: {url}")
    if u.username or u.password:
        raise ScopeError("Addresses with a username or password are not accepted")
    try:
        return u.scheme, u.hostname.lower().rstrip("."), u.port or (443 if u.scheme == "https" else 80)
    except ValueError as e:
        raise ScopeError(str(e)) from e


def base(o: tuple[str, str, int]) -> str:
    scheme, host, port = o
    shown = f"[{host}]" if ":" in host else host
    return f"{scheme}://{shown}" + ("" if port == (443 if scheme == "https" else 80) else f":{port}")


def proof(url: str) -> str:
    """The text the owner puts on the site. Tied to this computer and this exact origin."""
    msg = "verify:" + "|".join(map(str, origin(url)))
    return "cerberus-verify=" + hmac.new(local_key(), msg.encode(), hashlib.sha256).hexdigest()[:40]


class Client:
    def __init__(self, target: str, audit: Audit, allow_private: bool = False, rate: float = 5, limit: int = 300) -> None:
        self.origin = origin(target)
        self.audit, self.delay, self.limit, self.used, self.last = audit, 1 / rate, limit, 0, 0.0
        self.ip = self._resolve(allow_private)
        self.local = ipaddress.ip_address(self.ip).is_loopback
        self.authorised = self.local

    def _resolve(self, allow_private: bool) -> str:
        _, host, port = self.origin
        try:
            found = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as e:
            raise ScopeError(f"Cannot find {host}: {e}") from e
        addresses = []
        for item in found:
            ip = ipaddress.ip_address(str(item[4][0]).split("%")[0])
            addresses.append(getattr(ip, "ipv4_mapped", None) or ip)
        named_local = host == "localhost" or host.endswith(".localhost") or host == str(addresses[0])
        for ip in addresses:
            if any(ip in net for net in NEVER if net.version == ip.version):
                raise ScopeError(f"{host} points to {ip}, a reserved or cloud metadata address. Refused.")
            if ip.is_loopback and not named_local:
                raise ScopeError(f"{host} points back to this computer. Use localhost if that is what you mean.")
            if not ip.is_global and not ip.is_loopback and not allow_private:
                raise ScopeError(f"{host} is on a private network ({ip}). Add --allow-private if that is intended.")
        return str(addresses[0])

    def authorise(self) -> None:
        """Check that the user controls the target. Raises ScopeError if not."""
        if self.authorised:
            self.audit.log("scope.local", origin=self.origin, ip=self.ip)
            return
        url = f"{self.base}{PROOF_PATH}"
        try:
            res = self._send("GET", url, {})
        except (OSError, http.client.HTTPException) as e:
            raise ScopeError(f"Could not read the ownership file: {e}") from e
        good = res.status == 200 and hmac.compare_digest(res.text.strip().encode(), proof(self.base).encode())
        self.audit.log("scope.proof", origin=self.origin, ip=self.ip, accepted=good)
        if not good:
            raise ScopeError(f"Ownership is not proven. Create {url} containing exactly:\n\n    {proof(self.base)}\n\nthen run the scan again.")
        self.authorised = True

    @property
    def base(self) -> str:
        return base(self.origin)

    def allows(self, url: str) -> bool:
        try:
            return origin(url) == self.origin
        except ScopeError:
            return False

    def request(self, url: str, method: str = "GET", headers: dict[str, str] | None = None, follow: int = 0) -> Response:
        if not self.authorised:
            raise ScopeError("The target has not been authorised")
        res = self._send(method, url, headers or {})
        while follow and res.status in {301, 302, 303, 307, 308}:
            url = urljoin(url, res.get("location"))
            if not self.allows(url):
                break
            res, follow = self._send("GET", url, headers or {}), follow - 1
        return res

    def _send(self, method: str, url: str, headers: dict[str, str]) -> Response:
        if method not in {"GET", "HEAD", "OPTIONS"}:
            raise ScopeError(f"{method} could change data, so it is never sent")
        if not self.allows(url):
            self.audit.log("scope.blocked", url=url.split("?")[0])
            raise ScopeError(f"Outside the authorised site: {url}")
        if self.used >= self.limit:
            raise Budget(f"Stopped at the limit of {self.limit} requests")
        self.used += 1
        time.sleep(max(0.0, self.last + self.delay - time.monotonic()))
        self.last = time.monotonic()
        scheme, host, port = self.origin
        u = urlsplit(url)
        path = quote(u.path or "/", safe="/%:@!$&'()*+,;=~-._") + (f"?{quote(u.query, safe='%/?:@!$&()*+,;=~-._')}" if u.query else "")
        sock = socket.create_connection((self.ip, port), timeout=10)  # the checked address, never a fresh lookup
        try:
            if scheme == "https":
                sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
            conn = http.client.HTTPConnection(host, port, timeout=10)
            conn.sock = sock
            conn.request(method, path, headers={"Host": urlsplit(self.base).netloc, "User-Agent": "cerberus-scanner", "Accept": "*/*",
                                                "Connection": "close", **headers})
            raw = conn.getresponse()
            res = Response(url, raw.status, raw.getheaders(), raw.read(MAX_BODY))
        finally:
            sock.close()
        self.audit.log("http", method=method, url=url.split("?")[0], status=res.status)
        return res
