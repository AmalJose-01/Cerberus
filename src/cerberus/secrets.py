"""Secret detection, and redaction of those secrets from everything Cerberus emits."""

from __future__ import annotations

import math
import re
from collections import Counter

from .model import Finding

# name, severity, pattern. Group "s" is the secret itself.
TOKENS: list[tuple[str, str, re.Pattern[str]]] = [
    (name, sev, re.compile(rx))
    for name, sev, rx in [
        ("AWS access key", "critical", r"\b(?P<s>(?:AKIA|ASIA)[A-Z0-9]{16})\b"),
        ("GitHub token", "critical", r"\b(?P<s>gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b"),
        ("GitLab token", "critical", r"\b(?P<s>glpat-[A-Za-z0-9_-]{20,60})"),
        ("Anthropic API key", "critical", r"\b(?P<s>sk-ant-[A-Za-z0-9_-]{20,200})"),
        ("OpenAI API key", "critical", r"\b(?P<s>sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,250})"),
        ("OpenRouter API key", "critical", r"\b(?P<s>sk-or-v1-[a-f0-9]{40,80})"),
        ("Stripe live key", "critical", r"\b(?P<s>[sr]k_live_[A-Za-z0-9]{16,200})\b"),
        ("Stripe webhook secret", "high", r"\b(?P<s>whsec_[A-Za-z0-9+/=]{24,100})"),
        ("Slack token", "critical", r"\b(?P<s>xox[abeprs]-[A-Za-z0-9-]{10,200})"),
        ("Slack webhook", "high", r"(?P<s>https://hooks\.slack\.com/services/[A-Za-z0-9/]{30,100})"),
        # Google keys are also used in browsers, where they are public by design.
        ("Google API key", "medium", r"\b(?P<s>AIza[A-Za-z0-9_-]{35})"),
        ("SendGrid key", "critical", r"\b(?P<s>SG\.[A-Za-z0-9_-]{20,30}\.[A-Za-z0-9_-]{40,50})"),
        ("npm token", "critical", r"\b(?P<s>npm_[A-Za-z0-9]{36})\b"),
        ("PyPI token", "critical", r"\b(?P<s>pypi-[A-Za-z0-9_-]{60,300})"),
        ("Supabase secret key", "critical", r"\b(?P<s>sb_secret_[A-Za-z0-9_-]{20,100})"),
        ("Private key", "critical", r"(?P<s>-----BEGIN (?:[A-Z]{2,10} )?PRIVATE KEY(?: BLOCK)?-----)"),
        ("Password in connection URL", "high",
         r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps)://[^\s:/@'\"]{0,100}:(?P<s>[^\s@/'\"]{3,200})@"),
    ]
]
ASSIGN = re.compile(
    r"""(?ix)["']?\b(?P<k>[a-z0-9_.-]{0,40}(?:password|passwd|secret|api_?key|apikey|access_?token|auth_?token|private_?key|client_?secret))
    ["']?\s{0,5}(?::=|=>|=|:)\s{0,5}["'`](?P<s>[^"'`\s]{8,200})["'`]"""
)
ENV_ASSIGN = re.compile(
    r"(?i)^\s*(?:export\s+)?(?P<k>[A-Z0-9_]{0,40}(?:PASSWORD|SECRET|API_?KEY|TOKEN|PRIVATE_KEY)[A-Z0-9_]{0,20})\s*=\s*(?P<s>[^\s#\"']{8,300})"
)
PLACEHOLDER = re.compile(
    r"(?i)example|placeholder|change_?me|your[_-]|dummy|sample|xxxx|\*\*\*|\.\.\.|<[^>]*>|\$\{|\{\{|\$\(|process\.env|os\.environ|getenv|redacted|insert|todo|localhost"
)
TEST_PATH = re.compile(r"(?i)(?:^|/)(?:tests?|__tests__|spec|fixtures|e2e)/|(?:^|/)test_[^/]*$|[._-](?:test|spec)\.[a-z]+$")
LOCAL_PASSWORDS = {"postgres", "password", "root", "admin", "test", "secret", "user", "pass", "guest"}


def entropy(value: str) -> float:
    counts = Counter(value)
    return -sum(n / len(value) * math.log2(n / len(value)) for n in counts.values())


def _random_looking(value: str) -> bool:
    return len(value) >= 12 and entropy(value) >= 3.3 and bool(re.search(r"\d", value)) and not PLACEHOLDER.search(value)


def find(line: str, env_file: bool = False) -> list[tuple[str, str, str, str]]:
    """Return (name, severity, confidence, secret) for each secret on a line."""
    line = line[:50_000]
    hits: list[tuple[str, str, str, str]] = []
    for name, sev, rx in TOKENS:
        for m in rx.finditer(line):
            secret = m["s"]
            if name == "Password in connection URL":
                if secret.lower() in LOCAL_PASSWORDS or PLACEHOLDER.search(line):
                    continue
            elif name != "Private key" and (PLACEHOLDER.search(secret) or entropy(secret) < 2.5):
                continue
            hits.append((name, sev, "high", secret))
    if not hits and len(line) < 2000:
        for rx in (ASSIGN, ENV_ASSIGN) if env_file else (ASSIGN,):
            for m in rx.finditer(line):
                key = m["k"]
                if re.search(r"(?i)public|publishable|NEXT_PUBLIC|VITE_", key) or not _random_looking(m["s"]):
                    continue
                hits.append((f"Password or key ({key.strip()})", "high", "medium", m["s"]))
                break
    return hits


def mask(secret: str) -> str:
    return (secret[:4] if len(secret) >= 16 else "") + "[REDACTED]"


_PEM = re.compile(r"-----BEGIN (?:[A-Z]{2,10} )?PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [^-]{0,40}-----|\Z)", re.DOTALL)


def redact(text: str) -> str:
    """Remove secrets. Errs on the side of removing too much."""
    text = _PEM.sub("[REDACTED PRIVATE KEY]", text)
    for _, _, rx in TOKENS:
        text = rx.sub(lambda m: m[0].replace(m["s"], mask(m["s"])), text)

    def assigned(m: re.Match[str]) -> str:
        return m[0] if PLACEHOLDER.search(m["s"]) else m[0].replace(m["s"], "[REDACTED]")

    text = ASSIGN.sub(assigned, text)
    return "\n".join(ENV_ASSIGN.sub(lambda m: m[0].replace(m["s"], "[REDACTED]")
                                    if _random_looking(m["s"]) else m[0], ln) for ln in text.split("\n"))


def scan(path: str, text: str, env_file: bool = False) -> list[Finding]:
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        for name, sev, conf, secret in find(line, env_file):
            if conf == "medium" and TEST_PATH.search(path):
                name, sev, conf = "Password or key", "low", "low"  # made-up values are normal in tests; real key formats keep their rating
            at = line.find(secret)
            snippet = redact(line[max(0, at - 60): at + len(secret) + 20]).replace(secret, mask(secret))
            out.append(Finding("secret", f"{name} written in {'test code' if TEST_PATH.search(path) else 'the code'}", sev, path, n, snippet,
                               "If it is real, replace it with a new one where you got it, and keep the new one in a .env file that git ignores.",
                               "CWE-798", confidence=conf))
    return out
