"""Shared data types."""

from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field

SEVERITIES = ["info", "low", "medium", "high", "critical"]
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2069\U000e0000-\U000e007f]")


def clean(text: str, limit: int = 240) -> str:
    """Make untrusted text safe to print: no terminal escapes or invisible characters."""
    text = _CONTROL.sub("\N{REPLACEMENT CHARACTER}", text.replace("\n", " ").replace("\t", " ")).strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"


@dataclass
class Finding:
    rule: str
    title: str
    severity: str
    path: str
    line: int
    evidence: str
    fix: str
    cwe: str = ""
    head: str = "code"
    confidence: str = "medium"
    package: str = ""  # these four are set only for dependency findings
    package_version: str = ""
    fixed_in: list[str] = field(default_factory=list)
    direct: bool = True

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"bad severity: {self.severity}")
        self.path = clean(self.path, 500)
        self.evidence = clean(self.evidence)
        self.title = clean(self.title, 200)
        self.fix = clean(self.fix, 1000)
        self.package, self.package_version = clean(self.package), clean(self.package_version)
        self.fixed_in = [clean(v) for v in self.fixed_in]

    @property
    def rank(self) -> int:
        return SEVERITIES.index(self.severity)

    @property
    def fingerprint(self) -> str:
        raw = "\0".join([self.rule, self.path, self.evidence])
        return hashlib.sha256(raw.encode()).hexdigest()[:20]

    def to_dict(self) -> dict:
        return {**asdict(self), "fingerprint": self.fingerprint}


@dataclass
class Result:
    target: str
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)  # anything that makes the scan incomplete
    files_scanned: int = 0
    suppressed: int = 0

    def sort(self) -> None:
        unique = {(f.rule, f.path, f.line, f.evidence): f for f in self.findings}
        self.findings = sorted(unique.values(), key=lambda f: (-f.rank, f.path, f.line, f.rule))
