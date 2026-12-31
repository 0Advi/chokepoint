"""Finding model shared by every detector and reporter."""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.lower()

    @classmethod
    def parse(cls, value: str) -> "Severity":
        return cls[value.upper()]


class Category:
    SECRET = "secret"  # noqa: S105 - a category label
    DEPENDENCY = "dependency"
    MODEL = "model"


@dataclass(frozen=True)
class Finding:
    rule_id: str
    category: str
    severity: Severity
    path: str
    message: str
    line: int | None = None
    # Evidence must never contain a full secret: detectors pass redacted text.
    evidence: str | None = None
    remediation: str | None = None
    # Stable key used to dedupe findings across pushes and for baselines.
    fingerprint_seed: str = field(default="", repr=False)

    @property
    def fingerprint(self) -> str:
        raw = f"{self.rule_id}|{self.path}|{self.fingerprint_seed or self.message}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def to_dict(self) -> dict:
        data = asdict(self)
        data.pop("fingerprint_seed")
        data["severity"] = self.severity.label
        data["fingerprint"] = self.fingerprint
        return data


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-f.severity, f.category, f.path, f.line or 0, f.rule_id))
