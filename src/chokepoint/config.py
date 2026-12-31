"""Repository configuration, read from .chokepoint.toml at the repo root."""

from __future__ import annotations

import fnmatch
import tomllib
from dataclasses import dataclass, field

from .findings import Severity

DEFAULT_IGNORES = (
    ".git/*",
    "node_modules/*",
    "*/node_modules/*",
    ".venv/*",
    "venv/*",
    "*/__pycache__/*",
    "dist/*",
    "build/*",
)


@dataclass
class Config:
    ignore_paths: list[str] = field(default_factory=list)
    disabled_rules: set[str] = field(default_factory=set)
    # A check run fails when any finding is at or above this severity.
    fail_on: Severity = Severity.HIGH
    osv: bool = False
    max_file_bytes: int = 512 * 1024 * 1024

    @classmethod
    def from_toml(cls, text: str) -> "Config":
        data = tomllib.loads(text).get("chokepoint", {})
        cfg = cls()
        cfg.ignore_paths = list(data.get("ignore_paths", []))
        cfg.disabled_rules = set(data.get("disable_rules", []))
        if "fail_on" in data:
            cfg.fail_on = Severity.parse(data["fail_on"])
        cfg.osv = bool(data.get("osv", False))
        return cfg

    def ignored(self, path: str) -> bool:
        patterns = (*DEFAULT_IGNORES, *self.ignore_paths)
        return any(fnmatch.fnmatch(path, p) for p in patterns)
