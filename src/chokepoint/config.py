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
MAX_CONFIG_BYTES = 64 * 1024
MAX_PATTERNS = 500
MAX_PATTERN_LENGTH = 512
KNOWN_KEYS = {"ignore_paths", "disable_rules", "fail_on", "osv"}


def _string_list(data: dict, key: str) -> list[str]:
    value = data.get(key, [])
    # A bare string would otherwise be split into one-character patterns, and "*" ignores every file.
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ValueError(f"{key} must be a list of strings")
    if len(value) > MAX_PATTERNS or any(len(v) > MAX_PATTERN_LENGTH for v in value):
        raise ValueError(f"{key} is too long")
    return list(value)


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
        """Parse a config. Raises ValueError (tomllib.TOMLDecodeError is one) on anything malformed."""
        if len(text) > MAX_CONFIG_BYTES:
            raise ValueError(".chokepoint.toml is too large")
        data = tomllib.loads(text).get("chokepoint", {})
        if not isinstance(data, dict):
            raise ValueError("[chokepoint] must be a table")
        unknown = set(data) - KNOWN_KEYS
        if unknown:
            raise ValueError(f"unknown setting(s): {', '.join(sorted(unknown))}")
        cfg = cls()
        cfg.ignore_paths = _string_list(data, "ignore_paths")
        cfg.disabled_rules = set(_string_list(data, "disable_rules"))
        if "fail_on" in data:
            if not isinstance(data["fail_on"], str):
                raise ValueError("fail_on must be a string")
            try:
                cfg.fail_on = Severity.parse(data["fail_on"])
            except KeyError:
                raise ValueError(f"fail_on must be one of critical, high, medium, low, info; got {data['fail_on']!r}") from None
        osv = data.get("osv", False)
        if not isinstance(osv, bool):
            raise ValueError("osv must be true or false")
        cfg.osv = osv
        return cfg

    def ignored(self, path: str) -> bool:
        patterns = (*DEFAULT_IGNORES, *self.ignore_paths)
        return any(fnmatch.fnmatch(path, p) for p in patterns)
