"""Credential-shielding `.env` loader for Splunk SIEM configuration.

Loads connection parameters from project `.env`, `~/.env`, and process environment
variables without ever exposing `SPLUNK_PASSWORD` or `SPLUNK_TOKEN` in `repr()`,
`str()`, logs, or verification reports.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

try:
    from dotenv import dotenv_values as _dotenv_values

    HAS_DOTENV = True
except ImportError:  # pragma: no cover - optional dependency
    _dotenv_values = None  # type: ignore[assignment]
    HAS_DOTENV = False

MASK_PLACEHOLDER = "********"
DEFAULT_PROJECT_ROOT = Path(__file__).resolve().parents[2]


class SecretValue:
    """Opaque secret string wrapper that prevents accidental printing or logging."""

    __slots__ = ("_value",)

    def __init__(self, value: str | None = None) -> None:
        self._value: str = value or ""

    def get_secret_value(self) -> str:
        """Explicitly retrieve the raw secret value for authenticated wire calls."""
        return self._value

    def is_set(self) -> bool:
        """Return True when the underlying secret is non-empty."""
        return bool(self._value)

    def __bool__(self) -> bool:
        return bool(self._value)

    def __len__(self) -> int:
        return len(self._value)

    def __repr__(self) -> str:
        state = MASK_PLACEHOLDER if self._value else "<empty>"
        return f"SecretValue('{state}')"

    def __str__(self) -> str:
        return MASK_PLACEHOLDER if self._value else ""

    def __format__(self, format_spec: str) -> str:
        masked = MASK_PLACEHOLDER if self._value else ""
        return format(masked, format_spec)

    def __eq__(self, other: object) -> bool:
        if isinstance(other, SecretValue):
            return self._value == other._value
        return False

    def __hash__(self) -> int:
        return hash(self._value)


@dataclass(frozen=True)
class SplunkEnvConfig:
    """Typed, credential-shielded Splunk connection configuration."""

    host: str = "127.0.0.1"
    mgmt_port: int = 8089
    web_port: int = 8000
    username: str = "admin"
    password: SecretValue = SecretValue("")
    token: SecretValue = SecretValue("")
    verify_ssl: bool = False
    loaded_from: tuple[str, ...] = ()

    @property
    def mgmt_base_url(self) -> str:
        """Return management REST base URL (`https://<host>:<mgmt_port>`)."""
        return f"https://{self.host}:{self.mgmt_port}"

    @property
    def web_base_url(self) -> str:
        """Return Splunk Web base URL (`http://<host>:<web_port>`)."""
        return f"http://{self.host}:{self.web_port}"

    def has_credentials(self) -> bool:
        """Return True if either bearer token or username+password is configured."""
        return self.token.is_set() or (bool(self.username) and self.password.is_set())

    def secrets_list(self) -> list[SecretValue]:
        """Return secret containers for output scrubbing."""
        return [self.password, self.token]

    def to_safe_dict(self) -> dict[str, Any]:
        """Serialize configuration with secrets strictly masked."""
        return {
            "host": self.host,
            "mgmt_port": self.mgmt_port,
            "web_port": self.web_port,
            "mgmt_base_url": self.mgmt_base_url,
            "web_base_url": self.web_base_url,
            "username": self.username,
            "password": MASK_PLACEHOLDER if self.password.is_set() else "<unset>",
            "token": MASK_PLACEHOLDER if self.token.is_set() else "<unset>",
            "verify_ssl": self.verify_ssl,
            "loaded_from": list(self.loaded_from),
        }

    def __repr__(self) -> str:
        safe = self.to_safe_dict()
        return (
            f"SplunkEnvConfig(host={safe['host']!r}, mgmt_port={safe['mgmt_port']}, "
            f"web_port={safe['web_port']}, username={safe['username']!r}, "
            f"password='{safe['password']}', token='{safe['token']}', "
            f"verify_ssl={safe['verify_ssl']})"
        )


def parse_dotenv_content(content: str) -> dict[str, str]:
    """Parse `.env` file text into key/value strings using pure Python stdlib.

    Handles comments (`#`), `export KEY=VALUE`, single/double quotes, inline comments
    on unquoted values, and standard escape sequences inside double quotes.
    """
    parsed: dict[str, str] = {}
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export ") and "=" in line:
            line = line[len("export ") :].lstrip()
        if "=" not in line:
            continue

        key_part, val_part = line.split("=", 1)
        key = key_part.strip()
        if not key:
            continue

        val = _parse_dotenv_value(val_part.strip())
        parsed[key] = val
    return parsed


def _parse_dotenv_value(raw_val: str) -> str:
    if not raw_val:
        return ""

    if len(raw_val) >= 2 and raw_val[0] == raw_val[-1] and raw_val[0] in ("'", '"'):
        quote_char = raw_val[0]
        inner = raw_val[1:-1]
        if quote_char == '"':
            inner = (
                inner.replace("\\n", "\n")
                .replace("\\r", "\r")
                .replace("\\t", "\t")
                .replace('\\"', '"')
                .replace("\\\\", "\\")
            )
        return inner

    # Strip trailing inline comments (e.g. `8089 # mgmt port`)
    comment_idx = raw_val.find(" #")
    if comment_idx != -1:
        raw_val = raw_val[:comment_idx].rstrip()
    elif raw_val.startswith("#"):
        return ""
    return raw_val


def _load_single_env_file(path: Path) -> dict[str, str]:
    """Read a `.env` file from disk safely."""
    text = path.read_text(encoding="utf-8", errors="replace")
    stdlib_values = parse_dotenv_content(text)
    if HAS_DOTENV and _dotenv_values is not None:
        try:
            # Cross-fill from python-dotenv if installed, keeping deterministic stdlib fallback
            dotenv_map = _dotenv_values(stream=None, dotenv_path=str(path))
            merged = dict(stdlib_values)
            for key, val in dotenv_map.items():
                if key and val is not None and key not in merged:
                    merged[key] = str(val)
            return merged
        except OSError:
            return stdlib_values
    return stdlib_values


def _parse_bool(raw: str | None, default: bool = False) -> bool:
    if raw is None or raw.strip() == "":
        return default
    normalized = raw.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    return default


def _parse_port(raw: str | None, default: int) -> int:
    if raw is None or raw.strip() == "":
        return default
    try:
        port = int(raw.strip())
    except ValueError as exc:
        raise ValueError(f"Invalid TCP port number: {raw!r}") from exc
    if not (1 <= port <= 65535):
        raise ValueError(f"TCP port out of range (1..65535): {port}")
    return port


def mask_sensitive_text(text: str, secrets: Sequence[str | SecretValue]) -> str:
    """Redact any occurrences of known secrets from arbitrary log/report strings."""
    if not text:
        return text
    redacted = text
    for item in secrets:
        raw = item.get_secret_value() if isinstance(item, SecretValue) else item
        if raw and len(raw) >= 2:
            redacted = redacted.replace(raw, MASK_PLACEHOLDER)
    return redacted


def load_splunk_env(
    env_path: str | Path | None = None,
    *,
    project_root: Path | None = None,
    include_home_env: bool = True,
    include_os_environ: bool = True,
    environ_override: Mapping[str, str] | None = None,
) -> SplunkEnvConfig:
    """Load Splunk connection configuration with strict secret masking.

    Precedence (highest to lowest for non-empty values):
      1. Process environment (`os.environ` or `environ_override`) when `include_os_environ=True`
      2. Explicit `env_path` (if provided) or `<project_root>/.env`
      3. `~/.env` (when `include_home_env=True` and `env_path` is not explicitly isolated)
      4. Safe local defaults (`127.0.0.1`, `8089`, `8000`, `admin`, `verify_ssl=False`)
    """
    merged: dict[str, str] = {}
    sources: list[str] = []

    candidate_files: list[Path] = []
    if env_path is not None:
        explicit = Path(env_path).expanduser().resolve()
        candidate_files.append(explicit)
    else:
        if include_home_env:
            try:
                home_env = (Path.home() / ".env").resolve()
                candidate_files.append(home_env)
            except RuntimeError:
                pass
        root = (project_root or DEFAULT_PROJECT_ROOT).resolve()
        project_env = root / ".env"
        if project_env not in candidate_files:
            candidate_files.append(project_env)

    # Read files from lowest priority (`~/.env`) to higher priority (`project/.env` or explicit)
    for file_path in candidate_files:
        if file_path.is_file():
            file_vals = _load_single_env_file(file_path)
            for key, val in file_vals.items():
                if val != "" or key not in merged:
                    merged[key] = val
            sources.append(str(file_path))

    if include_os_environ:
        env_source = environ_override if environ_override is not None else os.environ
        tracked_keys = (
            "SPLUNK_HOST",
            "SPLUNK_MGMT_PORT",
            "SPLUNK_WEB_PORT",
            "SPLUNK_USERNAME",
            "SPLUNK_PASSWORD",
            "SPLUNK_TOKEN",
            "SPLUNK_VERIFY_SSL",
            # Helpful fallback compatibility with standard splunk/splunk container env var
            "SPLUNK_START_ARGS",
        )
        os_contributed = False
        for key in tracked_keys:
            raw_env_val = env_source.get(key)
            if raw_env_val is not None and raw_env_val != "":
                merged[key] = raw_env_val
                os_contributed = True
        if os_contributed:
            sources.append("os.environ")

    host = merged.get("SPLUNK_HOST", "").strip() or "127.0.0.1"
    mgmt_port = _parse_port(merged.get("SPLUNK_MGMT_PORT"), 8089)
    web_port = _parse_port(merged.get("SPLUNK_WEB_PORT"), 8000)
    username = merged.get("SPLUNK_USERNAME", "").strip() or "admin"
    password = SecretValue(merged.get("SPLUNK_PASSWORD", ""))
    token = SecretValue(merged.get("SPLUNK_TOKEN", ""))
    verify_ssl = _parse_bool(merged.get("SPLUNK_VERIFY_SSL"), default=False)

    return SplunkEnvConfig(
        host=host,
        mgmt_port=mgmt_port,
        web_port=web_port,
        username=username,
        password=password,
        token=token,
        verify_ssl=verify_ssl,
        loaded_from=tuple(sources),
    )
