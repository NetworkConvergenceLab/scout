"""Runtime configuration for the TAXII Agent.

Everything environment-specific comes from environment variables (filled from a
ConfigMap and a Secret) or from files mounted into the pod. Nothing here has a
default that points at a real host or contains a credential.
"""
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import FrozenSet


class ConfigError(Exception):
    """Raised when required configuration is missing or invalid."""


def _required(name: str) -> str:
    value = os.getenv(name, "").strip()
    if not value:
        raise ConfigError(f"Required setting {name} is not set")
    return value


def _int(name: str, default: int, minimum: int = 1) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ConfigError(f"{name} must be an integer, got {raw!r}")
    if value < minimum:
        raise ConfigError(f"{name} must be at least {minimum}, got {value}")
    return value


def _load_client_tokens(path: Path) -> FrozenSet[str]:
    try:
        data = json.loads(path.read_text())
    except FileNotFoundError:
        raise ConfigError(f"Client token file {path} not found")
    except json.JSONDecodeError as exc:
        raise ConfigError(f"Client token file {path} is not valid JSON: {exc}")
    tokens = data.get("valid_client_tokens")
    if not isinstance(tokens, list) or not tokens or not all(isinstance(t, str) and t for t in tokens):
        raise ConfigError(f"{path} must contain a non-empty list 'valid_client_tokens'")
    return frozenset(tokens)


@dataclass(frozen=True)
class Settings:
    taxii_server_url: str
    taxii_username: str
    taxii_password: str = field(repr=False)
    mongodb_uri: str = field(repr=False)
    anonymisation_key: bytes = field(repr=False)
    client_tokens: FrozenSet[str] = field(repr=False)
    collection_id: str = "vulnerabilities"
    poll_period_seconds: int = 30
    reconcile_period_seconds: int = 300
    policy_path: Path = Path("/etc/taxii-agent/policy.yaml")
    host: str = "0.0.0.0"
    port: int = 8080
    agent_id_override: str = ""


def load_settings() -> Settings:
    """Read and validate all settings. Raises ConfigError with a readable message."""
    return Settings(
        taxii_server_url=_required("TAXII_SERVER_URL").rstrip("/"),
        taxii_username=_required("TAXII_USERNAME"),
        taxii_password=_required("TAXII_PASSWORD"),
        mongodb_uri=_required("MONGODB_URI"),
        anonymisation_key=_required("ANONYMISATION_KEY").encode(),
        client_tokens=_load_client_tokens(
            Path(os.getenv("CLIENT_TOKENS_FILE", "/etc/taxii-agent/auth/taxii-agent-auth.json"))
        ),
        collection_id=os.getenv("TAXII_COLLECTION_ID", "vulnerabilities").strip() or "vulnerabilities",
        poll_period_seconds=_int("POLL_PERIOD_SECONDS", 30),
        reconcile_period_seconds=_int("RECONCILE_PERIOD_SECONDS", 300),
        policy_path=Path(os.getenv("POLICY_FILE", "/etc/taxii-agent/policy/policy.yaml")),
        # Not TAXII_AGENT_HOST/PORT: Kubernetes injects TAXII_AGENT_PORT=tcp://...
        # for the Service named taxii-agent, which would clash.
        host=os.getenv("AGENT_LISTEN_HOST", "0.0.0.0"),
        port=_int("AGENT_LISTEN_PORT", 8080),
        agent_id_override=os.getenv("AGENT_ID", "").strip(),
    )
