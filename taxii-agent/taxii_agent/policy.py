"""User-defined CTI sharing policy, loaded from a mounted YAML file.

The file (normally from the ConfigMap `taxii-agent-policy`) holds the
Sensitivity Map, Necessity Map, decision thresholds, severity weights and the
list of publishers to pull from. It is re-read whenever it changes on disk, so
updating the ConfigMap changes behaviour without a restart or rebuild.
"""
import logging
import math
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import yaml

log = logging.getLogger(__name__)


class PolicyError(Exception):
    pass


@dataclass(frozen=True)
class Threshold:
    min: float          # exclusive
    max: float          # inclusive, math.inf for "no upper bound"
    include: float
    anonymize: float


@dataclass(frozen=True)
class Policy:
    sensitivity_map: Dict[str, float]
    necessity_map: Dict[str, float]
    thresholds: Tuple[Threshold, ...]
    severity_weights: Dict[str, float]
    default_severity_weight: float
    publishers: Tuple[str, ...]  # ("*",) means every cti-agent-* root

    @property
    def subscribes_to_all(self) -> bool:
        return "*" in self.publishers


def _number(value, where: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise PolicyError(f"{where} must be a number, got {value!r}")
    return float(value)


def _number_map(data, name: str) -> Dict[str, float]:
    if not isinstance(data, dict) or not data:
        raise PolicyError(f"{name} must be a non-empty mapping")
    return {str(k): _number(v, f"{name}.{k}") for k, v in data.items()}


def parse_policy(data) -> Policy:
    if not isinstance(data, dict):
        raise PolicyError("Policy file must be a YAML mapping")

    sensitivity = _number_map(data.get("sensitivity_map"), "sensitivity_map")
    necessity = _number_map(data.get("necessity_map"), "necessity_map")
    only_one = set(sensitivity) ^ set(necessity)
    if only_one:
        # Same behaviour as before: a field is only decided on if it is in both maps.
        log.warning("Fields in only one of the two maps are ignored: %s", sorted(only_one))

    raw_thresholds = data.get("decision_thresholds")
    if not isinstance(raw_thresholds, list) or not raw_thresholds:
        raise PolicyError("decision_thresholds must be a non-empty list")
    thresholds: List[Threshold] = []
    for i, t in enumerate(raw_thresholds):
        where = f"decision_thresholds[{i}]"
        if not isinstance(t, dict):
            raise PolicyError(f"{where} must be a mapping")
        upper = t.get("max")
        th = Threshold(
            min=_number(t.get("min"), f"{where}.min"),
            max=math.inf if upper is None else _number(upper, f"{where}.max"),
            include=_number(t.get("include"), f"{where}.include"),
            anonymize=_number(t.get("anonymize"), f"{where}.anonymize"),
        )
        if th.min >= th.max:
            raise PolicyError(f"{where}: min must be lower than max")
        thresholds.append(th)

    severity = _number_map(data.get("severity_weights"), "severity_weights")
    severity = {k.upper(): v for k, v in severity.items()}
    default_weight = _number(data.get("default_severity_weight", 0.5), "default_severity_weight")

    subs = data.get("subscriptions") or {}
    publishers = subs.get("publishers", []) if isinstance(subs, dict) else None
    if not isinstance(publishers, list) or not all(isinstance(p, str) and p.strip() for p in publishers):
        raise PolicyError("subscriptions.publishers must be a list of API root names (or [\"*\"])")

    return Policy(
        sensitivity_map=sensitivity,
        necessity_map=necessity,
        thresholds=tuple(thresholds),
        severity_weights=severity,
        default_severity_weight=default_weight,
        publishers=tuple(p.strip().lower() if p.strip() != "*" else "*" for p in publishers),
    )


def load_policy(path: Path) -> Policy:
    try:
        data = yaml.safe_load(Path(path).read_text())
    except FileNotFoundError:
        raise PolicyError(f"Policy file {path} not found")
    except yaml.YAMLError as exc:
        raise PolicyError(f"Policy file {path} is not valid YAML: {exc}")
    return parse_policy(data)


class PolicyStore:
    """Holds the current policy and reloads it when the file changes.

    A bad edit never takes effect: the last good policy stays in use and the
    error is logged.
    """

    def __init__(self, path: Path):
        self._path = Path(path)
        self._lock = threading.Lock()
        self._policy = load_policy(self._path)  # fail fast at startup
        self._stamp = self._file_stamp()
        log.info("Loaded policy from %s", self._path)

    def _file_stamp(self) -> Optional[Tuple[float, int]]:
        # ConfigMap volumes swap a symlink, so follow it (stat, not lstat).
        try:
            st = self._path.stat()
            return (st.st_mtime, st.st_ino)
        except FileNotFoundError:
            return None

    def current(self) -> Policy:
        stamp = self._file_stamp()
        if stamp is not None and stamp != self._stamp:
            with self._lock:
                if stamp != self._stamp:
                    try:
                        self._policy = load_policy(self._path)
                        log.info("Policy file changed, new policy loaded")
                    except PolicyError as exc:
                        log.error("Policy file changed but is invalid, keeping the previous policy: %s", exc)
                    self._stamp = stamp
        return self._policy
