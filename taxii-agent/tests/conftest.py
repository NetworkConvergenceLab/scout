import json
import sys
from pathlib import Path

import mongomock
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from taxii_agent.policy import PolicyStore, load_policy  # noqa: E402
from taxii_agent.settings import Settings  # noqa: E402
from taxii_agent.store import Store  # noqa: E402

EXAMPLE_POLICY = ROOT / "k8s" / "policy.example.yaml"
KEY = b"test-key"

SAMPLE_VULNS = [
    {"fixedVersion": "2.4.25-3+deb9u8", "installedVersion": "2.4.25-3+deb9u5",
     "lastModifiedDate": "2023-11-07T03:02:22Z", "primaryLink": "https://avd.aquasec.com/nvd/cve-2019-10082",
     "publishedDate": "2019-09-26T16:15:10Z", "resource": "httpd", "score": 8, "severity": "CRITICAL",
     "title": "httpd", "vulnerabilityID": "CVE-2019-10082", "app_name": "app-a", "time_created": "x"},
    {"fixedVersion": "1.0", "installedVersion": "0.9", "lastModifiedDate": "2026-01-02T00:00:00Z",
     "primaryLink": "https://example.org/a", "publishedDate": "2026-01-01T00:00:00Z", "resource": "libx",
     "score": 9.8, "severity": "CRITICAL", "title": "libx overflow", "vulnerabilityID": "CVE-2026-0001",
     "app_name": "app-b"},
    {"fixedVersion": "", "installedVersion": "3.1", "lastModifiedDate": "2025-03-02T00:00:00Z",
     "primaryLink": "https://example.org/b", "publishedDate": "2025-03-01T00:00:00Z", "resource": "liby",
     "score": 5.5, "severity": "MEDIUM", "title": "liby issue", "vulnerabilityID": "CVE-2025-1111",
     "target": "img:1", "links": ["https://a", "https://b"]},
    {"installedVersion": "7", "lastModifiedDate": "2024-05-02T00:00:00Z", "publishedDate": "2024-05-01T00:00:00Z",
     "score": 7.0, "severity": "UNKNOWN", "title": "unknown severity", "vulnerabilityID": "CVE-2024-2222",
     "resource": "libz"},
    {"installedVersion": "1", "lastModifiedDate": "2022-05-02T00:00:00Z", "publishedDate": "2022-05-01T00:00:00Z",
     "score": "not-a-number", "severity": "HIGH", "title": "bad score", "vulnerabilityID": "CVE-2022-3333"},
    {"installedVersion": "2", "lastModifiedDate": "2026-06-02T00:00:00Z", "publishedDate": "2026-06-01T00:00:00Z",
     "score": 10, "severity": "HIGH", "title": "high recent", "vulnerabilityID": "CVE-2026-4444",
     "fixedVersion": "3", "primaryLink": "https://x", "resource": "r", "target": "t"},
]


@pytest.fixture
def policy():
    return load_policy(EXAMPLE_POLICY)


@pytest.fixture
def policy_store():
    return PolicyStore(EXAMPLE_POLICY)


@pytest.fixture
def store():
    s = Store(mongomock.MongoClient()["cti-agent-test"])
    s.ensure_indexes()
    return s


@pytest.fixture
def settings(tmp_path):
    tokens = tmp_path / "auth.json"
    tokens.write_text(json.dumps({"valid_client_tokens": ["good-token"]}))
    return Settings(
        taxii_server_url="http://taxii.test",
        taxii_username="u", taxii_password="p",
        mongodb_uri="mongodb://unused", anonymisation_key=KEY,
        client_tokens=frozenset({"good-token"}),
        policy_path=EXAMPLE_POLICY, reconcile_period_seconds=300,
    )
