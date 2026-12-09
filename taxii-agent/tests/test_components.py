import json
import os
import time
from pathlib import Path

import pytest

from conftest import EXAMPLE_POLICY, KEY, SAMPLE_VULNS
from taxii_agent import identity, settings as settings_mod
from taxii_agent.anonymization import anonymize_value
from taxii_agent.policy import PolicyError, PolicyStore, load_policy, parse_policy

# --- anonymisation ---------------------------------------------------------


def test_anonymisation_is_deterministic_and_keyed():
    a = anonymize_value("CVE-2019-10082", KEY)
    assert a == anonymize_value("CVE-2019-10082", KEY)
    assert a != anonymize_value("CVE-2019-10082", b"other-key")
    assert a != anonymize_value("CVE-2019-10083", KEY)
    assert a.startswith("anon:") and len(a) == len("anon:") + 32


def test_anonymisation_requires_key():
    with pytest.raises(ValueError):
        anonymize_value("x", b"")


# --- policy ----------------------------------------------------------------


def test_example_policy_matches_original_agent_1(policy):
    assert policy.sensitivity_map["installedVersion"] == 3
    assert policy.necessity_map["publishedDate"] == 3
    assert policy.default_severity_weight == 0.5
    assert policy.thresholds[0].max == float("inf")
    assert policy.subscribes_to_all


@pytest.mark.parametrize("mutate,msg", [
    (lambda d: d.pop("sensitivity_map"), "sensitivity_map"),
    (lambda d: d["necessity_map"].update(title="high"), "necessity_map.title"),
    (lambda d: d.update(decision_thresholds=[]), "decision_thresholds"),
    (lambda d: d["decision_thresholds"][0].update(min=5, max=1), "min must be lower"),
    (lambda d: d.update(subscriptions={"publishers": "cti-agent-x"}), "publishers"),
])
def test_invalid_policy_is_rejected(mutate, msg):
    import yaml
    data = yaml.safe_load(EXAMPLE_POLICY.read_text())
    mutate(data)
    with pytest.raises(PolicyError, match=msg):
        parse_policy(data)


def test_policy_reloads_and_keeps_last_good(tmp_path):
    path = tmp_path / "policy.yaml"
    path.write_text(EXAMPLE_POLICY.read_text())
    store = PolicyStore(path)
    assert store.current().sensitivity_map["title"] == 3

    time.sleep(0.01)
    path.write_text(EXAMPLE_POLICY.read_text().replace("  title: 3\n\nnecessity_map", "  title: 1\n\nnecessity_map"))
    os.utime(path, (time.time() + 5, time.time() + 5))
    assert store.current().sensitivity_map["title"] == 1

    path.write_text("sensitivity_map: [broken")
    os.utime(path, (time.time() + 10, time.time() + 10))
    assert store.current().sensitivity_map["title"] == 1  # bad edit ignored


def test_missing_policy_fails_fast(tmp_path):
    with pytest.raises(PolicyError):
        PolicyStore(tmp_path / "nope.yaml")


# --- identity --------------------------------------------------------------


def test_agent_name_from_cluster_uid():
    assert identity.agent_name_for("3F9C2A1B-7D2E-4C1A-9B0E-5A6F7C8D9E0F") == \
        "cti-agent-3f9c2a1b-7d2e-4c1a-9b0e-5a6f7c8d9e0f"


def test_discover_outside_cluster_without_override_fails(tmp_path, monkeypatch):
    monkeypatch.delenv("KUBERNETES_SERVICE_HOST", raising=False)
    with pytest.raises(identity.IdentityError):
        identity.discover("", sa_dir=tmp_path)


def test_discover_in_cluster(tmp_path, monkeypatch):
    (tmp_path / "token").write_text("t")
    (tmp_path / "namespace").write_text("cti-agent")
    monkeypatch.setenv("KUBERNETES_SERVICE_HOST", "10.0.0.1")
    monkeypatch.setattr(identity, "_read_cluster_id", lambda *a: "ABC-123")
    ident = identity.discover("", sa_dir=tmp_path)
    assert ident.agent_name == "cti-agent-abc-123"
    assert ident.namespace == "cti-agent"


def test_discover_override(tmp_path):
    assert identity.discover("CTI-Agent-Local", sa_dir=tmp_path).agent_name == "cti-agent-local"


# --- settings --------------------------------------------------------------


def test_settings_require_secrets(monkeypatch, tmp_path):
    for name in ("TAXII_SERVER_URL", "TAXII_USERNAME", "TAXII_PASSWORD", "MONGODB_URI", "ANONYMISATION_KEY"):
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(settings_mod.ConfigError, match="TAXII_SERVER_URL"):
        settings_mod.load_settings()


def test_settings_load(monkeypatch, tmp_path):
    tokens = tmp_path / "auth.json"
    tokens.write_text(json.dumps({"valid_client_tokens": ["a"]}))
    env = {"TAXII_SERVER_URL": "http://t:1/", "TAXII_USERNAME": "u", "TAXII_PASSWORD": "s3cret-pw",
           "MONGODB_URI": "mongodb://x", "ANONYMISATION_KEY": "k", "CLIENT_TOKENS_FILE": str(tokens)}
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    # Variables Kubernetes injects for the taxii-agent Service must not matter.
    monkeypatch.setenv("TAXII_AGENT_PORT", "tcp://10.0.0.99:8080")
    monkeypatch.setenv("TAXII_AGENT_HOST", "10.0.0.99")
    s = settings_mod.load_settings()
    assert s.port == 8080 and s.host == "0.0.0.0"
    assert s.taxii_server_url == "http://t:1"
    assert s.client_tokens == frozenset({"a"})
    assert "s3cret-pw" not in repr(s) and "mongodb://x" not in repr(s)


# --- store -----------------------------------------------------------------


def test_store_upsert_and_cursor(store):
    obj = {"type": "vulnerability", "id": "vulnerability--1", "modified": "2026-01-01T00:00:00Z", "name": ""}
    assert store.save_received("cti-agent-b", [obj], {"vulnerability--1": "2026-01-01T00:00:01Z"}) == 1
    assert store.save_received("cti-agent-b", [obj]) == 1  # same version: updated, not duplicated
    assert len(store.find_received({"_publisher": "cti-agent-b"})) == 1
    assert store.find_received()[0]["_date_added"] == ""

    assert store.get_cursor("cti-agent-b") is None
    store.set_cursor("cti-agent-b", "2026-01-01T00:00:01Z")
    assert store.get_cursor("cti-agent-b") == "2026-01-01T00:00:01Z"

    assert store.remove_received("cti-agent-b", {"vulnerability--1"}) == 1
    assert store.find_received() == []


def test_delete_published_for_app(store):
    objects = store._db["objects"]
    objects.insert_many([{"x_vulnerability_details": {"app_name": "a"}},
                         {"x_vulnerability_details": {"app_name": "a"}},
                         {"x_vulnerability_details": {"app_name": "b"}}])
    assert store.delete_published_for_app("a") == 2
    assert store.delete_published_for_app("missing") == 0
