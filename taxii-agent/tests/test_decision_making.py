"""The refactored decision-making must decide exactly as the original agent 1."""
import importlib.util
import json
import sys
from hashlib import sha256
from pathlib import Path

import pytest
import stix2

from conftest import KEY, ROOT, SAMPLE_VULNS
from taxii_agent.anonymization import PREFIX, anonymize_value
from taxii_agent.decision_making import calculate_risk_score, decision_making

OLD_AGENT = ROOT / "tests" / "legacy_agent1"  # frozen copy of the original agent 1 logic


def _load_old_agent():
    if not OLD_AGENT.exists():
        pytest.skip("legacy agent 1 reference copy missing")
    sys.path.insert(0, str(OLD_AGENT))
    try:
        for mod in ("config", "anonymization", "decision_making"):
            sys.modules.pop(mod, None)
        spec = importlib.util.spec_from_file_location("old_decision_making", OLD_AGENT / "decision_making.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        sys.path.remove(str(OLD_AGENT))


def _actions(details: dict, vuln: dict, anonymised) -> dict:
    out = {}
    for key, original in vuln.items():
        if key in details and key not in ("app_name", "time_created", "risk_score"):
            out[key] = "Anonymize" if anonymised(details[key], original) else "Include"
    return out


@pytest.mark.parametrize("vuln", SAMPLE_VULNS, ids=lambda v: v["vulnerabilityID"])
def test_same_decisions_as_original_agent_1(vuln, policy):
    old = _load_old_agent()
    old_obj = old.decision_making(dict(vuln))
    new_obj = decision_making(dict(vuln), policy, KEY)
    assert old_obj is not None and new_obj is not None

    old_details = json.loads(old_obj.serialize())["x_vulnerability_details"]
    new_details = json.loads(new_obj.serialize())["x_vulnerability_details"]

    old_actions = _actions(old_details, vuln, lambda v, o: v == sha256(str(o).encode()).hexdigest() and v != o)
    new_actions = _actions(new_details, vuln, lambda v, o: v == anonymize_value(o, KEY))
    assert new_actions == old_actions
    assert new_details["risk_score"] == old_details["risk_score"]
    assert new_details["app_name"] == old_details["app_name"]
    assert new_details["time_created"] == old_details["time_created"]


def test_some_fields_are_anonymised(policy):
    obj = decision_making(dict(SAMPLE_VULNS[1]), policy, KEY)
    details = json.loads(obj.serialize())["x_vulnerability_details"]
    assert any(isinstance(v, str) and v.startswith(PREFIX) for v in details.values())


def test_unknown_severity_uses_default_weight_half(policy):
    vuln = {"score": 10, "severity": "UNKNOWN", "publishedDate": "2020-01-01T00:00:00Z"}
    known_low = dict(vuln, severity="LOW")
    assert calculate_risk_score(vuln, policy, 2026) == calculate_risk_score(known_low, policy, 2026)


@pytest.mark.parametrize("vuln", SAMPLE_VULNS, ids=lambda v: v["vulnerabilityID"])
def test_output_is_valid_stix(vuln, policy):
    obj = decision_making(dict(vuln), policy, KEY)
    parsed = stix2.parse(obj.serialize(), allow_custom=True)
    assert parsed.type == "vulnerability"
    assert "external_references" not in parsed


@pytest.mark.parametrize("vuln", SAMPLE_VULNS, ids=lambda v: v["vulnerabilityID"])
def test_cti_never_contains_the_vulnerability_id(vuln, policy):
    obj = decision_making(dict(vuln), policy, KEY)
    text = obj.serialize().lower()
    assert vuln["vulnerabilityID"].lower() not in text
    assert "cve-" not in text


def test_ids_inside_urls_titles_and_lists_are_replaced(policy):
    vuln = dict(SAMPLE_VULNS[2], vulnerabilityID="GHSA-abcd-1234-wxyz",
                title="Overflow (see cve-2023-9999 and GHSA-ABCD-1234-WXYZ)",
                links=["https://nvd.nist.gov/vuln/detail/CVE-2023-9999", "https://x/GHSA-abcd-1234-wxyz"])
    obj = decision_making(vuln, policy, KEY)
    text = obj.serialize().lower()
    assert "ghsa-abcd-1234-wxyz" not in text and "cve-2023-9999" not in text


def test_scrub_replaces_ids_consistently():
    from taxii_agent.decision_making import scrub_vulnerability_ids
    data = {"link": "https://nvd/CVE-2023-9999", "title": "see cve-2023-9999",
            "links": ["https://x/GHSA-abcd-1234-wxyz"], "score": 7}
    out = scrub_vulnerability_ids(data, "GHSA-abcd-1234-wxyz")
    assert out["link"] == "https://nvd/[REDACTED]"
    assert out["title"] == "see [REDACTED]"
    assert out["links"] == ["https://x/[REDACTED]"]
    assert out["score"] == 7


@pytest.mark.parametrize("bad", [None, [], {"vulnerabilityID": "CVE-1"},
                                 {"publishedDate": "2020-01-01", "lastModifiedDate": "", "vulnerabilityID": "x"},
                                 {"publishedDate": "", "lastModifiedDate": ""}])
def test_unusable_input_returns_none(bad, policy):
    assert decision_making(bad, policy, KEY) is None
