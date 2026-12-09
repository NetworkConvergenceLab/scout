"""Decision-making: which fields of a vulnerability are included or anonymised.

The algorithm is the one the original agents used; only the source of the
maps, thresholds and severity weights changed (they now come from the
user's policy file). Every field present in both maps is either included
as-is or anonymised.
"""
import logging
import re
import uuid
from datetime import datetime
from typing import Optional

from stix2 import TLP_WHITE, Vulnerability

from .anonymization import anonymize_value
from .policy import Policy

log = logging.getLogger(__name__)

DATE_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
FALLBACK_DATE = "1993-01-01T00:00:00Z"


def generate_stix_id(object_type: str) -> str:
    return f"{object_type}--{uuid.uuid4()}"


def calculate_risk_score(vuln: dict, policy: Policy, current_year: Optional[int] = None) -> float:
    try:
        score = float(vuln.get("score", 1))
    except (TypeError, ValueError):
        score = 1

    severity = str(vuln.get("severity", "") or "").upper()
    severity_weight = policy.severity_weights.get(severity, policy.default_severity_weight)

    if current_year is None:
        current_year = datetime.now().year
    try:
        published_date = datetime.strptime(vuln.get("publishedDate", ""), DATE_FORMAT)
        age_years = current_year - published_date.year
        if age_years == 0:
            age_years = 1
        elif age_years >= 4:
            age_years = 5
    except (ValueError, TypeError):
        log.debug("publishedDate missing or malformed, default age applied")
        age_years = 5.0

    normalizing_factor = 10
    return round((score * severity_weight) / (normalizing_factor * age_years), 2)


def determine_action(risk_score: float, decision_value: float, policy: Policy) -> str:
    for t in policy.thresholds:
        if t.min < risk_score <= t.max:
            if decision_value <= t.include:
                return "Include"
            elif decision_value <= t.anonymize:
                return "Anonymize"
    return "Include"  # Default action (unchanged from the original agents)


CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


REDACTED = "[REDACTED]"


def scrub_vulnerability_ids(value, vuln_id: str):
    """Replace the vulnerability's own ID, and any CVE ID, wherever it appears.

    Works on strings, lists and dicts (recursively), so IDs embedded in URLs
    (e.g. .../nvd/cve-2019-10082), titles or link lists are removed too. Each
    ID is replaced by the fixed text REDACTED, so receivers cannot tell which
    vulnerability it was, nor whether two findings share the same one.
    """
    if isinstance(value, str):
        patterns = [CVE_PATTERN]
        if vuln_id:
            patterns.append(re.compile(re.escape(vuln_id), re.IGNORECASE))
        for pattern in patterns:
            value = pattern.sub(REDACTED, value)
        return value
    if isinstance(value, list):
        return [scrub_vulnerability_ids(v, vuln_id) for v in value]
    if isinstance(value, dict):
        return {k: scrub_vulnerability_ids(v, vuln_id) for k, v in value.items()}
    return value


def _stix_date(value) -> str:
    if not value:
        return FALLBACK_DATE
    return datetime.strptime(value, DATE_FORMAT).isoformat() + "Z"


def decision_making(vuln: dict, policy: Policy, anonymisation_key: bytes,
                    current_year: Optional[int] = None) -> Optional[Vulnerability]:
    """Return a STIX 2.1 Vulnerability, or None if the input cannot be used."""
    if not isinstance(vuln, dict):
        log.error("Vulnerability payload must be a JSON object")
        return None

    risk_score = calculate_risk_score(vuln, policy, current_year)
    time_created = vuln.get("time_created", "")

    try:
        created_date = _stix_date(vuln["publishedDate"])
        modified_date = _stix_date(vuln["lastModifiedDate"])
    except Exception as exc:
        log.error("Error parsing dates: %s", exc)
        return None

    if not vuln.get("vulnerabilityID"):
        log.error("vulnerabilityID is missing")
        return None

    details = {"app_name": vuln.get("app_name", "")}
    for key, value in vuln.items():
        if key in policy.sensitivity_map and key in policy.necessity_map:
            updated_sensitivity = risk_score * policy.sensitivity_map[key]
            updated_necessity = policy.necessity_map[key]
            decision_value = round(updated_sensitivity + updated_necessity, 2)
            action = determine_action(risk_score, decision_value, policy)
            log.debug("Field %s: decision value %s -> %s", key, decision_value, action)
            if action == "Anonymize":
                details[key] = anonymize_value(value, anonymisation_key)
            else:
                details[key] = value

    details["risk_score"] = risk_score
    details["time_created"] = time_created

    # The CTI must never carry the vulnerability ID (CVE): no external
    # reference, and every occurrence in the shared fields is replaced.
    details = scrub_vulnerability_ids(details, str(vuln["vulnerabilityID"]))

    try:
        return Vulnerability(
            allow_custom=True,
            type="vulnerability",
            spec_version="2.1",
            id=generate_stix_id("vulnerability"),
            created=created_date,
            modified=modified_date,
            name="",
            object_marking_refs=[TLP_WHITE.id],
            labels=[str(vuln.get("score", "1"))],
            x_vulnerability_details=details,
        )
    except Exception as exc:
        log.error("Error creating STIX object: %s", exc)
        return None
