from config import sensitivity_map, necessity_map, decision_thresholds
from anonymization import anonymize_value
from stix2 import TLP_WHITE, Vulnerability, ExternalReference
from datetime import datetime
import time
import uuid
import json

def generate_stix_id(object_type):
    return f"{object_type}--{uuid.uuid4()}"

def calculate_risk_score(vuln):
    try:
        score = float(vuln.get("score", 1))  # Transfer score into a numeric value
    except (TypeError, ValueError):
        score = 1  # Default value is set to zero if an error occurs

    severity = vuln.get("severity", "").upper()
    severity_weights = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1, "LOW": 0.5}
    severity_weight = severity_weights.get(severity, 0.5)  # Default value if no Severity value provided

    # Age calculation steps
    age_years = 5.0  # Default age factor if no publisheddate is provided
    try:
        published_date_str = vuln.get("publishedDate", "")
        published_date = datetime.strptime(published_date_str, "%Y-%m-%dT%H:%M:%SZ")
        current_year = datetime.now().year
        age_years = current_year - published_date.year

        if age_years == 0:
            age_years = 1
        elif age_years >= 4:
            age_years = 5

    except (ValueError, TypeError):
        print("Warning: publishedDate is missing or in the wrong format, default age applied.")
        age_years = 5.0

    normalizing_factor = 10  
    risk_score = (score * severity_weight) / (normalizing_factor * age_years)
    # Limit risk_score to two decimal places
    risk_score = round(risk_score, 2)
    return risk_score

def determine_action(risk_score, decision_value):
    for threshold in decision_thresholds:
        min_risk, max_risk = threshold["range"]
        if min_risk < risk_score <= max_risk:
            if decision_value <= threshold["include"]:
                return "Include"
            elif decision_value <= threshold["anonymize"]:
                return "Anonymize"
    return "Include"  # Default action

def decision_making(vuln):
    risk_score = calculate_risk_score(vuln)
    time_created = vuln.get("time_created", "")

    try:
        created_date = datetime.strptime(vuln["publishedDate"], "%Y-%m-%dT%H:%M:%SZ").isoformat() + "Z" if vuln["publishedDate"] else "1993-01-01T00:00:00Z"
        modified_date = datetime.strptime(vuln["lastModifiedDate"], "%Y-%m-%dT%H:%M:%SZ").isoformat() + "Z" if vuln["lastModifiedDate"] else "1993-01-01T00:00:00Z"
    except Exception as e:
        print(f"Error parsing dates: {e}")
        return None
    # Initialize STIX vulnerability dictionary
    vuln_stix_dict = {
        "type": "vulnerability",
        "spec_version": "2.1",
        "id": generate_stix_id("vulnerability"),
        "created": created_date,
        "modified": modified_date,
        "name": "",
        #"description": "",
        "external_references": [
            ExternalReference(
                source_name="cve",
                external_id=vuln["vulnerabilityID"]
            )
        ],
        "object_marking_refs": [TLP_WHITE.id],
        "labels": [str(vuln.get('score', '1'))],
        "x_vulnerability_details": {"app_name": vuln.get('app_name', '')}
    }

    for key, value in vuln.items(): 
        if key in sensitivity_map and key in necessity_map:
            updated_sensitivity = risk_score*sensitivity_map[key]
            print(f"updates sensitivity for {key} is {updated_sensitivity}")
            updated_necessity = necessity_map[key]
            print(f"updates necessity for {key} is {updated_necessity}")
            decision_value = updated_sensitivity + updated_necessity
            decision_value = round(decision_value, 2)     
            # Determine action based on risk_score and decision_value
            action = determine_action(risk_score, decision_value)
            print(f"Action for {key} is {action}")
            # Apply action
            if action == "Anonymize":
                processed_value = anonymize_value(value, method="hash")
            elif action == "Include":
                processed_value = value
            
            vuln_stix_dict["x_vulnerability_details"][key] = processed_value
    try:
        # Manual serialisation of STIX objects
        vuln_stix_dict["x_vulnerability_details"]["risk_score"] = risk_score
        vuln_stix_dict["x_vulnerability_details"]["time_created"] = time_created
        vuln_stix_object = Vulnerability(allow_custom=True, **vuln_stix_dict)

        # check all STIX object fields before serialisation 
        #serialized_vuln_stix_object = vuln_stix_object.serialize(pretty=True)
        
        print(f"Serialized STIX Object: {vuln_stix_object}")
        return vuln_stix_object
    except Exception as e:
        print(f"Error creating STIX object: {e}")
        return None