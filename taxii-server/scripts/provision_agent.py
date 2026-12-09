#!/usr/bin/env python3
"""Provision one TAXII Agent: its API root on Medallion and its own MongoDB user.

Run by an operator once per agent (one agent per cluster). Safe to run again:
nothing existing is dropped.

    export MONGODB_ADMIN_URI='mongodb://<admin>:<password>@<host>:<port>/?authSource=admin'
    export TAXII_SERVER_URL='http://<taxii-server-host>:<port>'
    python taxii-server/scripts/provision_agent.py cti-agent-<cluster-id>

Get the agent name from the agent's log line "Agent name: ..." or from
`GET /identity` on the agent.

What it does:
 1. Adds the API root to Medallion's discovery_database (if missing).
 2. Creates the root's database with its `information` and the
    `vulnerabilities` collection (if missing).
 3. Creates a MongoDB user with the same name, with readWrite on that
    database only, and prints its password once. Use --rotate-password to
    set a new password for an existing user.
"""
import argparse
import os
import re
import secrets
import sys

from pymongo import MongoClient

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
MAX_CONTENT_LENGTH = 9765625
TAXII_VERSIONS = ["application/taxii+json;version=2.1"]


def ensure_discovery(client) -> None:
    disc = client["discovery_database"]["discovery_information"]
    if disc.count_documents({}) == 0:
        sys.exit("discovery_database is not initialised. Run taxii-server/scripts/init_mongodb_schema.py once first.")


def ensure_api_root(client, name: str, taxii_server_url: str) -> bool:
    ddb = client["discovery_database"]
    ddb["discovery_information"].update_one({}, {"$addToSet": {"api_roots": name}})
    result = ddb["api_root_info"].update_one(
        {"_name": name},
        {"$setOnInsert": {
            "_name": name,
            "_url": f"{taxii_server_url.rstrip('/')}/{name}/",
            "title": f"CTI of {name}",
            "description": f"STIX 2.1 CTI published by TAXII agent {name}",
            "versions": TAXII_VERSIONS,
            "max_content_length": MAX_CONTENT_LENGTH,
        }},
        upsert=True,
    )
    return result.upserted_id is not None


def ensure_root_database(client, name: str, collection_id: str) -> None:
    db = client[name]
    db["information"].update_one(
        {}, {"$setOnInsert": {
            "title": f"STIX 2.1 Collections for {name}",
            "description": f"STIX data produced by {name}.",
            "versions": TAXII_VERSIONS,
            "max_content_length": MAX_CONTENT_LENGTH,
        }}, upsert=True)
    db["collections"].update_one(
        {"id": collection_id}, {"$setOnInsert": {
            "id": collection_id,
            "title": "CTI Vulnerability Collection",
            "description": f"Vulnerability CTI shared by {name}",
            "can_read": True,
            "can_write": True,
            "media_types": ["application/stix+json;version=2.1"],
        }}, upsert=True)


def ensure_user(client, name: str, rotate: bool):
    """Returns the new password, or None if the user already existed and was kept."""
    db = client[name]
    exists = db.command("usersInfo", name).get("users")
    roles = [{"role": "readWrite", "db": name}]
    if exists and not rotate:
        db.command("updateUser", name, roles=roles)  # make sure it has only its own DB
        return None
    password = secrets.token_urlsafe(24)
    if exists:
        db.command("updateUser", name, pwd=password, roles=roles)
    else:
        db.command("createUser", name, pwd=password, roles=roles)
    return password


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("agent_name")
    parser.add_argument("--collection-id", default=os.getenv("COLLECTION_ID", "vulnerabilities"))
    parser.add_argument("--rotate-password", action="store_true")
    args = parser.parse_args()

    name = args.agent_name.strip().lower()
    if not NAME_RE.match(name):
        sys.exit(f"{name!r} is not a valid agent name")
    admin_uri = os.getenv("MONGODB_ADMIN_URI")
    taxii_url = os.getenv("TAXII_SERVER_URL")
    if not admin_uri or not taxii_url:
        sys.exit("Set MONGODB_ADMIN_URI and TAXII_SERVER_URL first")

    client = MongoClient(admin_uri, serverSelectionTimeoutMS=10000)
    ensure_discovery(client)
    created = ensure_api_root(client, name, taxii_url)
    ensure_root_database(client, name, args.collection_id)
    password = ensure_user(client, name, args.rotate_password)

    print(f"API root {name}: {'created' if created else 'already existed'}")
    if password:
        print(f"MongoDB user {name} has readWrite on database {name} only.")
        print("Put this into the agent's Secret as MONGODB_URI (shown once):")
        print(f"  mongodb://{name}:{password}@<mongodb-host>:<port>/{name}?authSource={name}")
    else:
        print(f"MongoDB user {name} already existed; password unchanged (use --rotate-password to reset).")


if __name__ == "__main__":
    main()
