"""One-time bootstrap of Medallion's discovery database.

Creates the discovery record if it does not exist. It no longer creates or
drops API roots: each agent's root is added with taxii-server/scripts/provision_agent.py.
Pass --reset to wipe the discovery database first (this un-registers every
API root; their data databases are left alone).

    export MONGODB_ADMIN_URI='mongodb://<admin>:<password>@<host>:<port>/?authSource=admin'
    python taxii-server/scripts/init_mongodb_schema.py
"""
import argparse
import os
import sys

from pymongo import MongoClient


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--reset", action="store_true", help="drop discovery_database first")
    args = parser.parse_args()

    uri = os.getenv("MONGODB_ADMIN_URI")
    if not uri:
        sys.exit("Set MONGODB_ADMIN_URI first")
    client = MongoClient(uri, serverSelectionTimeoutMS=20000)
    if args.reset:
        client.drop_database("discovery_database")

    disc = client["discovery_database"]["discovery_information"]
    if disc.count_documents({}):
        print("discovery_database already initialised, nothing to do.")
        return
    disc.insert_one({
        "title": "TAXII Server for sharing CTI",
        "description": "TAXII Server for sharing CTI between clusters",
        "contact": os.getenv("TAXII_CONTACT", ""),
        "api_roots": [],
    })
    client["discovery_database"]["api_root_info"].create_index("_name", unique=True)
    print("discovery_database initialised. Now provision each agent with taxii-server/scripts/provision_agent.py.")


if __name__ == "__main__":
    main()
