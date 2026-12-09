"""MongoDB access for the agent, confined to the agent's own database.

The agent's MongoDB user only has readWrite on the database named after the
agent (see scripts/provision_agent.py), so it cannot touch any other agent's
data even by mistake. That database is also the agent's Medallion API root
database, so it contains:

  objects, collections, information   Medallion's own collections
  received_objects                    CTI pulled from other publishers (new)
  agent_state                         poll cursor per publisher (new)

Medallion never reads received_objects, so received CTI is never re-shared
under this agent's name.
"""
import datetime
import logging
from typing import Iterable, List, Optional

from pymongo import ASCENDING, MongoClient

log = logging.getLogger(__name__)

RECEIVED = "received_objects"
STATE = "agent_state"


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class Store:
    def __init__(self, db):
        self._db = db
        self.received = db[RECEIVED]
        self.state = db[STATE]

    @classmethod
    def connect(cls, mongodb_uri: str, database: str) -> "Store":
        client = MongoClient(mongodb_uri, serverSelectionTimeoutMS=10000)
        return cls(client[database])

    def ensure_indexes(self) -> None:
        self.received.create_index(
            [("id", ASCENDING), ("modified", ASCENDING), ("_publisher", ASCENDING)],
            unique=True, name="object_version_per_publisher",
        )
        self.received.create_index([("_publisher", ASCENDING)], name="publisher")
        self.received.create_index([("_received_at", ASCENDING)], name="received_at")

    def ping(self) -> bool:
        try:
            self._db.command("ping")
            return True
        except Exception as exc:
            log.warning("MongoDB ping failed: %s", exc)
            return False

    # --- received CTI ---------------------------------------------------

    def save_received(self, publisher: str, objects: Iterable[dict], date_added: Optional[dict] = None) -> int:
        """Upsert STIX objects from `publisher`. Returns how many were new or changed.

        `date_added` optionally maps object id -> TAXII date_added.
        """
        date_added = date_added or {}
        received_at = _now()
        changed = 0
        for obj in objects:
            if not isinstance(obj, dict) or "id" not in obj:
                continue
            doc = {k: v for k, v in obj.items() if not k.startswith("_")}
            key = {"id": doc["id"], "modified": doc.get("modified", ""), "_publisher": publisher}
            doc.update({"_publisher": publisher,
                        "_date_added": date_added.get(doc["id"], ""),
                        "_received_at": received_at})
            result = self.received.update_one(key, {"$set": doc}, upsert=True)
            changed += 1 if (result.upserted_id is not None or result.modified_count) else 0
        return changed

    def find_received(self, filter_: Optional[dict] = None, limit: int = 0) -> List[dict]:
        query = dict(filter_ or {})
        return list(self.received.find(query, {"_id": 0}).limit(limit))

    def received_ids(self, publisher: str) -> set:
        return set(self.received.distinct("id", {"_publisher": publisher}))

    def remove_received(self, publisher: str, object_ids: Iterable[str]) -> int:
        ids = list(object_ids)
        if not ids:
            return 0
        return self.received.delete_many({"_publisher": publisher, "id": {"$in": ids}}).deleted_count

    # --- poll cursors ---------------------------------------------------

    def get_cursor(self, publisher: str) -> Optional[str]:
        doc = self.state.find_one({"_id": f"cursor:{publisher}"})
        return doc.get("added_after") if doc else None

    def set_cursor(self, publisher: str, added_after: str) -> None:
        self.state.update_one({"_id": f"cursor:{publisher}"},
                              {"$set": {"added_after": added_after, "updated_at": _now()}},
                              upsert=True)

    # --- own published CTI (Medallion's objects collection) ------------

    def delete_published_for_app(self, app_name: str) -> int:
        """Same as the original /delete: remove this agent's published objects for an app."""
        return self._db["objects"].delete_many({"x_vulnerability_details.app_name": app_name}).deleted_count
