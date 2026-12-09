"""TAXII 2.1 client: push own CTI, pull CTI from selected publishers.

Uses only standard TAXII 2.1 endpoints through taxii2-client, so it works
with any TAXII 2.1 server, not only Medallion.
"""
import json
import logging
from typing import Dict, Iterable, List, Optional, Set, Tuple

from stix2.base import _STIXBase
from taxii2client.v21 import ApiRoot, Collection, Server, Status, as_pages

from .identity import AGENT_PREFIX
from .taxii_utils import get_api_root_name_from_api_root, get_api_root_name_from_server, root_name

log = logging.getLogger(__name__)

PAGE_SIZE = 50


class TaxiiError(Exception):
    pass


def connect(server_url: str, user: str, password: str) -> Server:
    """A fresh Server each call, so newly provisioned API roots are seen."""
    return Server(f"{server_url}/taxii2/", user=user, password=password)


def get_collection(server: Server, api_root_name: str, collection_id: str) -> Collection:
    api_root: Optional[ApiRoot] = get_api_root_name_from_server(server, api_root_name)
    if not api_root:
        raise TaxiiError(f"API root '{api_root_name}' not found on the TAXII server")
    collection = get_api_root_name_from_api_root(api_root, collection_id)
    if not collection:
        raise TaxiiError(f"Collection '{collection_id}' not found in API root '{api_root_name}'")
    return collection


def list_root_names(server: Server) -> List[str]:
    return [n for n in (root_name(r) for r in server.api_roots) if n]


def resolve_publishers(server: Server, wanted: Iterable[str], own_name: str) -> List[str]:
    """Publishers to pull from. "*" means every cti-agent-* root. Own root is always skipped."""
    wanted = list(wanted)
    if "*" in wanted:
        names = [n for n in list_root_names(server) if n.startswith(AGENT_PREFIX)]
    else:
        names = wanted
    return sorted({n for n in names if n != own_name})


def add_collection_objects(server: Server, api_root_name: str, collection_id: str,
                           object_list: List[_STIXBase]) -> Tuple[str, str]:
    collection = get_collection(server, api_root_name, collection_id)
    envelope = {"objects": [json.loads(x.serialize()) for x in object_list]}
    response: Status = collection.add_objects(envelope)
    log.info("Pushed %d object(s) to %s: %s", len(object_list), api_root_name, response.status)
    return response.status, response.url


def fetch_new_objects(collection: Collection, added_after: Optional[str]
                      ) -> Tuple[List[dict], Dict[str, str], Optional[str]]:
    """Objects added after `added_after` (all objects if None).

    Returns (objects, {id: date_added}, newest date_added or the old cursor).
    """
    manifest: List[dict] = []
    for envelope in as_pages(collection.get_manifest, per_request=PAGE_SIZE, added_after=added_after):
        if not envelope:
            break
        manifest.extend(envelope.get("objects", []))
    if not manifest:
        return [], {}, added_after

    last_added = max(r["date_added"] for r in manifest)
    date_added = {r["id"]: r["date_added"] for r in manifest}
    objects: List[dict] = []
    for object_id in date_added:
        envelope = collection.get_object(object_id)
        objects.extend(envelope.get("objects", []))
    return objects, date_added, last_added


def list_object_ids(collection: Collection) -> Set[str]:
    """Every object ID the publisher currently lists. Raises on any failure, so a
    partial listing is never mistaken for deletions."""
    ids: Set[str] = set()
    for envelope in as_pages(collection.get_manifest, per_request=PAGE_SIZE):
        if not envelope:
            break
        ids.update(r["id"] for r in envelope.get("objects", []))
    return ids
