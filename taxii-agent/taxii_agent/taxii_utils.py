from typing import Optional, Union

from taxii2client.v21 import ApiRoot, Collection


def root_name(api_root: ApiRoot) -> Optional[str]:
    """API root name from its URL, e.g. http://host/cti-agent-x/ -> cti-agent-x."""
    parts = [p for p in api_root.url.split("/") if p]
    return parts[-1] if parts else None


def get_api_root_name_from_server(server, api_root_name) -> Union[None, ApiRoot]:
    for item in server.api_roots:
        if root_name(item) == api_root_name:
            return item
    return None


def get_api_root_name_from_api_root(api_root, collection_id) -> Union[None, Collection]:
    if api_root:
        for item in api_root.collections:
            if item.id == collection_id:
                return item
    return None
