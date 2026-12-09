"""Works out who this agent is from the cluster it runs in.

Agent name = "cti-agent-<uid of the kube-system namespace>". The kube-system
namespace exists in every cluster and its UID never changes, so the name is
stable across restarts and unique across clusters. The same name is used as
the TAXII API root, the MongoDB database and the MongoDB user.
"""
import json
import logging
import os
import re
import ssl
import urllib.request
from dataclasses import dataclass
from pathlib import Path

log = logging.getLogger(__name__)

SA_DIR = Path("/var/run/secrets/kubernetes.io/serviceaccount")
AGENT_PREFIX = "cti-agent-"
_VALID = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")


class IdentityError(Exception):
    pass


@dataclass(frozen=True)
class Identity:
    agent_name: str
    namespace: str
    pod_name: str
    cluster_id: str


def agent_name_for(cluster_id: str) -> str:
    name = f"{AGENT_PREFIX}{cluster_id.strip().lower()}"
    if not _VALID.match(name):
        raise IdentityError(f"Derived agent name {name!r} is not a valid API root / database name")
    return name


def _read_cluster_id(sa_dir: Path, api_host: str, api_port: str) -> str:
    token = (sa_dir / "token").read_text().strip()
    ctx = ssl.create_default_context(cafile=str(sa_dir / "ca.crt"))
    req = urllib.request.Request(
        f"https://{api_host}:{api_port}/api/v1/namespaces/kube-system",
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
    )
    with urllib.request.urlopen(req, context=ctx, timeout=10) as resp:
        body = json.loads(resp.read())
    uid = body.get("metadata", {}).get("uid")
    if not uid:
        raise IdentityError("kube-system namespace has no metadata.uid")
    return uid


def discover(agent_id_override: str = "", sa_dir: Path = SA_DIR) -> Identity:
    """Return this agent's identity.

    `agent_id_override` (env AGENT_ID) exists only for running outside a
    cluster, e.g. local tests. Deployments should not set it.
    """
    pod_name = os.getenv("HOSTNAME", "")
    ns_file = sa_dir / "namespace"
    namespace = ns_file.read_text().strip() if ns_file.exists() else ""

    if agent_id_override:
        name = agent_id_override.strip().lower()
        if not _VALID.match(name):
            raise IdentityError(f"AGENT_ID {agent_id_override!r} is not a valid API root / database name")
        log.warning("Using AGENT_ID override %s; this is meant for local runs only", name)
        return Identity(agent_name=name, namespace=namespace, pod_name=pod_name, cluster_id="")

    api_host = os.getenv("KUBERNETES_SERVICE_HOST")
    api_port = os.getenv("KUBERNETES_SERVICE_PORT", "443")
    if not api_host or not (sa_dir / "token").exists():
        raise IdentityError(
            "Not running in a Kubernetes pod (no service account or API address) and AGENT_ID is not set"
        )
    try:
        cluster_id = _read_cluster_id(sa_dir, api_host, api_port)
    except IdentityError:
        raise
    except Exception as exc:
        raise IdentityError(
            f"Could not read the kube-system namespace to find the cluster ID: {exc}. "
            "Check the agent's ClusterRole allows 'get' on namespaces/kube-system."
        )
    return Identity(agent_name=agent_name_for(cluster_id), namespace=namespace,
                    pod_name=pod_name, cluster_id=cluster_id)
