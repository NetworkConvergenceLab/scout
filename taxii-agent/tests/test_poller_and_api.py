import itertools

import pytest

from conftest import SAMPLE_VULNS
from taxii_agent import taxii_client
from taxii_agent.api import create_app
from taxii_agent.identity import Identity
from taxii_agent.poller import Poller

OWN = "cti-agent-own"


class FakeCollection:
    def __init__(self, objects=None):
        # list of (object, date_added)
        self.items = list(objects or [])
        self.fail_manifest = False
        self.added = []
        self.id = "vulnerabilities"

    def get_manifest(self, limit=0, next=None, added_after=None, **kw):
        if self.fail_manifest:
            raise RuntimeError("server error")
        rows = [{"id": o["id"], "date_added": d} for o, d in self.items if not added_after or d > added_after]
        return {"objects": rows} if rows else {}

    def get_object(self, object_id):
        return {"objects": [o for o, _ in self.items if o["id"] == object_id]}

    def add_objects(self, envelope):
        self.added.extend(envelope["objects"])

        class S:
            status, url = "complete", "http://taxii.test/status/1"
        return S()


class FakeRoot:
    def __init__(self, name, collection):
        self.url = f"http://taxii.test/{name}/"
        self.collections = [collection] if collection else []


class FakeServer:
    def __init__(self, roots):
        self.api_roots = [FakeRoot(n, c) for n, c in roots.items()]


def obj(n, modified="2026-01-01T00:00:00Z"):
    return {"type": "vulnerability", "spec_version": "2.1", "id": f"vulnerability--{n}",
            "created": modified, "modified": modified, "name": ""}


@pytest.fixture
def world():
    return {
        OWN: FakeCollection(),
        "cti-agent-b": FakeCollection([(obj(1), "2026-01-01T00:00:01Z"), (obj(2), "2026-01-01T00:00:02Z")]),
        "cti-agent-c": FakeCollection([(obj(3), "2026-01-01T00:00:03Z")]),
        "app1": FakeCollection([(obj(9), "2026-01-01T00:00:09Z")]),  # legacy root, ignored by "*"
    }


def make_poller(settings, store, policy_store, world, clock=None):
    ticks = itertools.count(step=1000) if clock is None else clock
    return Poller(settings, OWN, store, policy_store, connect=lambda: FakeServer(world),
                  clock=lambda: next(ticks))


def test_not_ready_until_provisioned(settings, store, policy_store, world):
    del world[OWN]
    p = make_poller(settings, store, policy_store, world)
    p.run_once()
    assert not p.ready
    assert "provision_agent.py cti-agent-own" in p.not_ready_reason
    assert store.find_received() == []


def test_pulls_all_cti_agents_except_own_and_legacy(settings, store, policy_store, world):
    world[OWN].items.append((obj(7), "2026-01-01T00:00:07Z"))
    p = make_poller(settings, store, policy_store, world)
    p.run_once()
    assert p.ready
    got = {(d["_publisher"], d["id"]) for d in store.find_received()}
    assert got == {("cti-agent-b", "vulnerability--1"), ("cti-agent-b", "vulnerability--2"),
                   ("cti-agent-c", "vulnerability--3")}
    assert store.get_cursor("cti-agent-b") == "2026-01-01T00:00:02Z"


def test_only_new_objects_after_cursor(settings, store, policy_store, world):
    p = make_poller(settings, store, policy_store, world)
    p.run_once()
    world["cti-agent-b"].items.append((obj(4), "2026-01-01T00:00:04Z"))
    p.run_once()
    assert store.get_cursor("cti-agent-b") == "2026-01-01T00:00:04Z"
    assert len(store.find_received({"_publisher": "cti-agent-b"})) == 3


def test_deletions_are_synced(settings, store, policy_store, world):
    p = make_poller(settings, store, policy_store, world)
    p.run_once()
    world["cti-agent-b"].items = [i for i in world["cti-agent-b"].items if i[0]["id"] != "vulnerability--1"]
    p.run_once()  # fake clock jumps 1000s each call, so reconcile is due
    ids = {d["id"] for d in store.find_received({"_publisher": "cti-agent-b"})}
    assert ids == {"vulnerability--2"}


def test_failed_listing_never_deletes(settings, store, policy_store, world):
    p = make_poller(settings, store, policy_store, world)
    p.run_once()
    world["cti-agent-b"].items = []
    world["cti-agent-b"].fail_manifest = True
    p.run_once()
    assert len(store.find_received({"_publisher": "cti-agent-b"})) == 2


def test_reconcile_waits_for_period(settings, store, policy_store, world):
    p = make_poller(settings, store, policy_store, world, clock=iter([0, 10, 10]))
    p.run_once()
    world["cti-agent-b"].items = []
    p.run_once()  # only 10s later: no reconcile yet
    assert len(store.find_received({"_publisher": "cti-agent-b"})) == 2


def test_explicit_publisher_list(settings, store, world, tmp_path):
    from conftest import EXAMPLE_POLICY
    from taxii_agent.policy import PolicyStore
    path = tmp_path / "policy.yaml"
    path.write_text(EXAMPLE_POLICY.read_text().replace('publishers: ["*"]', f'publishers: ["cti-agent-c", "{OWN}"]'))
    p = make_poller(settings, store, PolicyStore(path), world)
    p.run_once()
    assert {d["_publisher"] for d in store.find_received()} == {"cti-agent-c"}


# --- API -------------------------------------------------------------------


@pytest.fixture
def client(settings, store, policy_store, world):
    poller = make_poller(settings, store, policy_store, world)
    app = create_app(settings, Identity(OWN, "cti-agent", "pod", "uid"), policy_store, store, poller,
                     connect=lambda: FakeServer(world))
    app.poller = poller
    return app.test_client()


def test_token_required(client):
    assert client.post("/vulnerabilities", json=SAMPLE_VULNS[0]).status_code == 401
    assert client.post("/vulnerabilities", json=SAMPLE_VULNS[0],
                       headers={"X-Access-Token": "bad"}).status_code == 401


def test_push_goes_to_own_root(client, world):
    r = client.post("/vulnerabilities", json=SAMPLE_VULNS[0], headers={"X-Access-Token": "good-token"})
    assert r.status_code == 200
    assert r.get_json()["status"][0] == "complete"
    assert len(world[OWN].added) == 1 and world["cti-agent-b"].added == []


def test_bad_payload_is_400(client):
    r = client.post("/vulnerabilities", json={"foo": 1}, headers={"X-Access-Token": "good-token"})
    assert r.status_code == 400


def test_push_failure_is_500(client, world):
    del world[OWN]
    r = client.post("/vulnerabilities", json=SAMPLE_VULNS[0], headers={"X-Access-Token": "good-token"})
    assert r.status_code == 500


def test_delete_nothing_is_200(client):
    r = client.post("/delete", json={"application_names": ["none"]}, headers={"X-Access-Token": "good-token"})
    assert r.status_code == 200
    assert "Deleted 0 entries" in r.get_json()["message"]


def test_delete_requires_names(client):
    r = client.post("/delete", json={}, headers={"X-Access-Token": "good-token"})
    assert r.status_code == 400


def test_identity_and_readiness(client):
    assert client.get("/identity").get_json()["agent_name"] == OWN
    assert client.get("/healthz").status_code == 200
    assert client.get("/readyz").status_code == 503
