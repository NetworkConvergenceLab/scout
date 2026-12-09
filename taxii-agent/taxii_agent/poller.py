"""Background loop: check readiness, pull CTI from subscribed publishers, and
remove received CTI that publishers have deleted."""
import logging
import threading
import time
from typing import Callable

from . import taxii_client
from .policy import PolicyStore
from .settings import Settings
from .store import Store

log = logging.getLogger(__name__)


class Poller:
    def __init__(self, settings: Settings, agent_name: str, store: Store, policies: PolicyStore,
                 connect: Callable = None, clock: Callable[[], float] = time.monotonic):
        self.settings = settings
        self.agent_name = agent_name
        self.store = store
        self.policies = policies
        self._connect = connect or (lambda: taxii_client.connect(
            settings.taxii_server_url, settings.taxii_username, settings.taxii_password))
        self._clock = clock
        self._last_reconcile = None
        self.ready = False
        self.not_ready_reason = "starting"
        self._stop = threading.Event()

    # --- one cycle -------------------------------------------------------

    def run_once(self) -> None:
        server = self._connect()

        # Readiness: own root and collection must have been provisioned.
        try:
            taxii_client.get_collection(server, self.agent_name, self.settings.collection_id)
        except taxii_client.TaxiiError as exc:
            self._not_ready(
                f"{exc}. Ask the operator to run: "
                f"python taxii-server/scripts/provision_agent.py {self.agent_name}"
            )
            return
        if not self.store.ping():
            self._not_ready("MongoDB is not reachable")
            return
        if not self.ready:
            self.store.ensure_indexes()
            log.info("Agent %s is ready", self.agent_name)
        self.ready, self.not_ready_reason = True, ""

        policy = self.policies.current()
        publishers = taxii_client.resolve_publishers(server, policy.publishers, self.agent_name)

        reconcile_due = (self._last_reconcile is None or
                         self._clock() - self._last_reconcile >= self.settings.reconcile_period_seconds)

        for publisher in publishers:
            try:
                collection = taxii_client.get_collection(server, publisher, self.settings.collection_id)
            except taxii_client.TaxiiError as exc:
                log.warning("Skipping publisher %s: %s", publisher, exc)
                continue
            self._pull(publisher, collection)
            if reconcile_due:
                self._reconcile(publisher, collection)

        if reconcile_due:
            self._last_reconcile = self._clock()

    def _pull(self, publisher, collection) -> None:
        try:
            cursor = self.store.get_cursor(publisher)
            objects, date_added, last_added = taxii_client.fetch_new_objects(collection, cursor)
            if objects:
                changed = self.store.save_received(publisher, objects, date_added)
                log.info("Received %d object(s) from %s (%d new or updated)", len(objects), publisher, changed)
            if last_added and last_added != cursor:
                self.store.set_cursor(publisher, last_added)
        except Exception as exc:
            log.error("Pull from %s failed: %s", publisher, exc)

    def _reconcile(self, publisher, collection) -> None:
        try:
            remote = taxii_client.list_object_ids(collection)
        except Exception as exc:
            log.error("Could not list %s for deletion sync, nothing removed: %s", publisher, exc)
            return
        gone = self.store.received_ids(publisher) - remote
        if gone:
            removed = self.store.remove_received(publisher, gone)
            log.info("Removed %d object(s) that %s no longer publishes", removed, publisher)

    def _not_ready(self, reason: str) -> None:
        if reason != self.not_ready_reason:
            log.error("Agent %s is not ready: %s", self.agent_name, reason)
        self.ready, self.not_ready_reason = False, reason

    # --- loop ------------------------------------------------------------

    def run_forever(self) -> None:
        while not self._stop.is_set():
            try:
                self.run_once()
            except Exception as exc:
                self._not_ready(f"TAXII server unreachable or error: {exc}")
            self._stop.wait(self.settings.poll_period_seconds)

    def start(self) -> threading.Thread:
        thread = threading.Thread(target=self.run_forever, name="cti-poller", daemon=True)
        thread.start()
        return thread

    def stop(self) -> None:
        self._stop.set()
