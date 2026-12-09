"""TAXII Agent HTTP API.

Routes used by the Vulnerability Operator are unchanged:
  POST /vulnerabilities   (header x-access-token)
  POST /delete            (header x-access-token)
Added for operations:
  GET /identity   agent name, so the operator knows what to provision
  GET /healthz    liveness
  GET /readyz     own API root provisioned and MongoDB reachable
"""
import logging
import sys
from functools import wraps

from flask import Flask, jsonify, make_response, request

from . import taxii_client
from .decision_making import decision_making
from .identity import Identity, IdentityError, discover
from .policy import PolicyError, PolicyStore
from .poller import Poller
from .settings import ConfigError, Settings, load_settings
from .store import Store

log = logging.getLogger("taxii_agent")


def create_app(settings: Settings, identity: Identity, policies: PolicyStore, store: Store,
               poller: Poller, connect=None) -> Flask:
    app = Flask(__name__)
    connect = connect or (lambda: taxii_client.connect(
        settings.taxii_server_url, settings.taxii_username, settings.taxii_password))

    def token_required(f):
        @wraps(f)
        def decorator(*args, **kwargs):
            token = request.headers.get("x-access-token")
            if not token:
                return make_response(jsonify({"message": "A valid access token is missing!"}), 401)
            if token not in settings.client_tokens:
                return make_response(jsonify({"message": "Invalid token."}), 401)
            return f(*args, **kwargs)
        return decorator

    @app.route("/vulnerabilities", methods=["POST"])
    @token_required
    def add_vulnerability():
        vulnerability_data = request.get_json(silent=True)
        stix_vuln = decision_making(vulnerability_data, policies.current(), settings.anonymisation_key)
        if stix_vuln is None:
            return jsonify({"error": "Input data parse error: payload is not a usable vulnerability"}), 400
        try:
            status = taxii_client.add_collection_objects(
                connect(), identity.agent_name, settings.collection_id, [stix_vuln])
        except Exception as exc:
            log.error("Push to TAXII server failed: %s", exc)
            return jsonify({"error": f"Error: {exc}"}), 500
        return jsonify({"status": status})

    @app.route("/delete", methods=["POST"])
    @token_required
    def delete_cti():
        data = request.get_json(silent=True) or {}
        log.info("Received delete request: %s", data)
        app_name_list = data.get("application_names", [])
        if not app_name_list or not isinstance(app_name_list, list):
            return jsonify({"error": "Invalid application names provided"}), 400
        app_name = app_name_list[0]  # as before: the first item is the app to delete
        try:
            deleted_count = store.delete_published_for_app(app_name)
        except Exception as exc:
            log.error("Delete for %s failed: %s", app_name, exc)
            return jsonify({"error": f"Failed to delete data for application {app_name}. Error: {exc}"}), 500
        return jsonify({"message": f"Data for {app_name} deleted successfully. "
                                   f"Deleted {deleted_count} entries."}), 200

    @app.route("/identity", methods=["GET"])
    def get_identity():
        return jsonify({"agent_name": identity.agent_name, "namespace": identity.namespace,
                        "cluster_id": identity.cluster_id})

    @app.route("/healthz", methods=["GET"])
    def healthz():
        return jsonify({"status": "ok"})

    @app.route("/readyz", methods=["GET"])
    def readyz():
        if poller.ready:
            return jsonify({"ready": True})
        return jsonify({"ready": False, "reason": poller.not_ready_reason}), 503

    return app


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(name)s - %(message)s")
    try:
        settings = load_settings()
        identity = discover(settings.agent_id_override)
        policies = PolicyStore(settings.policy_path)
    except (ConfigError, IdentityError, PolicyError) as exc:
        log.error("Cannot start: %s", exc)
        sys.exit(1)

    log.info("Agent name: %s (namespace %s). Its API root and MongoDB database must be "
             "provisioned with this name.", identity.agent_name, identity.namespace or "-")
    store = Store.connect(settings.mongodb_uri, identity.agent_name)
    poller = Poller(settings, identity.agent_name, store, policies)
    poller.start()
    app = create_app(settings, identity, policies, store, poller)
    app.run(host=settings.host, port=settings.port, debug=False)


if __name__ == "__main__":
    main()
