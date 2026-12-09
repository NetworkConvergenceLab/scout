#!/usr/bin/env bash
# Deploy MongoDB and the Medallion TAXII server to the cluster that hosts them.
#
# Usage:  bash taxii-server/scripts/deploy_server.sh <kube-context> <medallion-image> [namespace]
#   SKIP_BUILD=1 bash taxii-server/scripts/deploy_server.sh server-cluster registry.example.com/scout/medallion:v1
#
# Needs in taxii-server/config/local/ (copy from taxii-server/config/*.example*):
#   mongodb.env  medallion.env  medallion-config.json
#
# Safe to re-run: configuration is updated in place and MongoDB keeps its data
# on the PersistentVolumeClaim.
set -euo pipefail

CONTEXT="${1:?usage: $0 <kube-context> <medallion-image> [namespace]}"
IMAGE="${2:?usage: $0 <kube-context> <medallion-image> [namespace]}"
NS="${3:-scout-system}"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOCAL="${LOCAL_DIR:-$ROOT/config/local}"
for f in mongodb.env medallion.env medallion-config.json; do
  [[ -f "$LOCAL/$f" ]] || { echo "Missing $LOCAL/$f (copy it from taxii-server/config/*.example*)"; exit 1; }
done

if [[ -z "${SKIP_BUILD:-}" ]]; then
  docker build -t "$IMAGE" -f "$ROOT/Dockerfile" "$ROOT"
  docker push "$IMAGE"
fi

K="kubectl --context $CONTEXT -n $NS"
kubectl --context "$CONTEXT" create namespace "$NS" --dry-run=client -o yaml | kubectl --context "$CONTEXT" apply -f -

# Create or update secrets without printing them.
$K create secret generic mongodb-envs --from-env-file "$LOCAL/mongodb.env" --dry-run=client -o yaml | $K apply -f -
$K create secret generic medallion-init-envs --from-env-file "$LOCAL/medallion.env" --dry-run=client -o yaml | $K apply -f -
$K create secret generic medallion-config-json --from-file medallion-config.json="$LOCAL/medallion-config.json" --dry-run=client -o yaml | $K apply -f -

$K apply -f "$ROOT/k8s/mongodb.yaml"
$K rollout status deployment/mongodb --timeout=180s

sed "s|__IMAGE__|$IMAGE|g" "$ROOT/k8s/medallion.yaml" | $K apply -f -
$K rollout restart deployment/taxii-server
$K rollout status deployment/taxii-server --timeout=180s

$K get pods,svc
echo
echo "Next: initialise the discovery database once (see README, step 2)."
