#!/usr/bin/env bash
# Deploy the TAXII Agent to one cluster. The same image and manifests are used
# for every cluster; only the files in k8s/local/ (git-ignored) differ
# where the TAXII server address or credentials differ.
#
# Usage:  scripts/deploy_agent.sh <kube-context> <image>
#   SKIP_BUILD=1 scripts/deploy_agent.sh my-cluster registry.example.com/scout/taxii-agent:v1
#
# Needs in k8s/local/ (copy from the *.example files next to agent.yaml):
#   config.env  credentials.env  taxii-agent-auth.json  policy.yaml
set -euo pipefail

CONTEXT="${1:?usage: $0 <kube-context> <image>}"
IMAGE="${2:?usage: $0 <kube-context> <image>}"
NS=cti-agent

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOCAL="${LOCAL_DIR:-$ROOT/k8s/local}"
for f in config.env credentials.env taxii-agent-auth.json policy.yaml; do
  [[ -f "$LOCAL/$f" ]] || { echo "Missing $LOCAL/$f (copy it from k8s/*.example*)"; exit 1; }
done

if [[ -z "${SKIP_BUILD:-}" ]]; then
  docker build -t "$IMAGE" -f "$ROOT/Dockerfile" "$ROOT"
  docker push "$IMAGE"
fi

K="kubectl --context $CONTEXT"
$K create namespace $NS --dry-run=client -o yaml | $K apply -f -

# Create or update config and secrets without printing them.
$K -n $NS create configmap taxii-agent-config --from-env-file "$LOCAL/config.env" --dry-run=client -o yaml | $K apply -f -
$K -n $NS create configmap taxii-agent-policy --from-file policy.yaml="$LOCAL/policy.yaml" --dry-run=client -o yaml | $K apply -f -
$K -n $NS create secret generic taxii-agent-credentials --from-env-file "$LOCAL/credentials.env" --dry-run=client -o yaml | $K apply -f -
$K -n $NS create secret generic taxii-agent-auth-json --from-file taxii-agent-auth.json="$LOCAL/taxii-agent-auth.json" --dry-run=client -o yaml | $K apply -f -

sed "s|__IMAGE__|$IMAGE|g" "$ROOT/k8s/agent.yaml" | $K apply -f -
$K -n $NS rollout restart deployment/taxii-agent
$K -n $NS rollout status deployment/taxii-agent --timeout=30s || true

echo
echo "Agent name (provision it if this is a new cluster):"
sleep 5
$K -n $NS logs deployment/taxii-agent | grep -m1 "Agent name" || echo "  not logged yet: $K -n $NS logs deployment/taxii-agent"
