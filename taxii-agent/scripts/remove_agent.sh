#!/usr/bin/env bash
# Remove the agent from one cluster:  bash taxii-agent/scripts/remove_agent.sh <kube-context>
# Its API root and MongoDB data on the TAXII server are kept.
set -euo pipefail
K="kubectl --context ${1:?usage: $0 <kube-context>}"
$K delete namespace cti-agent --ignore-not-found
$K delete clusterrolebinding taxii-agent-cluster-id --ignore-not-found
$K delete clusterrole taxii-agent-cluster-id --ignore-not-found
