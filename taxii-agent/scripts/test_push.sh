#!/usr/bin/env bash
# Send one sample vulnerability to an agent, as the Vulnerability Operator would.
#   AGENT_URL=http://<node-ip>:32233 ACCESS_TOKEN=<token> bash taxii-agent/scripts/test_push.sh
set -euo pipefail
: "${AGENT_URL:?set AGENT_URL}" "${ACCESS_TOKEN:?set ACCESS_TOKEN}"
curl -sS -X POST -H "X-Access-Token: $ACCESS_TOKEN" -H "Content-Type: application/json" \
  "$AGENT_URL/vulnerabilities" --data '{
    "fixedVersion": "2.4.25-3+deb9u8", "installedVersion": "2.4.25-3+deb9u5",
    "lastModifiedDate": "2023-11-07T03:02:22Z", "publishedDate": "2019-09-26T16:15:10Z",
    "primaryLink": "https://avd.aquasec.com/nvd/cve-2019-10082",
    "resource": "httpd", "score": 8, "severity": "CRITICAL", "title": "httpd",
    "vulnerabilityID": "CVE-2019-10082", "app_name": "test-app"}'
echo
