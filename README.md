# SCOUT - : (S)elective (C)yber hygiene (O)bservability of (U)nified (T)hreat, 

SCOUT is a publish/subscribe-based decentralised framework for building cyber hygiene awareness in multi-cluster clouds. It turns vulnerability scan results from Kubernetes clusters into STIX 2.1 cyber threat
intelligence (CTI) and shares it between clusters through a TAXII 2.1 server, applying a
per-cluster sharing policy before anything leaves the cluster.

<p align="center">
  <img src="docs/paper/Figures/CTI_cluster_figure.png" alt="SCOUT architecture: in each cloud cluster a vulnerability scanner reports on applications, the Vulnerability Operator forwards the reports to the CTI agent, and CTI agents publish to and subscribe through a shared TAXII server backed by a database" width="100%">
</p>

## How it works

```
 every cluster                                         server cluster (namespace scout-system)
 ─────────────                                         ───────────────────────────────────────
 Trivy Operator ──► Vulnerability Operator
                        │ POST /vulnerabilities
                        ▼
                   TAXII agent (namespace cti-agent)
                     1. decision making (Sensitivity / Necessity Maps)
                     2. anonymise fields, redact CVE IDs
                     3. push ───────────────────────────────►  TAXII server
                                                                  API root cti-agent-<cluster-id>
                     4. every 30 s pull from subscribed  ◄───        │
                        agents' API roots                            ▼
                     5. store received CTI  ─────────────────►  MongoDB, database cti-agent-<cluster-id>
                                                                  ├── objects           own published CTI
                                                                  ├── received_objects  CTI pulled from others
                                                                  └── agent_state       poll cursor per publisher
```

- **Trivy Operator** scans workloads and creates `VulnerabilityReport`s.
- **Vulnerability Operator** (`vulnerability-operator/`) watches those reports and posts each
  finding to the TAXII agent in the same cluster, and tells it when an app is removed.
- **TAXII agent** (`taxii-agent/`) – one per cluster:
  - names itself `cti-agent-<UID of the kube-system namespace>`; this name is its TAXII API
    root, its MongoDB database and its MongoDB user;
  - decides per field whether to include or anonymise it, using the user's policy
    (ConfigMap, reloaded without restart);
  - never shares the vulnerability ID;
  - pushes the STIX 2.1 `vulnerability` to its own API root;
  - pulls CTI from the agents listed in its policy into `received_objects`, and removes copies
    when the publisher deletes the original.
- **TAXII server** (`taxii-server/`) – Medallion with a MongoDB backend, in one cluster. Each
  agent's MongoDB user can only access its own database.

The field-level sharing decision is described in [docs/paper/Algorithm.md](docs/paper/Algorithm.md).

## Repository layout

```
taxii-agent/              TAXII agent (Python package, tests, image, manifests)
  taxii_agent/            source
  tests/                  unit tests (pytest)
  k8s/agent.yaml          generic manifests, identical for every cluster
  k8s/*.example*          templates for config, credentials, client tokens, policy
  scripts/                deploy_agent.sh, test_push.sh, remove_agent.sh
taxii-server/             Medallion + MongoDB
  k8s/                    mongodb.yaml (with PersistentVolumeClaim), medallion.yaml
  config/*.example*       templates for MongoDB and Medallion secrets
  scripts/                deploy_server.sh, init_mongodb_schema.py, provision_agent.py
vulnerability-operator/   watches Trivy reports and feeds the agent
docs/paper/               Algorithm.md (sharing decision) and Figures/ from the paper
```

## Prerequisites

- Kubernetes clusters with the [Trivy Operator](https://aquasecurity.github.io/trivy-operator/)
  installed.
- Docker on the machine that builds the images.
- Python 3.10+ with `pymongo` on the machine that runs the admin scripts
  (`python3 -m venv .venv && .venv/bin/pip install pymongo`).
- Network: every cluster must reach the server cluster's node on ports **32222** (TAXII) and
  **32517** (MongoDB). The admin machine must reach port 32517.

Throughout, `<server-node-ip>` is a node IP of the server cluster and `<registry>` is your
image registry, e.g. `registry.example.com/scout`.

## Deployment

All commands run from the repository root.

### 1. Deploy the TAXII server (once, in the server cluster)

```bash
mkdir -p taxii-server/config/local
cp taxii-server/config/mongodb.example.env          taxii-server/config/local/mongodb.env
cp taxii-server/config/medallion.example.env        taxii-server/config/local/medallion.env
cp taxii-server/config/medallion-config.example.json taxii-server/config/local/medallion-config.json
```

Edit the three files:
- `mongodb.env`: MongoDB root user and a strong password.
- `medallion-config.json`: the same root user/password in `backend.uri`, and the TAXII
  user(s) agents will log in with under `users`.
- `medallion.env`: leave as is unless you rename the MongoDB service.

```bash
bash taxii-server/scripts/deploy_server.sh <server-context> <registry>/medallion:v1
```

MongoDB is exposed on NodePort 32517 and Medallion on 32222. The default namespace is
`scout-system`.

### 2. Initialise the discovery database (once)

```bash
export MONGODB_ADMIN_URI='mongodb://<admin-user>:<admin-password>@<server-node-ip>:32517/?authSource=admin'
export TAXII_SERVER_URL=http://<server-node-ip>:32222
python3 taxii-server/scripts/init_mongodb_schema.py
```

Replace `<admin-user>` and `<admin-password>` with the values from `mongodb.env`
(URL-encode special characters in the password, e.g. `@` → `%40`). Check the connection with:

```bash
python3 -c "import os,pymongo; print(pymongo.MongoClient(os.environ['MONGODB_ADMIN_URI']).admin.command('ping'))"
```

### 3. Build the agent image (once)

```bash
docker build -t <registry>/taxii-agent:v1 taxii-agent && docker push <registry>/taxii-agent:v1
```

### 4. Add a cluster (repeat for each cluster)

**4.1 Get the agent's name.** It is derived from the cluster, so it is known before deploying:

```bash
CTX=<cluster-context>
AGENT=cti-agent-$(kubectl --context $CTX get ns kube-system -o jsonpath='{.metadata.uid}'); echo $AGENT
```

**4.2 Provision its API root and MongoDB user** (needs `MONGODB_ADMIN_URI` and
`TAXII_SERVER_URL` from step 2). The script prints the agent's MongoDB URI once; this captures
it and fills in the server address:

```bash
NEW_URI=$(python3 taxii-server/scripts/provision_agent.py $AGENT | grep '^ *mongodb://' | sed 's/^ *//; s#<mongodb-host>:<port>#<server-node-ip>:32517#')
python3 -c "import pymongo,sys; print(pymongo.MongoClient(sys.argv[1])[sys.argv[2]].command('ping'))" "$NEW_URI" "$AGENT"
```

Expect `{'ok': 1.0}`. If `NEW_URI` is empty the user already existed: add `--rotate-password`
after `$AGENT` to issue a new password.

**4.3 Create the cluster's configuration** (one folder per cluster):

```bash
L=taxii-agent/k8s/local-$CTX; mkdir -p $L
cp taxii-agent/k8s/config.example.env          $L/config.env
cp taxii-agent/k8s/credentials.example.env     $L/credentials.env
cp taxii-agent/k8s/taxii-agent-auth.example.json $L/taxii-agent-auth.json
cp taxii-agent/k8s/policy.example.yaml         $L/policy.yaml
sed -i.bak "s#^MONGODB_URI=.*#MONGODB_URI=$NEW_URI#" $L/credentials.env
sed -i.bak "s#^ANONYMISATION_KEY=.*#ANONYMISATION_KEY=$(openssl rand -hex 32)#" $L/credentials.env
rm $L/*.bak
```

Then edit:
- `config.env`: `TAXII_SERVER_URL=http://<server-node-ip>:32222`.
- `credentials.env`: `TAXII_USERNAME` / `TAXII_PASSWORD` = a user from `medallion-config.json`.
- `taxii-agent-auth.json`: the token the Vulnerability Operator of this cluster will send
  (generate one with `uuidgen`).
- `policy.yaml`: the Sensitivity / Necessity Maps and `subscriptions.publishers`
  (`["*"]` = every other agent, or a list of agent names).

**4.4 Deploy the agent:**

```bash
LOCAL_DIR=$L SKIP_BUILD=1 bash taxii-agent/scripts/deploy_agent.sh $CTX <registry>/taxii-agent:v1
curl -s http://<cluster-node-ip>:32233/readyz
```

Expect `{"ready":true}` within ~30 s. The agent listens on NodePort **32233**; port 32233 must
be free in the cluster.

**4.5 Deploy the Vulnerability Operator:**

```bash
cd vulnerability-operator
cp clusters/cluster.example.env clusters/$CTX.env      # set AGENT_URL=http://<cluster-node-ip>:32233
export ACCESS_TOKEN=<the token from taxii-agent-auth.json>
REGISTRY=<registry> scripts/deploy.sh $CTX v1          # SKIP_BUILD=1 for further clusters
cd ..
```

## Verify the pipeline

```bash
AGENT_URL=http://<cluster-a-node-ip>:32233 ACCESS_TOKEN=<token> bash taxii-agent/scripts/test_push.sh
```

Expect `{"status":["complete", …]}`. Within 30 s the other agents log
`Received 1 object(s) from cti-agent-…`.

Inspect the stored CTI in MongoDB:

```bash
kubectl --context <server-context> -n scout-system exec -it deploy/mongodb -- \
  sh -c 'mongosh -u "$MONGO_INITDB_ROOT_USERNAME" -p "$MONGO_INITDB_ROOT_PASSWORD" --authenticationDatabase admin'
```
```js
show dbs                                   // one cti-agent-<cluster-id> database per agent
use cti-agent-<cluster-id>
db.objects.countDocuments()                // CTI this agent published
db.received_objects.aggregate([{$group: {_id: "$_publisher", n: {$sum: 1}}}])   // received, per publisher
db.received_objects.findOne({}, {_id: 0})  // a received STIX object (no CVE IDs)
db.agent_state.find()                      // poll cursor per publisher
```

Or read what an agent published through TAXII:

```bash
curl -s -u '<taxii-user>:<taxii-password>' -H 'Accept: application/taxii+json;version=2.1' \
  "http://<server-node-ip>:32222/cti-agent-<cluster-id>/collections/vulnerabilities/objects/"
```

## Operating

| Task | How |
|---|---|
| Change a cluster's policy | Edit `$L/policy.yaml`, then `kubectl --context $CTX -n cti-agent create configmap taxii-agent-policy --from-file policy.yaml=$L/policy.yaml --dry-run=client -o yaml \| kubectl --context $CTX apply -f -`. Applied within ~1 min, no restart. |
| Change credentials | Edit the files in `$L`, re-run step 4.4. |
| Rotate an agent's MongoDB password | `provision_agent.py $AGENT --rotate-password`, update `MONGODB_URI`, re-run 4.4. |
| Agent logs | `kubectl --context $CTX -n cti-agent logs deployment/taxii-agent -f` |
| Agent endpoints | `GET /identity`, `GET /healthz`, `GET /readyz`, `POST /vulnerabilities`, `POST /delete` |
| Remove an agent | `bash taxii-agent/scripts/remove_agent.sh $CTX` (its data on the server is kept). |

Agent settings (`config.env`): `TAXII_SERVER_URL` (required), `TAXII_COLLECTION_ID`
(default `vulnerabilities`), `POLL_PERIOD_SECONDS` (30), `RECONCILE_PERIOD_SECONDS`
(300, deletion sync).

## Troubleshooting

| Log message | Cause / fix |
|---|---|
| `not ready: API root 'cti-agent-…' not found` | Not provisioned yet: run step 4.2 for that name. |
| `MongoDB ping failed: Authentication failed` | `MONGODB_URI` password differs from the provisioned one. Rotate it (step 4.2 with `--rotate-password`) and redeploy. |
| `Cannot start: Required setting … is not set` | A value is missing in `config.env` / `credentials.env`. |
| `Could not read the kube-system namespace` | The agent's ClusterRole/Binding was not applied; re-run 4.4. |
| Operator gets `401` | Token in `taxii-agent-auth.json` differs from the operator's `ACCESS_TOKEN`. |

## Tests

```bash
cd taxii-agent
python3 -m venv .venv && .venv/bin/pip install -r taxii_agent/requirements.txt pytest mongomock
.venv/bin/python -m pytest tests
```

`tests/test_decision_making.py` checks the agent makes exactly the same include/anonymise
decisions as the original agent (kept as a reference in `tests/legacy_agent1/`) and that no
CVE ID ever appears in the output.
