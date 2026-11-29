#!/usr/bin/env bash
# ACR quickstart demo, reference implementation v1.5.0 (HEAD is 5 commits past
# the v1.5.0 tag). Shows a DENIED action plus a signed AUDIT LOG EXPORT.
#
# Re-run from implementations/acr-control-plane/:
#     ./quickstart-demo-v1.5.0.sh
#
# Requirements: the repo .venv (Python 3.12, acr-control-plane installed
# editable). No Docker, no Postgres, no Redis needed: the gateway side is the
# same httpx.MockTransport pattern as the repo's own
# examples/quickstart_no_docker.py. The policy verdict is therefore synthetic,
# while SDK enforcement, the Pillar 4 telemetry schema, the hash chain, and
# the signed evidence bundle are the real v1.5.0 code paths. A live gateway
# with Rego policies and server-side persisted evidence is out of scope here.
#
# Outputs:
#   demo-corr-002.evidence.zip  signed audit-log export of the denied action
#   (manifest.json + events.jsonl + checksums.sha256 + bundle.signature)
#
# Style note: no em dashes anywhere in this script or its output.
set -euo pipefail
cd "$(dirname "$0")"

step() { echo "\$ $1"; eval "$1"; }

step 'git describe --tags'
step '.venv/bin/python -c "import acr; print('"'"'acr.__version__ ='"'"', acr.__version__)"'
echo
step 'env ACR_VERSION=1.5.0 .venv/bin/python quickstart-demo-v1.5.0.py'
echo
echo "--- audit export contents ---"
step 'unzip -l demo-corr-002.evidence.zip'
echo
echo "--- manifest.json (decisions recorded in the export) ---"
step 'unzip -p demo-corr-002.evidence.zip manifest.json | python3 -c "import json,sys; m=json.load(sys.stdin); print('"'"'decisions:'"'"', m['"'"'decisions'"'"']); print('"'"'event_count:'"'"', m['"'"'event_count'"'"']); print('"'"'integrity:'"'"', m['"'"'integrity'"'"'])"'
echo
echo "--- events.jsonl (the denied action, as exported) ---"
step 'unzip -p demo-corr-002.evidence.zip events.jsonl | python3 -c "import json,sys; e=json.loads(sys.stdin.read()); print('"'"'tool:'"'"', e['"'"'request'"'"']['"'"'tool_name'"'"']); print('"'"'decision:'"'"', e['"'"'output'"'"']['"'"'decision'"'"']); print('"'"'reason:'"'"', e['"'"'output'"'"']['"'"'reason'"'"']); print('"'"'correlation:'"'"', e['"'"'request'"'"']['"'"'request_id'"'"'])"'
