# Troubleshoot the local ACR Control Plane

Use this guide for the disposable Docker Compose quickstart, not for production hardening, policy authoring, or conformance. Run Compose commands from `implementations/acr-control-plane/`. See [configuration](../../implementations/acr-control-plane/docs/configuration.md) for settings and [behavioral policy enforcement](../pillars/02-behavioral-policy-enforcement.md) for policy behavior.

## 1. Gateway unreachable or not ready

- **Symptom:** Requests to the gateway cannot connect, or `/acr/health` responds but the stack still cannot serve evaluations.
- **Check:** For the ordinary quickstart, confirm that the intended Compose project actually publishes the gateway on the host address you plan to probe. Adjust the example URL if you selected another port. A reachable gateway returns HTTP 200 and `status: healthy` on health. A ready gateway returns HTTP 200 and `status: ready` on readiness, with `database`, `redis`, and `opa` all `ok`. Health alone does not probe dependencies.
- **Fix:** If neither responds, check the gateway's Compose state, published port, and logs. A host connection refusal by itself does not tell you whether the service is healthy on the internal network. If the readiness endpoint returns 503, follow the dependency named under `checks` and rerun readiness.

```sh
docker compose ps -a
# Use this default only after verifying it matches your own demo.
ACR_LOCAL_URL=http://127.0.0.1:8000
curl --noproxy '*' --max-time 5 -i "${ACR_LOCAL_URL:?Set your verified demo URL}/acr/health"
curl --noproxy '*' --max-time 5 -i "${ACR_LOCAL_URL:?Set your verified demo URL}/acr/ready"
```

Sources: [health and readiness routes](../../implementations/acr-control-plane/src/acr/main.py), [local quickstart](../../implementations/acr-control-plane/README.md#quick-start).

## 2. Agent registration rejected

- **Symptom:** The documented sample's registration fails instead of returning HTTP 201 and the agent manifest.
- **Check:** Compare the manifest's exact `agent_id` and the client's operator configuration with the [sample-agent setup](../../implementations/acr-control-plane/examples/sample_agent/README.md). The gateway expects an operator with `agent_admin` for registration. If the response is 409 with `AGENT_ALREADY_EXISTS`, check the existing manifest rather than retrying creation. In the isolated demo, with `ACR_OPERATOR_API_KEY` already set as in the quickstart, replace `YOUR_AGENT_ID` with the manifest ID:

```sh
curl --noproxy '*' --max-time 5 -si -H "X-Operator-API-Key: ${ACR_OPERATOR_API_KEY}" \
  "${ACR_LOCAL_URL:?Set your verified demo URL}/acr/agents/YOUR_AGENT_ID"
```

- **Passing check and fix:** HTTP 200 with the intended ID confirms a matching record; reuse it only if its manifest is the one you intended. If the operator credential is rejected, use the correctly configured local operator key and role; don't disable authentication or share the key. If no matching record exists, follow the sample registration steps.

Sources: [agent registry API](../../implementations/acr-control-plane/docs/api.md#agent-registry), [registry API tests](../../implementations/acr-control-plane/tests/test_gateway.py).

## 3. Agent token issuance fails

- **Symptom:** The sample cannot obtain a token. The token endpoint is an operator request, not an agent bearer-token request.
- **Check:** Use the manifest lookup in step 2 for the same ID. The intended eligible agent should return HTTP 200 with `is_active: true` and `lifecycle_state: active` for the ordinary quickstart. In the sample, successful issuance returns HTTP 200, the same agent ID, and an `access_token`.
- **Fix:** Correct the agent ID or complete registration before requesting a token. If the token was issued but a later evaluation rejects it as expired, obtain a fresh token for the same eligible agent. Do not log or paste token bodies.

Sources: [token issuance API](../../implementations/acr-control-plane/docs/api.md#post-acragentsagent_idtoken--issue-jwt), [identity router](../../implementations/acr-control-plane/src/acr/pillar1_identity/router.py).

## 4. Evaluation returns HTTP 503

- **Symptom:** If `POST /acr/evaluate` returns 503, distinguish it from a 503 on `GET /acr/ready`. For an evaluation, `POLICY_ENGINE_ERROR` and `EVIDENCE_PERSISTENCE_FAILED` are distinct: the latter means the decision could not be durably recorded, not proof that OPA is down.
- **Check:** Read the error code and retain the correlation ID privately, then run:

```sh
curl --noproxy '*' --max-time 5 -i "${ACR_LOCAL_URL:?Set your verified demo URL}/acr/ready"
docker compose logs --tail=100 acr-gateway opa postgres
```

- **Passing check and fix:** Readiness should return 200 with all checks `ok`; that is a prerequisite, not proof of a successful evaluation. Check OPA and its paired policy bundle for a policy-engine error, or the gateway's decision-recording logs and database for an evidence error. After resolving the indicated issue, rerun the quickstart sample only in an isolated demo. Before running it, verify that the demo gateway's resolved Compose configuration has downstream execution disabled (`EXECUTE_ALLOWED_ACTIONS=false`). Then check the sample's expected result. Do not bypass the gateway or blindly replay a real action.

Sources: [evaluate API](../../implementations/acr-control-plane/docs/api.md#post-acrevaluate), [gateway error handling](../../implementations/acr-control-plane/src/acr/gateway/router.py), [managed policy deployment](../../implementations/acr-control-plane/docs/deployment.md#opa-runtime-bundle-mode).

## 5. Compose stack stays unready

- **Symptom:** One or more services remain starting, unhealthy, or exited; the gateway never becomes ready.
- **Check:** Run:

```sh
test -f .env && printf 'Local .env exists\n'
docker compose ps -a
docker compose logs --tail=100 acr-migrate acr-policy-export acr-gateway postgres redis opa
```

- **Passing check and fix:** An ordinary checkout has the demo `.env` from the quickstart, a successful one-shot migration, a running gateway, and HTTP 200 from readiness. If the file is missing, use the local quickstart setup. If logs identify a port conflict, resolve it only in your own local demo or choose an unused host port and update client URLs. If a dependency or migration failed, address that failure first. Do not delete volumes or stop unrelated services.

Sources: [quickstart troubleshooting](../../implementations/acr-control-plane/README.md#quickstart-troubleshooting), [Compose service definitions](../../implementations/acr-control-plane/docker-compose.yml).
