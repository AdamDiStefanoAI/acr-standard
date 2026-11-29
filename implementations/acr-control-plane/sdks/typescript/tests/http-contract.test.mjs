import assert from 'node:assert/strict';
import test from 'node:test';
import { ACRClient, ACRHttpError } from '../dist/index.js';

const baseUrl = 'https://control.example';
const registration = { agent_id: 'demo', owner: 'tests', purpose: 'SDK testing' };
const evaluation = { agent_id: 'demo', action: { tool_name: 'lookup' } };

function fixture(...responses) {
  const requests = [];
  const client = new ACRClient({
    baseUrl,
    operatorApiKey: 'test-operator',
    async fetchImpl(url, init) {
      requests.push(new Request(url, init));
      assert.ok(responses.length, 'Unexpected extra request');
      const response = responses.shift();
      if (response instanceof Error) throw response;
      return response;
    },
  });
  return { client, requests };
}

function checkEndpoint(request, method, path) {
  assert.equal(request.method, method);
  assert.equal(request.url, baseUrl + path);
}

test('registration accepts 201 and posts the agent with the operator key', async () => {
  const agent = { ...registration, is_active: true, health_status: 'healthy' };
  const { client, requests } = fixture(Response.json(agent, { status: 201 }));
  assert.deepEqual(await client.registerAgent(registration), agent);
  const [request] = requests;
  checkEndpoint(request, 'POST', '/acr/agents');
  assert.equal(request.headers.get('X-Operator-API-Key'), 'test-operator');
  assert.deepEqual(await request.json(), registration);
});

test('session refresh requests a new token and uses it for evaluation', async () => {
  const token = { agent_id: 'demo', access_token: 'old', token_type: 'bearer' };
  const refreshed = { ...token, access_token: 'refreshed' };
  const decision = { decision: 'allow' };
  const { client, requests } = fixture(Response.json(token), Response.json(refreshed), Response.json(decision));
  const initial = await client.issueAgentToken('demo');
  assert.deepEqual(initial, token);
  const session = client.createAgentSession(initial.agent_id, initial.access_token);
  assert.deepEqual(await session.refreshToken(), refreshed);
  assert.deepEqual(await session.evaluate(evaluation), decision);
  for (const request of requests.slice(0, 2)) {
    checkEndpoint(request, 'POST', '/acr/agents/demo/token');
    assert.equal(request.headers.get('X-Operator-API-Key'), 'test-operator');
  }
  const request = requests[2];
  checkEndpoint(request, 'POST', '/acr/evaluate');
  assert.equal(request.headers.get('Authorization'), 'Bearer refreshed');
  assert.deepEqual(await request.json(), evaluation);
});

test('health and readiness return the respective endpoint bodies', async () => {
  const health = { status: 'healthy' };
  const ready = { ready: false };
  const { client, requests } = fixture(Response.json(health), Response.json(ready, { status: 503 }));
  assert.deepEqual(await client.getHealth(), health);
  assert.deepEqual(await client.getReady(), ready);
  checkEndpoint(requests[0], 'GET', '/acr/health');
  checkEndpoint(requests[1], 'GET', '/acr/ready');
});

for (const status of [401, 500]) {
  test('registration preserves HTTP error status ' + status + ' and its body', async () => {
    const body = { detail: 'registration failed' };
    const { client } = fixture(Response.json(body, { status }));
    await assert.rejects(client.registerAgent(registration), error => {
      assert.ok(error instanceof ACRHttpError);
      assert.equal(error.statusCode, status);
      assert.deepEqual(error.body, body);
      return true;
    });
  });
}

test('evaluation propagates transport failure after one request', async () => {
  const offline = new TypeError('offline');
  const { client, requests } = fixture(offline);
  await assert.rejects(client.evaluate(evaluation, 'token'), error => error === offline);
  assert.equal(requests.length, 1);
});

test('evaluation currently returns a parsed body even if decision is missing', async () => {
  const body = { correlation_id: 'example' };
  const { client } = fixture(Response.json(body));
  assert.deepEqual(await client.evaluate(evaluation, 'token'), body);
});
