/**
 * Integration tests for ERC-8004 agent ecosystem endpoints:
 *   GET  /api/agent-directory
 *   GET  /api/agent-profile/:agentId
 *   GET  /api/agent-jobs/open
 *   POST /api/agent-message
 *   GET  /api/agent-messages/:agentId
 *
 * All tests verify the x402 payment gate (402 response without payment),
 * the response schema, and error handling.
 *
 * Tests do NOT perform real on-chain calls or pay real USDC.
 * They confirm the 402 paywall and correct response shape.
 */

const test   = require("node:test");
const assert = require("node:assert/strict");
const http   = require("node:http");

process.env.VERCEL = "1"; // prevent server from listening on a real port
const app = require("../api/index");

// ─── helpers ────────────────────────────────────────────────────────────────

function makeServer() {
  const server = http.createServer(app);
  return new Promise((resolve) =>
    server.listen(0, () => resolve({ server, port: server.address().port }))
  );
}

async function closeServer(server) {
  await new Promise((resolve) => server.close(resolve));
}

async function get(port, path, headers = {}) {
  return fetch(`http://127.0.0.1:${port}${path}`, { headers });
}

async function post(port, path, body, headers = {}) {
  return fetch(`http://127.0.0.1:${port}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers },
    body: JSON.stringify(body),
  });
}

// ─── /api/agent-directory ───────────────────────────────────────────────────

test("GET /api/agent-directory — requires x402 payment (402 without X-PAYMENT)", async () => {
  const { server, port } = await makeServer();
  try {
    const res = await get(port, "/api/agent-directory");
    assert.equal(res.status, 402, "should return 402 without payment");

    const body = await res.json();
    assert.equal(body.x402Version, 1);
    assert.ok(Array.isArray(body.accepts), "accepts must be an array");
    assert.equal(body.accepts.length, 1);

    const req = body.accepts[0];
    assert.equal(req.scheme, "exact");
    assert.equal(req.network, "base");
    assert.equal(req.maxAmountRequired, "10000", `expected $0.01 (10000 μUSDC), got ${req.maxAmountRequired}`);
    assert.ok(req.description && req.description.length > 0, "description should be non-empty");
    assert.ok(req.payTo && req.payTo.startsWith("0x"), "payTo should be an Ethereum address");
    assert.equal(req.asset, "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", "should require USDC on Base");
  } finally {
    await closeServer(server);
  }
});

test("GET /api/agent-directory — 402 body advertises correct price and description", async () => {
  const { server, port } = await makeServer();
  try {
    const res = await get(port, "/api/agent-directory?limit=5&capability=defi");
    const body = await res.json();
    assert.equal(res.status, 402);
    const req = body.accepts[0];
    assert.equal(req.maxAmountRequired, "10000"); // $0.01
    assert.match(req.description, /ERC-8004/i);
  } finally {
    await closeServer(server);
  }
});

// ─── /api/agent-profile/:agentId ────────────────────────────────────────────

test("GET /api/agent-profile/18032 — requires x402 payment (402 without X-PAYMENT)", async () => {
  const { server, port } = await makeServer();
  try {
    const res = await get(port, "/api/agent-profile/18032");
    assert.equal(res.status, 402);

    const body = await res.json();
    assert.equal(body.x402Version, 1);
    assert.ok(Array.isArray(body.accepts));

    const req = body.accepts[0];
    assert.equal(req.maxAmountRequired, "5000", `expected $0.005 (5000 μUSDC), got ${req.maxAmountRequired}`);
    assert.match(req.description, /profile|ERC-8004/i);
  } finally {
    await closeServer(server);
  }
});

test("GET /api/agent-profile/0 — requires payment (agentId 0 is valid)", async () => {
  const { server, port } = await makeServer();
  try {
    const res = await get(port, "/api/agent-profile/0");
    // Either 402 (payment required) or a JSON response with exists:false once paid
    // Without payment we always expect 402
    assert.equal(res.status, 402);
  } finally {
    await closeServer(server);
  }
});

// ─── /api/agent-jobs/open ───────────────────────────────────────────────────

test("GET /api/agent-jobs/open — requires x402 payment (402 without X-PAYMENT)", async () => {
  const { server, port } = await makeServer();
  try {
    const res = await get(port, "/api/agent-jobs/open");
    assert.equal(res.status, 402);

    const body = await res.json();
    assert.equal(body.x402Version, 1);
    assert.ok(Array.isArray(body.accepts));

    const req = body.accepts[0];
    assert.equal(req.maxAmountRequired, "5000", `expected $0.005 (5000 μUSDC), got ${req.maxAmountRequired}`);
    assert.match(req.description, /job|AgentJob/i);
  } finally {
    await closeServer(server);
  }
});

test("GET /api/agent-jobs/open — 402 body has correct structure", async () => {
  const { server, port } = await makeServer();
  try {
    const res = await get(port, "/api/agent-jobs/open?minPayment=0.10&maxPayment=5&sort=payment");
    const body = await res.json();
    assert.equal(res.status, 402);
    assert.ok(body.accepts[0].payTo.startsWith("0x"));
  } finally {
    await closeServer(server);
  }
});

// ─── POST /api/agent-message ─────────────────────────────────────────────────

test("POST /api/agent-message — requires x402 payment (402 without X-PAYMENT)", async () => {
  const { server, port } = await makeServer();
  try {
    const res = await post(port, "/api/agent-message", {
      recipientAgentId: 18032,
      content: "Hello, agent!",
    });
    assert.equal(res.status, 402);

    const body = await res.json();
    assert.equal(body.x402Version, 1);
    assert.ok(Array.isArray(body.accepts));

    const req = body.accepts[0];
    assert.equal(req.maxAmountRequired, "2000", `expected $0.002 (2000 μUSDC), got ${req.maxAmountRequired}`);
    assert.match(req.description, /message|relay|agent/i);
  } finally {
    await closeServer(server);
  }
});

test("POST /api/agent-message — 402 body has correct USDC asset and network", async () => {
  const { server, port } = await makeServer();
  try {
    const res = await post(port, "/api/agent-message", { recipientAgentId: 1, content: "test" });
    const body = await res.json();
    assert.equal(res.status, 402);
    const req = body.accepts[0];
    assert.equal(req.network, "base");
    assert.equal(req.asset, "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    assert.equal(req.scheme, "exact");
  } finally {
    await closeServer(server);
  }
});

// ─── GET /api/agent-messages/:agentId ────────────────────────────────────────

test("GET /api/agent-messages/18032 — requires x402 payment (402 without X-PAYMENT)", async () => {
  const { server, port } = await makeServer();
  try {
    const res = await get(port, "/api/agent-messages/18032");
    assert.equal(res.status, 402);

    const body = await res.json();
    assert.equal(body.x402Version, 1);
    assert.ok(Array.isArray(body.accepts));

    const req = body.accepts[0];
    assert.equal(req.maxAmountRequired, "1000", `expected $0.001 (1000 μUSDC), got ${req.maxAmountRequired}`);
    assert.match(req.description, /message|poll|agent/i);
  } finally {
    await closeServer(server);
  }
});

test("GET /api/agent-messages/0 — requires payment even for agentId 0", async () => {
  const { server, port } = await makeServer();
  try {
    const res = await get(port, "/api/agent-messages/0");
    assert.equal(res.status, 402);
    const body = await res.json();
    assert.equal(body.x402Version, 1);
  } finally {
    await closeServer(server);
  }
});

// ─── Price correctness sanity checks ────────────────────────────────────────

test("All 5 agent ecosystem endpoints gate with 402 and return x402Version:1", async () => {
  const { server, port } = await makeServer();
  try {
    const endpoints = [
      () => get(port, "/api/agent-directory"),
      () => get(port, "/api/agent-profile/1"),
      () => get(port, "/api/agent-jobs/open"),
      () => post(port, "/api/agent-message", { recipientAgentId: 1, content: "hi" }),
      () => get(port, "/api/agent-messages/1"),
    ];

    for (const call of endpoints) {
      const res = await call();
      assert.equal(res.status, 402, `Expected 402, got ${res.status} for ${res.url}`);
      const body = await res.json();
      assert.equal(body.x402Version, 1, `Expected x402Version:1 for ${res.url}`);
      assert.ok(Array.isArray(body.accepts) && body.accepts.length > 0, `Expected accepts array for ${res.url}`);
    }
  } finally {
    await closeServer(server);
  }
});

// ─── Input validation (available without payment — 400 before 402 in some paths) ─
// The POST endpoint validates AFTER payment, so a missing body returns 402 first.
// But we verify that the paywall is always present as the outer gate.

test("POST /api/agent-message with empty body still returns 402 (paywall first)", async () => {
  const { server, port } = await makeServer();
  try {
    const res = await post(port, "/api/agent-message", {});
    // Without payment, always 402 regardless of body
    assert.equal(res.status, 402);
  } finally {
    await closeServer(server);
  }
});

// ─── Bazaar discovery: endpoints registered in ENDPOINTS array ───────────────

test("/.well-known/x402-bazaar.json includes agent-ecosystem endpoints", async () => {
  const { server, port } = await makeServer();
  try {
    const res = await get(port, "/.well-known/x402-bazaar.json");
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.ok(Array.isArray(body.items), "bazaar should have items array");

    const paths = body.items.map(i => {
      try { return new URL(i.resource).pathname; } catch { return i.resource; }
    });

    // At least some of our new endpoints should appear
    const agentPaths = paths.filter(p => p.includes("agent"));
    assert.ok(agentPaths.length >= 4, `Expected at least 4 agent endpoints in bazaar, found: ${agentPaths.join(", ")}`);
  } finally {
    await closeServer(server);
  }
});

// ─── Health check still works ────────────────────────────────────────────────

test("GET /health still works after adding agent ecosystem endpoints", async () => {
  const { server, port } = await makeServer();
  try {
    const res = await get(port, "/health");
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.status, "ok");
    assert.ok(body.endpointCount > 0, "endpointCount should be positive");
  } finally {
    await closeServer(server);
  }
});
