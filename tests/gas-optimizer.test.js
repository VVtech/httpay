/**
 * Integration tests for GET /api/gas-optimizer
 *
 * Tests:
 *  1. Returns 402 without X-PAYMENT header
 *  2. 402 advertises $0.01 price (10000 atomic USDC)
 *  3. Endpoint is registered in x402-bazaar catalog
 *  4. 402 response has valid x402 payment fields
 *  5. Endpoint is listed in /.well-known/x402 discovery doc
 */

const test   = require("node:test");
const assert = require("node:assert/strict");
const http   = require("node:http");

process.env.VERCEL = "1";

const app = require("../api/index");

async function get(port, path) {
  const res = await fetch(`http://127.0.0.1:${port}${path}`);
  let body;
  try { body = await res.json(); } catch { body = {}; }
  return { status: res.status, body, headers: Object.fromEntries(res.headers.entries()) };
}

// ── helpers ─────────────────────────────────────────────────────────────────

function makeServer() {
  const server = http.createServer(app);
  const start = () => new Promise(resolve => server.listen(0, resolve));
  const stop  = () => new Promise(resolve => server.close(resolve));
  return { server, start, stop, port: () => server.address().port };
}

// ── tests ────────────────────────────────────────────────────────────────────

test("GET /api/gas-optimizer — returns 402 without payment", async () => {
  const s = makeServer();
  await s.start();
  try {
    const { status, body } = await get(s.port(), "/api/gas-optimizer");
    assert.equal(status, 402, "should return HTTP 402 Payment Required");
    assert.equal(body.x402Version, 1, "should declare x402Version: 1");
    assert.ok(Array.isArray(body.accepts), "accepts should be an array");
  } finally {
    await s.stop();
  }
});

test("GET /api/gas-optimizer — 402 advertises $0.01 (10000 atomic USDC)", async () => {
  const s = makeServer();
  await s.start();
  try {
    const { body } = await get(s.port(), "/api/gas-optimizer");
    const accept = body.accepts?.[0];
    assert.ok(accept, "should have at least one payment option");
    assert.equal(
      accept.maxAmountRequired,
      "10000",
      "price must be 10000 atomic USDC ($0.01 with 6 decimals)"
    );
  } finally {
    await s.stop();
  }
});

test("GET /api/gas-optimizer — 402 response has valid payment fields", async () => {
  const s = makeServer();
  await s.start();
  try {
    const { body } = await get(s.port(), "/api/gas-optimizer");
    const accept = body.accepts?.[0];
    assert.ok(accept, "should have payment requirement");
    // scheme
    assert.match(accept.scheme, /exact/i, "should use exact scheme");
    // USDC on Base
    assert.match(accept.asset || "", /^0x[0-9a-fA-F]{40}$/, "asset should be a valid token address");
    assert.match(accept.asset || "", /833589/i, "asset should be USDC on Base");
    // payTo
    assert.ok(accept.payTo, "should have payTo field");
    assert.match(accept.payTo, /^0x[0-9a-fA-F]{40}$/, "payTo should be a valid address");
    // network
    assert.match(accept.network || "", /base/i, "should target Base network");
    // mimeType
    assert.equal(accept.mimeType, "application/json", "should serve JSON");
    // description
    assert.ok(accept.description, "should have a description");
    assert.match(accept.description, /gas/i, "description should mention gas");
  } finally {
    await s.stop();
  }
});

test("GET /api/gas-optimizer — registered in x402-bazaar.json at $0.01", async () => {
  const s = makeServer();
  await s.start();
  try {
    const { status, body } = await get(s.port(), "/.well-known/x402-bazaar.json");
    assert.equal(status, 200, "bazaar catalog should respond 200");
    const items = body.items || [];
    const entry = items.find(i => (i.resource || "").includes("/api/gas-optimizer"));
    assert.ok(entry, "/api/gas-optimizer should be in x402-bazaar.json");
    const priceAtom = entry.accepts?.[0]?.maxAmountRequired;
    assert.equal(priceAtom, "10000", "bazaar should advertise $0.01 (10000 atomic USDC)");
  } finally {
    await s.stop();
  }
});

test("GET /api/gas-optimizer — in /.well-known/x402 discovery doc", async () => {
  const s = makeServer();
  await s.start();
  try {
    const { status, body } = await get(s.port(), "/.well-known/x402");
    assert.equal(status, 200, "x402 discovery should respond 200");
    const resources = body.resources || [];
    const found = resources.some(r => r.includes("/api/gas-optimizer"));
    assert.ok(found, "/api/gas-optimizer should appear in /.well-known/x402 resources");
  } finally {
    await s.stop();
  }
});

test("GET /api/gas-optimizer — all 3 new endpoints in bazaar with correct prices", async () => {
  const s = makeServer();
  await s.start();
  try {
    const { body } = await get(s.port(), "/.well-known/x402-bazaar.json");
    const items = body.items || [];

    const gasOpt  = items.find(i => (i.resource || "").includes("/api/gas-optimizer"));
    const portRisk = items.find(i => (i.resource || "").includes("/api/portfolio-risk/"));
    const bridge  = items.find(i => (i.resource || "").includes("/api/bridge-intel"));

    assert.ok(gasOpt,   "/api/gas-optimizer must be in bazaar");
    assert.ok(portRisk, "/api/portfolio-risk/:address must be in bazaar");
    assert.ok(bridge,   "/api/bridge-intel must be in bazaar");

    assert.equal(gasOpt.accepts?.[0]?.maxAmountRequired,  "10000", "gas-optimizer: $0.01");
    assert.equal(portRisk.accepts?.[0]?.maxAmountRequired, "30000", "portfolio-risk: $0.03");
    assert.equal(bridge.accepts?.[0]?.maxAmountRequired,  "20000", "bridge-intel: $0.02");
  } finally {
    await s.stop();
  }
});
