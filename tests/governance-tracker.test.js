/**
 * Integration tests for GET /api/governance-tracker
 *
 * Tests:
 *  1. Returns 402 without X-PAYMENT header
 *  2. 402 advertises $0.01 price (10000 atomic USDC)
 *  3. 402 response has correct asset/network/payTo
 *  4. Endpoint is listed in x402-bazaar catalog at $0.01
 *  5. Endpoint is static (no path params) and in x402scan discovery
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
  return { status: res.status, body };
}

test("GET /api/governance-tracker — 402 without payment", async () => {
  const server = http.createServer(app);
  await new Promise(r => server.listen(0, r));
  const { port } = server.address();
  try {
    const { status, body } = await get(port, "/api/governance-tracker");
    assert.equal(status, 402, "should return 402 Payment Required");
    assert.equal(body.x402Version, 1, "should include x402Version: 1");
    assert.ok(Array.isArray(body.accepts), "should include accepts array");
  } finally {
    await new Promise(r => server.close(r));
  }
});

test("GET /api/governance-tracker — 402 advertises $0.01 (10000 atomic USDC)", async () => {
  const server = http.createServer(app);
  await new Promise(r => server.listen(0, r));
  const { port } = server.address();
  try {
    const { body } = await get(port, "/api/governance-tracker");
    assert.ok(body.accepts?.length > 0, "should have at least one payment option");
    const accept = body.accepts[0];
    assert.equal(accept.maxAmountRequired, "10000", "price should be 10000 atomic USDC ($0.01)");
    assert.match(accept.scheme, /exact/i, "scheme should be exact");
  } finally {
    await new Promise(r => server.close(r));
  }
});

test("GET /api/governance-tracker — 402 has correct network/asset/payTo", async () => {
  const server = http.createServer(app);
  await new Promise(r => server.listen(0, r));
  const { port } = server.address();
  try {
    const { body } = await get(port, "/api/governance-tracker");
    const accept = body.accepts?.[0];
    assert.ok(accept, "should have payment requirement");
    assert.equal(accept.network, "base", "should target Base network");
    assert.match(accept.asset || "", /^0x[0-9a-fA-F]{40}$/, "asset should be a valid ERC-20 address");
    assert.match(accept.payTo || "", /^0x[0-9a-fA-F]{40}$/, "payTo should be a valid Ethereum address");
    // Resource URL should include governance-tracker
    assert.match(accept.resource || "", /governance-tracker/, "resource URL should reference this endpoint");
  } finally {
    await new Promise(r => server.close(r));
  }
});

test("GET /api/governance-tracker — in x402-bazaar catalog at $0.01", async () => {
  const server = http.createServer(app);
  await new Promise(r => server.listen(0, r));
  const { port } = server.address();
  try {
    const { status, body } = await get(port, "/.well-known/x402-bazaar.json");
    assert.equal(status, 200, "bazaar catalog should be available");
    const items = body.items || [];
    const item = items.find(i => i.resource && i.resource.endsWith("/api/governance-tracker"));
    assert.ok(item, "/api/governance-tracker should be in the bazaar catalog");
    assert.equal(item.accepts?.[0]?.maxAmountRequired, "10000", "bazaar should show $0.01 (10000 atomic USDC)");
  } finally {
    await new Promise(r => server.close(r));
  }
});

test("GET /api/governance-tracker — listed as static route in x402scan discovery", async () => {
  const server = http.createServer(app);
  await new Promise(r => server.listen(0, r));
  const { port } = server.address();
  try {
    const { status, body } = await get(port, "/.well-known/x402");
    assert.equal(status, 200, "x402scan discovery should be available");
    const resources = body.resources || [];
    const found = resources.some(r => r.endsWith("/api/governance-tracker"));
    assert.ok(found, "/api/governance-tracker should appear as a static resource in x402 discovery");
  } finally {
    await new Promise(r => server.close(r));
  }
});
