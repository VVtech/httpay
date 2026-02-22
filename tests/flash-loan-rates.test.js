/**
 * Integration tests for GET /api/flash-loan-rates
 *
 * Tests:
 *  1. Returns 402 without X-PAYMENT header
 *  2. 402 advertises $0.01 price (10000 atomic USDC)
 *  3. 402 response uses correct Base network and USDC asset
 *  4. Endpoint is listed in x402-bazaar catalog at $0.01
 *  5. Endpoint is a static (no path params) route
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

test("GET /api/flash-loan-rates — 402 without payment", async () => {
  const server = http.createServer(app);
  await new Promise(r => server.listen(0, r));
  const { port } = server.address();
  try {
    const { status, body } = await get(port, "/api/flash-loan-rates");
    assert.equal(status, 402, "should return 402 Payment Required");
    assert.equal(body.x402Version, 1, "should include x402Version: 1");
    assert.ok(Array.isArray(body.accepts), "should include accepts array");
  } finally {
    await new Promise(r => server.close(r));
  }
});

test("GET /api/flash-loan-rates — 402 advertises $0.01 (10000 atomic USDC)", async () => {
  const server = http.createServer(app);
  await new Promise(r => server.listen(0, r));
  const { port } = server.address();
  try {
    const { body } = await get(port, "/api/flash-loan-rates");
    assert.ok(body.accepts?.length > 0, "should have at least one payment option");
    const accept = body.accepts[0];
    assert.equal(accept.maxAmountRequired, "10000", "price should be 10000 atomic USDC ($0.01 with 6 decimals)");
    assert.match(accept.scheme, /exact/i, "scheme should be exact");
  } finally {
    await new Promise(r => server.close(r));
  }
});

test("GET /api/flash-loan-rates — 402 uses Base network and USDC", async () => {
  const server = http.createServer(app);
  await new Promise(r => server.listen(0, r));
  const { port } = server.address();
  try {
    const { body } = await get(port, "/api/flash-loan-rates");
    const accept = body.accepts?.[0];
    assert.ok(accept, "should have payment requirement");
    assert.equal(accept.network, "base", "should use Base network");
    // USDC on Base
    assert.equal(
      (accept.asset || "").toLowerCase(),
      "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
      "asset should be USDC on Base"
    );
    assert.match(accept.payTo || "", /^0x[0-9a-fA-F]{40}$/, "payTo should be a valid Ethereum address");
  } finally {
    await new Promise(r => server.close(r));
  }
});

test("GET /api/flash-loan-rates — in x402-bazaar catalog at $0.01", async () => {
  const server = http.createServer(app);
  await new Promise(r => server.listen(0, r));
  const { port } = server.address();
  try {
    const { status, body } = await get(port, "/.well-known/x402-bazaar.json");
    assert.equal(status, 200, "bazaar catalog should be available");
    const items = body.items || [];
    const item = items.find(i => i.resource && i.resource.endsWith("/api/flash-loan-rates"));
    assert.ok(item, "/api/flash-loan-rates should be in the bazaar catalog");
    assert.equal(item.accepts?.[0]?.maxAmountRequired, "10000", "bazaar should show $0.01 (10000 atomic USDC)");
  } finally {
    await new Promise(r => server.close(r));
  }
});

test("GET /api/flash-loan-rates — listed as static route in x402scan discovery", async () => {
  const server = http.createServer(app);
  await new Promise(r => server.listen(0, r));
  const { port } = server.address();
  try {
    const { status, body } = await get(port, "/.well-known/x402");
    assert.equal(status, 200, "x402scan discovery should be available");
    const resources = body.resources || [];
    const found = resources.some(r => r.endsWith("/api/flash-loan-rates"));
    assert.ok(found, "/api/flash-loan-rates should be a static (no-param) resource in x402 discovery");
  } finally {
    await new Promise(r => server.close(r));
  }
});
