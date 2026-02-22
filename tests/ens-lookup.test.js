/**
 * Integration tests for GET /api/ens-lookup/:name
 *
 * Tests:
 *  1. Returns 402 without X-PAYMENT header (payment wall works)
 *  2. 402 advertises $0.005 price (5000 atomic USDC)
 *  3. Endpoint is registered in x402 bazaar catalog
 *  4. Price is correct in bazaar (5000 atomic USDC = $0.005)
 *  5. Works for .base suffix (Basename detection)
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

test("GET /api/ens-lookup/:name — 402 without payment", async () => {
  const server = http.createServer(app);
  await new Promise(r => server.listen(0, r));
  const { port } = server.address();
  try {
    const { status, body } = await get(port, "/api/ens-lookup/vitalik.eth");
    assert.equal(status, 402, "should return 402 Payment Required");
    assert.equal(body.x402Version, 1, "should include x402Version: 1");
    assert.ok(Array.isArray(body.accepts), "should include accepts array");
  } finally {
    await new Promise(r => server.close(r));
  }
});

test("GET /api/ens-lookup/:name — 402 advertises $0.005 (5000 atomic USDC)", async () => {
  const server = http.createServer(app);
  await new Promise(r => server.listen(0, r));
  const { port } = server.address();
  try {
    const { body } = await get(port, "/api/ens-lookup/vitalik.eth");
    assert.ok(body.accepts?.length > 0, "should have at least one payment option");
    const accept = body.accepts[0];
    assert.equal(accept.maxAmountRequired, "5000", "price should be 5000 atomic USDC ($0.005 with 6 decimals)");
    assert.match(accept.scheme, /exact/i, "scheme should be exact");
    assert.match(accept.asset, /^0x[0-9a-fA-F]{40}$/, "asset should be a valid ERC-20 address");
    assert.match(accept.payTo, /^0x[0-9a-fA-F]{40}$/, "payTo should be a valid Ethereum address");
  } finally {
    await new Promise(r => server.close(r));
  }
});

test("GET /api/ens-lookup/:name — endpoint in x402-bazaar catalog", async () => {
  const server = http.createServer(app);
  await new Promise(r => server.listen(0, r));
  const { port } = server.address();
  try {
    const { status, body } = await get(port, "/.well-known/x402-bazaar.json");
    assert.equal(status, 200, "bazaar catalog should be available");
    const items = body.items || [];
    const item = items.find(i => i.resource && i.resource.includes("/api/ens-lookup/"));
    assert.ok(item, "/api/ens-lookup/:name should be in the bazaar catalog");
    assert.equal(item.accepts?.[0]?.maxAmountRequired, "5000", "bazaar should show $0.005 (5000 atomic USDC)");
  } finally {
    await new Promise(r => server.close(r));
  }
});

test("GET /api/ens-lookup/:name — Basename (.base) returns 402 with correct price", async () => {
  const server = http.createServer(app);
  await new Promise(r => server.listen(0, r));
  const { port } = server.address();
  try {
    const { status, body } = await get(port, "/api/ens-lookup/jesse.base");
    assert.equal(status, 402, "Basename lookup should also require payment");
    assert.equal(body.accepts?.[0]?.maxAmountRequired, "5000", "price should still be $0.005 for Basenames");
  } finally {
    await new Promise(r => server.close(r));
  }
});

test("GET /api/ens-lookup/:name — no-TLD name auto-appends .eth (returns 402)", async () => {
  const server = http.createServer(app);
  await new Promise(r => server.listen(0, r));
  const { port } = server.address();
  try {
    // "vitalik" without .eth should still hit the payment wall
    const { status } = await get(port, "/api/ens-lookup/vitalik");
    assert.equal(status, 402, "bare name should require payment before resolution");
  } finally {
    await new Promise(r => server.close(r));
  }
});
