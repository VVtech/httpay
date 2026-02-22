/**
 * Integration tests for GET /api/token-unlock-schedule/:address
 *
 * Tests:
 *  1. Returns 402 without X-PAYMENT header
 *  2. 402 advertises $0.02 price (20000 atomic USDC)
 *  3. Returns 402 even with invalid address format
 *  4. Endpoint appears in x402-bazaar catalog at correct price
 *  5. 402 response includes correct USDC asset and payTo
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

// USDC on Base
const USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";

test("GET /api/token-unlock-schedule/:address — 402 without payment", async () => {
  const server = http.createServer(app);
  await new Promise(r => server.listen(0, r));
  const { port } = server.address();
  try {
    const { status, body } = await get(port, `/api/token-unlock-schedule/${USDC}`);
    assert.equal(status, 402, "should return 402 Payment Required");
    assert.equal(body.x402Version, 1, "should include x402Version: 1");
    assert.ok(Array.isArray(body.accepts), "should include accepts array");
  } finally {
    await new Promise(r => server.close(r));
  }
});

test("GET /api/token-unlock-schedule/:address — 402 advertises $0.02 (20000 atomic USDC)", async () => {
  const server = http.createServer(app);
  await new Promise(r => server.listen(0, r));
  const { port } = server.address();
  try {
    const { body } = await get(port, `/api/token-unlock-schedule/${USDC}`);
    assert.ok(body.accepts?.length > 0, "should have at least one payment option");
    const accept = body.accepts[0];
    assert.equal(accept.maxAmountRequired, "20000", "price should be 20000 atomic USDC ($0.02 with 6 decimals)");
    assert.match(accept.scheme, /exact/i, "scheme should be exact");
  } finally {
    await new Promise(r => server.close(r));
  }
});

test("GET /api/token-unlock-schedule/:address — 402 has valid USDC asset and payTo", async () => {
  const server = http.createServer(app);
  await new Promise(r => server.listen(0, r));
  const { port } = server.address();
  try {
    const { body } = await get(port, `/api/token-unlock-schedule/${USDC}`);
    const accept = body.accepts?.[0];
    assert.ok(accept, "should have payment requirement");
    assert.match(accept.asset || "", /^0x[0-9a-fA-F]{40}$/, "asset should be a valid ERC-20 address");
    assert.match(accept.payTo || "", /^0x[0-9a-fA-F]{40}$/, "payTo should be a valid Ethereum address");
    assert.equal(accept.network, "base", "should be on Base network");
  } finally {
    await new Promise(r => server.close(r));
  }
});

test("GET /api/token-unlock-schedule/:address — invalid address still returns 402 (payment checked first)", async () => {
  const server = http.createServer(app);
  await new Promise(r => server.listen(0, r));
  const { port } = server.address();
  try {
    // Payment middleware runs before handler, so invalid address still → 402
    const { status } = await get(port, "/api/token-unlock-schedule/not-an-address");
    assert.equal(status, 402, "payment wall should fire before address validation");
  } finally {
    await new Promise(r => server.close(r));
  }
});

test("GET /api/token-unlock-schedule/:address — in x402-bazaar catalog at $0.02", async () => {
  const server = http.createServer(app);
  await new Promise(r => server.listen(0, r));
  const { port } = server.address();
  try {
    const { status, body } = await get(port, "/.well-known/x402-bazaar.json");
    assert.equal(status, 200, "bazaar catalog should be available");
    const items = body.items || [];
    const item = items.find(i => i.resource && i.resource.includes("/api/token-unlock-schedule/"));
    assert.ok(item, "/api/token-unlock-schedule/:address should be in the bazaar catalog");
    assert.equal(item.accepts?.[0]?.maxAmountRequired, "20000", "bazaar should show $0.02 (20000 atomic USDC)");
  } finally {
    await new Promise(r => server.close(r));
  }
});
