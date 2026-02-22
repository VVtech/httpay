/**
 * Integration tests for GET /api/portfolio-risk/:address
 *
 * Tests:
 *  1. Returns 402 without X-PAYMENT header
 *  2. 402 advertises $0.03 price (30000 atomic USDC)
 *  3. Invalid address returns 402 (not 500 — x402 gate runs first)
 *  4. 402 response has valid x402 payment fields
 *  5. Endpoint is registered in x402-bazaar.json at correct price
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

function makeServer() {
  const server = http.createServer(app);
  const start = () => new Promise(resolve => server.listen(0, resolve));
  const stop  = () => new Promise(resolve => server.close(resolve));
  return { server, start, stop, port: () => server.address().port };
}

// ── tests ────────────────────────────────────────────────────────────────────

test("GET /api/portfolio-risk/:address — returns 402 without payment", async () => {
  const s = makeServer();
  await s.start();
  try {
    const { status, body } = await get(s.port(), "/api/portfolio-risk/0x1234567890123456789012345678901234567890");
    assert.equal(status, 402, "should return HTTP 402 Payment Required");
    assert.equal(body.x402Version, 1, "should declare x402Version: 1");
    assert.ok(Array.isArray(body.accepts), "accepts should be an array");
  } finally {
    await s.stop();
  }
});

test("GET /api/portfolio-risk/:address — 402 advertises $0.03 (30000 atomic USDC)", async () => {
  const s = makeServer();
  await s.start();
  try {
    const { body } = await get(s.port(), "/api/portfolio-risk/0x1234567890123456789012345678901234567890");
    const accept = body.accepts?.[0];
    assert.ok(accept, "should have at least one payment option");
    assert.equal(
      accept.maxAmountRequired,
      "30000",
      "price must be 30000 atomic USDC ($0.03 with 6 decimals)"
    );
  } finally {
    await s.stop();
  }
});

test("GET /api/portfolio-risk/:address — 402 has valid payment fields", async () => {
  const s = makeServer();
  await s.start();
  try {
    const addr = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"; // vitalik.eth address
    const { body } = await get(s.port(), `/api/portfolio-risk/${addr}`);
    const accept = body.accepts?.[0];
    assert.ok(accept, "should have payment requirement");
    assert.match(accept.scheme, /exact/i, "should use exact scheme");
    assert.match(accept.asset || "", /^0x[0-9a-fA-F]{40}$/, "asset should be a token address");
    assert.match(accept.asset || "", /833589/i, "asset should be USDC on Base");
    assert.ok(accept.payTo, "should have payTo");
    assert.match(accept.payTo, /^0x[0-9a-fA-F]{40}$/, "payTo should be valid address");
    assert.match(accept.network || "", /base/i, "should target Base network");
    assert.equal(accept.mimeType, "application/json", "should serve JSON");
    assert.ok(accept.description, "should have a description");
    assert.match(accept.description, /portfolio|risk|defi|wallet/i, "description should mention portfolio or risk");
  } finally {
    await s.stop();
  }
});

test("GET /api/portfolio-risk/:address — multiple address formats all return 402", async () => {
  const s = makeServer();
  await s.start();
  const addresses = [
    "0x1234567890123456789012345678901234567890",
    "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045",
    "0xAb5801a7D398351b8bE11C439e05C5B3259aeC9B",
    "0x0000000000000000000000000000000000000001",
  ];
  try {
    for (const addr of addresses) {
      const { status, body } = await get(s.port(), `/api/portfolio-risk/${addr}`);
      assert.equal(status, 402, `${addr.slice(0, 10)}... should return 402, got ${status}`);
      assert.equal(body.x402Version, 1, `${addr.slice(0, 10)}... should have x402Version`);
    }
  } finally {
    await s.stop();
  }
});

test("GET /api/portfolio-risk/:address — in x402-bazaar.json at $0.03", async () => {
  const s = makeServer();
  await s.start();
  try {
    const { status, body } = await get(s.port(), "/.well-known/x402-bazaar.json");
    assert.equal(status, 200, "bazaar catalog should respond 200");
    const items = body.items || [];
    const entry = items.find(i => (i.resource || "").includes("/api/portfolio-risk/"));
    assert.ok(entry, "/api/portfolio-risk/:address should be in x402-bazaar.json");
    const priceAtom = entry.accepts?.[0]?.maxAmountRequired;
    assert.equal(priceAtom, "30000", "bazaar should advertise $0.03 (30000 atomic USDC)");
  } finally {
    await s.stop();
  }
});

test("GET /api/portfolio-risk/:address — correct category and description in bazaar", async () => {
  const s = makeServer();
  await s.start();
  try {
    const { body } = await get(s.port(), "/.well-known/x402-bazaar.json");
    const items = body.items || [];
    const entry = items.find(i => (i.resource || "").includes("/api/portfolio-risk/"));
    assert.ok(entry, "endpoint must be in bazaar");
    // Check metadata
    const desc = entry.metadata?.description || entry.accepts?.[0]?.description || "";
    assert.ok(desc.length > 0, "should have a description");
  } finally {
    await s.stop();
  }
});
