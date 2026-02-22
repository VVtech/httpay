/**
 * Integration tests for GET /api/yield-intel
 *
 * Tests:
 *  1. Returns 402 without X-PAYMENT header
 *  2. 402 advertises $0.02 price (20000 atomic USDC)
 *  3. Endpoint is registered in x402-bazaar catalog
 *  4. 402 response shape is correct (accepts, scheme, payTo, asset)
 *  5. Filter params don't crash the endpoint (they appear in 402 URL/resource)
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

// ── tests ──────────────────────────────────────────────────────────────────────

test("GET /api/yield-intel — 402 without payment header (basic)", async () => {
  const server = http.createServer(app);
  await new Promise(resolve => server.listen(0, resolve));
  const { port } = server.address();
  try {
    const { status, body } = await get(port, "/api/yield-intel?chain=base&minTvl=100000&minApy=5");
    assert.equal(status, 402, "should return 402 Payment Required");
    assert.equal(body.x402Version, 1, "should declare x402Version: 1");
    assert.ok(Array.isArray(body.accepts), "should include accepts array");
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
});

test("GET /api/yield-intel — 402 advertises $0.02 (20000 atomic USDC)", async () => {
  const server = http.createServer(app);
  await new Promise(resolve => server.listen(0, resolve));
  const { port } = server.address();
  try {
    const { body } = await get(port, "/api/yield-intel?chain=base&minApy=3");
    assert.ok(body.accepts && body.accepts.length > 0, "should have at least one payment option");
    const accept = body.accepts[0];
    assert.equal(
      accept.maxAmountRequired,
      "20000",
      "price must be 20000 atomic USDC ($0.02 with 6 decimals)"
    );
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
});

test("GET /api/yield-intel — 402 response has valid payment fields", async () => {
  const server = http.createServer(app);
  await new Promise(resolve => server.listen(0, resolve));
  const { port } = server.address();
  try {
    const { body } = await get(port, "/api/yield-intel");
    const accept = body.accepts?.[0];
    assert.ok(accept, "should have payment requirement");
    // scheme
    assert.match(accept.scheme, /exact/i, "should use exact scheme");
    // asset — USDC on Base
    assert.match(accept.asset || "", /^0x[0-9a-fA-F]{40}$/, "asset should be a valid token address");
    assert.match(accept.asset || "", /833589/i, "asset should be USDC contract on Base");
    // payTo
    assert.ok(accept.payTo, "should have payTo");
    assert.match(accept.payTo, /^0x[0-9a-fA-F]{40}$/, "payTo should be a valid address");
    // network
    assert.match(accept.network || "", /base/i, "should target Base network");
    // mimeType
    assert.equal(accept.mimeType, "application/json", "should return JSON");
    // description
    assert.ok(accept.description, "should have a description");
    assert.match(accept.description, /yield|intel|defi|llama/i, "description should mention yield/intel");
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
});

test("GET /api/yield-intel — endpoint in x402-bazaar catalog at $0.02", async () => {
  const server = http.createServer(app);
  await new Promise(resolve => server.listen(0, resolve));
  const { port } = server.address();
  try {
    const { status, body } = await get(port, "/.well-known/x402-bazaar.json");
    assert.equal(status, 200, "bazaar catalog should respond 200");
    const items = body.items || [];
    const yieldItem = items.find(item => item.resource && item.resource.includes("/api/yield-intel"));
    assert.ok(yieldItem, "/api/yield-intel should be listed in x402-bazaar.json");
    const priceAtom = yieldItem.accepts?.[0]?.maxAmountRequired;
    assert.equal(priceAtom, "20000", "bazaar should advertise $0.02 (20000 atomic USDC)");
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
});

test("GET /api/yield-intel — param variations all return 402 (not 500)", async () => {
  const server = http.createServer(app);
  await new Promise(resolve => server.listen(0, resolve));
  const { port } = server.address();
  const paths = [
    "/api/yield-intel",
    "/api/yield-intel?chain=ethereum",
    "/api/yield-intel?chain=arbitrum&minTvl=500000&minApy=10",
    "/api/yield-intel?sortBy=risk&stableOnly=true",
    "/api/yield-intel?sortBy=tvl&limit=10&maxApy=100",
    "/api/yield-intel?demo=true",   // demo mode — still needs payment
    "/api/yield-intel?token=USDC",
  ];
  try {
    for (const path of paths) {
      const { status, body } = await get(port, path);
      assert.equal(status, 402, `${path} should return 402, got ${status}`);
      assert.equal(body.x402Version, 1, `${path} should have x402Version`);
    }
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
});

test("GET /api/yield-intel — both endpoints registered, prices correct", async () => {
  // Verify that both new endpoints are registered with correct prices
  // by checking the bazaar catalog for both
  const server = http.createServer(app);
  await new Promise(resolve => server.listen(0, resolve));
  const { port } = server.address();
  try {
    const { body } = await get(port, "/.well-known/x402-bazaar.json");
    const items = body.items || [];

    const mevRisk = items.find(i => (i.resource || "").includes("/api/mev-risk"));
    const yieldIntel = items.find(i => (i.resource || "").includes("/api/yield-intel"));

    assert.ok(mevRisk,     "mev-risk should be in catalog");
    assert.ok(yieldIntel,  "yield-intel should be in catalog");

    assert.equal(mevRisk.accepts?.[0]?.maxAmountRequired,   "10000", "mev-risk: $0.01");
    assert.equal(yieldIntel.accepts?.[0]?.maxAmountRequired, "20000", "yield-intel: $0.02");
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
});
