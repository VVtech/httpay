/**
 * Integration tests for GET /api/bridge-intel
 *
 * Tests:
 *  1. Returns 402 without X-PAYMENT header
 *  2. 402 advertises $0.02 price (20000 atomic USDC)
 *  3. 402 response has valid x402 payment fields
 *  4. Various query-param combinations all return 402 (not 500)
 *  5. Registered in x402-bazaar.json at correct price
 *  6. All 3 new endpoints registered and priced correctly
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

test("GET /api/bridge-intel — returns 402 without payment", async () => {
  const s = makeServer();
  await s.start();
  try {
    const { status, body } = await get(s.port(), "/api/bridge-intel");
    assert.equal(status, 402, "should return HTTP 402 Payment Required");
    assert.equal(body.x402Version, 1, "should declare x402Version: 1");
    assert.ok(Array.isArray(body.accepts), "accepts should be an array");
  } finally {
    await s.stop();
  }
});

test("GET /api/bridge-intel — 402 advertises $0.02 (20000 atomic USDC)", async () => {
  const s = makeServer();
  await s.start();
  try {
    const { body } = await get(s.port(), "/api/bridge-intel?from=ethereum&to=base&token=USDC&amount=1000");
    const accept = body.accepts?.[0];
    assert.ok(accept, "should have at least one payment option");
    assert.equal(
      accept.maxAmountRequired,
      "20000",
      "price must be 20000 atomic USDC ($0.02 with 6 decimals)"
    );
  } finally {
    await s.stop();
  }
});

test("GET /api/bridge-intel — 402 has valid payment fields", async () => {
  const s = makeServer();
  await s.start();
  try {
    const { body } = await get(s.port(), "/api/bridge-intel?from=ethereum&to=base&token=USDC&amount=500");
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
    assert.match(accept.description, /bridge|route|cost/i, "description should mention bridge or route");
  } finally {
    await s.stop();
  }
});

test("GET /api/bridge-intel — various query params all return 402 (not 500)", async () => {
  const s = makeServer();
  await s.start();
  const paths = [
    "/api/bridge-intel",
    "/api/bridge-intel?from=ethereum&to=base",
    "/api/bridge-intel?from=ethereum&to=base&token=USDC&amount=1000",
    "/api/bridge-intel?from=ethereum&to=base&token=ETH&amount=1",
    "/api/bridge-intel?from=arbitrum&to=base&token=USDC&amount=500",
    "/api/bridge-intel?from=optimism&to=base&token=USDT&amount=250",
    "/api/bridge-intel?from=base&to=ethereum&token=USDC&amount=100",
    "/api/bridge-intel?from=base&to=arbitrum&token=WETH&amount=0.5",
  ];
  try {
    for (const path of paths) {
      const { status, body } = await get(s.port(), path);
      assert.equal(status, 402, `${path} should return 402, got ${status}`);
      assert.equal(body.x402Version, 1, `${path} should have x402Version`);
      assert.ok(Array.isArray(body.accepts), `${path} should have accepts array`);
    }
  } finally {
    await s.stop();
  }
});

test("GET /api/bridge-intel — registered in x402-bazaar.json at $0.02", async () => {
  const s = makeServer();
  await s.start();
  try {
    const { status, body } = await get(s.port(), "/.well-known/x402-bazaar.json");
    assert.equal(status, 200, "bazaar catalog should respond 200");
    const items = body.items || [];
    const entry = items.find(i => (i.resource || "").includes("/api/bridge-intel"));
    assert.ok(entry, "/api/bridge-intel should be in x402-bazaar.json");
    const priceAtom = entry.accepts?.[0]?.maxAmountRequired;
    assert.equal(priceAtom, "20000", "bazaar should advertise $0.02 (20000 atomic USDC)");
  } finally {
    await s.stop();
  }
});

test("GET /api/bridge-intel — all 3 new endpoints exist and are correctly priced", async () => {
  const s = makeServer();
  await s.start();
  try {
    const { body } = await get(s.port(), "/.well-known/x402-bazaar.json");
    const items = body.items || [];

    const gasOpt   = items.find(i => (i.resource || "").includes("/api/gas-optimizer"));
    const portRisk = items.find(i => (i.resource || "").includes("/api/portfolio-risk/"));
    const bridgeI  = items.find(i => (i.resource || "").includes("/api/bridge-intel"));

    assert.ok(gasOpt,   "gas-optimizer must be registered");
    assert.ok(portRisk, "portfolio-risk/:address must be registered");
    assert.ok(bridgeI,  "bridge-intel must be registered");

    // Verify exact prices
    assert.equal(gasOpt.accepts?.[0]?.maxAmountRequired,   "10000", "gas-optimizer must be $0.01");
    assert.equal(portRisk.accepts?.[0]?.maxAmountRequired,  "30000", "portfolio-risk must be $0.03");
    assert.equal(bridgeI.accepts?.[0]?.maxAmountRequired,  "20000", "bridge-intel must be $0.02");

    // Verify all on Base network
    for (const ep of [gasOpt, portRisk, bridgeI]) {
      assert.match(
        ep.accepts?.[0]?.network || ep.network || "",
        /base|8453/i,
        `${ep.resource} should be on Base network`
      );
    }
  } finally {
    await s.stop();
  }
});

test("GET /api/bridge-intel — in /.well-known/x402 discovery doc", async () => {
  const s = makeServer();
  await s.start();
  try {
    const { status, body } = await get(s.port(), "/.well-known/x402");
    assert.equal(status, 200, "x402 discovery should respond 200");
    const resources = body.resources || [];
    const found = resources.some(r => r.includes("/api/bridge-intel"));
    assert.ok(found, "/api/bridge-intel should appear in /.well-known/x402 resources");
  } finally {
    await s.stop();
  }
});
