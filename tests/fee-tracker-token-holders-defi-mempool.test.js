/**
 * Integration tests for:
 *  - GET /api/fee-tracker          ($0.01)
 *  - GET /api/token-holders/:addr  ($0.02)
 *  - GET /api/defi-positions/:addr ($0.03)
 *  - GET /api/mempool-scanner      ($0.01)
 *
 * Each test group checks:
 *  1. Returns 402 without X-PAYMENT header
 *  2. 402 advertises correct price
 *  3. 402 response has valid x402 payment fields
 *  4. Endpoint is listed in /.well-known/x402-bazaar.json with correct price
 */

const test   = require("node:test");
const assert = require("node:assert/strict");
const http   = require("node:http");

process.env.VERCEL = "1";

const app = require("../api/index");

// ── helpers ─────────────────────────────────────────────────────────────────

function makeServer() {
  const server = http.createServer(app);
  const start = () => new Promise(resolve => server.listen(0, resolve));
  const stop  = () => new Promise(resolve => server.close(resolve));
  return { server, start, stop, port: () => server.address().port };
}

async function get(port, path) {
  const res = await fetch(`http://127.0.0.1:${port}${path}`);
  let body;
  try { body = await res.json(); } catch { body = {}; }
  return { status: res.status, body, headers: Object.fromEntries(res.headers.entries()) };
}

function assertValidX402(body, expectedPriceAtom, descriptionPattern) {
  assert.equal(body.x402Version, 1, "should declare x402Version: 1");
  assert.ok(Array.isArray(body.accepts), "accepts should be an array");
  const accept = body.accepts?.[0];
  assert.ok(accept, "should have at least one payment option");
  assert.equal(accept.maxAmountRequired, expectedPriceAtom, `price must be ${expectedPriceAtom} atomic USDC`);
  assert.match(accept.scheme, /exact/i,                    "should use exact scheme");
  assert.match(accept.asset || "",  /^0x[0-9a-fA-F]{40}$/, "asset should be a valid token address");
  assert.match(accept.asset || "",  /833589/i,              "asset should be USDC on Base");
  assert.ok(accept.payTo,                                  "should have payTo field");
  assert.match(accept.payTo,        /^0x[0-9a-fA-F]{40}$/, "payTo should be a valid address");
  assert.match(accept.network || "", /base/i,               "should target Base network");
  assert.equal(accept.mimeType, "application/json",        "should serve JSON");
  assert.ok(accept.description,                            "should have a description");
  if (descriptionPattern) {
    assert.match(accept.description.toLowerCase(), descriptionPattern, "description should match pattern");
  }
}

async function assertBazaarEntry(port, pathFragment, expectedPriceAtom) {
  const { status, body } = await get(port, "/.well-known/x402-bazaar.json");
  assert.equal(status, 200, "bazaar catalog should respond 200");
  const items = body.items || [];
  const entry = items.find(i => (i.resource || "").includes(pathFragment));
  assert.ok(entry, `${pathFragment} should be in x402-bazaar.json`);
  const priceAtom = entry.accepts?.[0]?.maxAmountRequired;
  assert.equal(priceAtom, expectedPriceAtom, `bazaar should advertise ${expectedPriceAtom} atomic USDC`);
}

// ═══════════════════════════════════════════════════════════════
// 1. /api/fee-tracker — $0.01 = 10000 atomic USDC
// ═══════════════════════════════════════════════════════════════

test("GET /api/fee-tracker — returns 402 without payment", async () => {
  const s = makeServer();
  await s.start();
  try {
    const { status, body } = await get(s.port(), "/api/fee-tracker");
    assert.equal(status, 402, "should return HTTP 402 Payment Required");
    assert.equal(body.x402Version, 1, "should declare x402Version: 1");
    assert.ok(Array.isArray(body.accepts), "accepts should be an array");
  } finally {
    await s.stop();
  }
});

test("GET /api/fee-tracker — 402 advertises $0.01 (10000 atomic USDC)", async () => {
  const s = makeServer();
  await s.start();
  try {
    const { body } = await get(s.port(), "/api/fee-tracker");
    assertValidX402(body, "10000", /fee|gas/);
  } finally {
    await s.stop();
  }
});

test("GET /api/fee-tracker — registered in x402-bazaar.json at $0.01", async () => {
  const s = makeServer();
  await s.start();
  try {
    await assertBazaarEntry(s.port(), "/api/fee-tracker", "10000");
  } finally {
    await s.stop();
  }
});

test("GET /api/fee-tracker — listed in /.well-known/x402 discovery doc", async () => {
  const s = makeServer();
  await s.start();
  try {
    const { status, body } = await get(s.port(), "/.well-known/x402");
    assert.equal(status, 200, "x402 discovery should respond 200");
    const resources = body.resources || [];
    const found = resources.some(r => r.includes("/api/fee-tracker"));
    assert.ok(found, "/api/fee-tracker should appear in /.well-known/x402 resources");
  } finally {
    await s.stop();
  }
});

// ═══════════════════════════════════════════════════════════════
// 2. /api/token-holders/:address — $0.02 = 20000 atomic USDC
// ═══════════════════════════════════════════════════════════════

const SAMPLE_TOKEN = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"; // USDC on Base

test("GET /api/token-holders/:address — returns 402 without payment", async () => {
  const s = makeServer();
  await s.start();
  try {
    const { status, body } = await get(s.port(), `/api/token-holders/${SAMPLE_TOKEN}`);
    assert.equal(status, 402, "should return HTTP 402 Payment Required");
    assert.equal(body.x402Version, 1, "should declare x402Version: 1");
    assert.ok(Array.isArray(body.accepts), "accepts should be an array");
  } finally {
    await s.stop();
  }
});

test("GET /api/token-holders/:address — 402 advertises $0.02 (20000 atomic USDC)", async () => {
  const s = makeServer();
  await s.start();
  try {
    const { body } = await get(s.port(), `/api/token-holders/${SAMPLE_TOKEN}`);
    assertValidX402(body, "20000", /token|holder/);
  } finally {
    await s.stop();
  }
});

test("GET /api/token-holders/:address — registered in x402-bazaar.json at $0.02", async () => {
  const s = makeServer();
  await s.start();
  try {
    await assertBazaarEntry(s.port(), "/api/token-holders/", "20000");
  } finally {
    await s.stop();
  }
});

test("GET /api/token-holders/:address — invalid address returns 402 (gated before validation)", async () => {
  const s = makeServer();
  await s.start();
  try {
    // Even invalid addresses hit the x402 gate first
    const { status } = await get(s.port(), "/api/token-holders/not-an-address");
    assert.equal(status, 402, "should still return 402 (payment required before address is validated)");
  } finally {
    await s.stop();
  }
});

// ═══════════════════════════════════════════════════════════════
// 3. /api/defi-positions/:address — $0.03 = 30000 atomic USDC
// ═══════════════════════════════════════════════════════════════

const SAMPLE_WALLET = "0x4200000000000000000000000000000000000006"; // WETH on Base (well-known contract)

test("GET /api/defi-positions/:address — returns 402 without payment", async () => {
  const s = makeServer();
  await s.start();
  try {
    const { status, body } = await get(s.port(), `/api/defi-positions/${SAMPLE_WALLET}`);
    assert.equal(status, 402, "should return HTTP 402 Payment Required");
    assert.equal(body.x402Version, 1, "should declare x402Version: 1");
    assert.ok(Array.isArray(body.accepts), "accepts should be an array");
  } finally {
    await s.stop();
  }
});

test("GET /api/defi-positions/:address — 402 advertises $0.03 (30000 atomic USDC)", async () => {
  const s = makeServer();
  await s.start();
  try {
    const { body } = await get(s.port(), `/api/defi-positions/${SAMPLE_WALLET}`);
    assertValidX402(body, "30000", /defi|position/);
  } finally {
    await s.stop();
  }
});

test("GET /api/defi-positions/:address — registered in x402-bazaar.json at $0.03", async () => {
  const s = makeServer();
  await s.start();
  try {
    await assertBazaarEntry(s.port(), "/api/defi-positions/", "30000");
  } finally {
    await s.stop();
  }
});

// ═══════════════════════════════════════════════════════════════
// 4. /api/mempool-scanner — $0.01 = 10000 atomic USDC
// ═══════════════════════════════════════════════════════════════

test("GET /api/mempool-scanner — returns 402 without payment", async () => {
  const s = makeServer();
  await s.start();
  try {
    const { status, body } = await get(s.port(), "/api/mempool-scanner");
    assert.equal(status, 402, "should return HTTP 402 Payment Required");
    assert.equal(body.x402Version, 1, "should declare x402Version: 1");
    assert.ok(Array.isArray(body.accepts), "accepts should be an array");
  } finally {
    await s.stop();
  }
});

test("GET /api/mempool-scanner — 402 advertises $0.01 (10000 atomic USDC)", async () => {
  const s = makeServer();
  await s.start();
  try {
    const { body } = await get(s.port(), "/api/mempool-scanner");
    assertValidX402(body, "10000", /mempool|sequencer|mev|pending/);
  } finally {
    await s.stop();
  }
});

test("GET /api/mempool-scanner — registered in x402-bazaar.json at $0.01", async () => {
  const s = makeServer();
  await s.start();
  try {
    await assertBazaarEntry(s.port(), "/api/mempool-scanner", "10000");
  } finally {
    await s.stop();
  }
});

test("GET /api/mempool-scanner — listed in /.well-known/x402 discovery doc", async () => {
  const s = makeServer();
  await s.start();
  try {
    const { status, body } = await get(s.port(), "/.well-known/x402");
    assert.equal(status, 200, "x402 discovery should respond 200");
    const resources = body.resources || [];
    const found = resources.some(r => r.includes("/api/mempool-scanner"));
    assert.ok(found, "/api/mempool-scanner should appear in /.well-known/x402 resources");
  } finally {
    await s.stop();
  }
});

// ═══════════════════════════════════════════════════════════════
// 5. Cross-endpoint: all 4 new endpoints in bazaar with correct prices
// ═══════════════════════════════════════════════════════════════

test("All 4 new endpoints — present in bazaar with correct prices", async () => {
  const s = makeServer();
  await s.start();
  try {
    const { body } = await get(s.port(), "/.well-known/x402-bazaar.json");
    const items = body.items || [];

    const feeTracker    = items.find(i => (i.resource || "").includes("/api/fee-tracker"));
    const tokenHolders  = items.find(i => (i.resource || "").includes("/api/token-holders/"));
    const defiPositions = items.find(i => (i.resource || "").includes("/api/defi-positions/"));
    const mempoolScan   = items.find(i => (i.resource || "").includes("/api/mempool-scanner"));

    assert.ok(feeTracker,    "/api/fee-tracker must be in bazaar");
    assert.ok(tokenHolders,  "/api/token-holders/:address must be in bazaar");
    assert.ok(defiPositions, "/api/defi-positions/:address must be in bazaar");
    assert.ok(mempoolScan,   "/api/mempool-scanner must be in bazaar");

    assert.equal(feeTracker.accepts?.[0]?.maxAmountRequired,   "10000", "fee-tracker: $0.01");
    assert.equal(tokenHolders.accepts?.[0]?.maxAmountRequired,  "20000", "token-holders: $0.02");
    assert.equal(defiPositions.accepts?.[0]?.maxAmountRequired, "30000", "defi-positions: $0.03");
    assert.equal(mempoolScan.accepts?.[0]?.maxAmountRequired,   "10000", "mempool-scanner: $0.01");
  } finally {
    await s.stop();
  }
});
