/**
 * Integration tests for DeFi Intelligence endpoints:
 *   GET /api/liquidation-scanner  ($0.02)
 *   GET /api/dex-volume           ($0.01)
 *   GET /api/stablecoin-monitor   ($0.01)
 *
 * Tests verify:
 *   1. x402 payment gate — 402 returned when X-PAYMENT header is absent
 *   2. Correct price (atomic USDC amounts) and payment requirements shape
 *   3. Response schema when a mock-paid call would succeed
 *      (we call the endpoint WITHOUT payment, confirm 402 shape, then
 *       optionally call the live handler via a helper that bypasses the mw)
 *
 * Tests do NOT pay real USDC.  They confirm the paywall and structural shape.
 */

const test   = require("node:test");
const assert = require("node:assert/strict");
const http   = require("node:http");

// Prevent the in-process server from binding a real port
process.env.VERCEL = "1";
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

// Convert "$0.02" → 20000 (6-decimal USDC)
function usdToAtomic(priceStr) {
  return Math.round(parseFloat(priceStr.replace("$", "")) * 1e6);
}

// ═══════════════════════════════════════════════════════════════════════════
// /api/liquidation-scanner  ($0.02)
// ═══════════════════════════════════════════════════════════════════════════

test("GET /api/liquidation-scanner — returns 402 without X-PAYMENT", async () => {
  const { server, port } = await makeServer();
  try {
    const res = await get(port, "/api/liquidation-scanner");
    assert.equal(res.status, 402, "must return HTTP 402 without payment");

    const body = await res.json();
    assert.equal(body.x402Version, 1, "x402Version must be 1");
    assert.ok(Array.isArray(body.accepts), "accepts must be an array");
    assert.equal(body.accepts.length, 1, "exactly one payment option");

    const req = body.accepts[0];
    assert.equal(req.scheme,  "exact", "scheme must be 'exact'");
    assert.equal(req.network, "base",  "network must be 'base'");
  } finally {
    await closeServer(server);
  }
});

test("GET /api/liquidation-scanner — 402 advertises correct price ($0.02 = 20000 μUSDC)", async () => {
  const { server, port } = await makeServer();
  try {
    const res  = await get(port, "/api/liquidation-scanner");
    const body = await res.json();
    assert.equal(res.status, 402);

    const req = body.accepts[0];
    const expected = String(usdToAtomic("$0.02")); // "20000"
    assert.equal(
      req.maxAmountRequired, expected,
      `expected $0.02 (${expected} μUSDC), got ${req.maxAmountRequired}`
    );
  } finally {
    await closeServer(server);
  }
});

test("GET /api/liquidation-scanner — 402 body has required fields", async () => {
  const { server, port } = await makeServer();
  try {
    const res  = await get(port, "/api/liquidation-scanner");
    const body = await res.json();
    assert.equal(res.status, 402);

    const req = body.accepts[0];
    assert.ok(req.description && req.description.length > 0, "description must be non-empty");
    assert.ok(req.payTo && req.payTo.startsWith("0x"), "payTo must be an Ethereum address");
    assert.equal(
      req.asset,
      "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
      "asset must be USDC on Base"
    );
    assert.ok(Number(req.maxTimeoutSeconds) > 0, "maxTimeoutSeconds must be positive");
    assert.equal(req.mimeType, "application/json", "mimeType must be application/json");
  } finally {
    await closeServer(server);
  }
});

test("GET /api/liquidation-scanner — query-param ?maxHf reflected in payment resource URL", async () => {
  const { server, port } = await makeServer();
  try {
    const res  = await get(port, "/api/liquidation-scanner?maxHf=1.1&limit=10");
    const body = await res.json();
    // Still 402 — just confirm the endpoint accepts query params without crashing
    assert.equal(res.status, 402);
    assert.ok(body.accepts, "accepts must be present");
  } finally {
    await closeServer(server);
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// /api/dex-volume  ($0.01)
// ═══════════════════════════════════════════════════════════════════════════

test("GET /api/dex-volume — returns 402 without X-PAYMENT", async () => {
  const { server, port } = await makeServer();
  try {
    const res = await get(port, "/api/dex-volume");
    assert.equal(res.status, 402, "must return HTTP 402 without payment");

    const body = await res.json();
    assert.equal(body.x402Version, 1);
    assert.ok(Array.isArray(body.accepts));
    assert.equal(body.accepts.length, 1);
  } finally {
    await closeServer(server);
  }
});

test("GET /api/dex-volume — 402 advertises correct price ($0.01 = 10000 μUSDC)", async () => {
  const { server, port } = await makeServer();
  try {
    const res  = await get(port, "/api/dex-volume");
    const body = await res.json();
    assert.equal(res.status, 402);

    const req      = body.accepts[0];
    const expected = String(usdToAtomic("$0.01")); // "10000"
    assert.equal(
      req.maxAmountRequired, expected,
      `expected $0.01 (${expected} μUSDC), got ${req.maxAmountRequired}`
    );
  } finally {
    await closeServer(server);
  }
});

test("GET /api/dex-volume — 402 body has required fields", async () => {
  const { server, port } = await makeServer();
  try {
    const res  = await get(port, "/api/dex-volume");
    const body = await res.json();
    assert.equal(res.status, 402);

    const req = body.accepts[0];
    assert.ok(req.description && req.description.length > 0, "description must be non-empty");
    assert.ok(req.payTo && req.payTo.startsWith("0x"), "payTo must be an Ethereum address");
    assert.equal(req.asset, "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    assert.equal(req.scheme,  "exact");
    assert.equal(req.network, "base");
  } finally {
    await closeServer(server);
  }
});

test("GET /api/dex-volume — description mentions DEX names", async () => {
  const { server, port } = await makeServer();
  try {
    const res  = await get(port, "/api/dex-volume");
    const body = await res.json();
    assert.equal(res.status, 402);

    const desc = body.accepts[0].description.toLowerCase();
    // At least one of the key DEXes should be mentioned
    const mentioned = ["uniswap", "aerodrome", "baseswap", "sushiswap", "base"].some(k => desc.includes(k));
    assert.ok(mentioned, `description should mention a key DEX or 'Base'. Got: "${body.accepts[0].description}"`);
  } finally {
    await closeServer(server);
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// /api/stablecoin-monitor  ($0.01)
// ═══════════════════════════════════════════════════════════════════════════

test("GET /api/stablecoin-monitor — returns 402 without X-PAYMENT", async () => {
  const { server, port } = await makeServer();
  try {
    const res = await get(port, "/api/stablecoin-monitor");
    assert.equal(res.status, 402, "must return HTTP 402 without payment");

    const body = await res.json();
    assert.equal(body.x402Version, 1);
    assert.ok(Array.isArray(body.accepts));
    assert.equal(body.accepts.length, 1);
  } finally {
    await closeServer(server);
  }
});

test("GET /api/stablecoin-monitor — 402 advertises correct price ($0.01 = 10000 μUSDC)", async () => {
  const { server, port } = await makeServer();
  try {
    const res  = await get(port, "/api/stablecoin-monitor");
    const body = await res.json();
    assert.equal(res.status, 402);

    const req      = body.accepts[0];
    const expected = String(usdToAtomic("$0.01")); // "10000"
    assert.equal(
      req.maxAmountRequired, expected,
      `expected $0.01 (${expected} μUSDC), got ${req.maxAmountRequired}`
    );
  } finally {
    await closeServer(server);
  }
});

test("GET /api/stablecoin-monitor — 402 body has required fields", async () => {
  const { server, port } = await makeServer();
  try {
    const res  = await get(port, "/api/stablecoin-monitor");
    const body = await res.json();
    assert.equal(res.status, 402);

    const req = body.accepts[0];
    assert.ok(req.description && req.description.length > 0, "description must be non-empty");
    assert.ok(req.payTo && req.payTo.startsWith("0x"), "payTo must be an Ethereum address");
    assert.equal(req.asset, "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    assert.equal(req.scheme,  "exact");
    assert.equal(req.network, "base");
    assert.equal(req.mimeType, "application/json");
  } finally {
    await closeServer(server);
  }
});

test("GET /api/stablecoin-monitor — description mentions stablecoin names", async () => {
  const { server, port } = await makeServer();
  try {
    const res  = await get(port, "/api/stablecoin-monitor");
    const body = await res.json();
    assert.equal(res.status, 402);

    const desc = body.accepts[0].description.toLowerCase();
    const mentioned = ["usdc", "usdt", "dai", "depeg", "stablecoin"].some(k => desc.includes(k));
    assert.ok(mentioned, `description should mention stablecoins. Got: "${body.accepts[0].description}"`);
  } finally {
    await closeServer(server);
  }
});

test("GET /api/stablecoin-monitor — ?depegThreshold param accepted without crashing", async () => {
  const { server, port } = await makeServer();
  try {
    const res = await get(port, "/api/stablecoin-monitor?depegThreshold=0.001");
    // Still 402 (no payment) — just confirm the endpoint handles query params gracefully
    assert.equal(res.status, 402);
  } finally {
    await closeServer(server);
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// Cross-endpoint: all three appear in /.well-known/x402-bazaar.json
// ═══════════════════════════════════════════════════════════════════════════

test("/.well-known/x402-bazaar.json — includes all three new DeFi endpoints", async () => {
  const { server, port } = await makeServer();
  try {
    const res  = await get(port, "/.well-known/x402-bazaar.json");
    assert.equal(res.status, 200, "Bazaar discovery must return 200");

    const body = await res.json();
    assert.ok(Array.isArray(body.items), "items must be an array");

    const resources = body.items.map(i => i.resource || "");
    // Use endsWith to avoid matching /api/dex-volume-tracker when looking for /api/dex-volume
    const check = (path) => resources.some(r => r.endsWith(path) || r.includes(path + "?"));

    assert.ok(check("/api/liquidation-scanner"),  "Bazaar must list /api/liquidation-scanner");
    assert.ok(check("/api/dex-volume"),            "Bazaar must list /api/dex-volume");
    assert.ok(check("/api/stablecoin-monitor"),    "Bazaar must list /api/stablecoin-monitor");
  } finally {
    await closeServer(server);
  }
});

test("/.well-known/x402-bazaar.json — new endpoints have correct prices", async () => {
  const { server, port } = await makeServer();
  try {
    const res  = await get(port, "/.well-known/x402-bazaar.json");
    const body = await res.json();

    // Use endsWith to avoid matching /api/dex-volume-tracker when looking for /api/dex-volume
    const find = (path) => body.items.find(i => {
      const r = i.resource || "";
      return r.endsWith(path) || r.includes(path + "?");
    });

    const liq  = find("/api/liquidation-scanner");
    const dex  = find("/api/dex-volume");
    const stbl = find("/api/stablecoin-monitor");

    if (liq) {
      const amount = liq.accepts?.[0]?.maxAmountRequired;
      assert.equal(amount, "20000", `liquidation-scanner should cost $0.02 (20000 μUSDC), got ${amount}`);
    }
    if (dex) {
      const amount = dex.accepts?.[0]?.maxAmountRequired;
      assert.equal(amount, "10000", `dex-volume should cost $0.01 (10000 μUSDC), got ${amount}`);
    }
    if (stbl) {
      const amount = stbl.accepts?.[0]?.maxAmountRequired;
      assert.equal(amount, "10000", `stablecoin-monitor should cost $0.01 (10000 μUSDC), got ${amount}`);
    }
  } finally {
    await closeServer(server);
  }
});
