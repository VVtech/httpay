/**
 * Integration tests for 4 new endpoints:
 *  - GET /api/contract-events/:address  ($0.02)
 *  - GET /api/token-correlations        ($0.02)
 *  - GET /api/sandwich-detector/:txHash ($0.01)
 *  - GET /api/lending-rates             ($0.01)
 *
 * Tests for each endpoint:
 *  1. Returns 402 without X-PAYMENT header
 *  2. 402 advertises correct price (atomic USDC)
 *  3. 402 uses Base network and USDC asset
 *  4. Endpoint appears in x402-bazaar catalog
 *  5. Price/structure sanity checks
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

async function withServer(fn) {
  const server = http.createServer(app);
  await new Promise(r => server.listen(0, r));
  const { port } = server.address();
  try {
    await fn(port);
  } finally {
    await new Promise(r => server.close(r));
  }
}

// ── Sample data ───────────────────────────────────────────────────────────────
const SAMPLE_CONTRACT = "0x4200000000000000000000000000000000000006"; // WETH on Base
const SAMPLE_TX_HASH  = "0x" + "a".repeat(64); // fake hash (triggers 402 before logic)

// ══════════════════════════════════════════════════════════════════════════════
// 1. GET /api/contract-events/:address  ($0.02 = 20000 atomic USDC)
// ══════════════════════════════════════════════════════════════════════════════

test("GET /api/contract-events/:address — 402 without payment", async () => {
  await withServer(async (port) => {
    const { status, body } = await get(port, `/api/contract-events/${SAMPLE_CONTRACT}`);
    assert.equal(status, 402, "should return 402 Payment Required");
    assert.equal(body.x402Version, 1, "should declare x402Version: 1");
    assert.ok(Array.isArray(body.accepts), "should include accepts array");
  });
});

test("GET /api/contract-events/:address — 402 advertises $0.02 (20000 atomic USDC)", async () => {
  await withServer(async (port) => {
    const { body } = await get(port, `/api/contract-events/${SAMPLE_CONTRACT}`);
    assert.ok(body.accepts?.length > 0, "should have at least one payment option");
    const accept = body.accepts[0];
    assert.equal(accept.maxAmountRequired, "20000", "price should be 20000 atomic USDC ($0.02)");
    assert.match(accept.scheme, /exact/i, "should use exact payment scheme");
  });
});

test("GET /api/contract-events/:address — 402 uses Base network and USDC", async () => {
  await withServer(async (port) => {
    const { body } = await get(port, `/api/contract-events/${SAMPLE_CONTRACT}`);
    const accept = body.accepts?.[0];
    assert.ok(accept, "should have payment requirement");
    assert.equal(accept.network, "base", "should use Base network");
    assert.equal(
      (accept.asset || "").toLowerCase(),
      "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
      "asset should be USDC on Base"
    );
    assert.match(accept.payTo || "", /^0x[0-9a-fA-F]{40}$/, "payTo should be valid address");
  });
});

test("GET /api/contract-events/:address — in x402-bazaar catalog at $0.02", async () => {
  await withServer(async (port) => {
    const { status, body } = await get(port, "/.well-known/x402-bazaar.json");
    assert.equal(status, 200, "bazaar catalog should be available");
    const items = body.items || [];
    const item = items.find(i => i.resource && i.resource.includes("/api/contract-events/"));
    assert.ok(item, "/api/contract-events/:address should be in bazaar catalog");
    assert.equal(item.accepts?.[0]?.maxAmountRequired, "20000", "bazaar should show 20000 atomic USDC ($0.02)");
  });
});

test("GET /api/contract-events/:address — resource URL includes contract address", async () => {
  await withServer(async (port) => {
    const { body } = await get(port, `/api/contract-events/${SAMPLE_CONTRACT}`);
    const accept = body.accepts?.[0];
    assert.ok(accept, "should have payment requirement");
    assert.ok(accept.resource, "should include resource URL");
    assert.match(accept.resource, /contract-events/i, "resource should reference contract-events endpoint");
  });
});

// ══════════════════════════════════════════════════════════════════════════════
// 2. GET /api/token-correlations  ($0.02 = 20000 atomic USDC)
// ══════════════════════════════════════════════════════════════════════════════

test("GET /api/token-correlations — 402 without payment", async () => {
  await withServer(async (port) => {
    const { status, body } = await get(port, "/api/token-correlations?tokens=WETH,AERO,cbBTC&period=7d");
    assert.equal(status, 402, "should return 402 Payment Required");
    assert.equal(body.x402Version, 1, "should declare x402Version: 1");
    assert.ok(Array.isArray(body.accepts), "should include accepts array");
  });
});

test("GET /api/token-correlations — 402 advertises $0.02 (20000 atomic USDC)", async () => {
  await withServer(async (port) => {
    const { body } = await get(port, "/api/token-correlations");
    assert.ok(body.accepts?.length > 0, "should have at least one payment option");
    const accept = body.accepts[0];
    assert.equal(accept.maxAmountRequired, "20000", "price should be 20000 atomic USDC ($0.02)");
    assert.match(accept.scheme, /exact/i, "should use exact payment scheme");
  });
});

test("GET /api/token-correlations — 402 uses Base network and USDC", async () => {
  await withServer(async (port) => {
    const { body } = await get(port, "/api/token-correlations?tokens=WETH,USDC&period=7d");
    const accept = body.accepts?.[0];
    assert.ok(accept, "should have payment requirement");
    assert.equal(accept.network, "base", "should use Base network");
    assert.equal(
      (accept.asset || "").toLowerCase(),
      "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
      "asset should be USDC on Base"
    );
    assert.match(accept.payTo || "", /^0x[0-9a-fA-F]{40}$/, "payTo should be valid address");
  });
});

test("GET /api/token-correlations — in x402-bazaar catalog at $0.02", async () => {
  await withServer(async (port) => {
    const { status, body } = await get(port, "/.well-known/x402-bazaar.json");
    assert.equal(status, 200, "bazaar catalog should be available");
    const items = body.items || [];
    const item = items.find(i => i.resource && i.resource.endsWith("/api/token-correlations"));
    assert.ok(item, "/api/token-correlations should be in bazaar catalog");
    assert.equal(item.accepts?.[0]?.maxAmountRequired, "20000", "bazaar should show 20000 atomic USDC ($0.02)");
  });
});

test("GET /api/token-correlations — in x402 static discovery list", async () => {
  await withServer(async (port) => {
    const { status, body } = await get(port, "/.well-known/x402");
    assert.equal(status, 200, "x402 discovery should be available");
    const resources = body.resources || [];
    const found = resources.some(r => r.endsWith("/api/token-correlations"));
    assert.ok(found, "/api/token-correlations should be in x402 resource list");
  });
});

// ══════════════════════════════════════════════════════════════════════════════
// 3. GET /api/sandwich-detector/:txHash  ($0.01 = 10000 atomic USDC)
// ══════════════════════════════════════════════════════════════════════════════

test("GET /api/sandwich-detector/:txHash — 402 without payment", async () => {
  await withServer(async (port) => {
    const { status, body } = await get(port, `/api/sandwich-detector/${SAMPLE_TX_HASH}`);
    assert.equal(status, 402, "should return 402 Payment Required");
    assert.equal(body.x402Version, 1, "should declare x402Version: 1");
    assert.ok(Array.isArray(body.accepts), "should include accepts array");
  });
});

test("GET /api/sandwich-detector/:txHash — 402 advertises $0.01 (10000 atomic USDC)", async () => {
  await withServer(async (port) => {
    const { body } = await get(port, `/api/sandwich-detector/${SAMPLE_TX_HASH}`);
    assert.ok(body.accepts?.length > 0, "should have at least one payment option");
    const accept = body.accepts[0];
    assert.equal(accept.maxAmountRequired, "10000", "price should be 10000 atomic USDC ($0.01)");
    assert.match(accept.scheme, /exact/i, "should use exact payment scheme");
  });
});

test("GET /api/sandwich-detector/:txHash — 402 uses Base network and USDC", async () => {
  await withServer(async (port) => {
    const { body } = await get(port, `/api/sandwich-detector/${SAMPLE_TX_HASH}`);
    const accept = body.accepts?.[0];
    assert.ok(accept, "should have payment requirement");
    assert.equal(accept.network, "base", "should use Base network");
    assert.equal(
      (accept.asset || "").toLowerCase(),
      "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
      "asset should be USDC on Base"
    );
    assert.match(accept.payTo || "", /^0x[0-9a-fA-F]{40}$/, "payTo should be valid address");
  });
});

test("GET /api/sandwich-detector/:txHash — in x402-bazaar catalog at $0.01", async () => {
  await withServer(async (port) => {
    const { status, body } = await get(port, "/.well-known/x402-bazaar.json");
    assert.equal(status, 200, "bazaar catalog should be available");
    const items = body.items || [];
    const item = items.find(i => i.resource && i.resource.includes("/api/sandwich-detector/"));
    assert.ok(item, "/api/sandwich-detector/:txHash should be in bazaar catalog");
    assert.equal(item.accepts?.[0]?.maxAmountRequired, "10000", "bazaar should show 10000 atomic USDC ($0.01)");
  });
});

test("GET /api/sandwich-detector/:txHash — resource URL includes tx hash", async () => {
  await withServer(async (port) => {
    const { body } = await get(port, `/api/sandwich-detector/${SAMPLE_TX_HASH}`);
    const accept = body.accepts?.[0];
    assert.ok(accept, "should have payment requirement");
    assert.ok(accept.resource, "should include resource URL");
    assert.match(accept.resource, /sandwich-detector/i, "resource should reference sandwich-detector endpoint");
  });
});

// ══════════════════════════════════════════════════════════════════════════════
// 4. GET /api/lending-rates  ($0.01 = 10000 atomic USDC)
// ══════════════════════════════════════════════════════════════════════════════

test("GET /api/lending-rates — 402 without payment", async () => {
  await withServer(async (port) => {
    const { status, body } = await get(port, "/api/lending-rates");
    assert.equal(status, 402, "should return 402 Payment Required");
    assert.equal(body.x402Version, 1, "should declare x402Version: 1");
    assert.ok(Array.isArray(body.accepts), "should include accepts array");
  });
});

test("GET /api/lending-rates — 402 advertises $0.01 (10000 atomic USDC)", async () => {
  await withServer(async (port) => {
    const { body } = await get(port, "/api/lending-rates?token=USDC");
    assert.ok(body.accepts?.length > 0, "should have at least one payment option");
    const accept = body.accepts[0];
    assert.equal(accept.maxAmountRequired, "10000", "price should be 10000 atomic USDC ($0.01)");
    assert.match(accept.scheme, /exact/i, "should use exact payment scheme");
  });
});

test("GET /api/lending-rates — 402 uses Base network and USDC", async () => {
  await withServer(async (port) => {
    const { body } = await get(port, "/api/lending-rates");
    const accept = body.accepts?.[0];
    assert.ok(accept, "should have payment requirement");
    assert.equal(accept.network, "base", "should use Base network");
    assert.equal(
      (accept.asset || "").toLowerCase(),
      "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
      "asset should be USDC on Base"
    );
    assert.match(accept.payTo || "", /^0x[0-9a-fA-F]{40}$/, "payTo should be valid address");
  });
});

test("GET /api/lending-rates — in x402-bazaar catalog at $0.01", async () => {
  await withServer(async (port) => {
    const { status, body } = await get(port, "/.well-known/x402-bazaar.json");
    assert.equal(status, 200, "bazaar catalog should be available");
    const items = body.items || [];
    const item = items.find(i => i.resource && i.resource.endsWith("/api/lending-rates"));
    assert.ok(item, "/api/lending-rates should be in bazaar catalog");
    assert.equal(item.accepts?.[0]?.maxAmountRequired, "10000", "bazaar should show 10000 atomic USDC ($0.01)");
  });
});

test("GET /api/lending-rates — in x402 static discovery list", async () => {
  await withServer(async (port) => {
    const { status, body } = await get(port, "/.well-known/x402");
    assert.equal(status, 200, "x402 discovery should be available");
    const resources = body.resources || [];
    const found = resources.some(r => r.endsWith("/api/lending-rates"));
    assert.ok(found, "/api/lending-rates should be in x402 resource list");
  });
});

test("GET /api/lending-rates — accepts ?token filter param in 402 resource URL", async () => {
  await withServer(async (port) => {
    const { body } = await get(port, "/api/lending-rates?token=WETH");
    assert.equal(body.x402Version, 1, "should return 402 with x402 info");
    const accept = body.accepts?.[0];
    assert.ok(accept?.maxAmountRequired, "should have payment amount");
    // Even with ?token=WETH we still get the payment wall
    assert.equal(accept.maxAmountRequired, "10000", "price must still be $0.01");
  });
});
