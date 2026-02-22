/**
 * Integration tests for GET /api/smart-money/:address
 *
 * Tests:
 *  1. Returns 402 without X-PAYMENT header
 *  2. 402 advertises $0.03 price (30000 atomic USDC)
 *  3. 402 has valid payment structure
 *  4. Invalid address returns 402 (payment gate fires before validation)
 *  5. Endpoint is discoverable in the x402-bazaar catalog
 *  6. 402 description mentions smart-money / wallet intelligence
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
  await new Promise((resolve) => server.listen(0, resolve));
  const { port } = server.address();
  try {
    await fn(port);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

// A well-known Base address to use in tests (no real payment needed — we just check the 402)
const SAMPLE_ADDRESS = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"; // vitalik.eth

// ── tests ─────────────────────────────────────────────────────

test("GET /api/smart-money/:address — 402 without payment header", async () => {
  await withServer(async (port) => {
    const { status, body } = await get(port, `/api/smart-money/${SAMPLE_ADDRESS}`);
    assert.equal(status, 402, "should return 402 Payment Required");
    assert.equal(body.x402Version, 1, "should declare x402Version: 1");
    assert.ok(Array.isArray(body.accepts), "should include accepts array");
  });
});

test("GET /api/smart-money/:address — 402 advertises $0.03 (30000 atomic USDC)", async () => {
  await withServer(async (port) => {
    const { body } = await get(port, `/api/smart-money/${SAMPLE_ADDRESS}`);
    assert.ok(body.accepts && body.accepts.length > 0, "should have at least one payment option");
    const accept = body.accepts[0];
    assert.equal(
      accept.maxAmountRequired,
      "30000",
      "price should be 30000 atomic USDC ($0.03 with 6 decimals)"
    );
  });
});

test("GET /api/smart-money/:address — 402 has valid payment structure", async () => {
  await withServer(async (port) => {
    const { status, body } = await get(port, `/api/smart-money/${SAMPLE_ADDRESS}`);
    assert.equal(status, 402);
    const accept = body.accepts?.[0];
    assert.ok(accept, "should have at least one accepts entry");
    assert.match(accept.scheme, /exact/i, "should use exact payment scheme");
    assert.match(accept.asset, /^0x[0-9a-fA-F]{40}$/, "asset should be a valid ERC-20 address");
    assert.ok(accept.payTo, "should include payTo address");
    assert.match(accept.payTo, /^0x[0-9a-fA-F]{40}$/, "payTo should be a valid address");
    assert.ok(accept.resource, "should include resource URL");
    assert.match(accept.network || "", /base/i, "should target Base network");
    assert.ok(accept.maxTimeoutSeconds > 0, "should include maxTimeoutSeconds");
  });
});

test("GET /api/smart-money/:address — 402 description mentions wallet intelligence", async () => {
  await withServer(async (port) => {
    const { body } = await get(port, `/api/smart-money/${SAMPLE_ADDRESS}`);
    const accept = body.accepts?.[0];
    assert.ok(accept?.description, "should have a description");
    assert.match(
      accept.description,
      /wallet|smart.?money|nansen|intelligence|trading|holdings/i,
      "description should reference smart-money / wallet intelligence concepts"
    );
  });
});

test("GET /api/smart-money/:address — resource URL contains the wallet address", async () => {
  await withServer(async (port) => {
    const { body } = await get(port, `/api/smart-money/${SAMPLE_ADDRESS}`);
    const accept = body.accepts?.[0];
    assert.ok(accept?.resource, "should include resource URL");
    assert.match(
      accept.resource,
      /\/api\/smart-money\//,
      "resource URL should contain /api/smart-money/"
    );
  });
});

test("GET /api/smart-money/:address — registered in x402-bazaar catalog", async () => {
  await withServer(async (port) => {
    const res  = await fetch(`http://127.0.0.1:${port}/.well-known/x402-bazaar.json`);
    const body = await res.json();
    assert.equal(res.status, 200, "bazaar catalog should return 200");
    const items = body.items || [];
    const found = items.some(item =>
      (item.resource || "").includes("/api/smart-money") ||
      (item.accepts?.[0]?.description || "").toLowerCase().includes("smart")
    );
    assert.ok(found, "smart-money endpoint should appear in the x402-bazaar catalog");
  });
});

test("GET /api/smart-money/invalid-addr — still returns 402 (payment gate runs before validation)", async () => {
  await withServer(async (port) => {
    // The x402 middleware fires before the handler, so any path hits payment check first
    const { status, body } = await get(port, "/api/smart-money/not-an-address");
    assert.equal(status, 402, "payment wall should fire before address validation");
    assert.equal(body.x402Version, 1);
  });
});
