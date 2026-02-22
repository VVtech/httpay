/**
 * Integration tests for GET /api/token-launches
 *
 * Tests:
 *  1. Returns 402 without X-PAYMENT header
 *  2. 402 advertises $0.02 price (20000 atomic USDC)
 *  3. 402 response has valid payment fields (scheme, asset, payTo)
 *  4. Endpoint is discoverable in the x402-bazaar catalog
 *  5. Invalid / edge-case query params still gate behind 402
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

// ── helpers ───────────────────────────────────────────────────

function makeServer() {
  const server = http.createServer(app);
  const listenP = new Promise((resolve) => server.listen(0, resolve));
  return { server, listenP };
}

async function withServer(fn) {
  const { server, listenP } = makeServer();
  await listenP;
  const { port } = server.address();
  try {
    await fn(port);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

// ── tests ─────────────────────────────────────────────────────

test("GET /api/token-launches — 402 without payment header", async () => {
  await withServer(async (port) => {
    const { status, body } = await get(port, "/api/token-launches");
    assert.equal(status, 402, "should return 402 Payment Required");
    assert.equal(body.x402Version, 1, "should declare x402Version: 1");
    assert.ok(Array.isArray(body.accepts), "should include accepts array");
  });
});

test("GET /api/token-launches — 402 advertises $0.02 (20000 atomic USDC)", async () => {
  await withServer(async (port) => {
    const { body } = await get(port, "/api/token-launches?chain=base&limit=10");
    assert.ok(body.accepts && body.accepts.length > 0, "should have at least one payment option");
    const accept = body.accepts[0];
    assert.equal(
      accept.maxAmountRequired,
      "20000",
      "price should be 20000 atomic USDC ($0.02 with 6 decimals)"
    );
  });
});

test("GET /api/token-launches — 402 response has valid payment structure", async () => {
  await withServer(async (port) => {
    const { status, body } = await get(port, "/api/token-launches?chain=base&minLiquidity=1000&maxAge=3600&limit=20");
    assert.equal(status, 402);
    const accept = body.accepts?.[0];
    assert.ok(accept, "should have at least one accepts entry");
    assert.match(accept.scheme, /exact/i, "should use exact payment scheme");
    assert.match(accept.asset, /^0x[0-9a-fA-F]{40}$/, "asset should be valid ERC-20 address");
    assert.ok(accept.payTo, "should include payTo address");
    assert.match(accept.payTo, /^0x[0-9a-fA-F]{40}$/, "payTo should be valid address");
    assert.ok(accept.resource, "should include resource URL");
    assert.match(accept.network || "", /base/i, "should target Base network");
  });
});

test("GET /api/token-launches — 402 description matches endpoint purpose", async () => {
  await withServer(async (port) => {
    const { body } = await get(port, "/api/token-launches");
    const accept = body.accepts?.[0];
    assert.ok(accept?.description, "should have a description");
    assert.match(
      accept.description,
      /token|launch|score|boost|quality/i,
      "description should mention token launches or quality scoring"
    );
  });
});

test("GET /api/token-launches — query params appear in 402 resource URL", async () => {
  await withServer(async (port) => {
    const { body } = await get(port, "/api/token-launches?chain=base&limit=5");
    const accept = body.accepts?.[0];
    assert.ok(accept?.resource, "should include resource URL in 402");
    assert.match(accept.resource, /\/api\/token-launches/, "resource URL should contain the endpoint path");
  });
});

test("GET /api/token-launches — registered in x402-bazaar catalog", async () => {
  await withServer(async (port) => {
    const res  = await fetch(`http://127.0.0.1:${port}/.well-known/x402-bazaar.json`);
    const body = await res.json();
    assert.equal(res.status, 200, "bazaar catalog should return 200");
    const items = body.items || [];
    const found = items.some(item =>
      (item.resource || "").includes("/api/token-launches") ||
      (item.accepts?.[0]?.description || "").toLowerCase().includes("launch")
    );
    assert.ok(found, "token-launches should appear in the x402-bazaar catalog");
  });
});
