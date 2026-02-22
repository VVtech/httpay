/**
 * Integration tests for three new unique endpoints:
 *   GET /api/nft-scanner/:address  ($0.02)
 *   GET /api/protocol-tvl          ($0.01)
 *   GET /api/airdrop-tracker       ($0.02)
 *
 * Tests verify:
 *   1. x402 payment gate — 402 returned when X-PAYMENT header is absent
 *   2. Correct price (atomic USDC amounts) and payment requirements shape
 *   3. Required fields present in the 402 body
 *   4. Query-param / path-param variations don't crash the server
 *   5. Endpoints appear in /.well-known/x402-bazaar.json
 *
 * Tests do NOT pay real USDC. They confirm the paywall and structural shape.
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

// Convert "$0.02" → "20000" (6-decimal USDC)
function usdToAtomic(priceStr) {
  return String(Math.round(parseFloat(priceStr.replace("$", "")) * 1e6));
}

const SAMPLE_ADDRESS = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"; // vitalik.eth

// ═══════════════════════════════════════════════════════════════════════════
// /api/nft-scanner/:address  ($0.02)
// ═══════════════════════════════════════════════════════════════════════════

test("GET /api/nft-scanner/:address — returns 402 without X-PAYMENT", async () => {
  const { server, port } = await makeServer();
  try {
    const res = await get(port, `/api/nft-scanner/${SAMPLE_ADDRESS}`);
    assert.equal(res.status, 402, "must return HTTP 402 without payment");

    const body = await res.json();
    assert.equal(body.x402Version, 1, "x402Version must be 1");
    assert.ok(Array.isArray(body.accepts), "accepts must be an array");
    assert.equal(body.accepts.length, 1, "exactly one payment option");
  } finally {
    await closeServer(server);
  }
});

test("GET /api/nft-scanner/:address — 402 advertises correct price ($0.02 = 20000 μUSDC)", async () => {
  const { server, port } = await makeServer();
  try {
    const res  = await get(port, `/api/nft-scanner/${SAMPLE_ADDRESS}`);
    const body = await res.json();
    assert.equal(res.status, 402);

    const req = body.accepts[0];
    assert.equal(
      req.maxAmountRequired,
      usdToAtomic("$0.02"),
      `expected $0.02 (20000 μUSDC), got ${req.maxAmountRequired}`
    );
  } finally {
    await closeServer(server);
  }
});

test("GET /api/nft-scanner/:address — 402 body has required fields", async () => {
  const { server, port } = await makeServer();
  try {
    const res  = await get(port, `/api/nft-scanner/${SAMPLE_ADDRESS}`);
    const body = await res.json();
    assert.equal(res.status, 402);

    const req = body.accepts[0];
    assert.ok(req.description && req.description.length > 0, "description must be non-empty");
    assert.ok(req.payTo && req.payTo.startsWith("0x"),        "payTo must be an Ethereum address");
    assert.equal(req.asset, "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", "asset must be USDC on Base");
    assert.equal(req.scheme,  "exact", "scheme must be exact");
    assert.equal(req.network, "base",  "network must be base");
    assert.equal(req.mimeType, "application/json", "mimeType must be application/json");
    assert.ok(Number(req.maxTimeoutSeconds) > 0, "maxTimeoutSeconds must be positive");
  } finally {
    await closeServer(server);
  }
});

test("GET /api/nft-scanner/:address — 402 description mentions NFT/Base", async () => {
  const { server, port } = await makeServer();
  try {
    const res  = await get(port, `/api/nft-scanner/${SAMPLE_ADDRESS}`);
    const body = await res.json();
    assert.equal(res.status, 402);

    const desc = body.accepts[0].description.toLowerCase();
    const mentioned = ["nft", "base", "wallet", "collection", "floor"].some(k => desc.includes(k));
    assert.ok(mentioned, `description should mention NFT/Base context. Got: "${body.accepts[0].description}"`);
  } finally {
    await closeServer(server);
  }
});

test("GET /api/nft-scanner/:address — invalid address returns 402 (not 500)", async () => {
  const { server, port } = await makeServer();
  try {
    // Invalid address — should still return 402 (payment gate before validation)
    const res = await get(port, "/api/nft-scanner/not-an-address");
    // Either 402 (payment gate) or 200/400 if validation fires first
    assert.ok([402, 400, 200].includes(res.status), `got unexpected status ${res.status}`);
  } finally {
    await closeServer(server);
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// /api/protocol-tvl  ($0.01)
// ═══════════════════════════════════════════════════════════════════════════

test("GET /api/protocol-tvl — returns 402 without X-PAYMENT", async () => {
  const { server, port } = await makeServer();
  try {
    const res = await get(port, "/api/protocol-tvl");
    assert.equal(res.status, 402, "must return HTTP 402 without payment");

    const body = await res.json();
    assert.equal(body.x402Version, 1);
    assert.ok(Array.isArray(body.accepts));
    assert.equal(body.accepts.length, 1);
  } finally {
    await closeServer(server);
  }
});

test("GET /api/protocol-tvl — 402 advertises correct price ($0.01 = 10000 μUSDC)", async () => {
  const { server, port } = await makeServer();
  try {
    const res  = await get(port, "/api/protocol-tvl");
    const body = await res.json();
    assert.equal(res.status, 402);

    const req      = body.accepts[0];
    const expected = usdToAtomic("$0.01"); // "10000"
    assert.equal(
      req.maxAmountRequired, expected,
      `expected $0.01 (${expected} μUSDC), got ${req.maxAmountRequired}`
    );
  } finally {
    await closeServer(server);
  }
});

test("GET /api/protocol-tvl — 402 body has required fields", async () => {
  const { server, port } = await makeServer();
  try {
    const res  = await get(port, "/api/protocol-tvl");
    const body = await res.json();
    assert.equal(res.status, 402);

    const req = body.accepts[0];
    assert.ok(req.description && req.description.length > 0, "description must be non-empty");
    assert.ok(req.payTo && req.payTo.startsWith("0x"),        "payTo must be an Ethereum address");
    assert.equal(req.asset,   "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    assert.equal(req.scheme,  "exact");
    assert.equal(req.network, "base");
    assert.equal(req.mimeType, "application/json");
  } finally {
    await closeServer(server);
  }
});

test("GET /api/protocol-tvl — 402 description mentions TVL/DeFi/Base", async () => {
  const { server, port } = await makeServer();
  try {
    const res  = await get(port, "/api/protocol-tvl");
    const body = await res.json();
    assert.equal(res.status, 402);

    const desc = body.accepts[0].description.toLowerCase();
    const mentioned = ["tvl", "defi", "base", "protocol", "defillama"].some(k => desc.includes(k));
    assert.ok(mentioned, `description should mention TVL/DeFi/Base. Got: "${body.accepts[0].description}"`);
  } finally {
    await closeServer(server);
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// /api/airdrop-tracker  ($0.02)
// ═══════════════════════════════════════════════════════════════════════════

test("GET /api/airdrop-tracker — returns 402 without X-PAYMENT", async () => {
  const { server, port } = await makeServer();
  try {
    const res = await get(port, "/api/airdrop-tracker");
    assert.equal(res.status, 402, "must return HTTP 402 without payment");

    const body = await res.json();
    assert.equal(body.x402Version, 1);
    assert.ok(Array.isArray(body.accepts));
    assert.equal(body.accepts.length, 1);
  } finally {
    await closeServer(server);
  }
});

test("GET /api/airdrop-tracker — 402 advertises correct price ($0.02 = 20000 μUSDC)", async () => {
  const { server, port } = await makeServer();
  try {
    const res  = await get(port, "/api/airdrop-tracker");
    const body = await res.json();
    assert.equal(res.status, 402);

    const req      = body.accepts[0];
    const expected = usdToAtomic("$0.02"); // "20000"
    assert.equal(
      req.maxAmountRequired, expected,
      `expected $0.02 (${expected} μUSDC), got ${req.maxAmountRequired}`
    );
  } finally {
    await closeServer(server);
  }
});

test("GET /api/airdrop-tracker — 402 body has required fields", async () => {
  const { server, port } = await makeServer();
  try {
    const res  = await get(port, "/api/airdrop-tracker");
    const body = await res.json();
    assert.equal(res.status, 402);

    const req = body.accepts[0];
    assert.ok(req.description && req.description.length > 0, "description must be non-empty");
    assert.ok(req.payTo && req.payTo.startsWith("0x"),        "payTo must be an Ethereum address");
    assert.equal(req.asset,   "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    assert.equal(req.scheme,  "exact");
    assert.equal(req.network, "base");
    assert.equal(req.mimeType, "application/json");
    assert.ok(Number(req.maxTimeoutSeconds) > 0, "maxTimeoutSeconds must be positive");
  } finally {
    await closeServer(server);
  }
});

test("GET /api/airdrop-tracker — 402 description mentions airdrop/Base", async () => {
  const { server, port } = await makeServer();
  try {
    const res  = await get(port, "/api/airdrop-tracker");
    const body = await res.json();
    assert.equal(res.status, 402);

    const desc = body.accepts[0].description.toLowerCase();
    const mentioned = ["airdrop", "base", "eligibility", "drop", "farming"].some(k => desc.includes(k));
    assert.ok(mentioned, `description should mention airdrop/Base. Got: "${body.accepts[0].description}"`);
  } finally {
    await closeServer(server);
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// Cross-endpoint: all three appear in /.well-known/x402-bazaar.json
// ═══════════════════════════════════════════════════════════════════════════

test("/.well-known/x402-bazaar.json — includes all three new endpoints", async () => {
  const { server, port } = await makeServer();
  try {
    const res  = await get(port, "/.well-known/x402-bazaar.json");
    assert.equal(res.status, 200, "Bazaar discovery must return 200");

    const body = await res.json();
    assert.ok(Array.isArray(body.items), "items must be an array");

    const resources = body.items.map(i => i.resource || "");
    const check = (path) => resources.some(r => r.includes(path));

    assert.ok(check("/api/nft-scanner"), "Bazaar must list /api/nft-scanner/:address");
    assert.ok(check("/api/protocol-tvl"), "Bazaar must list /api/protocol-tvl");
    assert.ok(check("/api/airdrop-tracker"), "Bazaar must list /api/airdrop-tracker");
  } finally {
    await closeServer(server);
  }
});

test("/.well-known/x402-bazaar.json — new endpoints have correct prices", async () => {
  const { server, port } = await makeServer();
  try {
    const res  = await get(port, "/.well-known/x402-bazaar.json");
    const body = await res.json();
    assert.equal(res.status, 200);

    const find = (path) => body.items.find(i => (i.resource || "").includes(path));

    const nft     = find("/api/nft-scanner");
    const tvl     = find("/api/protocol-tvl");
    const airdrop = find("/api/airdrop-tracker");

    if (nft) {
      const amount = nft.accepts?.[0]?.maxAmountRequired;
      assert.equal(amount, "20000", `nft-scanner should cost $0.02 (20000 μUSDC), got ${amount}`);
    }
    if (tvl) {
      const amount = tvl.accepts?.[0]?.maxAmountRequired;
      assert.equal(amount, "10000", `protocol-tvl should cost $0.01 (10000 μUSDC), got ${amount}`);
    }
    if (airdrop) {
      const amount = airdrop.accepts?.[0]?.maxAmountRequired;
      assert.equal(amount, "20000", `airdrop-tracker should cost $0.02 (20000 μUSDC), got ${amount}`);
    }
  } finally {
    await closeServer(server);
  }
});
