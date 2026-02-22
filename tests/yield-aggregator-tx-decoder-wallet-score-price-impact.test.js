/**
 * Integration tests for 4 new endpoints:
 *  - GET /api/yield-aggregator  ($0.02)
 *  - GET /api/tx-decoder/:txHash ($0.01)
 *  - GET /api/wallet-score/:address ($0.02)
 *  - GET /api/price-impact ($0.01)
 *
 * Tests:
 *  1. Returns 402 without X-PAYMENT header
 *  2. 402 advertises correct price
 *  3. Endpoint registered in x402-bazaar catalog
 *  4. 402 response shape is valid (x402Version, accepts, payTo, asset, network)
 *  5. Param variations don't crash (no 500s)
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
  return new Promise(resolve => server.listen(0, () => resolve(server)));
}

// ────────────────────────────────────────────────────────────────
// 1. GET /api/yield-aggregator ($0.02)
// ────────────────────────────────────────────────────────────────

test("GET /api/yield-aggregator — returns 402 without payment", async () => {
  const server = await makeServer();
  const { port } = server.address();
  try {
    const { status, body } = await get(port, "/api/yield-aggregator");
    assert.equal(status, 402, "should return 402 Payment Required");
    assert.equal(body.x402Version, 1, "should declare x402Version: 1");
    assert.ok(Array.isArray(body.accepts), "should include accepts array");
  } finally {
    await new Promise(r => server.close(r));
  }
});

test("GET /api/yield-aggregator — 402 advertises $0.02 (20000 atomic USDC)", async () => {
  const server = await makeServer();
  const { port } = server.address();
  try {
    const { body } = await get(port, "/api/yield-aggregator");
    const accept = body.accepts?.[0];
    assert.ok(accept, "should have payment requirement");
    assert.equal(accept.maxAmountRequired, "20000", "price must be 20000 atomic USDC ($0.02)");
  } finally {
    await new Promise(r => server.close(r));
  }
});

test("GET /api/yield-aggregator — 402 response shape is valid", async () => {
  const server = await makeServer();
  const { port } = server.address();
  try {
    const { body } = await get(port, "/api/yield-aggregator");
    const accept = body.accepts?.[0];
    assert.ok(accept, "should have payment requirement");
    assert.match(accept.scheme, /exact/i, "should use exact scheme");
    assert.match(accept.asset || "", /^0x[0-9a-fA-F]{40}$/, "asset should be a valid token address");
    assert.match(accept.asset || "", /833589/i, "asset should be USDC on Base");
    assert.ok(accept.payTo, "should have payTo");
    assert.match(accept.payTo, /^0x[0-9a-fA-F]{40}$/, "payTo should be a valid address");
    assert.match(accept.network || "", /base/i, "should target Base network");
    assert.equal(accept.mimeType, "application/json", "should return JSON");
    assert.ok(accept.description, "should have a description");
    assert.match(accept.description, /yield|aggregat|defi|apy/i, "description should mention yield/aggregation");
  } finally {
    await new Promise(r => server.close(r));
  }
});

test("GET /api/yield-aggregator — in x402-bazaar catalog at $0.02", async () => {
  const server = await makeServer();
  const { port } = server.address();
  try {
    const { status, body } = await get(port, "/.well-known/x402-bazaar.json");
    assert.equal(status, 200, "bazaar catalog should respond 200");
    const items = body.items || [];
    const ep = items.find(i => (i.resource || "").includes("/api/yield-aggregator"));
    assert.ok(ep, "/api/yield-aggregator should be listed in x402-bazaar.json");
    assert.equal(ep.accepts?.[0]?.maxAmountRequired, "20000", "should advertise $0.02");
  } finally {
    await new Promise(r => server.close(r));
  }
});

test("GET /api/yield-aggregator — param variations all return 402 (not 500)", async () => {
  const server = await makeServer();
  const { port } = server.address();
  const paths = [
    "/api/yield-aggregator",
    "/api/yield-aggregator?minApy=5",
    "/api/yield-aggregator?protocol=aave",
    "/api/yield-aggregator?sortBy=tvl&limit=10",
    "/api/yield-aggregator?minTvl=1000000&maxApy=50",
    "/api/yield-aggregator?sortBy=apy&protocol=morpho",
  ];
  try {
    for (const path of paths) {
      const { status, body } = await get(port, path);
      assert.equal(status, 402, `${path} should return 402, got ${status}`);
      assert.equal(body.x402Version, 1, `${path} should have x402Version`);
    }
  } finally {
    await new Promise(r => server.close(r));
  }
});

// ────────────────────────────────────────────────────────────────
// 2. GET /api/tx-decoder/:txHash ($0.01)
// ────────────────────────────────────────────────────────────────

const SAMPLE_TX = "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";

test("GET /api/tx-decoder/:txHash — returns 402 without payment", async () => {
  const server = await makeServer();
  const { port } = server.address();
  try {
    const { status, body } = await get(port, `/api/tx-decoder/${SAMPLE_TX}`);
    assert.equal(status, 402, "should return 402 Payment Required");
    assert.equal(body.x402Version, 1, "should declare x402Version: 1");
    assert.ok(Array.isArray(body.accepts), "should include accepts array");
  } finally {
    await new Promise(r => server.close(r));
  }
});

test("GET /api/tx-decoder/:txHash — 402 advertises $0.01 (10000 atomic USDC)", async () => {
  const server = await makeServer();
  const { port } = server.address();
  try {
    const { body } = await get(port, `/api/tx-decoder/${SAMPLE_TX}`);
    const accept = body.accepts?.[0];
    assert.ok(accept, "should have payment requirement");
    assert.equal(accept.maxAmountRequired, "10000", "price must be 10000 atomic USDC ($0.01)");
  } finally {
    await new Promise(r => server.close(r));
  }
});

test("GET /api/tx-decoder/:txHash — 402 response shape is valid", async () => {
  const server = await makeServer();
  const { port } = server.address();
  try {
    const { body } = await get(port, `/api/tx-decoder/${SAMPLE_TX}`);
    const accept = body.accepts?.[0];
    assert.ok(accept, "should have payment requirement");
    assert.match(accept.scheme, /exact/i, "should use exact scheme");
    assert.match(accept.asset || "", /^0x[0-9a-fA-F]{40}$/, "asset should be a valid token address");
    assert.match(accept.asset || "", /833589/i, "asset should be USDC on Base");
    assert.ok(accept.payTo, "should have payTo");
    assert.match(accept.payTo, /^0x[0-9a-fA-F]{40}$/, "payTo should be a valid address");
    assert.match(accept.network || "", /base/i, "should target Base network");
    assert.equal(accept.mimeType, "application/json", "should return JSON");
    assert.ok(accept.description, "should have a description");
    assert.match(accept.description, /decode|transact|tx|swap|transfer/i, "description should mention decoding");
  } finally {
    await new Promise(r => server.close(r));
  }
});

test("GET /api/tx-decoder/:txHash — in x402-bazaar catalog at $0.01", async () => {
  const server = await makeServer();
  const { port } = server.address();
  try {
    const { status, body } = await get(port, "/.well-known/x402-bazaar.json");
    assert.equal(status, 200, "bazaar catalog should respond 200");
    const items = body.items || [];
    const ep = items.find(i => (i.resource || "").includes("/api/tx-decoder"));
    assert.ok(ep, "/api/tx-decoder should be listed in x402-bazaar.json");
    assert.equal(ep.accepts?.[0]?.maxAmountRequired, "10000", "should advertise $0.01");
  } finally {
    await new Promise(r => server.close(r));
  }
});

test("GET /api/tx-decoder/:txHash — various hash formats return 402 (not 500)", async () => {
  const server = await makeServer();
  const { port } = server.address();
  const hashes = [
    "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "0x0000000000000000000000000000000000000000000000000000000000000001",
  ];
  try {
    for (const h of hashes) {
      const { status, body } = await get(port, `/api/tx-decoder/${h}`);
      assert.equal(status, 402, `/api/tx-decoder/${h.slice(0,12)}... should return 402, got ${status}`);
      assert.equal(body.x402Version, 1, "should have x402Version");
    }
  } finally {
    await new Promise(r => server.close(r));
  }
});

// ────────────────────────────────────────────────────────────────
// 3. GET /api/wallet-score/:address ($0.02)
// ────────────────────────────────────────────────────────────────

const SAMPLE_ADDR = "0x5f5d6fcb315871c26f720dc6fef17052dd984359";

test("GET /api/wallet-score/:address — returns 402 without payment", async () => {
  const server = await makeServer();
  const { port } = server.address();
  try {
    const { status, body } = await get(port, `/api/wallet-score/${SAMPLE_ADDR}`);
    assert.equal(status, 402, "should return 402 Payment Required");
    assert.equal(body.x402Version, 1, "should declare x402Version: 1");
    assert.ok(Array.isArray(body.accepts), "should include accepts array");
  } finally {
    await new Promise(r => server.close(r));
  }
});

test("GET /api/wallet-score/:address — 402 advertises $0.02 (20000 atomic USDC)", async () => {
  const server = await makeServer();
  const { port } = server.address();
  try {
    const { body } = await get(port, `/api/wallet-score/${SAMPLE_ADDR}`);
    const accept = body.accepts?.[0];
    assert.ok(accept, "should have payment requirement");
    assert.equal(accept.maxAmountRequired, "20000", "price must be 20000 atomic USDC ($0.02)");
  } finally {
    await new Promise(r => server.close(r));
  }
});

test("GET /api/wallet-score/:address — 402 response shape is valid", async () => {
  const server = await makeServer();
  const { port } = server.address();
  try {
    const { body } = await get(port, `/api/wallet-score/${SAMPLE_ADDR}`);
    const accept = body.accepts?.[0];
    assert.ok(accept, "should have payment requirement");
    assert.match(accept.scheme, /exact/i, "should use exact scheme");
    assert.match(accept.asset || "", /^0x[0-9a-fA-F]{40}$/, "asset should be a valid token address");
    assert.match(accept.asset || "", /833589/i, "asset should be USDC on Base");
    assert.ok(accept.payTo, "should have payTo");
    assert.match(accept.payTo, /^0x[0-9a-fA-F]{40}$/, "payTo should be a valid address");
    assert.match(accept.network || "", /base/i, "should target Base network");
    assert.equal(accept.mimeType, "application/json", "should return JSON");
    assert.ok(accept.description, "should have a description");
    assert.match(accept.description, /score|wallet|reputation|defi/i, "description should mention scoring");
  } finally {
    await new Promise(r => server.close(r));
  }
});

test("GET /api/wallet-score/:address — in x402-bazaar catalog at $0.02", async () => {
  const server = await makeServer();
  const { port } = server.address();
  try {
    const { status, body } = await get(port, "/.well-known/x402-bazaar.json");
    assert.equal(status, 200, "bazaar catalog should respond 200");
    const items = body.items || [];
    const ep = items.find(i => (i.resource || "").includes("/api/wallet-score"));
    assert.ok(ep, "/api/wallet-score should be listed in x402-bazaar.json");
    assert.equal(ep.accepts?.[0]?.maxAmountRequired, "20000", "should advertise $0.02");
  } finally {
    await new Promise(r => server.close(r));
  }
});

test("GET /api/wallet-score/:address — various addresses return 402 (not 500)", async () => {
  const server = await makeServer();
  const { port } = server.address();
  const addrs = [
    "0x5f5d6fcb315871c26f720dc6fef17052dd984359",
    "0x0000000000000000000000000000000000000001",
    "0xd8da6bf26964af9d7eed9e03e53415d37aa96045",
  ];
  try {
    for (const addr of addrs) {
      const { status, body } = await get(port, `/api/wallet-score/${addr}`);
      assert.equal(status, 402, `/api/wallet-score/${addr} should return 402, got ${status}`);
      assert.equal(body.x402Version, 1, "should have x402Version");
    }
  } finally {
    await new Promise(r => server.close(r));
  }
});

// ────────────────────────────────────────────────────────────────
// 4. GET /api/price-impact ($0.01)
// ────────────────────────────────────────────────────────────────

const USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const WETH = "0x4200000000000000000000000000000000000006";

test("GET /api/price-impact — returns 402 without payment", async () => {
  const server = await makeServer();
  const { port } = server.address();
  try {
    const { status, body } = await get(port, `/api/price-impact?tokenIn=${USDC}&tokenOut=${WETH}&amountUsd=1000`);
    assert.equal(status, 402, "should return 402 Payment Required");
    assert.equal(body.x402Version, 1, "should declare x402Version: 1");
    assert.ok(Array.isArray(body.accepts), "should include accepts array");
  } finally {
    await new Promise(r => server.close(r));
  }
});

test("GET /api/price-impact — 402 advertises $0.01 (10000 atomic USDC)", async () => {
  const server = await makeServer();
  const { port } = server.address();
  try {
    const { body } = await get(port, `/api/price-impact?tokenIn=${USDC}&tokenOut=${WETH}&amountUsd=1000`);
    const accept = body.accepts?.[0];
    assert.ok(accept, "should have payment requirement");
    assert.equal(accept.maxAmountRequired, "10000", "price must be 10000 atomic USDC ($0.01)");
  } finally {
    await new Promise(r => server.close(r));
  }
});

test("GET /api/price-impact — 402 response shape is valid", async () => {
  const server = await makeServer();
  const { port } = server.address();
  try {
    const { body } = await get(port, `/api/price-impact?tokenIn=${USDC}&tokenOut=${WETH}&amountUsd=500`);
    const accept = body.accepts?.[0];
    assert.ok(accept, "should have payment requirement");
    assert.match(accept.scheme, /exact/i, "should use exact scheme");
    assert.match(accept.asset || "", /^0x[0-9a-fA-F]{40}$/, "asset should be a valid token address");
    assert.match(accept.asset || "", /833589/i, "asset should be USDC on Base");
    assert.ok(accept.payTo, "should have payTo");
    assert.match(accept.payTo, /^0x[0-9a-fA-F]{40}$/, "payTo should be a valid address");
    assert.match(accept.network || "", /base/i, "should target Base network");
    assert.equal(accept.mimeType, "application/json", "should return JSON");
    assert.ok(accept.description, "should have a description");
    assert.match(accept.description, /price.impact|slippage|swap|pool|trade/i, "description should mention price impact");
  } finally {
    await new Promise(r => server.close(r));
  }
});

test("GET /api/price-impact — in x402-bazaar catalog at $0.01", async () => {
  const server = await makeServer();
  const { port } = server.address();
  try {
    const { status, body } = await get(port, "/.well-known/x402-bazaar.json");
    assert.equal(status, 200, "bazaar catalog should respond 200");
    const items = body.items || [];
    const ep = items.find(i => (i.resource || "").includes("/api/price-impact"));
    assert.ok(ep, "/api/price-impact should be listed in x402-bazaar.json");
    assert.equal(ep.accepts?.[0]?.maxAmountRequired, "10000", "should advertise $0.01");
  } finally {
    await new Promise(r => server.close(r));
  }
});

test("GET /api/price-impact — param variations all return 402 (not 500)", async () => {
  const server = await makeServer();
  const { port } = server.address();
  const paths = [
    `/api/price-impact?tokenIn=${USDC}&tokenOut=${WETH}&amountUsd=100`,
    `/api/price-impact?tokenIn=${WETH}&tokenOut=${USDC}&amountUsd=50000`,
    `/api/price-impact?tokenIn=${USDC}&tokenOut=${WETH}`,
    `/api/price-impact?tokenIn=${USDC}&tokenOut=${WETH}&amountUsd=10`,
    `/api/price-impact`,    // missing params — should still 402 (validation happens after payment)
  ];
  try {
    for (const path of paths) {
      const { status, body } = await get(port, path);
      assert.equal(status, 402, `${path} should return 402, got ${status}`);
      assert.equal(body.x402Version, 1, `${path} should have x402Version`);
    }
  } finally {
    await new Promise(r => server.close(r));
  }
});

// ────────────────────────────────────────────────────────────────
// Cross-endpoint: all 4 new endpoints in bazaar + correct prices
// ────────────────────────────────────────────────────────────────
test("All 4 new endpoints registered in x402-bazaar with correct prices", async () => {
  const server = await makeServer();
  const { port } = server.address();
  try {
    const { status, body } = await get(port, "/.well-known/x402-bazaar.json");
    assert.equal(status, 200);
    const items = body.items || [];

    const yieldAgg   = items.find(i => (i.resource || "").includes("/api/yield-aggregator"));
    const txDecoder  = items.find(i => (i.resource || "").includes("/api/tx-decoder"));
    const walletScore= items.find(i => (i.resource || "").includes("/api/wallet-score"));
    const priceImpact= items.find(i => (i.resource || "").includes("/api/price-impact"));

    assert.ok(yieldAgg,    "/api/yield-aggregator should be in catalog");
    assert.ok(txDecoder,   "/api/tx-decoder should be in catalog");
    assert.ok(walletScore, "/api/wallet-score should be in catalog");
    assert.ok(priceImpact, "/api/price-impact should be in catalog");

    assert.equal(yieldAgg?.accepts?.[0]?.maxAmountRequired,    "20000", "yield-aggregator: $0.02");
    assert.equal(txDecoder?.accepts?.[0]?.maxAmountRequired,   "10000", "tx-decoder: $0.01");
    assert.equal(walletScore?.accepts?.[0]?.maxAmountRequired, "20000", "wallet-score: $0.02");
    assert.equal(priceImpact?.accepts?.[0]?.maxAmountRequired, "10000", "price-impact: $0.01");
  } finally {
    await new Promise(r => server.close(r));
  }
});
