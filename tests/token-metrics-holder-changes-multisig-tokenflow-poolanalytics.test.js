/**
 * Integration tests for:
 *   GET /api/token-metrics/:address       ($0.02)
 *   GET /api/holder-changes/:address      ($0.02)
 *   GET /api/multi-sig-info/:address      ($0.01)
 *   GET /api/token-flow/:address          ($0.02)
 *   GET /api/pool-analytics/:poolAddress  ($0.02)
 *   GET /api/wallet-nonce/:address        ($0.005)
 */

const test   = require('node:test');
const assert = require('node:assert/strict');
const http   = require('node:http');

process.env.VERCEL = '1';

const app = require('../api/index');

// ──────────────────────────────────────────────────────────────
// Helpers
// ──────────────────────────────────────────────────────────────
function makeServer() {
  const server = http.createServer(app);
  return new Promise((resolve) => server.listen(0, () => resolve(server)));
}

async function get(server, path) {
  const { port } = server.address();
  return fetch(`http://127.0.0.1:${port}${path}`);
}

// Known addresses for testing
const WETH_BASE       = '0x4200000000000000000000000000000000000006';
const USDC_BASE       = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const VITALIK         = '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045';
const BASE_SAFE       = '0x9C3fdE68ab15e100E2E42D5B48C1b3D9A32fA1B9'; // example safe on Base
const AERO_USDC_POOL  = '0x6cDcb1C4A4D1C3C6d054b27AC5B77e89eAFb971d'; // Aerodrome-style pool

// ══════════════════════════════════════════════════════════════
// 1.  /api/token-metrics/:address  ($0.02)
// ══════════════════════════════════════════════════════════════

test('GET /api/token-metrics/:address — returns 402 with correct price ($0.02)', async () => {
  const server = await makeServer();
  try {
    const res = await get(server, `/api/token-metrics/${WETH_BASE}`);
    assert.equal(res.status, 402, 'Should return 402 Payment Required');

    const body = await res.json();
    assert.equal(body.x402Version, 1, 'x402Version must be 1');
    assert.ok(Array.isArray(body.accepts), 'accepts must be an array');
    // $0.02 = 20000 USDC atoms
    assert.equal(body.accepts[0].maxAmountRequired, '20000', 'Price should be $0.02 = 20000 USDC atoms');
  } finally {
    await new Promise(r => server.close(r));
  }
});

test('GET /api/token-metrics/:address — description mentions metrics or market cap', async () => {
  const server = await makeServer();
  try {
    const res = await get(server, `/api/token-metrics/${USDC_BASE}`);
    const body = await res.json();
    const desc = (body.accepts?.[0]?.description || '').toLowerCase();
    assert.ok(
      desc.includes('metric') || desc.includes('market cap') || desc.includes('volume') || desc.includes('dashboard'),
      `Description should mention metrics/market cap/volume/dashboard, got: "${desc}"`
    );
  } finally {
    await new Promise(r => server.close(r));
  }
});

test('GET /api/token-metrics/:address — 402 for any valid address', async () => {
  const server = await makeServer();
  try {
    const res = await get(server, `/api/token-metrics/${VITALIK}`);
    assert.equal(res.status, 402, 'Should return 402 for any address');
  } finally {
    await new Promise(r => server.close(r));
  }
});

test('GET /api/token-metrics/invalid — would 402 (payment fires before validation)', async () => {
  const server = await makeServer();
  try {
    // Payment middleware fires before handler, so we get 402 not 400
    const res = await get(server, '/api/token-metrics/not-an-address');
    // Either 402 (payment gate) or 400 (validation) is acceptable
    assert.ok([400, 402, 404].includes(res.status), `Expected 400/402/404, got ${res.status}`);
  } finally {
    await new Promise(r => server.close(r));
  }
});

// ══════════════════════════════════════════════════════════════
// 2.  /api/holder-changes/:address  ($0.02)
// ══════════════════════════════════════════════════════════════

test('GET /api/holder-changes/:address — returns 402 with correct price ($0.02)', async () => {
  const server = await makeServer();
  try {
    const res = await get(server, `/api/holder-changes/${WETH_BASE}`);
    assert.equal(res.status, 402, 'Should return 402 Payment Required');

    const body = await res.json();
    assert.equal(body.x402Version, 1, 'x402Version must be 1');
    assert.ok(Array.isArray(body.accepts), 'accepts must be an array');
    // $0.02 = 20000 USDC atoms
    assert.equal(body.accepts[0].maxAmountRequired, '20000', 'Price should be $0.02 = 20000 USDC atoms');
  } finally {
    await new Promise(r => server.close(r));
  }
});

test('GET /api/holder-changes/:address — description mentions holder or accumulation', async () => {
  const server = await makeServer();
  try {
    const res = await get(server, `/api/holder-changes/${USDC_BASE}`);
    const body = await res.json();
    const desc = (body.accepts?.[0]?.description || '').toLowerCase();
    assert.ok(
      desc.includes('holder') || desc.includes('accumulation') || desc.includes('distribution') || desc.includes('trend'),
      `Description should mention holder/accumulation/distribution/trend, got: "${desc}"`
    );
  } finally {
    await new Promise(r => server.close(r));
  }
});

test('GET /api/holder-changes/:address — 402 for all valid addresses', async () => {
  const server = await makeServer();
  try {
    const res = await get(server, `/api/holder-changes/${VITALIK}`);
    assert.equal(res.status, 402);
  } finally {
    await new Promise(r => server.close(r));
  }
});

// ══════════════════════════════════════════════════════════════
// 3.  /api/multi-sig-info/:address  ($0.01)
// ══════════════════════════════════════════════════════════════

test('GET /api/multi-sig-info/:address — returns 402 with correct price ($0.01)', async () => {
  const server = await makeServer();
  try {
    const res = await get(server, `/api/multi-sig-info/${BASE_SAFE}`);
    assert.equal(res.status, 402, 'Should return 402 Payment Required');

    const body = await res.json();
    assert.equal(body.x402Version, 1, 'x402Version must be 1');
    assert.ok(Array.isArray(body.accepts), 'accepts must be an array');
    // $0.01 = 10000 USDC atoms
    assert.equal(body.accepts[0].maxAmountRequired, '10000', 'Price should be $0.01 = 10000 USDC atoms');
  } finally {
    await new Promise(r => server.close(r));
  }
});

test('GET /api/multi-sig-info/:address — description mentions multi-sig or safe or threshold', async () => {
  const server = await makeServer();
  try {
    const res = await get(server, `/api/multi-sig-info/${WETH_BASE}`);
    const body = await res.json();
    const desc = (body.accepts?.[0]?.description || '').toLowerCase();
    assert.ok(
      desc.includes('multi-sig') || desc.includes('multisig') || desc.includes('safe') || desc.includes('threshold') || desc.includes('gnosis'),
      `Description should mention multi-sig/safe/threshold/gnosis, got: "${desc}"`
    );
  } finally {
    await new Promise(r => server.close(r));
  }
});

test('GET /api/multi-sig-info/:address — 402 for USDC address', async () => {
  const server = await makeServer();
  try {
    const res = await get(server, `/api/multi-sig-info/${USDC_BASE}`);
    assert.equal(res.status, 402);
  } finally {
    await new Promise(r => server.close(r));
  }
});

// ══════════════════════════════════════════════════════════════
// 4.  /api/token-flow/:address  ($0.02)
// ══════════════════════════════════════════════════════════════

test('GET /api/token-flow/:address — returns 402 with correct price ($0.02)', async () => {
  const server = await makeServer();
  try {
    const res = await get(server, `/api/token-flow/${VITALIK}`);
    assert.equal(res.status, 402, 'Should return 402 Payment Required');

    const body = await res.json();
    assert.equal(body.x402Version, 1, 'x402Version must be 1');
    assert.ok(Array.isArray(body.accepts), 'accepts must be an array');
    // $0.02 = 20000 USDC atoms
    assert.equal(body.accepts[0].maxAmountRequired, '20000', 'Price should be $0.02 = 20000 USDC atoms');
  } finally {
    await new Promise(r => server.close(r));
  }
});

test('GET /api/token-flow/:address — description mentions flow or inflow or outflow', async () => {
  const server = await makeServer();
  try {
    const res = await get(server, `/api/token-flow/${WETH_BASE}`);
    const body = await res.json();
    const desc = (body.accepts?.[0]?.description || '').toLowerCase();
    assert.ok(
      desc.includes('flow') || desc.includes('inflow') || desc.includes('outflow') || desc.includes('transfer'),
      `Description should mention flow/inflow/outflow/transfer, got: "${desc}"`
    );
  } finally {
    await new Promise(r => server.close(r));
  }
});

test('GET /api/token-flow/:address — 402 for USDC address', async () => {
  const server = await makeServer();
  try {
    const res = await get(server, `/api/token-flow/${USDC_BASE}`);
    assert.equal(res.status, 402);
  } finally {
    await new Promise(r => server.close(r));
  }
});

test('GET /api/token-flow/:address — 402 with any valid address', async () => {
  const server = await makeServer();
  try {
    const res = await get(server, `/api/token-flow/${WETH_BASE}`);
    assert.equal(res.status, 402);
  } finally {
    await new Promise(r => server.close(r));
  }
});

// ══════════════════════════════════════════════════════════════
// 5.  /api/pool-analytics/:poolAddress  ($0.02)
// ══════════════════════════════════════════════════════════════

test('GET /api/pool-analytics/:poolAddress — returns 402 with correct price ($0.02)', async () => {
  const server = await makeServer();
  try {
    const res = await get(server, `/api/pool-analytics/${AERO_USDC_POOL}`);
    assert.equal(res.status, 402, 'Should return 402 Payment Required');

    const body = await res.json();
    assert.equal(body.x402Version, 1, 'x402Version must be 1');
    assert.ok(Array.isArray(body.accepts), 'accepts must be an array');
    // $0.02 = 20000 USDC atoms
    assert.equal(body.accepts[0].maxAmountRequired, '20000', 'Price should be $0.02 = 20000 USDC atoms');
  } finally {
    await new Promise(r => server.close(r));
  }
});

test('GET /api/pool-analytics/:poolAddress — description mentions pool or TVL or liquidity or analytics', async () => {
  const server = await makeServer();
  try {
    const res = await get(server, `/api/pool-analytics/${AERO_USDC_POOL}`);
    const body = await res.json();
    const desc = (body.accepts?.[0]?.description || '').toLowerCase();
    assert.ok(
      desc.includes('pool') || desc.includes('tvl') || desc.includes('liquidity') || desc.includes('analytics') || desc.includes('dex'),
      `Description should mention pool/tvl/liquidity/analytics/dex, got: "${desc}"`
    );
  } finally {
    await new Promise(r => server.close(r));
  }
});

test('GET /api/pool-analytics/:poolAddress — 402 for WETH address (used as pool)', async () => {
  const server = await makeServer();
  try {
    const res = await get(server, `/api/pool-analytics/${WETH_BASE}`);
    assert.equal(res.status, 402);
  } finally {
    await new Promise(r => server.close(r));
  }
});

test('GET /api/pool-analytics/:poolAddress — 402 for USDC pool address', async () => {
  const server = await makeServer();
  try {
    const res = await get(server, `/api/pool-analytics/${USDC_BASE}`);
    assert.equal(res.status, 402);
  } finally {
    await new Promise(r => server.close(r));
  }
});

// ══════════════════════════════════════════════════════════════
// 6.  /api/wallet-nonce/:address  ($0.005)
// ══════════════════════════════════════════════════════════════

test('GET /api/wallet-nonce/:address — returns 402 with correct price ($0.005)', async () => {
  const server = await makeServer();
  try {
    const res = await get(server, `/api/wallet-nonce/${VITALIK}`);
    assert.equal(res.status, 402, 'Should return 402 Payment Required');

    const body = await res.json();
    assert.equal(body.x402Version, 1, 'x402Version must be 1');
    assert.ok(Array.isArray(body.accepts), 'accepts must be an array');
    // $0.005 = 5000 USDC atoms
    assert.equal(body.accepts[0].maxAmountRequired, '5000', 'Price should be $0.005 = 5000 USDC atoms');
  } finally {
    await new Promise(r => server.close(r));
  }
});

test('GET /api/wallet-nonce/:address — description mentions nonce or transaction or pending', async () => {
  const server = await makeServer();
  try {
    const res = await get(server, `/api/wallet-nonce/${WETH_BASE}`);
    const body = await res.json();
    const desc = (body.accepts?.[0]?.description || '').toLowerCase();
    assert.ok(
      desc.includes('nonce') || desc.includes('transaction') || desc.includes('pending') || desc.includes('wallet'),
      `Description should mention nonce/transaction/pending/wallet, got: "${desc}"`
    );
  } finally {
    await new Promise(r => server.close(r));
  }
});

test('GET /api/wallet-nonce/:address — 402 for any valid address', async () => {
  const server = await makeServer();
  try {
    const res = await get(server, `/api/wallet-nonce/${USDC_BASE}`);
    assert.equal(res.status, 402);
  } finally {
    await new Promise(r => server.close(r));
  }
});
