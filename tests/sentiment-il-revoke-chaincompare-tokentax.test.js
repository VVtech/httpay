/**
 * Integration tests for:
 *   GET /api/token-sentiment/:symbol      ($0.02)
 *   GET /api/impermanent-loss-calc         ($0.01)
 *   GET /api/revoke-helper/:address        ($0.01)
 *   GET /api/chain-compare                 ($0.01)
 *   GET /api/token-tax/:address            ($0.01)
 */

const test   = require('node:test');
const assert = require('node:assert/strict');
const http   = require('node:http');

process.env.VERCEL = '1';

const app = require('../api/index');

// ──────────────────────────────────────────────────────────────
// Helper
// ──────────────────────────────────────────────────────────────
function makeServer() {
  const server = http.createServer(app);
  return new Promise((resolve) => server.listen(0, () => resolve(server)));
}

async function get(server, path) {
  const { port } = server.address();
  return fetch(`http://127.0.0.1:${port}${path}`);
}

// ══════════════════════════════════════════════════════════════
// 1.  /api/token-sentiment/:symbol  ($0.02)
// ══════════════════════════════════════════════════════════════

test('GET /api/token-sentiment/:symbol — returns 402 with correct price ($0.02)', async () => {
  const server = await makeServer();
  try {
    const res = await get(server, '/api/token-sentiment/ETH');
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

test('GET /api/token-sentiment/:symbol — 402 for lowercase symbol too', async () => {
  const server = await makeServer();
  try {
    const res = await get(server, '/api/token-sentiment/degen');
    assert.equal(res.status, 402);
  } finally {
    await new Promise(r => server.close(r));
  }
});

test('GET /api/token-sentiment/:symbol — description mentions sentiment or signal', async () => {
  const server = await makeServer();
  try {
    const res = await get(server, '/api/token-sentiment/AERO');
    const body = await res.json();
    const desc = (body.accepts?.[0]?.description || '').toLowerCase();
    assert.ok(
      desc.includes('sentiment') || desc.includes('signal') || desc.includes('bullish'),
      `Description should mention sentiment/signal/bullish, got: "${desc}"`
    );
  } finally {
    await new Promise(r => server.close(r));
  }
});

// ══════════════════════════════════════════════════════════════
// 2.  /api/impermanent-loss-calc  ($0.01)
// ══════════════════════════════════════════════════════════════

test('GET /api/impermanent-loss-calc — returns 402 with correct price ($0.01)', async () => {
  const server = await makeServer();
  try {
    const res = await get(server, '/api/impermanent-loss-calc?token0Price=2000&token1Price=1&currentToken0Price=2500&currentToken1Price=1');
    assert.equal(res.status, 402, 'Should return 402 Payment Required');

    const body = await res.json();
    assert.equal(body.x402Version, 1);
    assert.ok(Array.isArray(body.accepts));
    // $0.01 = 10000 USDC atoms
    assert.equal(body.accepts[0].maxAmountRequired, '10000', 'Price should be $0.01 = 10000 USDC atoms');
  } finally {
    await new Promise(r => server.close(r));
  }
});

test('GET /api/impermanent-loss-calc — 402 with no params (payment fires before validation)', async () => {
  const server = await makeServer();
  try {
    const res = await get(server, '/api/impermanent-loss-calc');
    assert.equal(res.status, 402, 'Payment middleware should fire before param validation');
  } finally {
    await new Promise(r => server.close(r));
  }
});

test('GET /api/impermanent-loss-calc — description mentions loss or IL or impermanent', async () => {
  const server = await makeServer();
  try {
    const res = await get(server, '/api/impermanent-loss-calc?token0Price=2000&token1Price=1&currentToken0Price=3000&currentToken1Price=1');
    const body = await res.json();
    const desc = (body.accepts?.[0]?.description || '').toLowerCase();
    assert.ok(
      desc.includes('loss') || desc.includes('il') || desc.includes('impermanent') || desc.includes('lp'),
      `Description should mention loss/IL/impermanent/lp, got: "${desc}"`
    );
  } finally {
    await new Promise(r => server.close(r));
  }
});

// ══════════════════════════════════════════════════════════════
// 3.  /api/revoke-helper/:address  ($0.01)
// ══════════════════════════════════════════════════════════════

test('GET /api/revoke-helper/:address — returns 402 with correct price ($0.01)', async () => {
  const server = await makeServer();
  try {
    const res = await get(server, '/api/revoke-helper/0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045');
    assert.equal(res.status, 402, 'Should return 402 Payment Required');

    const body = await res.json();
    assert.equal(body.x402Version, 1);
    assert.ok(Array.isArray(body.accepts));
    assert.equal(body.accepts[0].maxAmountRequired, '10000', 'Price should be $0.01 = 10000 USDC atoms');
  } finally {
    await new Promise(r => server.close(r));
  }
});

test('GET /api/revoke-helper/:address — description mentions revoke or approval', async () => {
  const server = await makeServer();
  try {
    const res = await get(server, '/api/revoke-helper/0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045');
    const body = await res.json();
    const desc = (body.accepts?.[0]?.description || '').toLowerCase();
    assert.ok(
      desc.includes('revoke') || desc.includes('approval') || desc.includes('calldata'),
      `Description should mention revoke/approval/calldata, got: "${desc}"`
    );
  } finally {
    await new Promise(r => server.close(r));
  }
});

// ══════════════════════════════════════════════════════════════
// 4.  /api/chain-compare  ($0.01)
// ══════════════════════════════════════════════════════════════

test('GET /api/chain-compare — returns 402 with correct price ($0.01)', async () => {
  const server = await makeServer();
  try {
    const res = await get(server, '/api/chain-compare');
    assert.equal(res.status, 402, 'Should return 402 Payment Required');

    const body = await res.json();
    assert.equal(body.x402Version, 1);
    assert.ok(Array.isArray(body.accepts));
    assert.equal(body.accepts[0].maxAmountRequired, '10000', 'Price should be $0.01 = 10000 USDC atoms');
  } finally {
    await new Promise(r => server.close(r));
  }
});

test('GET /api/chain-compare — description mentions chain or compare or L2', async () => {
  const server = await makeServer();
  try {
    const res = await get(server, '/api/chain-compare');
    const body = await res.json();
    const desc = (body.accepts?.[0]?.description || '').toLowerCase();
    assert.ok(
      desc.includes('chain') || desc.includes('compar') || desc.includes('l2') || desc.includes('base'),
      `Description should mention chain/compare/l2/base, got: "${desc}"`
    );
  } finally {
    await new Promise(r => server.close(r));
  }
});

// ══════════════════════════════════════════════════════════════
// 5.  /api/token-tax/:address  ($0.01)
// ══════════════════════════════════════════════════════════════

test('GET /api/token-tax/:address — returns 402 with correct price ($0.01)', async () => {
  const server = await makeServer();
  try {
    const res = await get(server, '/api/token-tax/0x4200000000000000000000000000000000000006');
    assert.equal(res.status, 402, 'Should return 402 Payment Required');

    const body = await res.json();
    assert.equal(body.x402Version, 1);
    assert.ok(Array.isArray(body.accepts));
    assert.equal(body.accepts[0].maxAmountRequired, '10000', 'Price should be $0.01 = 10000 USDC atoms');
  } finally {
    await new Promise(r => server.close(r));
  }
});

test('GET /api/token-tax/:address — description mentions tax or honeypot or security', async () => {
  const server = await makeServer();
  try {
    const res = await get(server, '/api/token-tax/0x4200000000000000000000000000000000000006');
    const body = await res.json();
    const desc = (body.accepts?.[0]?.description || '').toLowerCase();
    assert.ok(
      desc.includes('tax') || desc.includes('honeypot') || desc.includes('security') || desc.includes('buy'),
      `Description should mention tax/honeypot/security/buy, got: "${desc}"`
    );
  } finally {
    await new Promise(r => server.close(r));
  }
});
