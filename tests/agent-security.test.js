/**
 * Integration tests for agent-security endpoints:
 *  - GET /api/approval-scanner/:address ($0.02)
 *  - GET /api/whale-alerts ($0.01)
 *  - GET /api/contract-scanner/:address ($0.03)
 *
 * These tests verify:
 *  1. The x402 payment gate (402 + correct amount + description)
 *  2. Input validation (invalid address → 402 or error, not crash)
 *  3. Query param handling for /api/whale-alerts
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');

// Treat as Vercel serverless (suppresses the listen() call)
process.env.VERCEL = '1';

const app = require('../api/index');

// ─── helpers ─────────────────────────────────────────────────

function makeServer() {
  return new Promise((resolve, reject) => {
    const server = http.createServer(app);
    server.listen(0, '127.0.0.1', () => resolve(server));
    server.on('error', reject);
  });
}

async function closeServer(server) {
  return new Promise((resolve) => server.close(resolve));
}

async function getJson(url) {
  const res = await fetch(url);
  const body = await res.json();
  return { status: res.status, body };
}

// ─── /api/approval-scanner/:address ─────────────────────────

test('GET /api/approval-scanner/:address — requires x402 payment ($0.02 = 20000 atomic USDC)', async () => {
  const server = await makeServer();
  const { port } = server.address();
  const addr = '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045'; // vitalik.eth

  try {
    const { status, body } = await getJson(`http://127.0.0.1:${port}/api/approval-scanner/${addr}`);
    assert.equal(status, 402, 'Should return 402 Payment Required');
    assert.equal(body.x402Version, 1, 'x402Version must be 1');
    assert.ok(Array.isArray(body.accepts), 'accepts must be an array');
    assert.ok(body.accepts.length > 0, 'accepts must be non-empty');

    const offer = body.accepts[0];
    assert.equal(offer.maxAmountRequired, '20000', 'Price must be $0.02 = 20000 atomic USDC (6 decimals)');
    assert.match(offer.description, /approval/i, 'description should mention approval');
    assert.equal(offer.scheme, 'exact', 'scheme must be exact');
    assert.equal(offer.network, 'base', 'network must be base');
  } finally {
    await closeServer(server);
  }
});

test('GET /api/approval-scanner/:address — invalid address returns 402 (gate fires before handler)', async () => {
  const server = await makeServer();
  const { port } = server.address();

  try {
    const { status } = await getJson(`http://127.0.0.1:${port}/api/approval-scanner/not-an-address`);
    // Payment gate fires first → 402 (or 404 if Express doesn't match the pattern)
    assert.ok(status === 402 || status === 404, `Expected 402 or 404, got ${status}`);
  } finally {
    await closeServer(server);
  }
});

test('GET /api/approval-scanner/:address — payment requirements include USDC asset and payTo', async () => {
  const server = await makeServer();
  const { port } = server.address();
  const addr = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913'; // USDC contract

  try {
    const { body } = await getJson(`http://127.0.0.1:${port}/api/approval-scanner/${addr}`);
    const offer = body.accepts?.[0] || {};
    // USDC on Base
    assert.equal(offer.asset, '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913', 'Asset must be USDC on Base');
    assert.ok(typeof offer.payTo === 'string' && offer.payTo.startsWith('0x'), 'payTo must be a valid address');
    assert.ok(offer.maxTimeoutSeconds > 0, 'maxTimeoutSeconds must be positive');
  } finally {
    await closeServer(server);
  }
});

// ─── /api/whale-alerts ──────────────────────────────────────

test('GET /api/whale-alerts — requires x402 payment ($0.01 = 10000 atomic USDC)', async () => {
  const server = await makeServer();
  const { port } = server.address();

  try {
    const { status, body } = await getJson(`http://127.0.0.1:${port}/api/whale-alerts`);
    assert.equal(status, 402, 'Should return 402 Payment Required');
    assert.equal(body.x402Version, 1, 'x402Version must be 1');
    assert.ok(Array.isArray(body.accepts), 'accepts must be an array');

    const offer = body.accepts[0];
    assert.equal(offer.maxAmountRequired, '10000', 'Price must be $0.01 = 10000 atomic USDC');
    assert.match(offer.description, /whale/i, 'description should mention whale');
  } finally {
    await closeServer(server);
  }
});

test('GET /api/whale-alerts?minUsd=50000&token=USDC — query params forwarded (still 402)', async () => {
  const server = await makeServer();
  const { port } = server.address();

  try {
    const { status, body } = await getJson(
      `http://127.0.0.1:${port}/api/whale-alerts?minUsd=50000&token=USDC&limit=5`
    );
    // Payment gate fires regardless of query params
    assert.equal(status, 402);
    assert.equal(body.x402Version, 1);
    // Price should still be $0.01
    assert.equal(body.accepts?.[0]?.maxAmountRequired, '10000');
  } finally {
    await closeServer(server);
  }
});

test('GET /api/whale-alerts — payment requirements include Base network and USDC asset', async () => {
  const server = await makeServer();
  const { port } = server.address();

  try {
    const { body } = await getJson(`http://127.0.0.1:${port}/api/whale-alerts`);
    const offer = body.accepts?.[0] || {};
    assert.equal(offer.network, 'base');
    assert.equal(offer.asset, '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913');
    assert.ok(offer.payTo?.startsWith('0x'));
  } finally {
    await closeServer(server);
  }
});

// ─── /api/contract-scanner/:address ─────────────────────────

test('GET /api/contract-scanner/:address — requires x402 payment ($0.03 = 30000 atomic USDC)', async () => {
  const server = await makeServer();
  const { port } = server.address();
  const addr = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913'; // USDC on Base

  try {
    const { status, body } = await getJson(`http://127.0.0.1:${port}/api/contract-scanner/${addr}`);
    assert.equal(status, 402, 'Should return 402 Payment Required');
    assert.equal(body.x402Version, 1, 'x402Version must be 1');
    assert.ok(Array.isArray(body.accepts), 'accepts must be an array');

    const offer = body.accepts[0];
    assert.equal(offer.maxAmountRequired, '30000', 'Price must be $0.03 = 30000 atomic USDC');
    assert.match(offer.description, /contract|security|scanner/i, 'description should mention contract or security');
  } finally {
    await closeServer(server);
  }
});

test('GET /api/contract-scanner/:address — is most expensive of the three ($0.03)', async () => {
  const server = await makeServer();
  const { port } = server.address();
  const addr = '0x4200000000000000000000000000000000000006'; // WETH

  try {
    const { body: scannerBody } = await getJson(`http://127.0.0.1:${port}/api/contract-scanner/${addr}`);
    const { body: approvalBody } = await getJson(`http://127.0.0.1:${port}/api/approval-scanner/${addr}`);
    const { body: whaleBody }    = await getJson(`http://127.0.0.1:${port}/api/whale-alerts`);

    const scannerPrice   = parseInt(scannerBody.accepts?.[0]?.maxAmountRequired || '0');
    const approvalPrice  = parseInt(approvalBody.accepts?.[0]?.maxAmountRequired || '0');
    const whalePrice     = parseInt(whaleBody.accepts?.[0]?.maxAmountRequired    || '0');

    assert.ok(scannerPrice > approvalPrice, `contract-scanner ($${scannerPrice}) should cost more than approval-scanner ($${approvalPrice})`);
    assert.ok(approvalPrice > whalePrice,   `approval-scanner ($${approvalPrice}) should cost more than whale-alerts ($${whalePrice})`);
    assert.equal(scannerPrice,  30000, 'contract-scanner = $0.03');
    assert.equal(approvalPrice, 20000, 'approval-scanner = $0.02');
    assert.equal(whalePrice,    10000, 'whale-alerts = $0.01');
  } finally {
    await closeServer(server);
  }
});

test('GET /api/contract-scanner/:address — payment requirements are correct', async () => {
  const server = await makeServer();
  const { port } = server.address();
  const addr = '0x23181F21DEa5936e24163FFAbA4Ea3B316B57f3C'; // Aave V3 on Base

  try {
    const { body } = await getJson(`http://127.0.0.1:${port}/api/contract-scanner/${addr}`);
    const offer = body.accepts?.[0] || {};
    assert.equal(offer.network, 'base');
    assert.equal(offer.asset, '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913');
    assert.ok(offer.payTo?.startsWith('0x'));
    assert.equal(offer.scheme, 'exact');
  } finally {
    await closeServer(server);
  }
});
