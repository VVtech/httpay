const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');

process.env.VERCEL = '1';

const app = require('../api/index');

test('GET /api/rugcheck/:address requires x402 payment and advertises $0.02', async () => {
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, resolve));
  const { port } = server.address();

  // Valid token address (USDC on Base)
  const address = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';

  try {
    const res = await fetch(`http://127.0.0.1:${port}/api/rugcheck/${address}`);
    assert.equal(res.status, 402, 'Should return 402 Payment Required');

    const body = await res.json();
    assert.equal(body.x402Version, 1);
    assert.ok(Array.isArray(body.accepts), 'accepts should be an array');
    assert.equal(body.accepts[0].maxAmountRequired, '20000', 'Price should be $0.02 = 20000 USDC atoms');
    assert.match(body.accepts[0].description, /rug pull/i, 'Description should mention rug pull');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('GET /api/rugcheck/:address returns 402 for invalid address', async () => {
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, resolve));
  const { port } = server.address();

  try {
    // Invalid address still hits the payment middleware first
    const res = await fetch(`http://127.0.0.1:${port}/api/rugcheck/not-an-address`);
    assert.equal(res.status, 402, 'Should still return 402 (payment gate before logic)');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
