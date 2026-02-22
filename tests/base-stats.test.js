const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');

process.env.VERCEL = '1';

const app = require('../api/index');

test('GET /api/base-stats requires x402 payment and advertises $0.005', async () => {
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, resolve));
  const { port } = server.address();

  try {
    const res = await fetch(`http://127.0.0.1:${port}/api/base-stats`);
    assert.equal(res.status, 402, 'Should return 402 Payment Required');

    const body = await res.json();
    assert.equal(body.x402Version, 1);
    assert.ok(Array.isArray(body.accepts), 'accepts should be an array');
    assert.equal(body.accepts[0].maxAmountRequired, '5000', 'Price should be $0.005 = 5000 USDC atoms');
    assert.match(body.accepts[0].description, /base.*network|network.*health|TVL|gas/i, 'Description should mention Base network stats');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('GET /api/base-stats payment requirements include correct scheme and network', async () => {
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, resolve));
  const { port } = server.address();

  try {
    const res = await fetch(`http://127.0.0.1:${port}/api/base-stats`);
    const body = await res.json();
    assert.equal(body.accepts[0].scheme, 'exact');
    assert.equal(body.accepts[0].network, 'base');
    // USDC on Base
    assert.equal(body.accepts[0].asset, '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
