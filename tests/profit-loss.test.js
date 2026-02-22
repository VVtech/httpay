const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');

process.env.VERCEL = '1';

const app = require('../api/index');

test('GET /api/profit-loss/:address requires x402 payment and advertises $0.03', async () => {
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, resolve));
  const { port } = server.address();

  // A real wallet address on Base
  const address = '0x4200000000000000000000000000000000000006';

  try {
    const res = await fetch(`http://127.0.0.1:${port}/api/profit-loss/${address}`);
    assert.equal(res.status, 402, 'Should return 402 Payment Required');

    const body = await res.json();
    assert.equal(body.x402Version, 1);
    assert.ok(Array.isArray(body.accepts), 'accepts should be an array');
    assert.equal(body.accepts[0].maxAmountRequired, '30000', 'Price should be $0.03 = 30000 USDC atoms');
    assert.match(body.accepts[0].description, /profit|loss|pnl/i, 'Description should mention PnL');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('GET /api/profit-loss/:address advertises correct payment scheme', async () => {
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, resolve));
  const { port } = server.address();

  const address = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';

  try {
    const res = await fetch(`http://127.0.0.1:${port}/api/profit-loss/${address}`);
    const body = await res.json();
    assert.equal(body.accepts[0].scheme, 'exact');
    assert.equal(body.accepts[0].network, 'base');
    assert.ok(body.accepts[0].payTo, 'payTo should be set');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
