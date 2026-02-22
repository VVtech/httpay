const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');

process.env.VERCEL = '1';

const app = require('../api/index');

test('GET /api/token-compare requires x402 payment and advertises $0.01', async () => {
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, resolve));
  const { port } = server.address();

  try {
    const res = await fetch(`http://127.0.0.1:${port}/api/token-compare?tokens=AERO,DEGEN`);
    assert.equal(res.status, 402, 'Should return 402 Payment Required');

    const body = await res.json();
    assert.equal(body.x402Version, 1);
    assert.ok(Array.isArray(body.accepts), 'accepts should be an array');
    assert.equal(body.accepts[0].maxAmountRequired, '10000', 'Price should be $0.01 = 10000 USDC atoms');
    assert.match(body.accepts[0].description, /compar/i, 'Description should mention comparison');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('GET /api/token-compare with no query params still returns 402', async () => {
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, resolve));
  const { port } = server.address();

  try {
    const res = await fetch(`http://127.0.0.1:${port}/api/token-compare`);
    // Payment middleware fires before any query-validation logic
    assert.equal(res.status, 402, 'Should still return 402 (payment required before logic)');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
