const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');

process.env.VERCEL = '1';

const app = require('../api/index');

test('GET /api/token-intel/:address requires x402 payment and advertises $0.04', async () => {
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, resolve));

  const { port } = server.address();
  const address = '0x4200000000000000000000000000000000000006';

  try {
    const res = await fetch(`http://127.0.0.1:${port}/api/token-intel/${address}`);
    assert.equal(res.status, 402);

    const body = await res.json();
    assert.equal(body.x402Version, 1);
    assert.ok(Array.isArray(body.accepts));
    assert.equal(body.accepts[0].maxAmountRequired, '40000');
    assert.match(body.accepts[0].description, /Aggregated token intelligence/i);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
