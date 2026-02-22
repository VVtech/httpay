const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');

process.env.VERCEL = '1';

const app = require('../api/index');

// ─── /api/token-pair-finder/:address ────────────────────────
test('GET /api/token-pair-finder/:address requires x402 payment and advertises $0.01', async () => {
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, resolve));
  const { port } = server.address();

  try {
    const address = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913'; // USDC on Base
    const res = await fetch(`http://127.0.0.1:${port}/api/token-pair-finder/${address}`);
    assert.equal(res.status, 402, 'Should return 402 Payment Required');

    const body = await res.json();
    assert.equal(body.x402Version, 1);
    assert.ok(Array.isArray(body.accepts), 'accepts should be an array');
    assert.equal(body.accepts[0].maxAmountRequired, '10000', 'Price should be $0.01 = 10000 USDC atoms');
    assert.match(body.accepts[0].description, /DEX|pair|pool|token/i, 'Description should mention DEX/pair/pool');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('GET /api/token-pair-finder/:address payment uses correct scheme and network', async () => {
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, resolve));
  const { port } = server.address();

  try {
    const address = '0x4200000000000000000000000000000000000006'; // WETH on Base
    const res = await fetch(`http://127.0.0.1:${port}/api/token-pair-finder/${address}`);
    const body = await res.json();
    assert.equal(body.accepts[0].scheme, 'exact');
    assert.equal(body.accepts[0].network, 'base');
    assert.equal(body.accepts[0].asset, '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('GET /api/token-pair-finder/:address rejects invalid address with 402', async () => {
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, resolve));
  const { port } = server.address();

  try {
    // Even invalid addresses hit the payment wall first
    const res = await fetch(`http://127.0.0.1:${port}/api/token-pair-finder/not-an-address`);
    assert.equal(res.status, 402, 'Payment wall should be hit before address validation');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

// ─── /api/block-explorer/:blockNumber ───────────────────────
test('GET /api/block-explorer/:blockNumber requires x402 payment and advertises $0.005', async () => {
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, resolve));
  const { port } = server.address();

  try {
    const res = await fetch(`http://127.0.0.1:${port}/api/block-explorer/1000000`);
    assert.equal(res.status, 402, 'Should return 402 Payment Required');

    const body = await res.json();
    assert.equal(body.x402Version, 1);
    assert.ok(Array.isArray(body.accepts), 'accepts should be an array');
    assert.equal(body.accepts[0].maxAmountRequired, '5000', 'Price should be $0.005 = 5000 USDC atoms');
    assert.match(body.accepts[0].description, /block|explorer|sequencer|gas/i, 'Description should mention block/explorer');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('GET /api/block-explorer/:blockNumber payment uses correct scheme and network', async () => {
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, resolve));
  const { port } = server.address();

  try {
    const res = await fetch(`http://127.0.0.1:${port}/api/block-explorer/latest`);
    const body = await res.json();
    assert.equal(body.accepts[0].scheme, 'exact');
    assert.equal(body.accepts[0].network, 'base');
    assert.equal(body.accepts[0].asset, '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

// ─── /api/address-labels/:address ───────────────────────────
test('GET /api/address-labels/:address requires x402 payment and advertises $0.005', async () => {
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, resolve));
  const { port } = server.address();

  try {
    const usdc = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
    const res = await fetch(`http://127.0.0.1:${port}/api/address-labels/${usdc}`);
    assert.equal(res.status, 402, 'Should return 402 Payment Required');

    const body = await res.json();
    assert.equal(body.x402Version, 1);
    assert.ok(Array.isArray(body.accepts), 'accepts should be an array');
    assert.equal(body.accepts[0].maxAmountRequired, '5000', 'Price should be $0.005 = 5000 USDC atoms');
    assert.match(body.accepts[0].description, /label|address|protocol|contract/i, 'Description should mention labels/addresses');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('GET /api/address-labels/:address payment uses correct scheme and network', async () => {
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, resolve));
  const { port } = server.address();

  try {
    const weth = '0x4200000000000000000000000000000000000006';
    const res = await fetch(`http://127.0.0.1:${port}/api/address-labels/${weth}`);
    const body = await res.json();
    assert.equal(body.accepts[0].scheme, 'exact');
    assert.equal(body.accepts[0].network, 'base');
    assert.equal(body.accepts[0].asset, '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

// ─── /api/wallet-first-tx/:address ──────────────────────────
test('GET /api/wallet-first-tx/:address requires x402 payment and advertises $0.005', async () => {
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, resolve));
  const { port } = server.address();

  try {
    const address = '0x4200000000000000000000000000000000000006';
    const res = await fetch(`http://127.0.0.1:${port}/api/wallet-first-tx/${address}`);
    assert.equal(res.status, 402, 'Should return 402 Payment Required');

    const body = await res.json();
    assert.equal(body.x402Version, 1);
    assert.ok(Array.isArray(body.accepts), 'accepts should be an array');
    assert.equal(body.accepts[0].maxAmountRequired, '5000', 'Price should be $0.005 = 5000 USDC atoms');
    assert.match(body.accepts[0].description, /first|wallet|transaction|age/i, 'Description should mention first tx/wallet');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('GET /api/wallet-first-tx/:address payment uses correct scheme and network', async () => {
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, resolve));
  const { port } = server.address();

  try {
    const address = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
    const res = await fetch(`http://127.0.0.1:${port}/api/wallet-first-tx/${address}`);
    const body = await res.json();
    assert.equal(body.accepts[0].scheme, 'exact');
    assert.equal(body.accepts[0].network, 'base');
    assert.equal(body.accepts[0].asset, '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

// ─── /api/x402-recent-txns (already exists — sanity check) ──
test('GET /api/x402-recent-txns requires x402 payment', async () => {
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, resolve));
  const { port } = server.address();

  try {
    const res = await fetch(`http://127.0.0.1:${port}/api/x402-recent-txns`);
    assert.equal(res.status, 402, 'Should return 402 Payment Required');

    const body = await res.json();
    assert.equal(body.x402Version, 1);
    assert.ok(Array.isArray(body.accepts), 'accepts should be an array');
    assert.ok(parseInt(body.accepts[0].maxAmountRequired) > 0, 'Price should be > 0');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
