#!/usr/bin/env node
/**
 * httpay.xyz Gateway Demo Agent
 * ==============================
 * Showcases the Universal API Gateway at https://httpay.xyz/api/gateway
 *
 * This script works in DEMO MODE (?demo=true) — no payment or wallet required.
 * In production, you'd pay $0.001 USDC per request via x402 on Base.
 *
 * Zero dependencies: uses only Node.js built-in fetch (Node 18+).
 */

const GATEWAY_BASE = "https://httpay.xyz/api/gateway";

// ─────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────

async function get(url) {
  const res = await fetch(url, {
    headers: { "User-Agent": "httpay-demo-agent/1.0" },
  });
  const text = await res.text();
  try {
    return JSON.parse(text);
  } catch {
    return text; // Some endpoints return plain numbers
  }
}

async function post(url, body) {
  const res = await fetch(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "User-Agent": "httpay-demo-agent/1.0",
    },
    body: JSON.stringify(body),
  });
  return res.json();
}

function section(title) {
  const line = "═".repeat(60);
  console.log(`\n${line}`);
  console.log(`  ${title}`);
  console.log(line);
}

function step(label, url, method = "GET") {
  console.log(`\n  ⟶  [${method}] ${url}`);
  console.log(`     └─ ${label}`);
}

// ─────────────────────────────────────────────────────────────
// Main demo
// ─────────────────────────────────────────────────────────────

async function main() {
  console.log("\n");
  console.log("╔══════════════════════════════════════════════════════════╗");
  console.log("║        httpay.xyz  —  Universal API Gateway Demo         ║");
  console.log("║  Pay USDC per call • No signup • 57+ services • x402     ║");
  console.log("╚══════════════════════════════════════════════════════════╝");
  console.log(`\n  Running demo at ${new Date().toISOString().replace("T", " ").slice(0, 19)} UTC`);
  console.log("  Mode: DEMO (?demo=true) — free, no payment required");
  console.log("  In production: $0.001 USDC/request paid automatically via x402");

  const results = {};

  // ── Step 1: Discover available services ────────────────────
  section("STEP 1 — Service Discovery");
  const discoveryUrl = GATEWAY_BASE;
  step("Fetching gateway catalogue", discoveryUrl);
  let t0 = Date.now();
  const discovery = await get(discoveryUrl);
  let elapsed = Date.now() - t0;

  if (discovery?.error) {
    console.log(`\n  ✗ Discovery failed:`, discovery);
  } else {
    const services = discovery.services || {};
    const freeServices = Object.entries(services)
      .filter(([, v]) => !v.authRequired)
      .map(([k]) => k);
    console.log(`\n  ✓ Gateway online (${elapsed}ms)`);
    console.log(`     Total services  : ${discovery.totalServices}`);
    console.log(`     Total endpoints : ${discovery.totalEndpoints}`);
    console.log(`     No-auth services: ${freeServices.slice(0, 8).join(", ")} + more`);
    results.discovery = {
      totalServices: discovery.totalServices,
      totalEndpoints: discovery.totalEndpoints,
      freeServices,
    };
  }

  // ── Step 2: Wikipedia — Bitcoin info ───────────────────────
  section("STEP 2 — Wikipedia (no auth, demo=true)");
  const wikiUrl = `${GATEWAY_BASE}/wikipedia/page/summary/Bitcoin?demo=true`;
  step("Fetching Bitcoin Wikipedia summary", wikiUrl);
  t0 = Date.now();
  const wiki = await get(wikiUrl);
  elapsed = Date.now() - t0;

  if (wiki?.error) {
    console.log(`\n  ✗ Wikipedia failed:`, wiki);
  } else {
    const extract = (wiki.extract || "").slice(0, 200) + "...";
    console.log(`\n  ✓ Got Wikipedia article (${elapsed}ms)`);
    console.log(`     Title       : ${wiki.title}`);
    console.log(`     Description : ${wiki.description}`);
    console.log(`     Extract     : ${extract}`);
    results.bitcoin = {
      title: wiki.title,
      description: wiki.description,
      extract: wiki.extract || "",
    };
  }

  // ── Step 3: Weather — NWS Denver ───────────────────────────
  section("STEP 3 — NWS Weather (no auth, demo=true)");
  const weatherUrl = `${GATEWAY_BASE}/weather/points/39.7456,-104.9994?demo=true`;
  step("Fetching NWS weather point data for Denver, CO", weatherUrl);
  t0 = Date.now();
  const weather = await get(weatherUrl);
  elapsed = Date.now() - t0;

  if (weather?.error) {
    console.log(`\n  ✗ Weather failed:`, weather);
  } else {
    const props = weather?.properties || {};
    const loc = props?.relativeLocation?.properties || {};
    const astro = props?.astronomicalData || {};
    console.log(`\n  ✓ Got NWS weather data (${elapsed}ms)`);
    console.log(`     Nearest city  : ${loc.city}, ${loc.state}`);
    console.log(`     Timezone      : ${props.timeZone}`);
    console.log(`     Radar station : ${props.radarStation}`);
    console.log(`     Sunrise today : ${astro.sunrise}`);
    console.log(`     Sunset today  : ${astro.sunset}`);
    results.weather = {
      city: loc.city,
      state: loc.state,
      timezone: props.timeZone,
      radar: props.radarStation,
      sunrise: astro.sunrise,
      sunset: astro.sunset,
    };
  }

  // ── Step 4: Base blockchain — latest block number ──────────
  section("STEP 4 — Base RPC (no auth, demo=true)");
  const rpcUrl = `${GATEWAY_BASE}/eth-base/rpc?demo=true`;
  step("Fetching latest Base block number via eth_blockNumber", rpcUrl, "POST");
  t0 = Date.now();
  const rpcResp = await post(rpcUrl, {
    jsonrpc: "2.0",
    method: "eth_blockNumber",
    params: [],
    id: 1,
  });
  elapsed = Date.now() - t0;

  if (rpcResp?.error && !rpcResp?.result) {
    console.log(`\n  ✗ Base RPC failed:`, rpcResp);
  } else {
    const hexBlock = rpcResp?.result || "0x0";
    const blockNumber = parseInt(hexBlock, 16);
    console.log(`\n  ✓ Got Base blockchain data (${elapsed}ms)`);
    console.log(`     Block number (hex)  : ${hexBlock}`);
    console.log(`     Block number (dec)  : ${blockNumber.toLocaleString()}`);
    console.log(`     Chain               : Base (L2 on Ethereum)`);
    results.baseChain = { blockHex: hexBlock, blockNumber };
  }

  // ── Step 5: DefiLlama — Aave TVL ───────────────────────────
  section("STEP 5 — DefiLlama TVL (no auth, demo=true)");
  const defiUrl = `${GATEWAY_BASE}/defillama/tvl/aave?demo=true`;
  step("Fetching Aave protocol TVL from DefiLlama", defiUrl);
  t0 = Date.now();
  const tvlRaw = await get(defiUrl);
  elapsed = Date.now() - t0;

  if (tvlRaw?.error) {
    console.log(`\n  ✗ DefiLlama failed:`, tvlRaw);
  } else {
    // DefiLlama /tvl/{protocol} returns a plain number
    const tvlUsd = parseFloat(tvlRaw);
    if (!isNaN(tvlUsd)) {
      const tvlBillions = tvlUsd / 1_000_000_000;
      console.log(`\n  ✓ Got DefiLlama data (${elapsed}ms)`);
      console.log(`     Protocol     : Aave (largest DeFi lending protocol)`);
      console.log(`     TVL raw      : $${tvlUsd.toLocaleString(undefined, { maximumFractionDigits: 0 })}`);
      console.log(`     TVL readable : $${tvlBillions.toFixed(2)}B USD`);
      results.defi = { protocol: "Aave", tvlUsd };
    } else {
      console.log(`\n  ✗ Unexpected TVL format: ${JSON.stringify(tvlRaw)}`);
    }
  }

  // ── Final Report ────────────────────────────────────────────
  console.log("\n");
  console.log("╔══════════════════════════════════════════════════════════╗");
  console.log("║                    AGENT REPORT                          ║");
  console.log("╚══════════════════════════════════════════════════════════╝");

  // Gateway
  if (results.discovery) {
    const d = results.discovery;
    console.log(`\n  🌐 GATEWAY`);
    console.log(`     ${d.totalServices} services · ${d.totalEndpoints} endpoints`);
    console.log(`     Pattern: GET/POST https://httpay.xyz/api/gateway/{service}/{path}`);
  }

  // Bitcoin
  if (results.bitcoin) {
    const b = results.bitcoin;
    console.log(`\n  ₿  BITCOIN  (${b.description})`);
    console.log(`     ${b.extract.slice(0, 180).trimEnd()}...`);
  }

  // Weather
  if (results.weather) {
    const w = results.weather;
    console.log(`\n  🌤  WEATHER — ${w.city}, ${w.state}`);
    console.log(`     Timezone: ${w.timezone}`);
    console.log(`     Sunrise: ${w.sunrise}  |  Sunset: ${w.sunset}`);
  }

  // Base chain
  if (results.baseChain) {
    const c = results.baseChain;
    console.log(`\n  ⛓   BASE CHAIN`);
    console.log(`     Latest block: #${c.blockNumber.toLocaleString()}  (${c.blockHex})`);
  }

  // DeFi
  if (results.defi?.tvlUsd) {
    const defi = results.defi;
    console.log(`\n  📊 DEFI — ${defi.protocol}`);
    console.log(`     TVL: $${(defi.tvlUsd / 1e9).toFixed(2)}B USD`);
  }

  console.log("\n");
  console.log("  ── How this works ────────────────────────────────────────");
  console.log("  1. Each request above cost $0.001 USDC in live mode");
  console.log("  2. Payment is automatic via x402 protocol (USDC on Base)");
  console.log("  3. No API keys, no accounts, no subscriptions");
  console.log("  4. Works with: x402-fetch (JS), x402-requests (Python),");
  console.log("     or the MCP server: npx @httpay/mcp");
  console.log("");
  console.log("  Try it live: https://httpay.xyz");
  console.log("  Agent context: https://httpay.xyz/agent.md");
  console.log("  Gateway catalogue: https://httpay.xyz/api/gateway");
  console.log("");
  console.log("  Remove ?demo=true and add an x402-compatible client");
  console.log("  to go live. That's it.");
  console.log("");
}

main().catch((err) => {
  console.error("Demo failed:", err);
  process.exit(1);
});
