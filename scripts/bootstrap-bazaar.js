#!/usr/bin/env node
/**
 * Bootstrap CDP Bazaar Registration for httpay.xyz
 *
 * This script makes a single real x402 payment to httpay.xyz/api/fortune
 * which triggers the CDP facilitator to register the endpoint in the Bazaar.
 *
 * The server now includes outputSchema (v1 format) in all 402 responses.
 * The CDP facilitator reads outputSchema during settle and catalogs the endpoint.
 *
 * Requirements:
 *   - Node.js 18+
 *   - ethers v6 installed
 *   - A wallet with at least $0.002 USDC on Base mainnet (to cover price + buffer)
 *
 * Usage:
 *   PRIVATE_KEY=0x... node scripts/bootstrap-bazaar.js
 *
 * After running, verify registration:
 *   curl "https://api.cdp.coinbase.com/platform/v2/x402/discovery/resources?search=httpay.xyz"
 */

const { ethers } = require("ethers");
const crypto = require("crypto");

const BASE_RPC = "https://mainnet.base.org";
const USDC_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const TARGET_URL = "https://httpay.xyz/api/fortune";
const CDP_FACILITATOR = "https://api.cdp.coinbase.com/platform/v2/x402";

async function main() {
  const privateKey = process.env.PRIVATE_KEY;
  if (!privateKey) {
    console.error("❌ Set PRIVATE_KEY env var to your wallet's private key");
    console.error("   Example: PRIVATE_KEY=0x... node scripts/bootstrap-bazaar.js");
    process.exit(1);
  }

  const provider = new ethers.JsonRpcProvider(BASE_RPC);
  const wallet = new ethers.Wallet(privateKey, provider);
  console.log("💳 Using wallet:", wallet.address);

  // Check USDC balance
  const usdcAbi = [
    "function balanceOf(address) view returns (uint256)",
    "function nonces(address) view returns (uint256)"
  ];
  const usdc = new ethers.Contract(USDC_ADDRESS, usdcAbi, provider);
  const balance = await usdc.balanceOf(wallet.address);
  console.log("💰 USDC balance:", ethers.formatUnits(balance, 6), "USDC");

  if (balance < 1000n) {
    console.error("❌ Need at least $0.001 USDC (1000 atomic units)");
    process.exit(1);
  }

  // Step 1: Get 402 from httpay.xyz
  console.log("\n1️⃣  Fetching payment requirements from", TARGET_URL);
  const resp = await fetch(TARGET_URL);
  if (resp.status !== 402) {
    console.error("Expected 402, got:", resp.status);
    process.exit(1);
  }
  const paymentReq = await resp.json();
  const accept = paymentReq.accepts[0];
  console.log("   Resource:", accept.resource);
  console.log("   Amount: $" + (parseInt(accept.maxAmountRequired) / 1e6), "USDC");
  console.log("   Has outputSchema:", !!accept.outputSchema, "(needed for Bazaar!)");
  console.log("   outputSchema.discoverable:", accept.outputSchema?.input?.discoverable);

  // Step 2: Sign EIP-3009 TransferWithAuthorization
  const amount = BigInt(accept.maxAmountRequired);
  const nonce = "0x" + crypto.randomBytes(32).toString("hex");
  const now = Math.floor(Date.now() / 1000);
  const validAfter = 0;
  const validBefore = now + 300; // 5 minutes

  const domain = {
    name: "USD Coin",
    version: "2",
    chainId: 8453,
    verifyingContract: USDC_ADDRESS,
  };
  const types = {
    TransferWithAuthorization: [
      { name: "from", type: "address" },
      { name: "to", type: "address" },
      { name: "value", type: "uint256" },
      { name: "validAfter", type: "uint256" },
      { name: "validBefore", type: "uint256" },
      { name: "nonce", type: "bytes32" },
    ],
  };
  const message = {
    from: wallet.address,
    to: accept.payTo,
    value: amount,
    validAfter: BigInt(validAfter),
    validBefore: BigInt(validBefore),
    nonce,
  };

  console.log("\n2️⃣  Signing EIP-3009 authorization...");
  const sig = await wallet.signTypedData(domain, types, message);
  console.log("   Signature:", sig.substring(0, 20) + "...");

  // Build v1 payment payload (hex-encoded authorization)
  const paymentPayload = Buffer.from(JSON.stringify({
    x402Version: 1,
    scheme: "exact",
    network: "eip155:8453",
    payload: {
      signature: sig,
      authorization: {
        from: wallet.address,
        to: accept.payTo,
        value: amount.toString(),
        validAfter: validAfter.toString(),
        validBefore: validBefore.toString(),
        nonce,
      },
    },
  })).toString("base64");

  // Step 3: Verify with CDP
  console.log("\n3️⃣  Verifying with CDP facilitator...");
  const vRes = await fetch(`${CDP_FACILITATOR}/verify`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      x402Version: 1,
      paymentPayload,
      paymentRequirements: accept,
    }),
  });
  const vBody = await vRes.json();
  console.log("   Status:", vRes.status, "| isValid:", vBody.isValid);

  if (!vBody.isValid) {
    console.error("❌ Verification failed:", vBody.invalidReason);
    console.error("   Full response:", JSON.stringify(vBody, null, 2));
    process.exit(1);
  }

  // Step 4: Settle with CDP (THIS is what triggers Bazaar registration)
  console.log("\n4️⃣  Settling with CDP facilitator...");
  console.log("   (This triggers Bazaar cataloging of the endpoint)");
  const sRes = await fetch(`${CDP_FACILITATOR}/settle`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      x402Version: 1,
      paymentPayload,
      paymentRequirements: accept,
    }),
  });
  const sBody = await sRes.json();
  console.log("   Status:", sRes.status);
  console.log("   Response:", JSON.stringify(sBody, null, 2));

  if (sBody.success) {
    console.log("\n✅ SUCCESS! Payment settled!");
    console.log("   httpay.xyz/api/fortune should now appear in the CDP Bazaar.");
    console.log("   Tx hash:", sBody.transaction);
    console.log("\n🔍 Verify in ~30 seconds:");
    console.log('   curl "https://api.cdp.coinbase.com/platform/v2/x402/discovery/resources" | python3 -c "import json,sys; d=json.load(sys.stdin); print([r for r in d[\'items\'] if \'httpay\' in r[\'resource\']])"');
  } else {
    console.error("❌ Settlement failed:", sBody);
  }
}

main().catch(console.error);
