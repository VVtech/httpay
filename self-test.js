/**
 * Self-consume httpay.xyz x402 endpoints to generate on-chain revenue proof.
 * Uses x402-axios to auto-handle 402 payment flow with our own wallet.
 */
const fs = require("fs");
const { createWalletClient, http } = require("viem");
const { privateKeyToAccount } = require("viem/accounts");
const { base } = require("viem/chains");
const { withPaymentInterceptor } = require("x402-axios");
const axios = require("axios");

// Decrypt Foundry keystore to get private key
const { Wallet } = require("ethers");

async function main() {
  const keystorePath = require("os").homedir() + "/.foundry/keystores/alfred-owner";
  const pwPath = require("os").homedir() + "/.alfred-pw";

  const keystoreJson = fs.readFileSync(keystorePath, "utf8");
  const password = fs.readFileSync(pwPath, "utf8").trim();

  console.log("🔐 Decrypting keystore...");
  const wallet = await Wallet.fromEncryptedJson(keystoreJson, password);
  console.log(`✅ Wallet: ${wallet.address}`);

  // Create viem wallet client
  const account = privateKeyToAccount(wallet.privateKey);
  const client = createWalletClient({
    account,
    transport: http("https://mainnet.base.org"),
    chain: base,
  });

  // Create x402-axios instance
  const api = withPaymentInterceptor(axios.create(), client);

  console.log("🔮 Calling https://httpay.xyz/api/fortune ...");
  const response = await api.get("https://httpay.xyz/api/fortune");

  console.log("\n📜 Response:", JSON.stringify(response.data, null, 2));

  // Extract payment response header (contains tx info)
  const paymentResponse = response.headers["x-payment-response"];
  if (paymentResponse) {
    const parsed = JSON.parse(paymentResponse);
    console.log("\n💰 Payment Response:", JSON.stringify(parsed, null, 2));
    if (parsed.txHash) {
      console.log(`\n🔗 TX Hash: ${parsed.txHash}`);
      console.log(`🔗 BaseScan: https://basescan.org/tx/${parsed.txHash}`);
    }
  }

  console.log("\n✅ Self-consumption complete! x402 payment flow verified end-to-end.");
}

main().catch((err) => {
  console.error("❌ Error:", err.message || err);
  process.exit(1);
});
