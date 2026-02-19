/**
 * Self-consume httpay.xyz x402 endpoints to generate on-chain revenue proof.
 */
import fs from "fs";
import os from "os";
import { createWalletClient, http } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { base } from "viem/chains";
import { publicActions } from "viem";
import { withPaymentInterceptor, decodeXPaymentResponse } from "x402-axios";
import axios from "axios";
import { Wallet } from "ethers";

const keystorePath = os.homedir() + "/.foundry/keystores/alfred-owner";
const pwPath = os.homedir() + "/.alfred-pw";

const keystoreJson = fs.readFileSync(keystorePath, "utf8");
const password = fs.readFileSync(pwPath, "utf8").trim();

console.log("🔐 Decrypting keystore...");
const wallet = await Wallet.fromEncryptedJson(keystoreJson, password);
console.log(`✅ Wallet: ${wallet.address}`);

// Create viem wallet client with publicActions (required by x402)
const account = privateKeyToAccount(wallet.privateKey);
const client = createWalletClient({
  account,
  transport: http(),
  chain: base,
}).extend(publicActions);

console.log("Client chain:", client.chain?.name, "id:", client.chain?.id);

// Create x402-axios instance
const api = withPaymentInterceptor(axios.create(), client);

console.log("🔮 Calling https://httpay.xyz/api/fortune ...");
try {
  const response = await api.get("https://httpay.xyz/api/fortune");

  console.log("\n📜 Response:", JSON.stringify(response.data, null, 2));

  const paymentResponse = response.headers["x-payment-response"];
  if (paymentResponse) {
    const parsed = decodeXPaymentResponse(paymentResponse);
    console.log("\n💰 Payment Response:", JSON.stringify(parsed, null, 2));
    if (parsed.transaction) {
      console.log(`\n🔗 TX Hash: ${parsed.transaction}`);
      console.log(`🔗 BaseScan: https://basescan.org/tx/${parsed.transaction}`);
    }
  }

  console.log("\n✅ Self-consumption complete!");
} catch (err) {
  console.error("❌ Error:", err.message || err);
  if (err.response) {
    console.error("Response status:", err.response.status);
    console.error("Response data:", JSON.stringify(err.response.data, null, 2));
  }
  process.exit(1);
}
