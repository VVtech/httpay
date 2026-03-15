/**
 * Batch self-consume httpay.xyz x402 endpoints — round 2 with correct paths.
 */
import fs from "fs";
import os from "os";
import { createWalletClient, http } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { base } from "viem/chains";
import { publicActions } from "viem";
import { withPaymentInterceptor } from "x402-axios";
import axios from "axios";
import { Wallet } from "ethers";

const keystorePath = os.homedir() + "/.foundry/keystores/alfred-owner";
const pwPath = os.homedir() + "/.alfred-pw";
const keystoreJson = fs.readFileSync(keystorePath, "utf8");
const password = fs.readFileSync(pwPath, "utf8").trim();

console.log("🔐 Decrypting keystore...");
const wallet = await Wallet.fromEncryptedJson(keystoreJson, password);
console.log(`✅ Wallet: ${wallet.address}`);

const account = privateKeyToAccount(wallet.privateKey);
const client = createWalletClient({
  account,
  transport: http(),
  chain: base,
}).extend(publicActions);

const api = withPaymentInterceptor(axios.create(), client);

const endpoints = [
  "/api/fortune",
  "/api/pickup-line",
  "/api/gas-oracle",
  "/api/translate?text=hello&to=es",
  "/api/weather?lat=-33.87&lon=151.21",
  "/api/coin-flip",
  "/api/base-stats",
  "/api/airdrop-tracker",
  "/api/alpha-report",
  "/api/bottom-signal",
  "/api/bridge-intel",
  "/api/chain-compare/base/ethereum",
  "/api/agent-directory",
  "/api/base64-encode?text=httpay",
  "/api/color-convert?hex=FF5733",
];

let success = 0;
let failed = 0;

for (const endpoint of endpoints) {
  const url = `https://httpay.xyz${endpoint}`;
  console.log(`🔮 ${endpoint}`);
  try {
    const response = await api.get(url);
    success++;
    const preview = JSON.stringify(response.data).substring(0, 80);
    console.log(`  ✅ ${response.status} — ${preview}`);
  } catch (err) {
    if (err.response && err.response.status >= 200 && err.response.status < 300) {
      success++;
      console.log(`  ✅ (caught but 2xx)`);
    } else {
      failed++;
      const status = err.response?.status || "?";
      console.log(`  ❌ ${status} — ${err.message?.substring(0, 60)}`);
    }
  }
  await new Promise(r => setTimeout(r, 3000));
}

console.log(`\n📊 ${success}/${endpoints.length} successful (${failed} failed)`);
console.log("🏁 Done!");
