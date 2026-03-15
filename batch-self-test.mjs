/**
 * Batch self-consume httpay.xyz x402 endpoints to generate on-chain transactions.
 * This bootstraps transaction count for x402list.fun directory visibility.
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

// Cheap endpoints ($0.001 each) to maximize tx count per dollar
const endpoints = [
  "/api/fortune",
  "/api/horoscope?sign=aries",
  "/api/crypto-roast?coin=BTC",
  "/api/pickup-line?theme=crypto",
  "/api/rap-battle?rapper1=bitcoin&rapper2=ethereum",
  "/api/weather?city=Sydney",
  "/api/dns-lookup?domain=httpay.xyz",
  "/api/translate?text=hello&to=es",
  "/api/crypto-news",
  "/api/gas-oracle",
];

let success = 0;
let failed = 0;
let totalSpent = 0;

for (const endpoint of endpoints) {
  const url = `https://httpay.xyz${endpoint}`;
  console.log(`\n🔮 Calling ${endpoint} ...`);
  try {
    const response = await api.get(url);
    success++;
    totalSpent += 0.001; // minimum price
    console.log(`✅ ${response.status} — ${JSON.stringify(response.data).substring(0, 100)}...`);
    // Small delay to avoid rate limiting
    await new Promise(r => setTimeout(r, 2000));
  } catch (err) {
    // x402-axios may throw but payment still went through
    if (err.response && err.response.status === 200) {
      success++;
      totalSpent += 0.001;
      console.log(`✅ (parsed error but 200) — ${JSON.stringify(err.response.data).substring(0, 100)}...`);
    } else {
      failed++;
      console.log(`❌ ${err.message || err}`);
    }
    await new Promise(r => setTimeout(r, 2000));
  }
}

console.log(`\n📊 Results: ${success} success, ${failed} failed`);
console.log(`💰 Approximate spend: $${totalSpent.toFixed(3)} USDC`);
console.log("🏁 Batch complete!");
