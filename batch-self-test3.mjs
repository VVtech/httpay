/**
 * Batch 3 — more diverse endpoints to broaden transaction footprint.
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
  "/api/whale-alerts",
  "/api/yield-finder",
  "/api/yield-intel",
  "/api/x402-stats",
  "/api/x402-services",
  "/api/x402-recent-txns",
  "/api/wojak-moment",
  "/api/would-you-rather",
  "/api/web-search?q=x402+protocol",
  "/api/whois/httpay.xyz",
  "/api/token-intel?token=USDC",
  "/api/smart-money",
  "/api/mev-risk",
  "/api/stablecoin-monitor",
  "/api/protocol-tvl",
  "/api/nft-scanner",
  "/api/mempool-scanner",
  "/api/liquidation-scanner",
  "/api/fee-tracker",
  "/api/dex-volume",
];

let success = 0;
let failed = 0;

for (const endpoint of endpoints) {
  const url = `https://httpay.xyz${endpoint}`;
  process.stdout.write(`🔮 ${endpoint.padEnd(45)}`);
  try {
    const response = await api.get(url);
    success++;
    console.log(`✅`);
  } catch (err) {
    if (err.response && err.response.status >= 200 && err.response.status < 300) {
      success++;
      console.log(`✅ (2xx)`);
    } else {
      failed++;
      console.log(`❌ ${err.response?.status || '?'}`);
    }
  }
  await new Promise(r => setTimeout(r, 2500));
}

console.log(`\n📊 ${success}/${endpoints.length} successful (${failed} failed)`);
