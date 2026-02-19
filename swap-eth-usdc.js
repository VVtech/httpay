/**
 * Swap a tiny amount of ETH for USDC on Base via Uniswap V3 SwapRouter02
 * Just enough to test x402 ($0.01 worth)
 */
import fs from "fs";
import os from "os";
import { createWalletClient, createPublicClient, http, parseEther, encodeFunctionData } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { base } from "viem/chains";

const keystoreJson = fs.readFileSync(os.homedir() + "/.foundry/keystores/alfred-owner", "utf8");
const password = fs.readFileSync(os.homedir() + "/.alfred-pw", "utf8").trim();

import { Wallet } from "ethers";
const wallet = await Wallet.fromEncryptedJson(keystoreJson, password);
const account = privateKeyToAccount(wallet.privateKey);

const publicClient = createPublicClient({ chain: base, transport: http() });
const walletClient = createWalletClient({ account, chain: base, transport: http() });

// Uniswap V3 SwapRouter02 on Base
const SWAP_ROUTER = "0x2626664c2603336E57B271c5C0b26F421741e481";
const WETH = "0x4200000000000000000000000000000000000006";
const USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";

// exactInputSingle: swap 0.0005 ETH (~$1.5) for USDC
const swapAbi = [{
  name: "exactInputSingle",
  type: "function",
  stateMutability: "payable",
  inputs: [{
    type: "tuple",
    components: [
      { name: "tokenIn", type: "address" },
      { name: "tokenOut", type: "address" },
      { name: "fee", type: "uint24" },
      { name: "recipient", type: "address" },
      { name: "amountIn", type: "uint256" },
      { name: "amountOutMinimum", type: "uint256" },
      { name: "sqrtPriceLimitX96", type: "uint160" },
    ],
  }],
  outputs: [{ type: "uint256" }],
}];

const amountIn = parseEther("0.0005"); // ~$1.5 worth of ETH

console.log("🔄 Swapping 0.0005 ETH for USDC on Base via Uniswap V3...");

const hash = await walletClient.writeContract({
  address: SWAP_ROUTER,
  abi: swapAbi,
  functionName: "exactInputSingle",
  args: [{
    tokenIn: WETH,
    tokenOut: USDC,
    fee: 500, // 0.05% pool
    recipient: account.address,
    amountIn,
    amountOutMinimum: 0n, // accept any amount for tiny swap
    sqrtPriceLimitX96: 0n,
  }],
  value: amountIn,
});

console.log(`✅ Swap TX: ${hash}`);
console.log(`🔗 https://basescan.org/tx/${hash}`);

// Wait for confirmation
const receipt = await publicClient.waitForTransactionReceipt({ hash });
console.log(`📦 Block: ${receipt.blockNumber}, Status: ${receipt.status}`);

// Check USDC balance
const balance = await publicClient.readContract({
  address: USDC,
  abi: [{ name: "balanceOf", type: "function", stateMutability: "view", inputs: [{ type: "address" }], outputs: [{ type: "uint256" }] }],
  functionName: "balanceOf",
  args: [account.address],
});
console.log(`💰 USDC Balance: ${Number(balance) / 1e6} USDC`);
