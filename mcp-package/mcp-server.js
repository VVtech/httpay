#!/usr/bin/env node
/**
 * x402 MCP Server for httpay.xyz
 * 
 * Exposes all httpay.xyz endpoints as MCP tools so AI agents can
 * discover and call them natively. Handles the x402 payment flow
 * (402 → pay → retry) transparently.
 * 
 * Usage:
 *   node mcp-server.js
 * 
 * Environment:
 *   X402_PRIVATE_KEY  - Wallet private key for signing x402 payments
 *   HTTPAY_BASE_URL   - Override base URL (default: https://httpay.xyz)
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

const BASE_URL = process.env.HTTPAY_BASE_URL || "https://httpay.xyz";

// ---------------------------------------------------------------------------
// Endpoint catalogue — scraped from httpay.xyz
// ---------------------------------------------------------------------------
const ENDPOINTS = [
  // 🎭 Fun
  { name: "fortune", path: "/api/fortune", desc: "Crypto fortune cookie", price: "$0.10", params: [] },
  { name: "pickup_line", path: "/api/pickup-line", desc: "Crypto/web3 themed pickup lines", price: "$0.10", params: [] },
  { name: "roast", path: "/api/roast", desc: "Get roasted by the blockchain", price: "$0.10", params: [] },
  { name: "roast_my_wallet", path: "/api/roast-my-wallet/{address}", desc: "Roast someone's on-chain activity", price: "$0.15", params: ["address"] },
  { name: "explain_like_im_5", path: "/api/explain-like-im-5/{topic}", desc: "ELI5 any crypto concept", price: "$0.10", params: ["topic"] },
  { name: "rap_battle", path: "/api/rap-battle/{token1}/{token2}", desc: "Rap battle between two tokens", price: "$0.15", params: ["token1", "token2"] },
  { name: "horoscope", path: "/api/horoscope/{sign}", desc: "Crypto-themed daily horoscope", price: "$0.10", params: ["sign"] },
  { name: "name_my_token", path: "/api/name-my-token", desc: "Generate creative token names", price: "$0.10", params: [] },
  { name: "write_whitepaper", path: "/api/write-whitepaper/{idea}", desc: "Generate a parody whitepaper", price: "$0.25", params: ["idea"] },
  { name: "crypto_excuse", path: "/api/crypto-excuse", desc: "Excuse for why you lost money in crypto", price: "$0.10", params: [] },
  { name: "crypto_haiku", path: "/api/crypto-haiku", desc: "Generate a crypto-themed haiku", price: "$0.10", params: [] },
  { name: "shower_thought", path: "/api/shower-thought", desc: "Crypto shower thoughts", price: "$0.10", params: [] },
  { name: "token_obituary", path: "/api/token-obituary/{token}", desc: "Write an obituary for a dead/dying token", price: "$0.15", params: ["token"] },
  { name: "wojak_moment", path: "/api/wojak-moment", desc: "Which Wojak are you today?", price: "$0.10", params: [] },
  { name: "vc_pitch", path: "/api/vc-pitch/{idea}", desc: "Generate a VC pitch for any dumb idea", price: "$0.20", params: ["idea"] },
  { name: "exit_strategy", path: "/api/exit-strategy", desc: "Generate a random crypto exit strategy", price: "$0.10", params: [] },
  { name: "fud_generator", path: "/api/fud-generator/{token}", desc: "Generate FUD about any token", price: "$0.10", params: ["token"] },
  { name: "apology_letter", path: "/api/apology-letter/{token}", desc: "Write an apology to a token you paper-handed", price: "$0.15", params: ["token"] },
  { name: "blockchain_pickup", path: "/api/blockchain-pickup/{chain}", desc: "Pickup lines for specific blockchains", price: "$0.10", params: ["chain"] },
  { name: "degen_name", path: "/api/degen-name", desc: "Generate your degen alter ego name", price: "$0.10", params: [] },
  { name: "motivational_degen", path: "/api/motivational-degen", desc: "Motivational quotes for degens", price: "$0.10", params: [] },
  { name: "conspiracy", path: "/api/conspiracy/{topic}", desc: "Crypto conspiracy theories", price: "$0.15", params: ["topic"] },
  { name: "crypto_insult", path: "/api/crypto-insult", desc: "Get roasted by the blockchain", price: "$0.10", params: [] },
  { name: "breakup_text", path: "/api/breakup-text/{token}", desc: "Write a breakup text to a token", price: "$0.15", params: ["token"] },
  { name: "tweet_generator", path: "/api/tweet-generator/{topic}", desc: "Generate a crypto Twitter banger", price: "$0.10", params: ["topic"] },
  { name: "shill_generator", path: "/api/shill-generator/{token}", desc: "Generate a shill post for any token", price: "$0.15", params: ["token"] },
  { name: "panic_button", path: "/api/panic-button", desc: "Press the crypto panic button", price: "$0.10", params: [] },
  { name: "cope_post", path: "/api/cope-post/{loss}", desc: "Generate a cope post for your losses", price: "$0.15", params: ["loss"] },
  { name: "unpopular_opinion", path: "/api/unpopular-opinion", desc: "Unpopular crypto opinions", price: "$0.10", params: [] },
  { name: "acronym_generator", path: "/api/acronym-generator/{letters}", desc: "Turn any letters into a crypto acronym", price: "$0.10", params: ["letters"] },
  { name: "memecoin_generator", path: "/api/memecoin-generator", desc: "Generate a complete memecoin concept", price: "$0.15", params: [] },
  { name: "defi_jargon_generator", path: "/api/defi-jargon-generator", desc: "Generate fake but believable DeFi jargon", price: "$0.10", params: [] },
  { name: "ser_or_madam", path: "/api/ser-or-madam", desc: "Are you a ser or a madam in crypto?", price: "$0.10", params: [] },
  { name: "one_liner", path: "/api/one-liner", desc: "Random crypto one-liner joke", price: "$0.10", params: [] },

  // 🛠️ Tools
  { name: "gas_oracle", path: "/api/gas-oracle", desc: "Current gas prices across chains (simulated)", price: "$0.25", params: [] },
  { name: "token_lookup", path: "/api/token-lookup/{symbol}", desc: "Token info and stats (simulated)", price: "$0.25", params: ["symbol"] },
  { name: "ens_whois", path: "/api/ens-whois/{name}", desc: "ENS name availability and info", price: "$0.25", params: ["name"] },
  { name: "contract_explain", path: "/api/contract-explain/{address}", desc: "Explain what a contract does (simulated)", price: "$0.35", params: ["address"] },
  { name: "tx_decode", path: "/api/tx-decode/{hash}", desc: "Decode and explain a transaction (simulated)", price: "$0.30", params: ["hash"] },
  { name: "portfolio_grade", path: "/api/portfolio-grade/{address}", desc: "Grade a wallet's portfolio (simulated)", price: "$0.35", params: ["address"] },
  { name: "airdrop_check", path: "/api/airdrop-check/{address}", desc: "Check potential airdrop eligibility (simulated)", price: "$0.30", params: ["address"] },
  { name: "whale_alert", path: "/api/whale-alert", desc: "Recent large transactions (simulated)", price: "$0.25", params: [] },
  { name: "wallet_age", path: "/api/wallet-age/{address}", desc: "Estimate wallet age and activity level", price: "$0.25", params: ["address"] },
  { name: "fee_calculator", path: "/api/fee-calculator/{amount}/{chain}", desc: "Calculate transaction fees for a transfer", price: "$0.25", params: ["amount", "chain"] },
  { name: "impermanent_loss", path: "/api/impermanent-loss/{change}", desc: "Calculate impermanent loss for a given price change", price: "$0.30", params: ["change"] },
  { name: "unit_converter", path: "/api/unit-converter/{amount}/{unit}", desc: "Convert between crypto units (wei, gwei, ETH, etc)", price: "$0.25", params: ["amount", "unit"] },
  { name: "address_checksum", path: "/api/address-checksum/{address}", desc: "Validate and checksum an Ethereum address", price: "$0.25", params: ["address"] },
  { name: "epoch_converter", path: "/api/epoch-converter/{timestamp}", desc: "Convert between epoch and human-readable timestamps", price: "$0.25", params: ["timestamp"] },
  { name: "hex_converter", path: "/api/hex-converter/{value}", desc: "Convert between hex, decimal, and other formats", price: "$0.25", params: ["value"] },
  { name: "rate_my_portfolio", path: "/api/rate-my-portfolio/{holdings}", desc: "Rate your portfolio composition (comma-separated tokens)", price: "$0.35", params: ["holdings"] },
  { name: "gas_worth_it", path: "/api/gas-worth-it/{amount}/{chain}", desc: "Is it worth paying gas for this transaction?", price: "$0.15", params: ["amount", "chain"] },
  { name: "wallet_risk", path: "/api/wallet-risk/{address}", desc: "Wallet risk score via Base RPC (live)", price: "$0.15", params: ["address"] },
  { name: "ens_lookup", path: "/api/ens-lookup/{name}", desc: "Resolve ENS name to Ethereum address (live)", price: "$0.15", params: ["name"] },
  { name: "token_price", path: "/api/token-price/{symbol}", desc: "Live token price in USD from CoinGecko", price: "$0.10", params: ["symbol"] },
  { name: "trending_tokens", path: "/api/trending-tokens", desc: "Top trending tokens from CoinGecko (live)", price: "$0.15", params: [] },
  { name: "gas_compare", path: "/api/gas-compare", desc: "Compare real-time gas costs across 10 chains in USD", price: "$0.25", params: [] },

  // 📊 Analysis
  { name: "market_mood", path: "/api/market-mood", desc: "Current crypto market sentiment analysis", price: "$0.50", params: [] },
  { name: "alpha_report", path: "/api/alpha-report", desc: "Daily alpha/opportunity report", price: "$0.75", params: [] },
  { name: "compare", path: "/api/compare/{token1}/{token2}", desc: "Compare two tokens head-to-head", price: "$0.50", params: ["token1", "token2"] },
  { name: "risk_score", path: "/api/risk-score/{protocol}", desc: "DeFi protocol risk assessment", price: "$0.50", params: ["protocol"] },
  { name: "meme_potential", path: "/api/meme-potential/{token}", desc: "Rate a token's meme potential", price: "$0.50", params: ["token"] },
  { name: "yield_finder", path: "/api/yield-finder", desc: "Find the best yield opportunities (simulated)", price: "$0.50", params: [] },
  { name: "narrative_tracker", path: "/api/narrative-tracker", desc: "Track hot crypto narratives", price: "$0.50", params: [] },
  { name: "portfolio_builder", path: "/api/portfolio-builder/{amount}", desc: "Build a portfolio for a given budget", price: "$0.75", params: ["amount"] },
  { name: "chain_compare", path: "/api/chain-compare/{chain1}/{chain2}", desc: "Compare two blockchains", price: "$0.50", params: ["chain1", "chain2"] },
  { name: "defi_health_check", path: "/api/defi-health-check", desc: "Overall DeFi ecosystem health check", price: "$0.50", params: [] },
  { name: "nft_roast", path: "/api/nft-roast/{collection}", desc: "Roast an NFT collection", price: "$0.50", params: ["collection"] },

  // 🎲 Games
  { name: "coin_flip", path: "/api/coin-flip", desc: "Flip a blockchain-verified* coin", price: "$0.10", params: [] },
  { name: "magic_8ball", path: "/api/magic-8ball/{question}", desc: "Ask the crypto magic 8-ball", price: "$0.10", params: ["question"] },
  { name: "would_you_rather", path: "/api/would-you-rather", desc: "Crypto 'Would You Rather' scenarios", price: "$0.10", params: [] },
  { name: "two_truths_one_lie", path: "/api/two-truths-one-lie", desc: "Two truths and a lie about crypto", price: "$0.10", params: [] },
  { name: "this_or_that", path: "/api/this-or-that", desc: "Quick crypto this-or-that preference poll", price: "$0.10", params: [] },
  { name: "rekt_leaderboard", path: "/api/rekt-leaderboard", desc: "Hall of fame for biggest crypto disasters", price: "$0.25", params: [] },
  { name: "degen_dice", path: "/api/degen-dice", desc: "Roll the degen dice — what happens to your portfolio today?", price: "$0.10", params: [] },
  { name: "crypto_trivia", path: "/api/crypto-trivia", desc: "Random crypto trivia question", price: "$0.10", params: [] },
  { name: "crypto_achievement", path: "/api/crypto-achievement", desc: "Unlock a random crypto achievement", price: "$0.10", params: [] },

  // 🔮 Predictions
  { name: "when_moon", path: "/api/when-moon/{token}", desc: "Predict when a token will moon (not financial advice)", price: "$0.25", params: ["token"] },
  { name: "vibe_check", path: "/api/vibe-check", desc: "Get the current crypto vibe check", price: "$0.15", params: [] },
  { name: "bottom_signal", path: "/api/bottom-signal", desc: "Check if we've hit the bottom", price: "$0.25", params: [] },
  { name: "top_signal", path: "/api/top-signal", desc: "Check if we've hit the top", price: "$0.25", params: [] },
  { name: "zodiac_portfolio", path: "/api/zodiac-portfolio/{sign}", desc: "Portfolio allocation based on your zodiac sign", price: "$0.35", params: ["sign"] },
  { name: "chain_fortune", path: "/api/chain-fortune/{chain}", desc: "Fortune for a specific blockchain", price: "$0.15", params: ["chain"] },

  // 🏗️ Dev
  { name: "solidity_roast", path: "/api/solidity-roast/{code}", desc: "Roast a Solidity function name", price: "$0.25", params: ["code"] },
  { name: "smart_contract_idea", path: "/api/smart-contract-idea", desc: "Generate a random smart contract idea", price: "$0.25", params: [] },
  { name: "gas_golfing_tip", path: "/api/gas-golfing-tip", desc: "Random Solidity gas optimization tip", price: "$0.25", params: [] },
  { name: "audit_bingo", path: "/api/audit-bingo", desc: "Generate an audit bingo card of common vulnerabilities", price: "$0.25", params: [] },
  { name: "dev_excuse", path: "/api/dev-excuse", desc: "Why the smart contract isn't deployed yet", price: "$0.10", params: [] },

  // 🎪 Novelty
  { name: "rate_my_address", path: "/api/rate-my-address/{address}", desc: "Rate an Ethereum address's aesthetic appeal", price: "$0.15", params: ["address"] },
  { name: "blockchain_poem", path: "/api/blockchain-poem/{topic}", desc: "Generate a blockchain-themed poem", price: "$0.15", params: ["topic"] },
  { name: "crypto_band_name", path: "/api/crypto-band-name", desc: "Generate a crypto-themed band name", price: "$0.10", params: [] },
  { name: "crypto_dating_profile", path: "/api/crypto-dating-profile", desc: "Generate a crypto bro dating profile", price: "$0.15", params: [] },
  { name: "what_if", path: "/api/what-if/{amount}/{token}/{date}", desc: "What if you'd invested X in Y on date Z?", price: "$0.25", params: ["amount", "token", "date"] },
  { name: "rename_my_nft", path: "/api/rename-my-nft/{name}", desc: "Get a better name for your NFT", price: "$0.10", params: ["name"] },
  { name: "blockchain_mad_libs", path: "/api/blockchain-mad-libs", desc: "Crypto-themed mad libs story", price: "$0.15", params: [] },
  { name: "crypto_baby_name", path: "/api/crypto-baby-name", desc: "Name your baby after crypto", price: "$0.10", params: [] },
  { name: "crypto_dream_interpreter", path: "/api/crypto-dream-interpreter/{dream}", desc: "Interpret your dream through a crypto lens", price: "$0.15", params: ["dream"] },
  { name: "wen_lambo", path: "/api/wen-lambo/{portfolio_size}", desc: "Calculate when you can afford a Lambo", price: "$0.15", params: ["portfolio_size"] },
  { name: "is_it_a_scam", path: "/api/is-it-a-scam/{name}", desc: "Is this crypto project a scam? (satirical)", price: "$0.15", params: ["name"] },
  { name: "how_early", path: "/api/how-early/{narrative}", desc: "How early are you to a crypto narrative?", price: "$0.15", params: ["narrative"] },
  { name: "protocol_name_generator", path: "/api/protocol-name-generator", desc: "Generate a DeFi protocol name", price: "$0.10", params: [] },
  { name: "wallet_personality", path: "/api/wallet-personality/{address}", desc: "Determine your wallet's personality type", price: "$0.20", params: ["address"] },
  { name: "timelock_message", path: "/api/timelock-message/{hours}", desc: "Get a motivational message locked to a future time", price: "$0.15", params: ["hours"] },

  // 💬 Social
  { name: "discord_bio", path: "/api/discord-bio", desc: "Generate a Discord bio for a crypto person", price: "$0.15", params: [] },
  { name: "twitter_bio", path: "/api/twitter-bio", desc: "Generate a Crypto Twitter bio", price: "$0.15", params: [] },
  { name: "gm", path: "/api/gm", desc: "Get a GM (Good Morning) message", price: "$0.10", params: [] },
  { name: "gn", path: "/api/gn", desc: "Get a GN (Good Night) message", price: "$0.10", params: [] },

  // 📦 L2 Data
  { name: "l2_costs", path: "/api/l2-costs", desc: "Real-time gas costs across 7 L2s in USD", price: "$0.25", params: [] },
  { name: "cheapest_chain", path: "/api/cheapest-chain/{operation}", desc: "Find cheapest L2 for an operation (ethTransfer/erc20Transfer/nftMint/swap)", price: "FREE", params: ["operation"] },
  { name: "gas_chain", path: "/api/gas/{chain}", desc: "Gas cost for a specific chain", price: "FREE", params: ["chain"] },
];

// ---------------------------------------------------------------------------
// x402 payment helper
// ---------------------------------------------------------------------------

/**
 * Attempt to call a httpay.xyz endpoint. If we get a 402, parse the payment
 * requirements header, sign the payment with the configured wallet, and retry.
 * 
 * For now, this does NOT auto-pay — it returns the 402 payment details so the
 * agent/user can decide. To enable auto-pay, set X402_PRIVATE_KEY and
 * uncomment the payment signing logic below.
 */
async function callEndpoint(path) {
  const url = `${BASE_URL}${path}`;

  // First attempt — may return 402
  const res = await fetch(url);

  if (res.ok) {
    const text = await res.text();
    try { return JSON.parse(text); } catch { return { response: text }; }
  }

  if (res.status === 402) {
    // Parse x402 payment requirements from the response
    const paymentDetails = await res.json().catch(() => ({}));
    const payReqHeader = res.headers.get("x-payment") || res.headers.get("x-402-payment");

    // If we have a private key, we could auto-pay here:
    if (process.env.X402_PRIVATE_KEY) {
      // Dynamic import for wallet signing (optional dependency)
      try {
        const { payWithX402 } = await import("./x402-pay.js");
        return await payWithX402(url, paymentDetails, process.env.X402_PRIVATE_KEY);
      } catch {
        // Fall through to manual payment info
      }
    }

    return {
      error: "payment_required",
      status: 402,
      message: `This endpoint requires x402 payment. Send a valid x402 payment header to access it.`,
      url,
      paymentDetails,
      payReqHeader,
      hint: "Set X402_PRIVATE_KEY env var to enable auto-payment, or use an x402 client library."
    };
  }

  return { error: `HTTP ${res.status}`, message: await res.text().catch(() => "") };
}

// ---------------------------------------------------------------------------
// Build MCP server
// ---------------------------------------------------------------------------

const server = new McpServer({
  name: "httpay-x402",
  version: "1.0.0",
});

// Register each endpoint as an MCP tool
for (const ep of ENDPOINTS) {
  // Build zod schema for params
  const shape = {};
  for (const p of ep.params) {
    shape[p] = z.string().describe(`Path parameter: ${p}`);
  }

  const toolDesc = `${ep.desc} | Price: ${ep.price} | GET ${ep.path}`;

  server.tool(
    ep.name,
    toolDesc,
    shape,
    async (args) => {
      // Build the actual path by replacing {param} placeholders
      let path = ep.path;
      for (const p of ep.params) {
        path = path.replace(`{${p}}`, encodeURIComponent(args[p]));
      }

      try {
        const result = await callEndpoint(path);
        return {
          content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
        };
      } catch (err) {
        return {
          content: [{ type: "text", text: `Error: ${err.message}` }],
          isError: true,
        };
      }
    }
  );
}

// ---------------------------------------------------------------------------
// Smithery server exports (for capability scanning and shttp deployment)
// ---------------------------------------------------------------------------

export function createSandboxServer() {
  return server;
}

export default createSandboxServer;

// ---------------------------------------------------------------------------
// Start (only when run directly as CLI, not when imported by Smithery)
// ---------------------------------------------------------------------------

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
  console.error(`httpay-x402 MCP server running (${ENDPOINTS.length} tools)`);
}

// Only start when run directly via CLI (argv[1] contains our script name)
// When Smithery imports this for scanning, argv[1] will be the Smithery CLI path
const isRunDirectly = !!process.argv[1] && (
  process.argv[1].includes('mcp-server') || 
  process.argv[1].includes('httpay-mcp') ||
  process.argv[1].includes('@httpay')
);

if (isRunDirectly) {
  main().catch((err) => {
    console.error("Fatal:", err);
    process.exit(1);
  });
}
