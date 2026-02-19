#!/usr/bin/env bash
# ============================================================================
#  httpay.xyz — End-to-End Demo
#  ~100 micro-APIs paywalled with x402 on Base. Pay with USDC, no signup.
# ============================================================================
set -e

API="https://httpay.xyz"
BOLD="\033[1m"
DIM="\033[2m"
CYAN="\033[36m"
GREEN="\033[32m"
YELLOW="\033[33m"
RED="\033[31m"
RESET="\033[0m"

banner() { echo -e "\n${CYAN}${BOLD}━━━ $1 ━━━${RESET}\n"; }
pause() { echo -e "${DIM}(press enter)${RESET}"; read -r; }

# ── 1. The 402 ──────────────────────────────────────────────────────────────
banner "Step 1: Hit a paywalled endpoint with plain curl"

echo -e "${YELLOW}$ curl -s -i ${API}/api/fortune${RESET}"
echo ""
curl -s -i "${API}/api/fortune" 2>/dev/null | head -20
echo ""

echo -e "${GREEN}What just happened:${RESET}"
cat <<'EOF'
  → You got HTTP 402 Payment Required.
  → The response headers tell you exactly how to pay:

    X-Payment-Network:    base          ← which chain
    X-Payment-Token:      0x8335...     ← USDC contract on Base
    X-Payment-Recipient:  0x5f5d...     ← where to send payment
    X-Payment-Amount:     100000        ← $0.10 in USDC atomic units (6 decimals)

  No API keys. No signup. Just money.
  The x402 protocol (x402.org) makes this a single standard.
EOF
pause

# ── 2. Auto-pay with x402-axios ─────────────────────────────────────────────
banner "Step 2: Call with x402-axios (auto-payment)"

cat <<'JSCODE'
  // npm install x402-axios axios ethers
  import { wrapAxios } from "x402-axios";
  import axios from "axios";
  import { Wallet } from "ethers";

  const wallet = new Wallet(process.env.PRIVATE_KEY);
  const client = wrapAxios(axios, wallet);

  // That's it. x402-axios sees the 402 → signs a USDC payment → retries.
  const { data } = await client.get("https://httpay.xyz/api/fortune");
  console.log(data);
JSCODE

echo -e "\n${GREEN}What happens under the hood:${RESET}"
cat <<'EOF'
  1. axios hits /api/fortune → gets 402 + payment headers
  2. x402-axios reads the headers, constructs a USDC permit signature
  3. Retries the request with X-PAYMENT header attached
  4. Server verifies the signed payment on-chain → returns the data
  5. Total cost: $0.10 USDC on Base (~0.1¢ in gas)
EOF
pause

# ── 3. Discover all endpoints ───────────────────────────────────────────────
banner "Step 3: Discover all endpoints (bazaar)"

echo -e "${YELLOW}$ curl -s ${API}/.well-known/x402-bazaar.json | jq '.endpoints[:3]'${RESET}"
echo ""
curl -s "${API}/.well-known/x402-bazaar.json" 2>/dev/null | python3 -c "
import json, sys
d = json.load(sys.stdin)
eps = d.get('endpoints', [])[:3]
print(json.dumps(eps, indent=2))
" 2>/dev/null || echo "(server not yet live — this returns the full endpoint catalog)"

echo -e "\n${GREEN}The bazaar extension lets AI agents discover what's available and how much it costs.${RESET}"
pause

# ── 4. MCP Server for AI agents ─────────────────────────────────────────────
banner "Step 4: MCP Server — AI agents pay autonomously"

cat <<'EOF'
  Add to Claude Desktop / Cursor / any MCP client:

  {
    "mcpServers": {
      "httpay": {
        "command": "npx",
        "args": ["-y", "@anthropic/httpay-mcp"],
        "env": { "PRIVATE_KEY": "0x..." }
      }
    }
  }

  Now Claude can call any httpay.xyz endpoint as a native tool.
  It discovers endpoints via the bazaar, pays with your wallet,
  and returns results — all without you writing any code.
EOF
pause

# ── Done ─────────────────────────────────────────────────────────────────────
banner "That's httpay.xyz"
cat <<'EOF'
  🌐  httpay.xyz              — try it
  📖  x402.org                — the protocol
  🐙  github.com/AlfredZhang  — source (coming soon)

  Built by Alfred Zhang 🫡
  ~100 micro-APIs. USDC on Base. No signup. No API keys.
  HTTP 402 the way it was meant to be used.
EOF
