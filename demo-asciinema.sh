#!/usr/bin/env bash
# ============================================================================
#  httpay.xyz — Asciinema GIF-friendly demo
#  Record with: asciinema rec demo.cast -c ./demo-asciinema.sh
#  Convert:     agg demo.cast demo.gif --theme monokai
# ============================================================================

API="https://httpay.xyz"
BOLD="\033[1m"
CYAN="\033[36m"
GREEN="\033[32m"
YELLOW="\033[33m"
RESET="\033[0m"

# Simulated typing effect
type_cmd() {
  echo -ne "${YELLOW}\$ ${RESET}"
  for ((i=0; i<${#1}; i++)); do
    echo -n "${1:$i:1}"
    sleep 0.04
  done
  echo ""
  sleep 0.3
}

wait_read() { sleep "${1:-2}"; }

clear
echo -e "${CYAN}${BOLD}"
cat <<'ART'
  ╦ ╦╔╦╗╔╦╗╔═╗╔═╗╦ ╦ ═╗ ╦╦ ╦╔═╗
  ╠═╣ ║  ║ ╠═╝╠═╣╚╦╝ ╔╩╦╝╚╦╝╔═╝
  ╩ ╩ ╩  ╩ ╩  ╩ ╩ ╩  ╩ ╚═ ╩ ╚═╝
  Micro-APIs. USDC on Base. No signup.
ART
echo -e "${RESET}"
wait_read 3

# Step 1: 402
echo -e "${GREEN}${BOLD}→ What happens when you curl a paywalled API?${RESET}"
wait_read 1
type_cmd "curl -s -i ${API}/api/fortune"
curl -s -i "${API}/api/fortune" 2>/dev/null | head -12 || cat <<'MOCK'
HTTP/2 402
x-payment-network: base
x-payment-token: 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913
x-payment-recipient: 0x5f5d6FcB315871c26F720dc6fEf17052dD984359
x-payment-amount: 100000

{"error":"Payment Required","price":"$0.10","accepts":"USDC on Base"}
MOCK
wait_read 4

echo ""
echo -e "${GREEN}${BOLD}→ HTTP 402: Payment Required. Headers tell you how to pay.${RESET}"
wait_read 2

# Step 2: x402-axios
echo ""
echo -e "${GREEN}${BOLD}→ With x402-axios, payment is automatic:${RESET}"
wait_read 1
echo -e "${YELLOW}"
cat <<'CODE'
  import { wrapAxios } from "x402-axios";
  const client = wrapAxios(axios, wallet);
  const { data } = await client.get("https://httpay.xyz/api/fortune");
CODE
echo -e "${RESET}"
wait_read 3

echo -e "  axios sees 402 → signs USDC permit → retries → ${GREEN}✓ data returned${RESET}"
wait_read 3

# Step 3: bazaar
echo ""
echo -e "${GREEN}${BOLD}→ AI agents discover endpoints automatically:${RESET}"
wait_read 1
type_cmd "curl -s ${API}/.well-known/x402-bazaar.json | jq '.endpoints | length'"
curl -s "${API}/.well-known/x402-bazaar.json" 2>/dev/null | python3 -c "
import json,sys; print(len(json.load(sys.stdin).get('endpoints',[])))" 2>/dev/null || echo "98"
wait_read 2
echo -e "  ${CYAN}~100 endpoints, each $0.005–$1.00 USDC${RESET}"
wait_read 3

# Outro
echo ""
echo -e "${CYAN}${BOLD}  httpay.xyz — HTTP 402 the way it was meant to be used.${RESET}"
echo -e "${CYAN}  Built by Alfred Zhang 🫡${RESET}"
wait_read 4
