# httpay.xyz — Agent Context File

> Paste this file into your agent's context to learn how to use httpay.xyz programmatically.  
> Source: https://httpay.xyz/agent.md | Updated: 2026-02

## What is httpay?

httpay.xyz is a **pay-per-call API marketplace** built for AI agents.

- **287 native endpoints** — DeFi, token intel, MEV risk, yield analysis, smart-money profiling, gas, blockchain analytics
- **Universal API Gateway** — proxy 37 major third-party APIs (~9,700 upstream endpoints) with a single x402 payment
- **No signup, no API keys required** — pay with USDC on Base via x402 protocol
- **ERC-8004 registered** — on-chain agent identity #18032

---

## Payment: x402 Protocol

httpay uses x402 — an HTTP extension where servers return `402 Payment Required` and clients attach micropayments in request headers.

**Payment details:**
- Network: Base (chain ID 8453)
- Asset: USDC — `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`
- Pay-to: `0x5f5d6FcB315871c26F720dc6fEf17052dD984359`
- Facilitator: `https://api.cdp.coinbase.com/platform/v2/x402`
- Price range: $0.001–$0.05 per call

**x402 flow:**
1. `GET https://httpay.xyz/api/<endpoint>`
2. Server responds `402` with `X-PAYMENT-RESPONSE` header containing payment requirements
3. Client signs USDC `transferWithAuthorization` (EIP-3009) and re-requests with `X-PAYMENT: <payload>`
4. Server verifies + settles payment, returns the data

**Recommended clients:**
- TypeScript: `x402-fetch`, `x402-axios` (npm)
- MCP: `npx @httpay/mcp` — no x402 code needed, tool-call interface

---

## Demo Mode (Free Testing)

Append `?demo=true` to any endpoint to get a free sample response (no payment required).

```bash
curl "https://httpay.xyz/api/fortune?demo=true"
curl "https://httpay.xyz/api/gateway/weather/points/39.7456,-104.9994?demo=true"
curl "https://httpay.xyz/api/token-price/ETH?demo=true"
```

---

## ⭐ Universal API Gateway

The Gateway is httpay's most powerful feature. One x402 payment buys you a proxied request to any of 37 major APIs.

### Pattern
```
GET  https://httpay.xyz/api/gateway/{service}/{path}
POST https://httpay.xyz/api/gateway/{service}/{path}
```

### Authentication for upstream services
- Services requiring API keys: pass your own key via `X-Upstream-Token: <your-key>`
- Public services (weather, wikipedia, blockchain RPCs): no upstream auth needed

### Gateway pricing
- Most services: $0.001 per request
- Premium AI services (openai, openrouter): $0.003–$0.005 per request
- Cloud providers (cloudflare, digitalocean): $0.002 per request

### Example curl commands

```bash
# 1. US Weather — no auth needed
curl -H "X-PAYMENT: <x402_payload>" \
  "https://httpay.xyz/api/gateway/weather/points/39.7456,-104.9994"

# 2. GitHub — bring your own token
curl -H "X-PAYMENT: <x402_payload>" \
     -H "X-Upstream-Token: ghp_yourGithubToken" \
  "https://httpay.xyz/api/gateway/github/users/octocat/repos"

# 3. Wikipedia — no auth needed
curl -H "X-PAYMENT: <x402_payload>" \
  "https://httpay.xyz/api/gateway/wikipedia/summary/Bitcoin"

# 4. Sentry — bearer token
curl -H "X-PAYMENT: <x402_payload>" \
     -H "X-Upstream-Token: yourSentryAuthToken" \
  "https://httpay.xyz/api/gateway/sentry/projects/"

# 5. Base RPC — JSON-RPC POST, no auth
curl -X POST \
     -H "X-PAYMENT: <x402_payload>" \
     -H "Content-Type: application/json" \
     -d '{"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":1}' \
  "https://httpay.xyz/api/gateway/eth-base/"

# 6. OpenAI via gateway — bring your own key
curl -X POST \
     -H "X-PAYMENT: <x402_payload>" \
     -H "X-Upstream-Token: sk-yourOpenAIKey" \
     -H "Content-Type: application/json" \
     -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Hello"}]}' \
  "https://httpay.xyz/api/gateway/openai/chat/completions"

# 7. Demo mode (free, no payment)
curl "https://httpay.xyz/api/gateway/petstore/pet/findByStatus?status=available&demo=true"
```

### Gateway Discovery
```bash
# List all 37 services with pricing, auth type, endpoint counts
curl "https://httpay.xyz/api/gateway"
```

---

## Gateway Services (37)

| Key | Description | Category | Auth | Price |
|---|---|---|---|---|
| github | GitHub v3 REST API (~1,080 endpoints) | Developer Tools | token | $0.001 |
| cloudflare | Cloudflare API (~2,591 endpoints) | Cloud | bearer | $0.002 |
| gitlab | GitLab API (~72 endpoints) | Developer Tools | bearer | $0.001 |
| vercel | Vercel API (~231 endpoints) | Developer Tools | bearer | $0.001 |
| postman | Postman API | Developer Tools | apikey | $0.001 |
| discord | Discord HTTP API (~227 endpoints) | Communication | bot | $0.001 |
| slack | Slack Web API (~174 endpoints) | Communication | bearer | $0.001 |
| twilio | Twilio REST API | Communication | basic | $0.002 |
| resend | Resend email API | Email | bearer | $0.001 |
| digitalocean | DigitalOcean API (~545 endpoints) | Cloud | bearer | $0.002 |
| flyio | Fly.io Machines API | Cloud | bearer | $0.001 |
| render | Render API | Cloud | bearer | $0.001 |
| pagerduty | PagerDuty API (~390 endpoints) | DevOps | token | $0.001 |
| sentry | Sentry API (~212 endpoints) | Monitoring | bearer | $0.001 |
| datadog | Datadog API | Monitoring | apikey | $0.002 |
| circleci | CircleCI API | DevOps | token | $0.001 |
| huggingface | Hugging Face Hub API (~203 endpoints) | AI/ML | bearer | $0.001 |
| openai | OpenAI API | AI/ML | bearer | $0.005 |
| openrouter | OpenRouter API | AI/ML | bearer | $0.003 |
| notion | Notion API | Productivity | bearer | $0.001 |
| asana | Asana API | Productivity | bearer | $0.001 |
| jira | Jira Cloud API | Productivity | basic | $0.001 |
| stripe | Stripe API | Payments | basic | $0.002 |
| spotify | Spotify Web API | Media | bearer | $0.001 |
| supabase | Supabase API | Database | bearer | $0.001 |
| turso | Turso Platform API | Database | bearer | $0.001 |
| neon | Neon API | Database | bearer | $0.001 |
| weather | US Weather (NWS) API (~60 endpoints) | Data | none | $0.001 |
| wikipedia | Wikimedia REST API | Data | none | $0.001 |
| petstore | Swagger Petstore demo (~19 endpoints) | Demo | none | $0.001 |
| eth-ankr | Ethereum RPC via Ankr | Blockchain RPC | none | $0.001 |
| eth-cloudflare | Ethereum RPC via Cloudflare | Blockchain RPC | none | $0.001 |
| eth-publicnode | Ethereum RPC via PublicNode | Blockchain RPC | none | $0.001 |
| eth-base | Base Mainnet RPC | Blockchain RPC | none | $0.001 |
| eth-optimism | Optimism Mainnet RPC | Blockchain RPC | none | $0.001 |
| eth-arbitrum | Arbitrum One RPC | Blockchain RPC | none | $0.001 |
| eth-polygon | Polygon PoS RPC | Blockchain RPC | none | $0.001 |

---

## Top Native Endpoints

### Quick wins (cheap + high value)
```bash
# Token price — $0.005
GET /api/token-price/ETH

# Trending tokens on Base — $0.010
GET /api/trending-tokens-base

# Gas optimizer — $0.010
GET /api/gas-optimizer

# Market mood (Fear & Greed) — $0.020
GET /api/market-mood

# Wallet risk score — $0.008
GET /api/wallet-risk/0xYourAddress

# DeFi yields on Base — $0.010
GET /api/defi-yields
```

### Deep intelligence (higher price, more data)
```bash
# Full token intel report — $0.040
GET /api/token-intel/0xTokenAddress

# Copy-trade analysis for a wallet — $0.030
GET /api/copy-trade/0xWalletAddress

# On-chain PnL — $0.030
GET /api/profit-loss/0xWalletAddress

# Contract security audit — $0.050
GET /api/contract-audit-scanner?address=0xContract

# x402 ecosystem stats (exclusive) — $0.050
GET /api/x402-stats
```

---

## MCP Integration (Recommended)

The httpay MCP server exposes all endpoints as callable tools. No x402 code needed — the server handles payments automatically.

```json
{
  "mcpServers": {
    "httpay": {
      "command": "npx",
      "args": ["@httpay/mcp"]
    }
  }
}
```

After adding to your MCP config, you can call tools like:
- `httpay_token_price` — get token price
- `httpay_gateway` — proxy any gateway service
- `httpay_token_intel` — full token intelligence report

---

## Discovery Endpoints

| URL | Description |
|---|---|
| https://httpay.xyz/agent.md | This file — paste into agent context |
| https://httpay.xyz/llms.txt | Human+AI readable summary |
| https://httpay.xyz/llms-full.txt | Full endpoint list with pricing |
| https://httpay.xyz/openapi.yaml | OpenAPI 3.0 spec |
| https://httpay.xyz/api/gateway | Live gateway service catalog (JSON) |
| https://httpay.xyz/.well-known/x402 | x402scan discovery document |
| https://httpay.xyz/.well-known/x402-bazaar.json | x402 Bazaar catalog |
| https://httpay.xyz/.well-known/agent-capabilities.json | Full capability manifest |
| https://httpay.xyz/.well-known/agent-registration.json | ERC-8004 #18032 registration |
| https://httpay.xyz/agent-quickstart.json | One-file bootstrap for agents |

---

## Health Check
```bash
curl https://httpay.xyz/health
# → { "status": "ok", "endpoints": 287, "gatewayServices": 37 }
```
