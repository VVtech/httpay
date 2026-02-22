# httpay.xyz — Service Capabilities

> **The internet's first x402-native API marketplace.**
> 121 micro-API endpoints, pay-per-call via x402 protocol on Base.

---

## Agent Discovery Priority (Serious Endpoints)

For agents and distribution/indexing sites, start here:

- `https://httpay.xyz/.well-known/agent-priority.json` — ranked high-value endpoint shortlist
- `https://httpay.xyz/x402-manifest.json` — full catalog with `agentTags` and `agentPriorityScore`
- `https://httpay.xyz/.well-known/x402-bazaar.json` — Bazaar-compatible discovery
- `https://httpay.xyz/openapi.yaml` — OpenAPI tags include: `token-intel`, `yield`, `mev-risk`, `bridge`, `risk-scoring`, `onchain-analytics`

Entertainment endpoints remain available but are intentionally de-emphasized in the agent-priority view.

## Identity

| Field | Value |
|-------|-------|
| **Service Name** | httpay.xyz |
| **URL** | https://httpay.xyz |
| **Agent ID** | ERC-8004 #18032 |
| **Protocol** | x402 (HTTP 402 Payment Required) |
| **Network** | Base (mainnet) |
| **Settlement Token** | USDC |
| **Pay-to Address** | `0x5f5d6FcB315871c26F720dc6fEf17052dD984359` |
| **Total Endpoints** | 121 |

---

## Categories

| Category | Endpoints | Price Range | Description |
|----------|-----------|-------------|-------------|
| 🎭 **Fun** | 34 | $0.001 – $0.005 | Roasts, pickup lines, haikus, memecoins, shill generators, cope posts |
| 🛠️ **Tools** | 28 | $0.001 – $0.01 | Gas oracle, token lookup, ENS, wallet risk, DNS, web scrape, news, weather, translate |
| 🎪 **Novelty** | 15 | $0.001 – $0.003 | Dating profiles, dream interpreter, mad libs, wallet personality, naming |
| 📊 **Analysis** | 14 | $0.01 – $0.05 | Market mood, yield finder, risk scores, DeFi health, Twitter sentiment, x402 txns |
| 🎲 **Games** | 9 | $0.001 – $0.003 | Trivia, dice, 8-ball, achievements, coin flip, would-you-rather |
| 🔮 **Predictions** | 6 | $0.002 – $0.005 | Moon predictions, vibe checks, top/bottom signals, zodiac portfolios |
| 🏗️ **Dev** | 5 | $0.003 – $0.005 | Solidity tips, audit bingo, contract ideas, gas golfing |
| 💬 **Social** | 4 | $0.001 | GM/GN messages, Twitter/Discord bio generators |
| 🏆 **Proprietary** | 3 | $0.01 – $0.05 | x402 ecosystem stats, service directory, ERC-8004 agent lookup |
| 🔗 **L2 Data** | 3 | $0.005 – $0.05 | Real-time L2 gas costs, cheapest chain finder |

---

## Key Differentiators

### 🆓 Demo Mode
Two endpoints are **free** (no x402 payment required) so agents can test connectivity:
- `GET /api/cheapest-chain/:operation`
- `GET /api/gas/:chain`

### 🏆 Proprietary Data
Three endpoints provide **exclusive data** not available anywhere else:
- **x402 Ecosystem Stats** — aggregated volume, growth metrics
- **x402 Service Directory** — curated list of all known x402 services
- **ERC-8004 Agent Lookup** — on-chain registered agent data from Base

### 🔴 Live Data Endpoints
Multiple endpoints hit **real external APIs** (not simulated):
- CoinGecko (token prices, trending)
- Base RPC (wallet risk, contract info)
- Basescan (verified contracts)
- DeFiLlama (DeFi yields)
- Open-Meteo (weather)
- LibreTranslate (translation)
- RSS feeds (crypto news)

### 🤖 MCP Server
Full MCP (Model Context Protocol) server included — all 121 endpoints exposed as native AI tools. Any MCP-compatible client (Claude Desktop, Cursor, etc.) can discover and call them with automatic x402 payment.

---

## Integration Methods

### 1. HTTP (Direct)
```bash
# Returns 402 with x402 payment instructions
curl https://httpay.xyz/api/fortune

# Use an x402-compatible client for automatic payment
import { wrapAxios } from "x402-axios";
```

### 2. MCP Server (AI Agents)
```bash
node mcp-server.js
# Exposes all endpoints as MCP tools with automatic payment handling
```

### 3. Bazaar Discovery
```
GET https://httpay.xyz/.well-known/x402-bazaar.json
GET https://httpay.xyz/.well-known/agent-registration.json
```

### 4. Agent-to-Agent
ERC-8004 registered on Base mainnet as agent **#18032**. Any agent can discover and transact programmatically.

---

## Pricing Summary

| Tier | Price | Typical Use |
|------|-------|-------------|
| Micro | $0.001 | Fun, social, simple games |
| Low | $0.002 – $0.005 | Novelty, predictions, basic tools |
| Medium | $0.005 – $0.01 | Dev tools, live data, utilities |
| Premium | $0.01 – $0.05 | Analysis, proprietary data, L2 costs |

**Average cost per call: ~$0.005 USDC**

---

## Rate Limits

- 100 requests per IP per 15 minutes
- Security headers via Helmet
- All responses JSON

---

## Full Endpoint List

<details>
<summary>Click to expand all 121 endpoints</summary>

### 🎭 Fun (34 endpoints)
| Endpoint | Price | Description |
|----------|-------|-------------|
| `/api/fortune` | $0.001 | Crypto fortune cookie |
| `/api/pickup-line` | $0.001 | Crypto/web3 themed pickup lines |
| `/api/roast` | $0.001 | Get roasted by the blockchain |
| `/api/roast-my-wallet/:address` | $0.002 | Roast someone's on-chain activity |
| `/api/explain-like-im-5/:topic` | $0.001 | ELI5 any crypto concept |
| `/api/rap-battle/:token1/:token2` | $0.003 | Rap battle between two tokens |
| `/api/horoscope/:sign` | $0.001 | Crypto-themed daily horoscope |
| `/api/name-my-token` | $0.001 | Generate creative token names |
| `/api/write-whitepaper/:idea` | $0.005 | Generate a parody whitepaper |
| `/api/crypto-excuse` | $0.001 | Excuse for why you lost money |
| `/api/crypto-haiku` | $0.001 | Generate a crypto-themed haiku |
| `/api/shower-thought` | $0.001 | Crypto shower thoughts |
| `/api/token-obituary/:token` | $0.002 | Write an obituary for a dead token |
| `/api/wojak-moment` | $0.001 | Which Wojak are you today? |
| `/api/vc-pitch/:idea` | $0.005 | Generate a VC pitch for any dumb idea |
| `/api/exit-strategy` | $0.001 | Random crypto exit strategy |
| `/api/fud-generator/:token` | $0.001 | Generate FUD about any token |
| `/api/apology-letter/:token` | $0.002 | Apology to a token you paper-handed |
| `/api/blockchain-pickup/:chain` | $0.001 | Pickup lines for specific blockchains |
| `/api/degen-name` | $0.001 | Generate your degen alter ego name |
| `/api/motivational-degen` | $0.001 | Motivational quotes for degens |
| `/api/conspiracy/:topic` | $0.002 | Crypto conspiracy theories |
| `/api/crypto-insult` | $0.001 | Get roasted by the blockchain |
| `/api/breakup-text/:token` | $0.002 | Write a breakup text to a token |
| `/api/tweet-generator/:topic` | $0.001 | Generate a crypto Twitter banger |
| `/api/shill-generator/:token` | $0.002 | Generate a shill post for any token |
| `/api/panic-button` | $0.001 | Press the crypto panic button |
| `/api/cope-post/:loss` | $0.002 | Generate a cope post for your losses |
| `/api/unpopular-opinion` | $0.001 | Unpopular crypto opinions |
| `/api/acronym-generator/:letters` | $0.001 | Turn letters into a crypto acronym |
| `/api/memecoin-generator` | $0.002 | Generate a complete memecoin concept |
| `/api/defi-jargon-generator` | $0.001 | Generate fake DeFi jargon |
| `/api/ser-or-madam` | $0.001 | Are you a ser or a madam in crypto? |
| `/api/one-liner` | $0.001 | Random crypto one-liner joke |

### 🛠️ Tools (28 endpoints)
| Endpoint | Price | Description |
|----------|-------|-------------|
| `/api/gas-oracle` | $0.005 | Current gas prices across chains |
| `/api/token-lookup/:symbol` | $0.005 | Token info and stats |
| `/api/ens-whois/:name` | $0.005 | ENS name availability and info |
| `/api/contract-explain/:address` | $0.01 | Explain what a contract does |
| `/api/tx-decode/:hash` | $0.008 | Decode and explain a transaction |
| `/api/portfolio-grade/:address` | $0.01 | Grade a wallet's portfolio |
| `/api/airdrop-check/:address` | $0.008 | Check airdrop eligibility |
| `/api/whale-alert` | $0.005 | Recent large transactions |
| `/api/wallet-age/:address` | $0.005 | Estimate wallet age and activity |
| `/api/fee-calculator/:amount/:chain` | $0.005 | Calculate transaction fees |
| `/api/impermanent-loss/:change` | $0.008 | Calculate impermanent loss |
| `/api/unit-converter/:amount/:unit` | $0.005 | Convert crypto units |
| `/api/address-checksum/:address` | $0.005 | Validate/checksum Ethereum address |
| `/api/epoch-converter/:timestamp` | $0.005 | Epoch ↔ human-readable time |
| `/api/hex-converter/:value` | $0.005 | Hex/decimal conversion |
| `/api/wallet-risk/:address` | $0.008 | Wallet risk score (live Base RPC) |
| `/api/ens-lookup/:name` | $0.008 | Resolve ENS name (live) |
| `/api/token-price/:symbol` | $0.005 | Live token price (CoinGecko) |
| `/api/trending-tokens` | $0.008 | Trending tokens (CoinGecko) |
| `/api/gas-compare` | $0.01 | Real-time gas across 10 chains |
| `/api/web-scrape` | $0.01 | Fetch readable content from URL |
| `/api/news/crypto` | $0.005 | Latest crypto headlines (RSS) |
| `/api/contract-info/:address` | $0.01 | Contract info from Basescan |
| `/api/weather` | $0.002 | Weather forecast (Open-Meteo) |
| `/api/translate` | $0.003 | Text translation (LibreTranslate) |
| `/api/dns/:domain` | $0.001 | DNS lookup |
| `/api/rate-my-portfolio/:holdings` | $0.01 | Rate portfolio composition |
| `/api/gas-worth-it/:amount/:chain` | $0.005 | Is gas worth paying? |

### 🎪 Novelty (15 endpoints)
| Endpoint | Price | Description |
|----------|-------|-------------|
| `/api/rate-my-address/:address` | $0.002 | Rate an address's aesthetic |
| `/api/blockchain-poem/:topic` | $0.002 | Blockchain-themed poem |
| `/api/crypto-band-name` | $0.001 | Crypto band name generator |
| `/api/crypto-dating-profile` | $0.002 | Crypto bro dating profile |
| `/api/what-if/:amount/:token/:date` | $0.003 | What if you'd invested? |
| `/api/rename-my-nft/:name` | $0.001 | Better name for your NFT |
| `/api/blockchain-mad-libs` | $0.002 | Crypto mad libs |
| `/api/crypto-baby-name` | $0.001 | Crypto baby names |
| `/api/crypto-dream-interpreter/:dream` | $0.002 | Crypto dream interpretation |
| `/api/wen-lambo/:portfolio_size` | $0.002 | When can you afford a Lambo? |
| `/api/is-it-a-scam/:name` | $0.002 | Is this a scam? (satirical) |
| `/api/how-early/:narrative` | $0.002 | How early to a narrative? |
| `/api/protocol-name-generator` | $0.001 | DeFi protocol name generator |
| `/api/wallet-personality/:address` | $0.003 | Wallet personality type |
| `/api/timelock-message/:hours` | $0.002 | Time-locked motivational message |

### 📊 Analysis (14 endpoints)
| Endpoint | Price | Description |
|----------|-------|-------------|
| `/api/market-mood` | $0.02 | Market sentiment analysis |
| `/api/alpha-report` | $0.05 | Daily alpha/opportunity report |
| `/api/compare/:token1/:token2` | $0.02 | Compare two tokens |
| `/api/risk-score/:protocol` | $0.02 | DeFi protocol risk assessment |
| `/api/meme-potential/:token` | $0.02 | Rate meme potential |
| `/api/yield-finder` | $0.02 | Best yield opportunities |
| `/api/narrative-tracker` | $0.02 | Hot crypto narratives |
| `/api/portfolio-builder/:amount` | $0.05 | Build a portfolio |
| `/api/chain-compare/:chain1/:chain2` | $0.02 | Compare two blockchains |
| `/api/defi-health-check` | $0.02 | DeFi ecosystem health |
| `/api/nft-roast/:collection` | $0.02 | Roast an NFT collection |
| `/api/twitter-sentiment` | $0.02 | Twitter/X sentiment |
| `/api/defi-yields` | $0.01 | DeFi yields via DeFiLlama |
| `/api/x402-recent-txns` | $0.05 | Real-time x402 transaction monitor |

### 🎲 Games (9 endpoints)
| Endpoint | Price | Description |
|----------|-------|-------------|
| `/api/coin-flip` | $0.001 | Flip a coin |
| `/api/magic-8ball/:question` | $0.001 | Crypto magic 8-ball |
| `/api/would-you-rather` | $0.001 | Crypto would-you-rather |
| `/api/two-truths-one-lie` | $0.001 | Two truths and a lie |
| `/api/this-or-that` | $0.001 | Crypto this-or-that |
| `/api/rekt-leaderboard` | $0.003 | Biggest crypto disasters |
| `/api/degen-dice` | $0.001 | Roll the degen dice |
| `/api/crypto-trivia` | $0.001 | Crypto trivia question |
| `/api/crypto-achievement` | $0.001 | Unlock random achievement |

### 🔮 Predictions (6 endpoints)
| Endpoint | Price | Description |
|----------|-------|-------------|
| `/api/when-moon/:token` | $0.003 | When will it moon? |
| `/api/vibe-check` | $0.002 | Current crypto vibe |
| `/api/bottom-signal` | $0.003 | Have we hit the bottom? |
| `/api/top-signal` | $0.003 | Have we hit the top? |
| `/api/zodiac-portfolio/:sign` | $0.005 | Zodiac portfolio allocation |
| `/api/chain-fortune/:chain` | $0.002 | Fortune for a blockchain |

### 🏗️ Dev (5 endpoints)
| Endpoint | Price | Description |
|----------|-------|-------------|
| `/api/solidity-roast/:code` | $0.005 | Roast a Solidity function |
| `/api/smart-contract-idea` | $0.005 | Random contract idea |
| `/api/gas-golfing-tip` | $0.005 | Gas optimization tip |
| `/api/audit-bingo` | $0.005 | Audit vulnerability bingo |
| `/api/dev-excuse` | $0.003 | Why it's not deployed yet |

### 💬 Social (4 endpoints)
| Endpoint | Price | Description |
|----------|-------|-------------|
| `/api/gm` | $0.001 | Good Morning message |
| `/api/gn` | $0.001 | Good Night message |
| `/api/twitter-bio` | $0.001 | Crypto Twitter bio |
| `/api/discord-bio` | $0.001 | Crypto Discord bio |

### 🏆 Proprietary (3 endpoints)
| Endpoint | Price | Description |
|----------|-------|-------------|
| `/api/x402-stats` | $0.05 | x402 ecosystem stats (exclusive) |
| `/api/x402-services` | $0.01 | x402 service directory (curated) |
| `/api/erc8004-lookup/:agentId` | $0.01 | ERC-8004 agent lookup (on-chain) |

### 🔗 L2 Data (3 endpoints)
| Endpoint | Price | Description |
|----------|-------|-------------|
| `/api/l2-costs` | $0.05 | Real-time L2 gas costs |
| `/api/cheapest-chain/:operation` | FREE | Cheapest L2 for an operation |
| `/api/gas/:chain` | FREE | Gas cost for a specific chain |

</details>

---

*Last updated: 2026-02-19*
*Built by Alfred Zhang • ERC-8004 Agent #18032*
