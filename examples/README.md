# httpay.xyz Gateway Demo Agent

Live, working demos that call the [httpay.xyz Universal API Gateway](https://httpay.xyz/api/gateway) — the fastest way to see it in action.

## What Is httpay.xyz?

**httpay.xyz** is a pay-per-call API marketplace powered by [x402](https://x402.org) — the HTTP extension for machine-to-machine micropayments.

- **57+ services proxied** through a single gateway (GitHub, OpenAI, Stripe, weather, blockchain RPCs, DeFi data…)
- **$0.001–$0.005 USDC per request** — paid automatically, no billing setup
- **No API keys, no accounts, no subscriptions** — just a Base wallet
- **Works anywhere**: browsers, CLIs, AI agents, CI pipelines

```
GET /api/gateway/{service}/{path}   →   upstream API response
```

Payment is handled by any **x402-compatible client**:
- JavaScript: [`x402-fetch`](https://www.npmjs.com/package/x402-fetch) / [`x402-axios`](https://www.npmjs.com/package/x402-axios)
- Python: [`x402-requests`](https://pypi.org/project/x402-requests/)
- MCP (AI agents): `npx @httpay/mcp`

---

## Demo Scripts

Both scripts run **demo mode** (`?demo=true`) — completely free, no wallet required.  
They hit 5 real API services through the gateway and print a formatted agent report.

### What each step does

| Step | Service | Endpoint | Auth needed? |
|------|---------|----------|-------------|
| 1 | Gateway | `GET /api/gateway` | None |
| 2 | Wikipedia | `GET /api/gateway/wikipedia/page/summary/Bitcoin` | None |
| 3 | NWS Weather | `GET /api/gateway/weather/points/39.7456,-104.9994` | None |
| 4 | Base RPC | `POST /api/gateway/eth-base/rpc` (eth_blockNumber) | None |
| 5 | DefiLlama | `GET /api/gateway/defillama/tvl/aave` | None |

---

## Python

**Requirements:** Python 3.6+ with zero external dependencies (uses `urllib` + `json` from the standard library).

```bash
python3 gateway-demo-agent.py
```

**Sample output:**

```
╔══════════════════════════════════════════════════════════╗
║        httpay.xyz  —  Universal API Gateway Demo         ║
║  Pay USDC per call • No signup • 57+ services • x402     ║
╚══════════════════════════════════════════════════════════╝

  Running demo at 2026-02-23 12:00:00 UTC
  Mode: DEMO (?demo=true) — free, no payment required

════════════════════════════════════════════════════════════
  STEP 1 — Service Discovery
════════════════════════════════════════════════════════════

  ⟶  [GET] https://httpay.xyz/api/gateway
     └─ Fetching gateway catalogue

  ✓ Gateway online (312ms)
     Total services  : 57
     Total endpoints : ~5804+
     No-auth services: coingecko, defillama, eth-ankr, ...

...

╔══════════════════════════════════════════════════════════╗
║                    AGENT REPORT                          ║
╚══════════════════════════════════════════════════════════╝

  🌐 GATEWAY
     57 services · ~5804+ endpoints

  ₿  BITCOIN  (Decentralized digital cryptocurrency)
     Bitcoin is the first decentralized cryptocurrency...

  🌤  WEATHER — Edgewater, CO
     Timezone: America/Denver
     Sunrise: 2026-02-23T06:39:47-07:00  |  Sunset: ...

  ⛓   BASE CHAIN
     Latest block: #42,661,739  (0x28b4d4b)

  📊 DEFI — Aave
     TVL: $16.28B USD
```

---

## Node.js

**Requirements:** Node.js 18+ (uses built-in `fetch`, zero npm packages).

```bash
node gateway-demo-agent.js
```

Output is identical to the Python version.

---

## Going Live (x402 Payments)

Once you've seen the demo, here's how to use it for real:

### JavaScript / TypeScript

```js
import { wrapFetchWithPayment } from "x402-fetch";
import { privateKeyToAccount } from "viem/accounts";

// Your Base wallet with some USDC
const account = privateKeyToAccount(process.env.PRIVATE_KEY);
const fetch402 = wrapFetchWithPayment(fetch, { account });

// Same request, now with automatic payment — no ?demo=true needed
const res = await fetch402("https://httpay.xyz/api/gateway/wikipedia/page/summary/Bitcoin");
const data = await res.json();
```

### Python

```python
import x402_requests as requests

session = requests.Session(private_key=os.environ["PRIVATE_KEY"])

# Same URL, no ?demo=true — payment handled automatically
r = session.get("https://httpay.xyz/api/gateway/weather/points/39.7456,-104.9994")
print(r.json())
```

### AI Agent via MCP

Add this to your Claude / Cursor / Cline config:

```json
{
  "mcpServers": {
    "httpay": {
      "command": "npx",
      "args": ["@httpay/mcp"],
      "env": {
        "PRIVATE_KEY": "0x..."
      }
    }
  }
}
```

The MCP server exposes every gateway service as a tool the AI can call.

---

## Auth-Required Services

For services like GitHub, OpenAI, or Stripe, pass your API key:

```bash
curl -H "X-Upstream-Token: ghp_yourtoken" \
     "https://httpay.xyz/api/gateway/github/user/repos?demo=true"
```

The gateway never stores your token — it's forwarded in-flight and discarded.

---

## Links

- **Gateway catalogue**: https://httpay.xyz/api/gateway
- **Agent context** (for AI agents): https://httpay.xyz/agent.md
- **Documentation**: https://httpay.xyz
- **x402 spec**: https://x402.org
