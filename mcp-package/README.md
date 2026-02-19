# @alfredz0x/httpay-mcp

MCP server for [httpay.xyz](https://httpay.xyz) — exposes 90+ crypto API endpoints as MCP tools with x402 micropayment support.

## Quick Start

```bash
npx @alfredz0x/httpay-mcp
```

### Claude Desktop / Cursor

Add to your MCP config:

```json
{
  "mcpServers": {
    "httpay": {
      "command": "npx",
      "args": ["@alfredz0x/httpay-mcp"],
      "env": {
        "X402_PRIVATE_KEY": "your-wallet-private-key"
      }
    }
  }
}
```

## Environment Variables

| Variable | Description |
|---|---|
| `X402_PRIVATE_KEY` | Wallet private key for auto-paying x402 endpoints |
| `HTTPAY_BASE_URL` | Override base URL (default: `https://httpay.xyz`) |

## What's Included

90+ tools across categories:
- 🎭 **Fun** — fortunes, roasts, pickup lines, rap battles
- 🛠️ **Tools** — gas oracle, token lookup, ENS, unit converter
- 📊 **Analysis** — market mood, alpha reports, risk scores
- 🎲 **Games** — coin flip, magic 8-ball, trivia
- 🔮 **Predictions** — when moon, vibe check, zodiac portfolio
- 🏗️ **Dev** — Solidity roast, gas golfing tips, audit bingo
- 📦 **L2 Data** — real-time gas costs across L2s

## License

MIT
