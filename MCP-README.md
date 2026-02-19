# httpay x402 MCP Server 🤖

An [MCP (Model Context Protocol)](https://modelcontextprotocol.io) server that exposes all ~100 [httpay.xyz](https://httpay.xyz) endpoints as native AI tools. Your AI agent can discover and call crypto APIs — with automatic x402 micropayment handling.

## What It Does

- Registers every httpay.xyz endpoint as an MCP tool (fortune cookies, gas oracles, token lookups, market analysis, and more)
- Handles the x402 payment flow transparently: `402 → sign → retry`
- Works with any MCP-compatible client (Claude Desktop, Cursor, custom agents)

## Install

```bash
cd x402-server
npm install
```

Dependencies are already in `package.json` (`@modelcontextprotocol/sdk`, `zod`).

## Configure

| Variable | Required | Description |
|---|---|---|
| `X402_PRIVATE_KEY` | For auto-pay | Wallet private key for signing x402 USDC payments on Base |
| `HTTPAY_BASE_URL` | No | Override base URL (default: `https://httpay.xyz`) |

Without `X402_PRIVATE_KEY`, the server still works — it returns payment details on 402 responses instead of auto-paying.

## Run

```bash
node mcp-server.js
```

The server communicates over stdio (stdin/stdout), as MCP requires.

## Usage with Claude Desktop

Add to your `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "httpay": {
      "command": "node",
      "args": ["/path/to/x402-server/mcp-server.js"],
      "env": {
        "X402_PRIVATE_KEY": "your-private-key-here"
      }
    }
  }
}
```

Then ask Claude things like:
- "Get me a crypto fortune cookie"
- "What's the current gas price across chains?"
- "Compare ETH and SOL"
- "Roast my wallet 0x..."

## Usage with Cursor

Add to `.cursor/mcp.json` in your project:

```json
{
  "mcpServers": {
    "httpay": {
      "command": "node",
      "args": ["/path/to/x402-server/mcp-server.js"],
      "env": {
        "X402_PRIVATE_KEY": "your-private-key-here"
      }
    }
  }
}
```

## Available Tools (by Category)

| Category | Tools | Price Range |
|---|---|---|
| 🎭 **Fun** | fortune, roast, pickup lines, haikus, rap battles, whitepaper generator, and more | $0.10–$0.25 |
| 🛠️ **Tools** | gas oracle, token lookup, ENS lookup, wallet risk, fee calculator, unit converter, trending tokens | $0.10–$0.35 |
| 📊 **Analysis** | market mood, alpha report, risk scores, yield finder, portfolio builder, chain compare | $0.50–$0.75 |
| 🎲 **Games** | coin flip, magic 8-ball, trivia, degen dice, achievements | $0.10–$0.25 |
| 🔮 **Predictions** | when moon, vibe check, top/bottom signals, zodiac portfolio | $0.15–$0.35 |
| 🏗️ **Dev** | solidity roast, gas golfing tips, audit bingo, smart contract ideas | $0.10–$0.25 |
| 🎪 **Novelty** | dating profiles, dream interpreter, wen lambo, scam detector (satirical) | $0.10–$0.25 |
| 💬 **Social** | GM/GN messages, Discord/Twitter bio generators | $0.10–$0.15 |
| 📦 **L2 Data** | L2 gas costs, cheapest chain finder | FREE–$0.25 |

**Total: ~100 tools** — all discoverable via MCP's tool listing.

## How Payments Work

1. Agent calls a tool (e.g., `fortune`)
2. MCP server hits the httpay.xyz endpoint
3. If 402 is returned and `X402_PRIVATE_KEY` is set, the server signs a USDC payment on Base and retries
4. Result is returned to the agent

Payments are in **USDC on Base** — most calls cost $0.10–$0.50.

## License

MIT
