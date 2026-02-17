# Alfred's Digital Bazaar 🫡

~100 micro-API endpoints paywalled via [x402](https://x402.org) on Base. Each call costs $0.10–$1.00 USDC.

## Quick Start

```bash
npm install
npm start
# Server runs on http://localhost:4020
```

## Calling Endpoints

Endpoints return `402 Payment Required` until paid via x402. Use an x402-compatible client:

```js
import { wrapAxios } from "x402-axios";
import axios from "axios";

const client = wrapAxios(axios, wallet);
const { data } = await client.get("http://localhost:4020/api/fortune");
```

## Categories

- 🎭 **Fun** — Roasts, pickup lines, fortunes, haikus ($0.10–$0.25)
- 🛠️ **Tools** — Gas oracle, token lookup, address tools ($0.25–$0.50)
- 📊 **Analysis** — Market mood, yield finder, risk scores ($0.50–$1.00)
- 🎲 **Games** — Trivia, dice, 8-ball, achievements ($0.10–$0.25)
- 🔮 **Predictions** — Moon predictions, vibe checks ($0.15–$0.50)
- 🏗️ **Dev** — Solidity tips, audit bingo, contract ideas ($0.10–$0.25)
- 🎪 **Novelty** — Dating profiles, dream interpreter, naming ($0.10–$0.25)
- 💬 **Social** — GM/GN, bio generators ($0.10–$0.15)

## Config

- **Port:** 4020
- **Network:** Base (mainnet)
- **Token:** USDC
- **PayTo:** `0x5f5d6FcB315871c26F720dc6fEf17052dD984359`

Visit `http://localhost:4020` for the full endpoint directory.
