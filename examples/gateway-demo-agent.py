#!/usr/bin/env python3
"""
httpay.xyz Gateway Demo Agent
==============================
Showcases the Universal API Gateway at https://httpay.xyz/api/gateway

This script works in DEMO MODE (?demo=true) — no payment or wallet required.
In production, you'd pay $0.001 USDC per request via x402 on Base.

Zero dependencies: uses only Python's built-in urllib/json modules.
"""

import json
import urllib.request
import urllib.error
import time
import sys
from datetime import datetime, timezone

GATEWAY_BASE = "https://httpay.xyz/api/gateway"

# ─────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────

def get(url, timeout=10):
    """Simple GET request, returns parsed JSON."""
    req = urllib.request.Request(url, headers={"User-Agent": "httpay-demo-agent/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            try:
                return json.loads(raw)
            except json.JSONDecodeError:
                return raw  # Some endpoints return plain text/numbers
    except urllib.error.HTTPError as e:
        return {"error": f"HTTP {e.code}", "reason": e.reason}
    except Exception as e:
        return {"error": str(e)}


def post(url, body, timeout=10):
    """Simple POST request with JSON body, returns parsed JSON."""
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "httpay-demo-agent/1.0",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return {"error": f"HTTP {e.code}", "reason": e.reason}
    except Exception as e:
        return {"error": str(e)}


def section(title):
    width = 60
    print(f"\n{'═' * width}")
    print(f"  {title}")
    print(f"{'═' * width}")


def step(label, url, method="GET"):
    method_label = f"[{method}]"
    print(f"\n  ⟶  {method_label} {url}")
    print(f"     └─ {label}")


# ─────────────────────────────────────────────────────────────
# Main demo
# ─────────────────────────────────────────────────────────────

def main():
    print("\n")
    print("╔══════════════════════════════════════════════════════════╗")
    print("║        httpay.xyz  —  Universal API Gateway Demo         ║")
    print("║  Pay USDC per call • No signup • 57+ services • x402     ║")
    print("╚══════════════════════════════════════════════════════════╝")
    print(f"\n  Running demo at {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}")
    print("  Mode: DEMO (?demo=true) — free, no payment required")
    print("  In production: $0.001 USDC/request paid automatically via x402")

    results = {}

    # ── Step 1: Discover available services ──────────────────
    section("STEP 1 — Service Discovery")
    url = f"{GATEWAY_BASE}"
    step("Fetching gateway catalogue", url)
    t0 = time.time()
    discovery = get(url)
    elapsed = int((time.time() - t0) * 1000)

    if "error" in discovery:
        print(f"\n  ✗ Discovery failed: {discovery}")
    else:
        total = discovery.get("totalServices", "?")
        endpoints = discovery.get("totalEndpoints", "?")
        services = discovery.get("services", {})
        free_services = [k for k, v in services.items() if not v.get("authRequired", True)]
        print(f"\n  ✓ Gateway online ({elapsed}ms)")
        print(f"     Total services  : {total}")
        print(f"     Total endpoints : {endpoints}")
        print(f"     No-auth services: {', '.join(sorted(free_services)[:8])} + more")
        results["discovery"] = {
            "total_services": total,
            "total_endpoints": endpoints,
            "free_services": free_services,
        }

    # ── Step 2: Wikipedia — Bitcoin info ─────────────────────
    section("STEP 2 — Wikipedia (no auth, demo=true)")
    url = f"{GATEWAY_BASE}/wikipedia/page/summary/Bitcoin?demo=true"
    step("Fetching Bitcoin Wikipedia summary", url)
    t0 = time.time()
    wiki = get(url)
    elapsed = int((time.time() - t0) * 1000)

    if "error" in wiki:
        print(f"\n  ✗ Wikipedia failed: {wiki}")
    else:
        title = wiki.get("title", "?")
        description = wiki.get("description", "?")
        extract = wiki.get("extract", "")[:200] + "..."
        print(f"\n  ✓ Got Wikipedia article ({elapsed}ms)")
        print(f"     Title       : {title}")
        print(f"     Description : {description}")
        print(f"     Extract     : {extract}")
        results["bitcoin"] = {
            "title": title,
            "description": description,
            "extract": wiki.get("extract", ""),
        }

    # ── Step 3: Weather — NWS Denver ─────────────────────────
    section("STEP 3 — NWS Weather (no auth, demo=true)")
    url = f"{GATEWAY_BASE}/weather/points/39.7456,-104.9994?demo=true"
    step("Fetching NWS weather point data for Denver, CO", url)
    t0 = time.time()
    weather = get(url)
    elapsed = int((time.time() - t0) * 1000)

    if isinstance(weather, dict) and "error" in weather:
        print(f"\n  ✗ Weather failed: {weather}")
    else:
        props = weather.get("properties", {}) if isinstance(weather, dict) else {}
        city = props.get("relativeLocation", {}).get("properties", {}).get("city", "?")
        state = props.get("relativeLocation", {}).get("properties", {}).get("state", "?")
        tz = props.get("timeZone", "?")
        radar = props.get("radarStation", "?")
        astro = props.get("astronomicalData", {})
        sunrise = astro.get("sunrise", "?")
        sunset = astro.get("sunset", "?")
        print(f"\n  ✓ Got NWS weather data ({elapsed}ms)")
        print(f"     Nearest city  : {city}, {state}")
        print(f"     Timezone      : {tz}")
        print(f"     Radar station : {radar}")
        print(f"     Sunrise today : {sunrise}")
        print(f"     Sunset today  : {sunset}")
        results["weather"] = {
            "city": city,
            "state": state,
            "timezone": tz,
            "radar": radar,
            "sunrise": sunrise,
            "sunset": sunset,
        }

    # ── Step 4: Base blockchain — latest block number ────────
    section("STEP 4 — Base RPC (no auth, demo=true)")
    url = f"{GATEWAY_BASE}/eth-base/rpc?demo=true"
    step("Fetching latest Base block number via eth_blockNumber", url, method="POST")
    t0 = time.time()
    rpc_resp = post(url, {"jsonrpc": "2.0", "method": "eth_blockNumber", "params": [], "id": 1})
    elapsed = int((time.time() - t0) * 1000)

    if "error" in rpc_resp and "result" not in rpc_resp:
        print(f"\n  ✗ Base RPC failed: {rpc_resp}")
    else:
        hex_block = rpc_resp.get("result", "0x0")
        block_number = int(hex_block, 16) if hex_block.startswith("0x") else 0
        print(f"\n  ✓ Got Base blockchain data ({elapsed}ms)")
        print(f"     Block number (hex)  : {hex_block}")
        print(f"     Block number (dec)  : {block_number:,}")
        print(f"     Chain               : Base (L2 on Ethereum)")
        results["base_chain"] = {
            "block_hex": hex_block,
            "block_number": block_number,
        }

    # ── Step 5: DefiLlama — Aave TVL ─────────────────────────
    section("STEP 5 — DefiLlama TVL (no auth, demo=true)")
    url = f"{GATEWAY_BASE}/defillama/tvl/aave?demo=true"
    step("Fetching Aave protocol TVL from DefiLlama", url)
    t0 = time.time()
    tvl_raw = get(url)
    elapsed = int((time.time() - t0) * 1000)

    if isinstance(tvl_raw, dict) and "error" in tvl_raw:
        print(f"\n  ✗ DefiLlama failed: {tvl_raw}")
        results["defi"] = {"error": str(tvl_raw)}
    else:
        # DefiLlama /tvl/{protocol} returns a plain number (float)
        try:
            tvl_usd = float(tvl_raw) if not isinstance(tvl_raw, float) else tvl_raw
            tvl_billions = tvl_usd / 1_000_000_000
            print(f"\n  ✓ Got DefiLlama data ({elapsed}ms)")
            print(f"     Protocol     : Aave (largest DeFi lending protocol)")
            print(f"     TVL raw      : ${tvl_usd:,.0f}")
            print(f"     TVL readable : ${tvl_billions:.2f}B USD")
            results["defi"] = {"protocol": "Aave", "tvl_usd": tvl_usd}
        except (ValueError, TypeError) as exc:
            print(f"\n  ✗ TVL parse error: {exc}  (raw={tvl_raw!r})")
            results["defi"] = {"raw": str(tvl_raw)}

    # ── Final Report ──────────────────────────────────────────
    print("\n")
    print("╔══════════════════════════════════════════════════════════╗")
    print("║                    AGENT REPORT                          ║")
    print("╚══════════════════════════════════════════════════════════╝")

    # Gateway
    if "discovery" in results:
        d = results["discovery"]
        print(f"\n  🌐 GATEWAY")
        print(f"     {d['total_services']} services · {d['total_endpoints']} endpoints")
        print(f"     Pattern: GET/POST https://httpay.xyz/api/gateway/{{service}}/{{path}}")

    # Bitcoin
    if "bitcoin" in results:
        b = results["bitcoin"]
        print(f"\n  ₿  BITCOIN  ({b['description']})")
        summary = b["extract"][:180].rstrip()
        print(f"     {summary}...")

    # Weather
    if "weather" in results:
        w = results["weather"]
        print(f"\n  🌤  WEATHER — {w['city']}, {w['state']}")
        print(f"     Timezone: {w['timezone']}")
        print(f"     Sunrise: {w['sunrise']}  |  Sunset: {w['sunset']}")

    # Base chain
    if "base_chain" in results:
        c = results["base_chain"]
        print(f"\n  ⛓   BASE CHAIN")
        print(f"     Latest block: #{c['block_number']:,}  ({c['block_hex']})")

    # DeFi
    if "defi" in results and "tvl_usd" in results.get("defi", {}):
        defi = results["defi"]
        print(f"\n  📊 DEFI — {defi['protocol']}")
        print(f"     TVL: ${defi['tvl_usd'] / 1e9:.2f}B USD")

    print("\n")
    print("  ── How this works ────────────────────────────────────────")
    print("  1. Each request above cost $0.001 USDC in live mode")
    print("  2. Payment is automatic via x402 protocol (USDC on Base)")
    print("  3. No API keys, no accounts, no subscriptions")
    print("  4. Works with: x402-fetch (JS), x402-requests (Python),")
    print("     or the MCP server: npx @httpay/mcp")
    print("")
    print("  Try it live: https://httpay.xyz")
    print("  Agent context: https://httpay.xyz/agent.md")
    print("  Gateway catalogue: https://httpay.xyz/api/gateway")
    print("")
    print("  Remove ?demo=true and add an x402-compatible client")
    print("  to go live. That's it.")
    print("")


if __name__ == "__main__":
    main()
