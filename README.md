# Listing Audit MCP

**Pre-publish compliance and quality auditor for AI-generated e-commerce listings — built for Claude Desktop, Cursor, and AI agents via the Model Context Protocol (MCP).**

AI copywriters routinely sneak in keyword stuffing, empty clichés (*"Elevate your..."*, *"Game-changer"*), and high-risk claims (*"100% guaranteed"*, *"cures anxiety"*, *"FDA approved"*, uncertified *"eco-friendly"*) that trigger FTC/FDA flags or marketplace takedowns. `listing-audit-mcp` pinpoints every violation with exact locations, risk explanations, and drop-in compliant rewrites across Amazon, Etsy, Shopify, TikTok Shop, Walmart, eBay, or general storefronts.

---

## Try These 3 Prompts

After connecting to the MCP server, try these **3 free checks** to see how `audit_listing_copy` cleans up AI-generated product copy:

### 1. Catch Unsubstantiated Medical & FDA Claims
> `Audit this listing for Amazon — Title: "FDA Approved Lavender Oil Roll-On That Cures Anxiety 100% Guaranteed", Bullets: ["Instant pain relief and cures insomnia naturally", "Clinically proven miracle formula"], Tags: ["lavender oil", "anxiety cure", "essential oil"]`

**What you'll see:**
- `RED` critical flags pinpointing `title` (`FDA Approved`, `Cures Anxiety`, `100% Guaranteed`) and `bullets[0]` / `bullets[1]` (`Instant pain relief`, `cures insomnia`, `Clinically proven`, `miracle formula`)
- Specific FDA/FTC risk explanations for each span
- Compliant drop-in replacement copy ready to paste

### 2. Flag Uncertified "Eco-Friendly" Greenwashing & AI Filler
> `Audit this Shopify listing — Title: "Elevate Your Kitchen with Our Eco-Friendly High Quality Bamboo Board", Bullets: ["A true game-changer that seamlessly blends style and functionality", "100% biodegradable and chemical-free bamboo"], Tags: ["bamboo board", "bamboo boards", "eco-friendly"]`

**What you'll see:**
- `RED` FTC Green Guides flags on uncertified `Eco-Friendly`, `100% biodegradable`, and `chemical-free` (automatically cleared if you cite real certifications like `FSC-certified` or `BPI`)
- `AMBER` AI filler alerts on `Elevate Your`, `High Quality`, `game-changer`, and `seamlessly blends`
- Plural tag redundancy flagged (`bamboo boards` duplicates `bamboo board`)

### 3. Clean Up Keyword Stuffing & Marketplace Limits
> `Audit this Etsy listing — Title: "Mug Mug Ceramic Coffee Mug Gift Coffee Mug Handmade Mug for Coffee Lovers!!!", Bullets: ["Durable handmade ceramic coffee mug for daily coffee mug mornings"], Tags: ["coffee mug", "coffee mug", "handmade ceramic coffee mug for kitchen", "mug"]`

**What you'll see:**
- Front-window repetition, consecutive duplicate word (`Mug Mug`), title-wide stuffing (`mug` repeated 5×), and punctuation spam (`!!!`) flagged with exact spans
- Etsy-specific tag limit audit (`>20` char overlong tag, exact duplicate tag, unused slots out of 13)
- Cleaned `rewritten_copy` draft for `title`, `bullets`, and `tags`

---

## Free vs. Pro

| Feature | Free Tier (3 checks/day) | Pro Plan ($12/mo) |
| --- | --- | --- |
| Daily `audit_listing_copy` calls | 3 calls/day per IP / client | Unlimited calls |
| Red-flag claim scanner (FDA, FTC, Green Guides, IP) | Included | Included |
| AI filler, keyword stuffing & duplicate tag detection | Included | Included |
| Exact violation spans + drop-in compliant rewrites | Included | Included |
| Multi-marketplace rule profiles (`general`, Amazon, Etsy, Shopify, TikTok Shop, Walmart, eBay) | Included | Included |
| Bulk catalog QA & automated agent workflows | Rate-limited (HTTP 429) | Unlimited via Bearer API key |

> Free users get 3 billable checks per UTC day with zero sign-up. MCP discovery calls (`initialize`, `tools/list`, `resources/list`) never count toward your quota.

---

## Tool & Resource

### Tool: `audit_listing_copy`

```json
{
  "title": "Elevate Your Desk with 100% Guaranteed Eco-Friendly Desk Mat",
  "bullets": [
    "Meticulously crafted desk pad that cures wrist pain",
    "Eco-friendly and chemical-free vegan leather"
  ],
  "tags": ["desk mat", "desk mats", "eco-friendly"],
  "marketplace": "general"
}
```

Returns:
- `compliance_score` (`0–100`), `grade` (`A–D`), and `risk_level` (`LOW` / `MEDIUM` / `HIGH` / `CRITICAL`)
- `red_flags`: exaggerated, medical, regulatory, uncertified eco, IP, and prohibited promo claims (`flag_color: "RED"`)
- `stuffing_and_filler`: repeated keywords, high keyword density, AI clichés, vague filler, and redundant tags
- `violations`: unified list sorted by severity with `location`, `char_span`, `matched_text`, `context_snippet`, `risk_explanation`, `suggested_replacement`, and `rewritten_text`
- `rewritten_copy`: ready-to-use compliant draft of `title`, `bullets`, and `tags`

### Resource: `listing-audit://rules/current`
Returns supported marketplace profiles, claim categories, and recognized third-party eco certifications in JSON format.

---

## Client Configuration

### Remote Streamable HTTP (Claude Desktop / Cursor)

```json
{
  "mcpServers": {
    "listing-audit": {
      "url": "https://listing-audit-mcp-439283107438.us-east1.run.app/mcp",
      "headers": {
        "Authorization": "Bearer la_live_YOUR_API_KEY"
      }
    }
  }
}
```

> Omit `Authorization` to use the **3 free checks/day** tier.

### Local `stdio` Mode

```json
{
  "mcpServers": {
    "listing-audit": {
      "command": "uv",
      "args": ["--directory", "/path/to/listing-audit-mcp", "run", "server.py"]
    }
  }
}
```

---

## Local Development & Testing

```bash
# Install dependencies
uv sync

# Copy environment template
cp .env.example .env

# Run unit and HTTP rate-limit/auth tests
uv run pytest -v

# Start Streamable HTTP server locally
DEV_MODE=true uv run python server.py --http --port 8000
```

Endpoints:
- `GET /health` — health check (`{"status": "ok", "service": "listing-audit-mcp"}`)
- `POST /mcp` — Streamable HTTP MCP endpoint (3 free calls/day -> HTTP `429` on 4th call)
- `POST /webhooks/creem` — HMAC-SHA256 verified Creem billing webhook

---

## Disclaimer

Automated copy compliance checks are based on FTC/FDA guidelines and marketplace policies and do not constitute legal advice.
