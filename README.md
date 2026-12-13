# StayStandard Dubai Concierge Intelligence MCP Gateway

A production-hardened **FastAPI + Streamable HTTP MCP** microservice that turns live Dubai hospitality intelligence Google Sheets into deterministic, auth-gated REST endpoints and Model Context Protocol (MCP) tools for five-star luxury concierge desks and AI agents.

## Architecture

```mermaid
flowchart LR
    Client["MCP Client / AI Agent\n(streamablehttp_client)"] -->|X-StayStandard-Key| MCP["/mcp (FastAPI-MCP)\nheaders allowlist"]
    MCP --> Gateway["concierge_mcp_gateway.py\nAuth, TTL Cache, SIGTERM Drain"]
    Gateway --> Bridge["sheet_llm_bridge.py\nGST (+04:00) Filter & Gemini SDK"]
    Gateway --> Venues["venue_directory.py\nMICHELIN + Nightlife Index"]
    Bridge --> LiveSheet["Google Sheet:\nDubai Guest Guide — Live Updates"]
    Bridge --> Gemini["Gemini API\n(AI Studio / Vertex AI AQ.)"]
    Venues --> Michelin["Google Sheet:\nMICHELIN Guide Dubai 2026"]
    Venues --> Nightlife["Google Sheet:\nVerified Nightlife 2026"]
```

### Core Modules
- **`sheet_llm_bridge.py`** — Fetches live advisories (public `gviz` CSV, Service Account, local CSV, or offline sample), enforces deterministic `Asia/Dubai` (`+04:00` / GST) expiry filtering, and calls Gemini (`google-genai`, auto-routing `AQ.` keys to Vertex AI and `AIza...` keys to Google AI Studio).
- **`venue_directory.py`** — Dynamically parses KPI-bannered Google Sheets for **MICHELIN Guide Dubai 2026** (`Restaurant Finder`) and **Dubai Verified Nightlife & Premier Venues 2026** (`Nightlife Directory`), with diacritic-insensitive matching, high-volatility door-policy/dark-day warnings, and automatic offline fixture fallback.
- **`whatsapp_drafter.py`** — Multi-language (`en`, `ar` RTL, `ru`, `fr`, `zh`) and multi-tone (`ultra_luxury`, `concise_vip`, `formal_protocol`) WhatsApp reply composer grounded in active advisories + venue verification, with E.164 `wa.me` deep links and deterministic template fallback when `GEMINI_API_KEY` is absent.
- **`concierge_mcp_gateway.py`** — StayStandard-compatible FastAPI app mounting Streamable HTTP MCP at `/mcp` (`include_tags=["mcp-tools"]`, forwarding `X-StayStandard-Key`), serving the Concierge Workbench at `GET /` and `GET /workbench`, plus `/healthz`, SIGTERM-aware `/readyz`, and last-known-good stale-cache fallback.
- **`static/index.html`** — Zero-build StayStandard light-mode editorial Concierge Workbench (`#FAF8F5` alabaster, `#141619` charcoal, `#A68347` antique brass, `Playfair Display` + `Inter`) with `sessionStorage`-only API key handling and **Graceful Preview Mode** for static GitHub Pages demos.

---

## MCP Tool Contracts (`/mcp`)

All MCP tools require the `X-StayStandard-Key` header and are exposed exclusively via the `mcp-tools` tag:

| MCP Tool (`operation_id`) | HTTP Route | Purpose |
| :--- | :--- | :--- |
| `get_active_advisories` | `GET /api/concierge/advisories` | Returns active, non-expired Dubai advisories filtered in `Asia/Dubai` (GST) with optional `topic`, `importance`, and `force_refresh` parameters. |
| `ask_concierge_advisories` | `POST /api/concierge/ask` | Answers guest/desk questions strictly grounded in active live advisories via Gemini (`gemini-3.5-flash-lite` default). |
| `verify_venue_status` | `GET /api/concierge/venues/verify` | Verifies a venue against MICHELIN 2026 & Verified Nightlife 2026 for a target `date_gst` (default today in GST), returning `matched`, `venue_name`, `category`, `district`, `distinction`, `dress_code_and_door_policy`, `booking_advisory`, and high-volatility `warnings`. |
| `draft_whatsapp_reply` | `POST /api/concierge/whatsapp/draft` | Composes a multi-language (`en`/`ar`/`ru`/`fr`/`zh`) WhatsApp reply grounded in active GST advisories + optional `venue_name` verification, returning `message_text`, `is_rtl`, `warnings`, and an E.164 `wa.me` deep link (with deterministic fallback when `GEMINI_API_KEY` is absent). |

---

## Security & Operational Gates
- **Constant-Time Auth (`X-StayStandard-Key`)**: Validated via `secrets.compare_digest`; missing or invalid keys return `401 Unauthorized`.
- **Fail-Fast Production Startup (`ENV=prod`)**: Refuses to boot if `STAYSTANDARD_API_KEY` is missing/`< 16` chars or if `ALLOWED_ORIGINS` contains `*`.
- **Graceful SIGTERM Drain**: `/healthz` stays `200 OK` during drain while `/readyz` immediately flips to `503 {"status": "draining"}`.
- **Last-Known-Good Stale Fallback**: Upstream Google Sheet outages serve cached rows with `served_stale: true` instead of dropping concierge traffic.
- **Non-Root Container**: `Dockerfile` runs as `appuser` (UID `10001`) with a built-in `/healthz` `HEALTHCHECK`.

---

## Quick Start (Windows PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# 1. Verify GST expiry filter with zero API tokens
.\.venv\Scripts\python.exe sheet_llm_bridge.py --sample --dry-run

# 2. Run the offline Security & Dubai Desk Golden Eval Suite
.\.venv\Scripts\python.exe -m pytest -v

# 3. Start the FastAPI + Streamable HTTP MCP Gateway
Copy-Item .env.example .env   # Add your GEMINI_API_KEY
$env:ENV="dev"
$env:STAYSTANDARD_API_KEY="ss_dev_local_key"
$env:DUBAI_USE_SAMPLE="false"
.\.venv\Scripts\python.exe -m uvicorn concierge_mcp_gateway:app --host 127.0.0.1 --port 8000
```

### Docker

```bash
docker build -t dubai-concierge-mcp:latest .
docker run --rm -p 8000:8000 \
  -e ENV=prod \
  -e STAYSTANDARD_API_KEY="ss_prod_replace_with_32char_secret" \
  -e ALLOWED_ORIGINS="https://concierge.staystandard.ae" \
  -e GEMINI_API_KEY="your_gemini_key" \
  dubai-concierge-mcp:latest
```

---

## Live Verification Snapshot
- **Offline Security & Golden Eval Suite (`pytest -v`)**: 26/26 passing (StayStandard auth, `ENV=prod` fail-fast, SIGTERM `/readyz` drain, stale-cache fallback, GST expiry/timezone filtering, MICHELIN diacritic matching, Galaxy Bar / Hush Hush / At.mosphere door-policy warnings, multi-language WhatsApp `wa.me` drafting, and Workbench UI serving).
- **Live MCP Streamable HTTP (`http://127.0.0.1:8000/mcp`)**:
  - `session.list_tools()` exposes all 4 tools: `get_active_advisories`, `ask_concierge_advisories`, `verify_venue_status`, `draft_whatsapp_reply`.
  - `get_active_advisories` fetches 5/5 active live advisories from `Dubai Guest Guide — Live Updates` in `Asia/Dubai` (`+04:00`).
  - `verify_venue_status` queries live **MICHELIN Guide Dubai 2026** (122 venues) + **Verified Nightlife 2026** (235 venues) with real-time door-policy and dark-day warnings.
  - `ask_concierge_advisories` answers `"What should guests know about Al Maktoum Bridge tomorrow?"` grounded in live sheet rows via `gemini-3.5-flash-lite`.
  - `draft_whatsapp_reply` composes multi-language guest messages grounded in both live advisories and venue verification with ready-to-send `wa.me` handoff links.
- **Concierge Workbench UI (`http://127.0.0.1:8000/` & `/workbench`)**: Light-mode StayStandard editorial interface with Graceful Preview Mode (also deployable via `.github/workflows/pages.yml`).
