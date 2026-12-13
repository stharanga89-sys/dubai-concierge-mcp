#!/usr/bin/env python3
"""
Dubai Guest Guide -> Gemini LLM Bridge (Local Dev & Testing Starter)

Wires your "Dubai Guest Guide — Live Updates" Google Sheet directly to Gemini
(`google-genai`) with deterministic Asia/Dubai (GST) expiry filtering so you can
test queries locally and later wrap the same core functions in FastAPI / MCP.

Quick Start (Windows PowerShell):
    pip install google-genai httpx
    $env:GEMINI_API_KEY="your_api_key_here"

    # 1. Dry-run against built-in sample data (no network or API key needed):
    python sheet_llm_bridge.py --sample --dry-run

    # 2. Test live against your Google Sheet (set sharing to "Anyone with link -> Viewer"):
    python sheet_llm_bridge.py "What should guests know about Al Maktoum Bridge tomorrow?"

    # 3. Interactive test loop:
    python sheet_llm_bridge.py

    # 4. Private sheet via Service Account (optional: pip install gspread):
    $env:GOOGLE_SERVICE_ACCOUNT_JSON="service_account.json"
    python sheet_llm_bridge.py "Any weather or fog alerts for morning airport runs?"
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import sys
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, List, Optional, Tuple
from zoneinfo import ZoneInfo

try:
    from dotenv import find_dotenv, load_dotenv

    _local_env = Path(__file__).resolve().parent / ".env"
    load_dotenv(_local_env if _local_env.exists() else find_dotenv(usecwd=False))
except ImportError:
    pass

# Default target: Shammi's "Dubai Guest Guide — Live Updates" Google Sheet
DEFAULT_SHEET_ID = os.getenv(
    "DUBAI_SHEET_ID", "1vu6mY8hr6_jNdscnzVGyfl-TwTn8maxfyOm_Jq8IRbU"
)
DEFAULT_SHEET_TAB = os.getenv("DUBAI_SHEET_TAB", "Guest Updates")
DEFAULT_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")
DUBAI_TZ = ZoneInfo("Asia/Dubai")

SYSTEM_INSTRUCTION = """You are a five-star Dubai Luxury Concierge Assistant.
Answer the guest or concierge desk question strictly using the ACTIVE LIVE ADVISORIES provided below.

Rules:
1. Never invent closures, timings, prices, or venues not present in the advisories.
2. If the advisories do not cover the question, say clearly: "This is not covered in today's active live advisories—please verify directly with the concierge desk."
3. Keep the tone warm, concise, and guest-ready (no internal jargon).
4. Include the relevant Helpful Tip and Source URL when citing an advisory.
"""

SAMPLE_ROWS: List[dict[str, str]] = [
    {
        "Title": "Calmer Seas Today, Fog Risk Overnight into Monday",
        "Topic": "Weather & Safety",
        "Importance": "Heads Up",
        "What Guests Should Know": (
            "Temperatures warm slightly today with coastal highs of 22-27°C and "
            "Arabian Gulf seas easing to moderate/slight, while humidity brings a "
            "chance of fog or mist tonight into Monday morning."
        ),
        "Helpful Tip": (
            "Beach and boat plans are back on as seas calm today; allow an extra "
            "15-20 minutes for early-morning Monday highway or airport runs."
        ),
        "Updated At": "07:28",
        "Next Check": "14:00",
        "Active": "TRUE",
        "Source URL": "https://mobile.ncm.gov.ae/services/download-weather-bulletin?lang=en",
        "Expires At": "2026-12-14T09:00:00+04:00",
    },
    {
        "Title": "Al Maktoum Bridge Schedule Changes Tomorrow (Dec 14)",
        "Topic": "Getting Around",
        "Importance": "Heads Up",
        "What Guests Should Know": (
            "Starting tomorrow (Monday, Dec 14), RTA raises Al Maktoum Bridge for "
            "marine traffic on Mondays and Fridays instead of Sundays and Thursdays."
        ),
        "Helpful Tip": (
            "Use Al Garhoud Bridge, Business Bay Crossing, or Infinity Bridge for "
            "late-night/early-morning Monday airport transfers."
        ),
        "Updated At": "07:28",
        "Next Check": "18:00",
        "Active": "TRUE",
        "Source URL": "https://www.emirates247.com/uae/dubai-rta-announces-new-al-maktoum-bridge-closure-days-from-december-14/8556",
        "Expires At": "2026-12-14T10:00:00+04:00",
    },
]


@dataclass
class Advisory:
    title: str
    topic: str
    importance: str
    summary: str
    helpful_tip: str
    updated_at: str
    next_check: str
    active: bool
    source_url: str
    expires_at: str


def parse_active_flag(raw: str) -> bool:
    """Treat blank Active cells as True unless explicitly marked false/no/0."""
    val = (raw or "").strip().lower()
    if val in {"false", "0", "no", "n", "inactive", "off"}:
        return False
    return True


def parse_gst_timestamp(raw: str) -> Optional[datetime]:
    """Parse ISO-8601 timestamps, defaulting naive values to Asia/Dubai (+04:00)."""
    text = (raw or "").strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=DUBAI_TZ)
    return dt.astimezone(DUBAI_TZ)


def load_rows_from_public_sheet(sheet_id: str, tab_name: str) -> List[dict[str, str]]:
    """Fetch a Google Sheet tab as CSV via the gviz endpoint (no OAuth required)."""
    encoded_tab = urllib.parse.quote(tab_name)
    url = (
        f"https://docs.google.com/spreadsheets/d/{sheet_id}/gviz/tq"
        f"?tqx=out:csv&sheet={encoded_tab}"
    )
    req = urllib.request.Request(
        url, headers={"User-Agent": "DubaiGuestGuide-LocalBridge/1.0"}
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        content_type = resp.headers.get("Content-Type", "")
        raw_text = resp.read().decode("utf-8-sig")
    if "text/html" in content_type or raw_text.lstrip().startswith("<!DOCTYPE html"):
        raise RuntimeError(
            "Google returned an HTML login page instead of CSV. "
            "Either set the Sheet to 'Anyone with the link -> Viewer', "
            "pass --csv <exported.csv>, or set GOOGLE_SERVICE_ACCOUNT_JSON."
        )
    return list(csv.DictReader(io.StringIO(raw_text)))


def load_rows_from_service_account(
    sheet_id: str, tab_name: str, creds_path: str
) -> List[dict[str, str]]:
    """Fetch a private Google Sheet using gspread + a Google Service Account JSON."""
    try:
        import gspread  # type: ignore
    except ImportError as exc:
        raise RuntimeError(
            "gspread is required for service-account auth. Run: pip install gspread"
        ) from exc
    gc = gspread.service_account(filename=creds_path)
    ws = gc.open_by_key(sheet_id).worksheet(tab_name)
    return [{k: str(v) for k, v in row.items()} for row in ws.get_all_records()]


def load_rows_from_csv(csv_path: Path) -> List[dict[str, str]]:
    with csv_path.open("r", encoding="utf-8-sig", newline="") as fh:
        return list(csv.DictReader(fh))


def filter_active_advisories(
    rows: List[dict[str, str]],
    now_gst: Optional[datetime] = None,
    include_expired: bool = False,
) -> Tuple[List[Advisory], dict[str, int]]:
    """Filter out blank, inactive, or expired rows using Asia/Dubai (GST) time."""
    now = now_gst or datetime.now(DUBAI_TZ)
    active_list: List[Advisory] = []
    stats = {"total_rows": len(rows), "active": 0, "inactive": 0, "expired": 0, "blank": 0}

    for row in rows:
        title = (row.get("Title") or "").strip()
        summary = (row.get("What Guests Should Know") or "").strip()
        if not title and not summary:
            stats["blank"] += 1
            continue

        is_active = parse_active_flag(row.get("Active", ""))
        if not is_active:
            stats["inactive"] += 1
            continue

        expires_raw = (row.get("Expires At") or "").strip()
        expires_dt = parse_gst_timestamp(expires_raw)
        if expires_dt is not None and expires_dt < now and not include_expired:
            stats["expired"] += 1
            continue

        active_list.append(
            Advisory(
                title=title,
                topic=(row.get("Topic") or "General").strip(),
                importance=(row.get("Importance") or "Good to Know").strip(),
                summary=summary,
                helpful_tip=(row.get("Helpful Tip") or "").strip(),
                updated_at=(row.get("Updated At") or "").strip(),
                next_check=(row.get("Next Check") or "").strip(),
                active=is_active,
                source_url=(row.get("Source URL") or "").strip(),
                expires_at=expires_raw,
            )
        )

    stats["active"] = len(active_list)
    return active_list, stats


def build_prompt(advisories: List[Advisory], question: str, now_gst: datetime) -> str:
    payload = json.dumps([asdict(a) for a in advisories], indent=2, ensure_ascii=False)
    return (
        f"Current Dubai Time (GST): {now_gst.isoformat(timespec='minutes')}\n\n"
        f"ACTIVE LIVE ADVISORIES ({len(advisories)} items):\n"
        f"{payload}\n\n"
        f"QUESTION:\n{question}"
    )


def ask_gemini(
    prompt: str,
    model: str = DEFAULT_MODEL,
    json_mode: bool = False,
) -> str:
    """Call Gemini via the unified google-genai SDK."""
    api_key = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")
    if not api_key:
        raise RuntimeError(
            "Missing GEMINI_API_KEY environment variable. "
            "Set it in PowerShell with: $env:GEMINI_API_KEY='your_key'"
        )
    try:
        from google import genai  # type: ignore
        from google.genai import types  # type: ignore
    except ImportError as exc:
        raise RuntimeError(
            "google-genai SDK is not installed. Run: pip install google-genai"
        ) from exc

    client = (
        genai.Client(vertexai=True, api_key=api_key)
        if api_key.startswith("AQ.")
        else genai.Client(api_key=api_key)
    )
    config_kwargs: dict[str, Any] = {
        "system_instruction": SYSTEM_INSTRUCTION,
        "temperature": 0.2,
    }
    if json_mode:
        config_kwargs["response_mime_type"] = "application/json"

    response = client.models.generate_content(
        model=model,
        contents=prompt,
        config=types.GenerateContentConfig(**config_kwargs),
    )
    return (response.text or "").strip()


def load_advisories_for_cli(args: argparse.Namespace) -> Tuple[List[dict[str, str]], str]:
    if args.sample:
        return SAMPLE_ROWS, "built-in sample rows"
    if args.csv:
        return load_rows_from_csv(Path(args.csv)), f"local CSV ({args.csv})"
    creds = args.service_account or os.getenv("GOOGLE_SERVICE_ACCOUNT_JSON")
    if creds:
        return (
            load_rows_from_service_account(args.sheet_id, args.tab, creds),
            f"private Google Sheet via Service Account ({args.tab})",
        )
    return (
        load_rows_from_public_sheet(args.sheet_id, args.tab),
        f"public Google Sheet CSV ({args.tab})",
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Wire Dubai Guest Guide Google Sheet directly to Gemini for local testing."
    )
    parser.add_argument(
        "question",
        nargs="?",
        help="Single question to ask. Omit to start an interactive test loop.",
    )
    parser.add_argument("--sheet-id", default=DEFAULT_SHEET_ID, help="Google Sheet ID")
    parser.add_argument("--tab", default=DEFAULT_SHEET_TAB, help="Worksheet tab name")
    parser.add_argument("--csv", help="Load rows from a local CSV file instead of Google Sheets")
    parser.add_argument(
        "--service-account",
        help="Path to Google Service Account JSON for private sheets (or set GOOGLE_SERVICE_ACCOUNT_JSON)",
    )
    parser.add_argument(
        "--sample",
        action="store_true",
        help="Use built-in sample advisories (no network required)",
    )
    parser.add_argument(
        "--include-expired",
        action="store_true",
        help="Bypass the Asia/Dubai expiry filter for debugging",
    )
    parser.add_argument(
        "--model", default=DEFAULT_MODEL, help=f"Gemini model name (default: {DEFAULT_MODEL})"
    )
    parser.add_argument(
        "--json", action="store_true", help="Request structured JSON output from Gemini"
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print loaded/filtered advisories and prompt without calling Gemini",
    )
    args = parser.parse_args()

    now_gst = datetime.now(DUBAI_TZ)
    try:
        rows, source_label = load_advisories_for_cli(args)
    except Exception as exc:
        print(f"[ERROR] Failed to load sheet data: {exc}", file=sys.stderr)
        return 1

    advisories, stats = filter_active_advisories(
        rows, now_gst=now_gst, include_expired=args.include_expired
    )
    print(
        f"[Sheet Bridge] Source: {source_label} | "
        f"Loaded: {stats['total_rows']} | Active: {stats['active']} | "
        f"Expired filtered: {stats['expired']} | Inactive: {stats['inactive']}"
    )

    if args.dry_run:
        test_q = args.question or "Give me a 2-sentence guest briefing for tonight."
        print("\n--- DRY RUN PROMPT ---")
        print(build_prompt(advisories, test_q, now_gst))
        return 0

    if args.question:
        prompt = build_prompt(advisories, args.question, now_gst)
        try:
            print("\n" + ask_gemini(prompt, model=args.model, json_mode=args.json))
        except Exception as exc:
            print(f"[ERROR] Gemini call failed: {exc}", file=sys.stderr)
            return 1
        return 0

    print("\nInteractive mode (type 'exit' or Ctrl+C to quit):")
    while True:
        try:
            question = input("\nAsk concierge AI > ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nExiting.")
            return 0
        if not question or question.lower() in {"exit", "quit", "q"}:
            return 0
        prompt = build_prompt(advisories, question, now_gst)
        try:
            print("\n" + ask_gemini(prompt, model=args.model, json_mode=args.json))
        except Exception as exc:
            print(f"[ERROR] {exc}", file=sys.stderr)


if __name__ == "__main__":
    raise SystemExit(main())
