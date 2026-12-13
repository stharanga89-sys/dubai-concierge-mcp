#!/usr/bin/env python3
"""
Dubai Venue Verification Index Loader
Loads and normalizes:
  1. MICHELIN Guide Dubai 2026 (`Restaurant Finder`)
  2. Dubai Verified Nightlife & Premier Venues 2026 (`Nightlife Directory`)

Includes automatic fallback to bundled sample fixtures when offline or
when `DUBAI_USE_SAMPLE="true"`.
"""

from __future__ import annotations

import csv
import io
import logging
import os
import re
import unicodedata
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import date, datetime
from typing import Dict, List, Optional, Tuple

import sheet_llm_bridge as bridge

logger = logging.getLogger("staystandard.concierge_intel.venues")

MICHELIN_SHEET_ID = os.getenv(
    "DUBAI_MICHELIN_SHEET_ID", "1nwulf1bcQiog8KT7NBL3jZqo9tekV0AGSF486PvcNlo"
)
MICHELIN_SHEET_TAB = os.getenv("DUBAI_MICHELIN_SHEET_TAB", "Restaurant Finder")

NIGHTLIFE_SHEET_ID = os.getenv(
    "DUBAI_NIGHTLIFE_SHEET_ID", "1ne686EvbP_Y7DRRsYLs2DIEQxO7vXzA59Pvvjdy4mlU"
)
NIGHTLIFE_SHEET_TAB = os.getenv("DUBAI_NIGHTLIFE_SHEET_TAB", "Nightlife Directory")


@dataclass
class VenueRecord:
    venue_name: str
    category: str
    district: str
    distinction: str
    dress_code_and_door_policy: str
    booking_advisory: str
    source_directory: str


SAMPLE_VENUES: List[VenueRecord] = [
    VenueRecord(
        venue_name="FZN by Björn Frantzén",
        category="Fine Dining — Scandinavian-Asian",
        district="Atlantis The Palm",
        distinction="⭐⭐⭐ 3 Stars (MICHELIN Guide Dubai 2026)",
        dress_code_and_door_policy="Smart Elegant / Fine Dining Attire",
        booking_advisory=(
            "Pre-paid tasting menu reservation required well in advance; "
            "confirm dark days (typically Sunday/Monday) before promising seating."
        ),
        source_directory="MICHELIN Guide Dubai 2026 (sample fixture)",
    ),
    VenueRecord(
        venue_name="Trèsind Studio",
        category="Fine Dining — Indian",
        district="One&Only Royal Mirage",
        distinction="⭐⭐⭐ 3 Stars (MICHELIN Guide Dubai 2026)",
        dress_code_and_door_policy="Smart Elegant / Strictly Enforced",
        booking_advisory=(
            "Intimate chef's counter with limited seatings; confirm dietary "
            "restrictions and Monday dark-day schedule 72h prior."
        ),
        source_directory="MICHELIN Guide Dubai 2026 (sample fixture)",
    ),
    VenueRecord(
        venue_name="Orfali Bros",
        category="Fine Dining — Middle Eastern/Syrian",
        district="Jumeirah",
        distinction="⭐⭐ 2 Stars — PROMOTED 2026 (MICHELIN Guide Dubai 2026)",
        dress_code_and_door_policy="Smart Casual to Smart Elegant",
        booking_advisory="High demand; reserve 2-3 weeks ahead via concierge desk.",
        source_directory="MICHELIN Guide Dubai 2026 (sample fixture)",
    ),
    VenueRecord(
        venue_name="At.mosphere",
        category="Fine Dining & Rooftop Lounge — European (Level 122, Burj Khalifa)",
        district="Downtown Dubai / Burj Khalifa",
        distinction="🍽️ MICHELIN Selected & Premier Sky Lounge",
        dress_code_and_door_policy="Strictly Smart Elegant (no shorts, trainers, or beachwear)",
        booking_advisory=(
            "Burj Khalifa security gate access requires confirmed reservation and "
            "valid photo ID; window seating carries minimum spend."
        ),
        source_directory="MICHELIN Guide Dubai 2026 + Nightlife Directory (sample fixture)",
    ),
    VenueRecord(
        venue_name="At.mosphere Lounge",
        category="Rooftop & Sky Lounge (Level 122, Burj Khalifa)",
        district="Downtown Dubai",
        distinction="Premier Sky Lounge (Verified 2026)",
        dress_code_and_door_policy="Strictly Smart Elegant",
        booking_advisory=(
            "Security gate access requires reservation confirmation; window seating "
            "minimum spend applies."
        ),
        source_directory="Dubai Verified Nightlife 2026 (sample fixture)",
    ),
    VenueRecord(
        venue_name="Galaxy Bar",
        category="Speakeasy & Secret Bar",
        district="DIFC",
        distinction="World's 50 Best Bars Ranked (Verified 2026)",
        dress_code_and_door_policy="Upscale Glamour (21+ strictly enforced)",
        booking_advisory=(
            "Very tight capacity (under 40 seats); book 2-3 weeks in advance for "
            "weekends. Concierge clearance recommended."
        ),
        source_directory="Dubai Verified Nightlife 2026 (sample fixture)",
    ),
    VenueRecord(
        venue_name="Hush Hush",
        category="Speakeasy & Secret Bar",
        district="DIFC",
        distinction="Premier Celebrity Speakeasy (Verified 2026)",
        dress_code_and_door_policy="Fashionably Elegant (21+ strictly enforced)",
        booking_advisory=(
            "High celebrity presence; entry managed strictly by door host. "
            "Concierge clearance and guest-list confirmation mandatory prior to arrival."
        ),
        source_directory="Dubai Verified Nightlife 2026 (sample fixture)",
    ),
    VenueRecord(
        venue_name="1920",
        category="Speakeasy & Secret Bar",
        district="DIFC",
        distinction="Premier Art-Deco Lounge (Verified 2026)",
        dress_code_and_door_policy="Smart Elegant / Strictly Enforced (21+)",
        booking_advisory="Reservations required; password/door confirmation via concierge desk.",
        source_directory="Dubai Verified Nightlife 2026 (sample fixture)",
    ),
]


def _normalize_text(value: str) -> str:
    """Fold Unicode diacritics and collapse punctuation/whitespace for fuzzy lookup."""
    decomposed = unicodedata.normalize("NFKD", value or "")
    ascii_only = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    cleaned = re.sub(r"[^a-z0-9]+", " ", ascii_only.lower()).strip()
    return cleaned


def _fetch_gviz_csv_text(sheet_id: str, tab_name: str, timeout: int = 12) -> str:
    encoded_tab = urllib.parse.quote(tab_name)
    url = (
        f"https://docs.google.com/spreadsheets/d/{sheet_id}/gviz/tq"
        f"?tqx=out:csv&sheet={encoded_tab}"
    )
    req = urllib.request.Request(
        url, headers={"User-Agent": "DubaiGuestGuide-VenueIndex/1.0"}
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        content_type = resp.headers.get("Content-Type", "")
        raw_text = resp.read().decode("utf-8-sig")
    if "text/html" in content_type or raw_text.lstrip().startswith("<!DOCTYPE html"):
        raise RuntimeError(f"Google returned HTML login page for sheet {sheet_id} ({tab_name}).")
    return raw_text


def _parse_table_rows(raw_csv: str, required_header: str) -> List[Dict[str, str]]:
    """Locate the true header row below KPI/banner rows and parse into row dicts."""
    rows = list(csv.reader(io.StringIO(raw_csv)))
    header_idx: Optional[int] = None
    headers: List[str] = []

    target_lower = required_header.strip().lower()
    for idx, row in enumerate(rows[:25]):
        normalized = [cell.strip().lower() for cell in row]
        if target_lower in normalized:
            header_idx = idx
            headers = [cell.strip() for cell in row]
            break

    if header_idx is None:
        raise RuntimeError(
            f"Could not locate header '{required_header}' in sheet CSV."
        )

    parsed: List[Dict[str, str]] = []
    for row in rows[header_idx + 1 :]:
        if not any(cell.strip() for cell in row):
            continue
        item: Dict[str, str] = {}
        for col_idx, col_name in enumerate(headers):
            if not col_name:
                continue
            item[col_name] = row[col_idx].strip() if col_idx < len(row) else ""
        if item.get(required_header):
            parsed.append(item)
    return parsed


def _load_michelin_venues() -> List[VenueRecord]:
    raw_csv = _fetch_gviz_csv_text(MICHELIN_SHEET_ID, MICHELIN_SHEET_TAB)
    rows = _parse_table_rows(raw_csv, "Restaurant Name")
    records: List[VenueRecord] = []
    for row in rows:
        name = row.get("Restaurant Name", "").strip()
        if not name or name.lower() == "restaurant name":
            continue
        cuisine = row.get("Cuisine", "").strip()
        distinction = row.get("Distinction", "").strip()
        status_award = row.get("Status / Award", "").strip()
        if status_award:
            distinction = f"{distinction} ({status_award})".strip()
        district = row.get("Neighborhood", "").strip()
        if not district or district == "-":
            district = "Dubai (confirm district)"
        notes = row.get("Notes / Highlights", "").strip()
        records.append(
            VenueRecord(
                venue_name=name,
                category=f"Fine Dining — {cuisine}" if cuisine else "Fine Dining",
                district=district,
                distinction=distinction or "MICHELIN Guide Dubai 2026",
                dress_code_and_door_policy="Smart Elegant (confirm fine-dining dress code with venue)",
                booking_advisory=notes
                or "Advance reservation recommended via concierge desk; confirm seating policy and dark days.",
                source_directory=f"MICHELIN Guide Dubai 2026 ({MICHELIN_SHEET_TAB})",
            )
        )
    return records


def _load_nightlife_venues() -> List[VenueRecord]:
    raw_csv = _fetch_gviz_csv_text(NIGHTLIFE_SHEET_ID, NIGHTLIFE_SHEET_TAB)
    rows = _parse_table_rows(raw_csv, "Venue Name")
    records: List[VenueRecord] = []
    for row in rows:
        name = row.get("Venue Name", "").strip()
        if not name or name.lower() == "venue name":
            continue
        category = row.get("Primary Category", "").strip() or "Nightlife & Lounge"
        district = row.get("District / Neighborhood", "").strip() or "Dubai"
        location = row.get("Hotel / Development Location", "").strip()
        if location and location.lower() not in district.lower():
            district = f"{district} ({location})"
        highlight = row.get("Signature Highlight / Key Offering", "").strip()
        door_policy = (
            row.get("Door Policy & Dress Code", "").strip()
            or "Smart Elegant (21+ enforced)"
        )
        advisory = (
            row.get("Concierge Desk Booking Advisory", "").strip()
            or "Confirm guest list and table minimum spend with concierge desk."
        )
        records.append(
            VenueRecord(
                venue_name=name,
                category=category,
                district=district,
                distinction=highlight or "Dubai Verified Nightlife & Premier Venues 2026",
                dress_code_and_door_policy=door_policy,
                booking_advisory=advisory,
                source_directory=f"Dubai Verified Nightlife 2026 ({NIGHTLIFE_SHEET_TAB})",
            )
        )
    return records


def load_venue_index(use_sample: bool = False) -> Tuple[List[VenueRecord], str, bool]:
    """
    Load combined MICHELIN + Nightlife venue directory.
    Returns (venues, source_label, used_fallback).
    Falls back to SAMPLE_VENUES automatically when offline or use_sample=True.
    """
    if use_sample:
        return list(SAMPLE_VENUES), "bundled sample venue fixtures", False

    combined: List[VenueRecord] = []
    sources: List[str] = []
    errors: List[str] = []

    for loader, label in (
        (_load_michelin_venues, "MICHELIN 2026"),
        (_load_nightlife_venues, "Nightlife 2026"),
    ):
        try:
            loaded = loader()
            combined.extend(loaded)
            sources.append(f"{label} ({len(loaded)})")
        except Exception as exc:
            logger.warning("Failed to load %s venue sheet: %s", label, exc)
            errors.append(f"{label}: {exc}")

    if combined:
        source_label = " + ".join(sources)
        if errors:
            source_label += " (partial fallback)"
        return combined, source_label, bool(errors)

    logger.warning(
        "All live venue sheets unavailable; falling back to bundled sample fixtures."
    )
    return list(SAMPLE_VENUES), "bundled sample venue fixtures (offline fallback)", True


def resolve_date_gst(date_gst: Optional[str]) -> date:
    """Parse YYYY-MM-DD (or ISO timestamp) into an Asia/Dubai calendar date."""
    if not date_gst or not date_gst.strip():
        return datetime.now(bridge.DUBAI_TZ).date()
    raw = date_gst.strip()
    try:
        return date.fromisoformat(raw[:10])
    except ValueError as exc:
        raise ValueError(
            f"Invalid date_gst '{date_gst}'. Expected ISO date YYYY-MM-DD."
        ) from exc


def extract_venue_warnings(record: VenueRecord, target_date: date) -> List[str]:
    """Flag known high-volatility Dubai hospitality rules (21+, door clearance, dark days)."""
    warnings: List[str] = []
    blob = " ".join(
        [
            record.category,
            record.distinction,
            record.dress_code_and_door_policy,
            record.booking_advisory,
        ]
    ).lower()

    # 1. 21+ age cutoff & physical ID enforcement
    if any(
        kw in blob
        for kw in (
            "21+",
            "speakeasy",
            "secret bar",
            "nightclub",
            "club",
            "lounge",
            "bar",
            "nightlife",
        )
    ):
        warnings.append(
            "21+ age cutoff: Valid physical Emirates ID or original passport is strictly required at entry."
        )

    # 2. Strict door policy / concierge clearance / security gate
    if any(
        kw in blob
        for kw in (
            "strictly",
            "door host",
            "concierge clearance",
            "password",
            "security gate",
            "celebrity",
            "upscale glamour",
            "fashionably elegant",
            "tight capacity",
        )
    ):
        warnings.append(
            "High-volatility door policy / concierge clearance: Verify guest list, dress code compliance, and reservation confirmation before dispatch."
        )

    # 3. High-demand seating / advance booking / minimum spend
    if any(
        kw in blob
        for kw in (
            "weeks in advance",
            "minimum spend",
            "under 40 seats",
            "limited seatings",
            "pre-paid",
            "reservation confirmation",
        )
    ):
        warnings.append(
            "Tight capacity / advance booking rule: Confirm reservation status and any minimum spend or deposit policy prior to arrival."
        )

    # 4. Dark days / early-week schedule volatility
    weekday_name = target_date.strftime("%A")
    weekday_lower = weekday_name.lower()
    if (
        "dark day" in blob
        or f"closed {weekday_lower}" in blob
        or (weekday_lower in {"sunday", "monday", "tuesday"} and ("star" in blob or "speakeasy" in blob))
    ):
        warnings.append(
            f"Dark-day check ({weekday_name}, {target_date.isoformat()} GST): Verify venue is open and not observing an early-week dark day or private buyout."
        )

    return warnings


def verify_venue(
    venue_name: str,
    venues: List[VenueRecord],
    date_gst: Optional[str] = None,
    index_source: str = "venue index",
) -> Dict[str, object]:
    """Match a venue by normalized name and return structured concierge verification JSON."""
    target_date = resolve_date_gst(date_gst)
    needle = _normalize_text(venue_name)

    if not needle:
        return {
            "matched": False,
            "venue_name": venue_name,
            "date_gst": target_date.isoformat(),
            "source": index_source,
            "category": None,
            "district": None,
            "distinction": None,
            "dress_code_and_door_policy": None,
            "booking_advisory": "No venue name provided. Please specify a Dubai restaurant, lounge, or nightlife venue.",
            "warnings": ["Venue name query was empty."],
        }

    # Exact match first, then substring match (preferring richer Nightlife + MICHELIN blend)
    exact_matches = [v for v in venues if _normalize_text(v.venue_name) == needle]
    partial_matches = [
        v
        for v in venues
        if needle in _normalize_text(v.venue_name)
        or _normalize_text(v.venue_name) in needle
    ]
    candidates = exact_matches or partial_matches

    if not candidates:
        return {
            "matched": False,
            "venue_name": venue_name,
            "date_gst": target_date.isoformat(),
            "source": index_source,
            "category": None,
            "district": None,
            "distinction": None,
            "dress_code_and_door_policy": None,
            "booking_advisory": (
                f"'{venue_name}' was not found in the MICHELIN Guide Dubai 2026 or "
                "Dubai Verified Nightlife 2026 directories. Please verify directly "
                "with the concierge desk before confirming guest plans."
            ),
            "warnings": [
                "Unverified venue: Confirm operating status, dress code, age limit, and reservation policy directly with the venue."
            ],
        }

    # If multiple matches exist (e.g., At.mosphere in MICHELIN + At.mosphere Lounge in Nightlife),
    # pick the primary match and enrich with any richer door-policy/distinction data.
    primary = candidates[0]
    nightlife_match = next(
        (c for c in candidates if "nightlife" in c.source_directory.lower()), None
    )
    michelin_match = next(
        (c for c in candidates if "michelin" in c.source_directory.lower()), None
    )

    if michelin_match and nightlife_match and michelin_match is not nightlife_match:
        merged = VenueRecord(
            venue_name=primary.venue_name,
            category=f"{michelin_match.category} / {nightlife_match.category}",
            district=nightlife_match.district or michelin_match.district,
            distinction=f"{michelin_match.distinction} | {nightlife_match.distinction}",
            dress_code_and_door_policy=nightlife_match.dress_code_and_door_policy,
            booking_advisory=nightlife_match.booking_advisory,
            source_directory=f"{michelin_match.source_directory} + {nightlife_match.source_directory}",
        )
    else:
        merged = primary

    warnings = extract_venue_warnings(merged, target_date)
    return {
        "matched": True,
        "venue_name": merged.venue_name,
        "date_gst": target_date.isoformat(),
        "source": merged.source_directory,
        "category": merged.category,
        "district": merged.district,
        "distinction": merged.distinction,
        "dress_code_and_door_policy": merged.dress_code_and_door_policy,
        "booking_advisory": merged.booking_advisory,
        "warnings": warnings,
    }
