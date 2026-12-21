#!/usr/bin/env python3
"""
Curated Dubai Interactive Dining Map Catalog (MICHELIN Guide Dubai 2026).

Loads the canonical 26-venue JSON dataset (`static/restaurants_dubai_2026.json`)
with GPS coordinates, tasting/à la carte menus, Asia/Dubai (GST) opening hours,
dress codes, seating types, and reservation policies, and exposes deterministic
6-dimension filtering for both REST and Streamable HTTP MCP (`search_dubai_restaurants`).
"""

from __future__ import annotations

import json
import re
import unicodedata
from pathlib import Path
from typing import Any, Dict, List, Optional

CATALOG_PATH = Path(__file__).resolve().parent / "static" / "restaurants_dubai_2026.json"

MICHELIN_RANK: Dict[str, int] = {
    "3 Stars": 1,
    "2 Stars": 2,
    "1 Star": 3,
    "Green Star": 4,
    "Bib Gourmand": 5,
    "Selected": 6,
}

_CACHED_CATALOG: Optional[List[Dict[str, Any]]] = None


def _fold(value: str) -> str:
    decomposed = unicodedata.normalize("NFKD", value or "")
    ascii_only = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    return re.sub(r"[^a-z0-9]+", " ", ascii_only.lower()).strip()


def load_restaurant_catalog() -> List[Dict[str, Any]]:
    global _CACHED_CATALOG
    if _CACHED_CATALOG is None:
        raw = CATALOG_PATH.read_text(encoding="utf-8")
        _CACHED_CATALOG = json.loads(raw)
    return [dict(item) for item in _CACHED_CATALOG]


def search_restaurants(
    *,
    query: Optional[str] = None,
    cuisine: Optional[str] = None,
    location: Optional[str] = None,
    budget: Optional[str] = None,
    michelin: Optional[str] = None,
    atmosphere: Optional[str] = None,
    seating: Optional[str] = None,
    sort_by: str = "michelin",
) -> Dict[str, Any]:
    """Filter Dubai restaurants across all 6 Dining Map dimensions + fuzzy search."""
    items = load_restaurant_catalog()
    q_fold = _fold(query or "")
    c_fold = _fold(cuisine or "")
    l_fold = _fold(location or "")
    b_clean = (budget or "").strip()
    m_fold = _fold(michelin or "")
    a_fold = _fold(atmosphere or "")
    s_clean = (seating or "").strip().lower()

    results: List[Dict[str, Any]] = []
    for r in items:
        if c_fold and c_fold != "all" and c_fold not in _fold(r.get("cuisine", "")) and c_fold not in _fold(r.get("cuisineDetail", "")):
            continue
        if l_fold and l_fold != "all" and l_fold not in _fold(r.get("locationGroup", "")) and l_fold not in _fold(r.get("venueAddress", "")):
            continue
        if b_clean and b_clean.lower() != "all" and r.get("budget") != b_clean:
            continue
        if m_fold and m_fold != "all" and m_fold != _fold(r.get("michelin", "")) and m_fold not in _fold(r.get("awardBadge", "")):
            continue
        if a_fold and a_fold != "all" and a_fold not in _fold(r.get("atmosphere", "")):
            continue
        if s_clean and s_clean != "all":
            r_seat = (r.get("seating") or "").strip().lower()
            if s_clean == "indoor" and r_seat != "indoor":
                continue
            if s_clean == "outdoor" and r_seat not in {"outdoor", "both"}:
                continue
            if s_clean == "both" and r_seat != "both":
                continue
        if q_fold:
            menu_names = " ".join(m.get("name", "") for m in (r.get("menu") or []))
            hay = _fold(
                f"{r.get('name', '')} {r.get('cuisine', '')} {r.get('cuisineDetail', '')} "
                f"{r.get('locationGroup', '')} {r.get('venueAddress', '')} "
                f"{r.get('chef', '')} {r.get('michelin', '')} {menu_names}"
            )
            if q_fold not in hay:
                continue
        results.append(r)

    if sort_by == "price-asc":
        results.sort(key=lambda x: int(x.get("avgAed") or 0))
    elif sort_by == "price-desc":
        results.sort(key=lambda x: -int(x.get("avgAed") or 0))
    elif sort_by == "name":
        results.sort(key=lambda x: (x.get("name") or "").lower())
    else:
        results.sort(
            key=lambda x: (
                MICHELIN_RANK.get(x.get("michelin", ""), 9),
                -int(x.get("avgAed") or 0),
            )
        )

    return {
        "total_catalog": len(items),
        "count": len(results),
        "filters": {
            "query": query or None,
            "cuisine": cuisine or None,
            "location": location or None,
            "budget": budget or None,
            "michelin": michelin or None,
            "atmosphere": atmosphere or None,
            "seating": seating or None,
            "sort_by": sort_by,
        },
        "restaurants": results,
    }
