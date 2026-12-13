#!/usr/bin/env python3
"""
Multi-Language WhatsApp Concierge Reply Drafter & `wa.me` Handoff Builder

Grounds guest replies in BOTH active Asia/Dubai (GST) advisories AND optional
MICHELIN / Verified Nightlife venue verification. Uses Gemini for five-star
polishing/translation when GEMINI_API_KEY is available, with automatic
deterministic template fallback for offline/CI execution.
"""

from __future__ import annotations

import logging
import os
import re
import urllib.parse
from datetime import datetime
from typing import Any, Dict, List, Optional

import sheet_llm_bridge as bridge

logger = logging.getLogger("staystandard.concierge_intel.whatsapp")

LANGUAGE_PRESETS: Dict[str, Dict[str, Any]] = {
    "en": {"label": "English", "is_rtl": False},
    "ar": {"label": "Arabic", "is_rtl": True},
    "ru": {"label": "Russian", "is_rtl": False},
    "fr": {"label": "French", "is_rtl": False},
    "zh": {"label": "Mandarin Chinese", "is_rtl": False},
}

TONE_PRESETS: Dict[str, str] = {
    "ultra_luxury": "Warm, gracious five-star Dubai luxury concierge tone",
    "concise_vip": "Brief, high-signal executive VIP tone (bullet-friendly, zero fluff)",
    "formal_protocol": "Formal diplomatic and royal protocol tone",
}

_GREETINGS: Dict[str, Dict[str, str]] = {
    "en": {
        "ultra_luxury": "Warm greetings{name},",
        "concise_vip": "Good day{name},",
        "formal_protocol": "Esteemed{name},",
    },
    "ar": {
        "ultra_luxury": "أطيب التحيات{name}،",
        "concise_vip": "تحية طيبة{name}،",
        "formal_protocol": "معالي الضيف الكريم{name}،",
    },
    "ru": {
        "ultra_luxury": "Тёплые приветствия{name},",
        "concise_vip": "Добрый день{name},",
        "formal_protocol": "Уважаемый гость{name},",
    },
    "fr": {
        "ultra_luxury": "Chaleureuses salutations{name},",
        "concise_vip": "Bonjour{name},",
        "formal_protocol": "Madame, Monsieur{name},",
    },
    "zh": {
        "ultra_luxury": "诚挚问候{name}：",
        "concise_vip": "您好{name}：",
        "formal_protocol": "尊贵的贵宾{name}：",
    },
}

_CLOSINGS: Dict[str, str] = {
    "en": "Please let us know if we may arrange chauffeured transfers or confirm reservations on your behalf. — Concierge Desk",
    "ar": "يسعدنا ترتيب المواصلات الخاصة أو تأكيد الحجوزات نيابةً عنكم. — مكتب الكونسيرج",
    "ru": "Будем рады организовать трансфер с водителем или подтвердить бронирование для вас. — Служба консьержей",
    "fr": "N'hésitez pas à nous solliciter pour organiser un transfert avec chauffeur ou confirmer vos réservations. — Conciergerie",
    "zh": "如需安排专车接送或代为确认预订，请随时告知我们。— 礼宾部",
}


def sanitize_e164_phone(raw_phone: Optional[str]) -> str:
    """Strip non-digits and leading '00' international prefix for wa.me links."""
    if not raw_phone:
        return ""
    digits = re.sub(r"\D+", "", raw_phone)
    if digits.startswith("00"):
        digits = digits[2:]
    return digits


def build_wa_me_url(message_text: str, guest_phone: Optional[str] = None) -> str:
    """Build a standard wa.me deep link with URL-encoded UTF-8 message text."""
    encoded_text = urllib.parse.quote(message_text, safe="")
    phone_digits = sanitize_e164_phone(guest_phone)
    if phone_digits:
        return f"https://wa.me/{phone_digits}?text={encoded_text}"
    return f"https://wa.me/?text={encoded_text}"


def normalize_language(language: str) -> tuple[str, str, bool]:
    """Return (code, display_label, is_rtl) for preset or custom language."""
    key = (language or "en").strip().lower()
    aliases = {
        "english": "en",
        "arabic": "ar",
        "russian": "ru",
        "french": "fr",
        "mandarin": "zh",
        "chinese": "zh",
        "zh-cn": "zh",
    }
    code = aliases.get(key, key)
    if code in LANGUAGE_PRESETS:
        meta = LANGUAGE_PRESETS[code]
        return code, str(meta["label"]), bool(meta["is_rtl"])
    return code, language.strip() or "English", code in {"ar", "he", "fa", "ur"}


def normalize_tone(tone: str) -> tuple[str, str]:
    key = (tone or "ultra_luxury").strip().lower()
    if key in TONE_PRESETS:
        return key, TONE_PRESETS[key]
    return "ultra_luxury", TONE_PRESETS["ultra_luxury"]


def _build_deterministic_template(
    *,
    request_summary: str,
    guest_name: Optional[str],
    lang_code: str,
    tone_code: str,
    advisories: List[bridge.Advisory],
    venue_info: Optional[Dict[str, Any]],
) -> str:
    name_suffix = f" {guest_name.strip()}" if guest_name and guest_name.strip() else ""
    greeting_map = _GREETINGS.get(lang_code, _GREETINGS["en"])
    greeting = greeting_map.get(tone_code, greeting_map["ultra_luxury"]).format(
        name=name_suffix
    )

    lines: List[str] = [greeting, ""]

    if venue_info:
        if venue_info.get("matched"):
            v_name = venue_info["venue_name"]
            v_dist = venue_info.get("district") or "Dubai"
            v_dress = venue_info.get("dress_code_and_door_policy") or "Smart Elegant"
            v_adv = venue_info.get("booking_advisory") or ""
            lines.append(f"• {v_name} ({v_dist})")
            if venue_info.get("distinction"):
                lines.append(f"  Distinction: {venue_info['distinction']}")
            lines.append(f"  Door Policy & Dress Code: {v_dress}")
            if v_adv:
                lines.append(f"  Concierge Note: {v_adv}")
        else:
            lines.append(f"• {venue_info.get('booking_advisory', '')}")

    # Match relevant active advisories by simple keyword overlap, or include top 2
    query_tokens = {
        w
        for w in re.findall(r"[a-z0-9]+", request_summary.lower())
        if len(w) > 3
    }
    scored: List[tuple[int, bridge.Advisory]] = []
    for adv in advisories:
        haystack = f"{adv.title} {adv.topic} {adv.summary} {adv.helpful_tip}".lower()
        score = sum(1 for tok in query_tokens if tok in haystack)
        scored.append((score, adv))
    scored.sort(key=lambda pair: pair[0], reverse=True)
    selected = [adv for score, adv in scored if score > 0][:2] or advisories[:2]

    if selected:
        if venue_info:
            lines.append("")
        for adv in selected:
            lines.append(f"• {adv.title}: {adv.summary}")
            if adv.helpful_tip:
                lines.append(f"  Tip: {adv.helpful_tip}")

    if not venue_info and not selected:
        lines.append(
            f"Regarding your inquiry ({request_summary}): our concierge desk is "
            "verifying the latest details for you now."
        )

    lines.append("")
    lines.append(_CLOSINGS.get(lang_code, _CLOSINGS["en"]))
    return "\n".join(lines).strip()


def draft_whatsapp_message(
    *,
    guest_request: str,
    advisories: List[bridge.Advisory],
    now_gst: datetime,
    venue_info: Optional[Dict[str, Any]] = None,
    guest_name: Optional[str] = None,
    guest_phone: Optional[str] = None,
    language: str = "en",
    tone: str = "ultra_luxury",
    model: str = bridge.DEFAULT_MODEL,
    use_llm: bool = True,
) -> Dict[str, Any]:
    """
    Draft a WhatsApp-ready concierge reply grounded in active advisories + venue info.
    Uses Gemini when GEMINI_API_KEY is available and use_llm=True; otherwise falls
    back cleanly to the deterministic template.
    """
    lang_code, lang_label, is_rtl = normalize_language(language)
    tone_code, tone_desc = normalize_tone(tone)

    warnings: List[str] = []
    if venue_info and venue_info.get("warnings"):
        warnings.extend(str(w) for w in venue_info["warnings"])

    has_api_key = bool(os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY"))
    used_llm = False
    message_text = ""

    if use_llm and has_api_key:
        venue_block = ""
        if venue_info:
            venue_block = f"\nVERIFIED VENUE DATA:\n{venue_info}\n"

        prompt = (
            f"Draft a WhatsApp message in {lang_label} ({lang_code}) using a {tone_desc}.\n"
            f"Guest Name: {guest_name or 'Valued Guest'}\n"
            f"Current Dubai Time (GST): {now_gst.isoformat(timespec='minutes')}\n"
            f"Format cleanly for WhatsApp (concise paragraphs, subtle bolding with *asterisks*, no markdown headers, no internal jargon).\n"
            f"Never invent facts outside the Active Live Advisories and Verified Venue Data below.\n"
            f"{venue_block}\n"
            + bridge.build_prompt(advisories, guest_request, now_gst)
        )
        try:
            message_text = bridge.ask_gemini(prompt, model=model, json_mode=False)
            used_llm = bool(message_text)
        except Exception as exc:
            logger.warning(
                "Gemini WhatsApp polishing failed; using deterministic template fallback: %s",
                exc,
            )

    if not message_text:
        message_text = _build_deterministic_template(
            request_summary=guest_request,
            guest_name=guest_name,
            lang_code=lang_code,
            tone_code=tone_code,
            advisories=advisories,
            venue_info=venue_info,
        )
        used_llm = False

    return {
        "dubai_time_gst": now_gst.isoformat(timespec="seconds"),
        "language": lang_code,
        "language_label": lang_label,
        "is_rtl": is_rtl,
        "tone": tone_code,
        "used_llm": used_llm,
        "venue_matched": bool(venue_info and venue_info.get("matched")),
        "venue_name": venue_info.get("venue_name") if venue_info else None,
        "active_advisories_count": len(advisories),
        "warnings": warnings,
        "message_text": message_text,
        "wa_me_url": build_wa_me_url(message_text, guest_phone),
    }
