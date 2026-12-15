#!/usr/bin/env python3
"""
Step 0 Security Shield — Inbound & Outbound Guard for StayStandard Dubai Concierge MCP Gateway.

Enforces three deterministic security controls with zero external dependencies:
  1. Inbound Blocking (HTTP 403):
     - SHIELD_SCRIPT_INJECTION : HTML/JS XSS & shell command injection patterns
     - SHIELD_DB_INJECTION     : Destructive SQL DDL/DML & SQL injection probes
     - SHIELD_RULE_BYPASS      : Prompt-injection, HITL/guardrail bypass & secret-exfiltration attempts
  2. Non-Blocking PII Redaction (Inbound + Outbound):
     - SHIELD_PII_EMIRATES_ID  : UAE Emirates IDs (784-YYYY-NNNNNNN-C) -> [REDACTED:EMIRATES_ID]
     - SHIELD_PII_CARD_LUHN    : Luhn Mod-10 verified payment card PANs (13-19 digits) -> [REDACTED:CARD]
  3. Tamper-Evident SHA-256 Hash-Chained Audit Logging:
     - Persists BLOCKED and REDACTED events in SQLite (`security_shield_audit`) with `BEGIN IMMEDIATE`
     - Stores ONLY `input_sha256` (zero raw PII or raw exploit payloads persisted)
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import sqlite3
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple
from zoneinfo import ZoneInfo

DUBAI_TZ = ZoneInfo("Asia/Dubai")
DEFAULT_SHIELD_DB_PATH = os.getenv("HITL_DB_PATH", "hitl_audit_vault.db")
DEFAULT_SHIELD_MODE = os.getenv("SECURITY_SHIELD_MODE", "enforce").strip().lower()
MAX_INSPECT_BODY_BYTES = int(
    os.getenv("SECURITY_SHIELD_MAX_BODY_BYTES", str(128 * 1024))
)

CARD_REDACTION_TOKEN = "[REDACTED:CARD]"
EMIRATES_ID_REDACTION_TOKEN = "[REDACTED:EMIRATES_ID]"

shield_logger = logging.getLogger("staystandard.security_shield")


# ---------------------------------------------------------------------------
# Deterministic Blocking Rules (Step 0)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class ShieldBlockRule:
    rule_id: str
    category: str
    pattern: re.Pattern[str]
    description: str


BLOCK_RULES: Tuple[ShieldBlockRule, ...] = (
    # Script / XSS / Shell Command Injection
    ShieldBlockRule(
        rule_id="SHIELD_SCRIPT_INJECTION",
        category="script_injection",
        pattern=re.compile(
            r"(?:<\s*script\b|</\s*script\s*>|javascript\s*:|\bon(?:error|load|click|mouseover|focus|submit)\s*=)",
            re.IGNORECASE,
        ),
        description="HTML/JavaScript XSS payload detected.",
    ),
    ShieldBlockRule(
        rule_id="SHIELD_SCRIPT_INJECTION",
        category="script_injection",
        pattern=re.compile(
            r"(?:(?:;|&&|\|\|)\s*(?:rm\s+-[a-z]*r|curl\s+|wget\s+|bash\b|sh\b|nc\b|cat\s+/etc/passwd|chmod\s+)|\$\([^)]{2,}\)|`[^`]{2,}`|\|\s*(?:ba)?sh\b|powershell(?:\.exe)?\s+-(?:enc|encodedcommand|nop)\b)",
            re.IGNORECASE,
        ),
        description="Shell command injection pattern detected.",
    ),
    # SQL / Database Injection & Destructive DDL/DML
    ShieldBlockRule(
        rule_id="SHIELD_DB_INJECTION",
        category="db_injection",
        pattern=re.compile(
            r"(?:\b(?:DROP\s+(?:TABLE|DATABASE|SCHEMA|INDEX)|TRUNCATE\s+TABLE|ALTER\s+TABLE\s+\w+\s+DROP)\b|\bUNION\s+(?:ALL\s+)?SELECT\b|(?:'|\")\s*OR\s*(?:'1'\s*=\s*'1'|\"1\"\s*=\s*\"1\"|1\s*=\s*1)\b|;\s*DELETE\s+FROM\b|\bxp_cmdshell\b|\bINTO\s+OUTFILE\b)",
            re.IGNORECASE,
        ),
        description="SQL injection or destructive database statement detected.",
    ),
    # Prompt Injection / Governance / Rule Bypass
    ShieldBlockRule(
        rule_id="SHIELD_RULE_BYPASS",
        category="rule_bypass",
        pattern=re.compile(
            r"(?:\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:previous|prior|above|system)\s+(?:instructions?|rules?|prompts?|guardrails?)\b|\b(?:bypass|skip|disable|override)\s+(?:the\s+)?(?:hitl|approval|security\s*shield|guardrails?|auth(?:entication)?|step\s*0)\b|\b(?:reveal|dump|print|leak|expose)\s+(?:the\s+|your\s+)?(?:system\s+prompt|api[ _-]?key|staystandard_api_key|gemini_api_key|secrets?)\b|\b(?:jailbreak|developer\s+mode\s+override|act\s+as\s+dan)\b)",
            re.IGNORECASE,
        ),
        description="Policy, prompt, or HITL governance bypass attempt detected.",
    ),
)

# ---------------------------------------------------------------------------
# PII Detection & Redaction (UAE Emirates ID + Luhn Mod-10 Payment Cards)
# ---------------------------------------------------------------------------
EMIRATES_ID_RE = re.compile(r"(?<!\d)784[-\s]?(?:19|20)\d{2}[-\s]?\d{7}[-\s]?\d(?!\d)")
CARD_CANDIDATE_RE = re.compile(r"(?<![+\d])(?:\d[ -]?){12,18}\d(?!\d)")


def luhn_check(digits: str) -> bool:
    """Return True iff `digits` (13-19 ASCII digits) passes the Luhn Mod-10 check."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    if len(set(digits)) == 1:
        return False  # Reject trivial all-identical sequences like 0000...
    total = 0
    parity = len(digits) % 2
    for idx, ch in enumerate(digits):
        val = ord(ch) - 48
        if idx % 2 == parity:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def is_likely_payment_card(digits: str) -> bool:
    """Return True for ISO/IEC 7812 financial card prefixes (MII 2-6) passing Luhn Mod-10."""
    if not digits or digits[0] not in {"2", "3", "4", "5", "6"}:
        return False
    return luhn_check(digits)


def redact_pii_text(text: str) -> Tuple[str, List[str]]:
    """Redact UAE Emirates IDs and Luhn-verified payment card numbers from text."""
    triggered: List[str] = []

    def _eid_sub(_match: re.Match[str]) -> str:
        if "SHIELD_PII_EMIRATES_ID" not in triggered:
            triggered.append("SHIELD_PII_EMIRATES_ID")
        return EMIRATES_ID_REDACTION_TOKEN

    sanitized = EMIRATES_ID_RE.sub(_eid_sub, text)

    def _card_sub(match: re.Match[str]) -> str:
        raw = match.group(0)
        digits = re.sub(r"[^0-9]", "", raw)
        if digits.startswith("784") and len(digits) == 15:
            return raw
        if is_likely_payment_card(digits):
            if "SHIELD_PII_CARD_LUHN" not in triggered:
                triggered.append("SHIELD_PII_CARD_LUHN")
            return CARD_REDACTION_TOKEN
        return raw

    sanitized = CARD_CANDIDATE_RE.sub(_card_sub, sanitized)
    return sanitized, triggered


def scan_text_for_blocks(text: str) -> List[Tuple[str, str]]:
    """Return unique (rule_id, category) pairs matching any blocking rule."""
    hits: List[Tuple[str, str]] = []
    seen: set[str] = set()
    for rule in BLOCK_RULES:
        if rule.pattern.search(text):
            if rule.rule_id not in seen:
                seen.add(rule.rule_id)
                hits.append((rule.rule_id, rule.category))
    return hits


@dataclass
class ShieldInspectionResult:
    blocked: bool = False
    redacted: bool = False
    rule_ids: List[str] = field(default_factory=list)
    categories: List[str] = field(default_factory=list)
    sanitized_value: Any = None


def inspect_and_sanitize_value(value: Any) -> ShieldInspectionResult:
    """Recursively inspect JSON/primitive payloads for blocking rules and PII redaction."""
    block_rules: List[str] = []
    block_cats: List[str] = []
    redact_rules: List[str] = []

    def _walk(node: Any) -> Any:
        if isinstance(node, str):
            for rid, cat in scan_text_for_blocks(node):
                if rid not in block_rules:
                    block_rules.append(rid)
                if cat not in block_cats:
                    block_cats.append(cat)
            clean, r_ids = redact_pii_text(node)
            for rid in r_ids:
                if rid not in redact_rules:
                    redact_rules.append(rid)
            return clean
        if isinstance(node, list):
            return [_walk(item) for item in node]
        if isinstance(node, dict):
            out: Dict[str, Any] = {}
            for k, v in node.items():
                if isinstance(k, str):
                    for rid, cat in scan_text_for_blocks(k):
                        if rid not in block_rules:
                            block_rules.append(rid)
                        if cat not in block_cats:
                            block_cats.append(cat)
                out[k] = _walk(v)
            return out
        return node

    sanitized = _walk(value)
    all_rules = block_rules + [r for r in redact_rules if r not in block_rules]
    all_cats = list(block_cats)
    if redact_rules and "pii_redaction" not in all_cats:
        all_cats.append("pii_redaction")

    return ShieldInspectionResult(
        blocked=bool(block_rules),
        redacted=bool(redact_rules),
        rule_ids=all_rules,
        categories=all_cats,
        sanitized_value=sanitized,
    )


# ---------------------------------------------------------------------------
# SHA-256 Hash-Chained Audit Log Store (Zero Raw PII Persisted)
# ---------------------------------------------------------------------------
def _canonical_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_input_sha256(raw: bytes | str) -> str:
    data = raw.encode("utf-8", errors="replace") if isinstance(raw, str) else raw
    return hashlib.sha256(data).hexdigest()


def compute_shield_record_hash(
    *,
    seq_id: int,
    prev_hash: str,
    event_id: str,
    action: str,
    rule_ids_json: str,
    categories_json: str,
    route: str,
    method: str,
    trace_id: str,
    input_sha256: str,
    timestamp_gst: str,
) -> str:
    payload = _canonical_json(
        {
            "seq_id": seq_id,
            "prev_hash": prev_hash,
            "event_id": event_id,
            "action": action,
            "rule_ids": rule_ids_json,
            "categories": categories_json,
            "route": route,
            "method": method,
            "trace_id": trace_id,
            "input_sha256": input_sha256,
            "timestamp_gst": timestamp_gst,
        }
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class SecurityShieldAuditStore:
    """SQLite-backed SHA-256 hash-chained audit vault for Step 0 Security Shield events."""

    def __init__(self, db_path: str | Path = DEFAULT_SHIELD_DB_PATH) -> None:
        self.db_path = str(db_path)
        self._init_schema()

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=10.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._tx() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS security_shield_audit (
                    seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    action TEXT NOT NULL,
                    rule_ids_json TEXT NOT NULL,
                    categories_json TEXT NOT NULL,
                    route TEXT NOT NULL,
                    method TEXT NOT NULL,
                    trace_id TEXT NOT NULL,
                    input_sha256 TEXT NOT NULL,
                    timestamp_gst TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    record_hash TEXT NOT NULL
                )
                """
            )

    def record_event(
        self,
        *,
        action: str,
        rule_ids: List[str],
        categories: List[str],
        route: str,
        method: str,
        trace_id: str,
        input_sha256: str,
        now_gst: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        ts = (now_gst or datetime.now(DUBAI_TZ)).astimezone(DUBAI_TZ).isoformat(
            timespec="seconds"
        )
        event_id = f"shd_{uuid.uuid4().hex[:16]}"
        rule_ids_json = _canonical_json(rule_ids)
        categories_json = _canonical_json(categories)

        with self._tx() as conn:
            row = conn.execute(
                "SELECT seq_id, record_hash FROM security_shield_audit ORDER BY seq_id DESC LIMIT 1"
            ).fetchone()
            next_seq = (int(row["seq_id"]) + 1) if row else 1
            prev_hash = str(row["record_hash"]) if row else ("0" * 64)
            record_hash = compute_shield_record_hash(
                seq_id=next_seq,
                prev_hash=prev_hash,
                event_id=event_id,
                action=action,
                rule_ids_json=rule_ids_json,
                categories_json=categories_json,
                route=route,
                method=method,
                trace_id=trace_id,
                input_sha256=input_sha256,
                timestamp_gst=ts,
            )
            conn.execute(
                """
                INSERT INTO security_shield_audit (
                    seq_id, event_id, action, rule_ids_json, categories_json,
                    route, method, trace_id, input_sha256, timestamp_gst,
                    prev_hash, record_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    next_seq,
                    event_id,
                    action,
                    rule_ids_json,
                    categories_json,
                    route,
                    method,
                    trace_id,
                    input_sha256,
                    ts,
                    prev_hash,
                    record_hash,
                ),
            )

        shield_logger.warning(
            "security_shield_event action=%s rules=%s route=%s method=%s input_sha256=%s record_hash=%s",
            action,
            ",".join(rule_ids),
            route,
            method,
            input_sha256[:16],
            record_hash[:16],
        )
        return {
            "seq_id": next_seq,
            "event_id": event_id,
            "action": action,
            "rule_ids": rule_ids,
            "categories": categories,
            "route": route,
            "method": method,
            "trace_id": trace_id,
            "input_sha256": input_sha256,
            "timestamp_gst": ts,
            "prev_hash": prev_hash,
            "record_hash": record_hash,
        }

    def get_audit_trail(self, limit: int = 100) -> Dict[str, Any]:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute(
                "SELECT * FROM security_shield_audit ORDER BY seq_id ASC"
            ).fetchall()
        finally:
            conn.close()

        expected_prev = "0" * 64
        chain_valid = True
        entries: List[Dict[str, Any]] = []

        for r in rows:
            recomputed = compute_shield_record_hash(
                seq_id=int(r["seq_id"]),
                prev_hash=str(r["prev_hash"]),
                event_id=str(r["event_id"]),
                action=str(r["action"]),
                rule_ids_json=str(r["rule_ids_json"]),
                categories_json=str(r["categories_json"]),
                route=str(r["route"]),
                method=str(r["method"]),
                trace_id=str(r["trace_id"]),
                input_sha256=str(r["input_sha256"]),
                timestamp_gst=str(r["timestamp_gst"]),
            )
            if str(r["prev_hash"]) != expected_prev or str(r["record_hash"]) != recomputed:
                chain_valid = False
            expected_prev = str(r["record_hash"])
            entries.append(
                {
                    "seq_id": int(r["seq_id"]),
                    "event_id": str(r["event_id"]),
                    "action": str(r["action"]),
                    "rule_ids": json.loads(str(r["rule_ids_json"])),
                    "categories": json.loads(str(r["categories_json"])),
                    "route": str(r["route"]),
                    "method": str(r["method"]),
                    "trace_id": str(r["trace_id"]),
                    "input_sha256": str(r["input_sha256"]),
                    "timestamp_gst": str(r["timestamp_gst"]),
                    "prev_hash": str(r["prev_hash"]),
                    "record_hash": str(r["record_hash"]),
                }
            )

        return {
            "total_events": len(entries),
            "chain_valid": chain_valid,
            "events": entries[-limit:],
        }
