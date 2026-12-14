#!/usr/bin/env python3
"""
Transactional Human-in-the-Loop (HITL) Approval & Tamper-Evident Audit Layer
for StayStandard Dubai Concierge MCP Gateway.

Enforces:
  1. Idempotent staging of side-effect actions (WhatsApp dispatches, VIP booking holds).
  2. Deterministic risk classification (LOW / MEDIUM / HIGH / CRITICAL).
  3. Immutable SHA-256 payload binding between staging, human approval, and execution.
  4. Asia/Dubai (+04:00) TTL expiration so stale approvals cannot be executed later.
  5. SQLite BEGIN IMMEDIATE transactional state machine (PENDING -> APPROVED/REJECTED/EXPIRED -> EXECUTED).
  6. Tamper-evident SHA-256 hash-chained audit log.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta
from enum import Enum
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional
from zoneinfo import ZoneInfo

DUBAI_TZ = ZoneInfo("Asia/Dubai")
DEFAULT_HITL_DB_PATH = os.getenv("HITL_DB_PATH", "hitl_audit_vault.db")
DEFAULT_APPROVAL_TTL_MINUTES = int(os.getenv("HITL_APPROVAL_TTL_MINUTES", "30"))


class ApprovalStatus(str, Enum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"
    EXECUTED = "EXECUTED"


class RiskTier(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class HITLError(Exception):
    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message


def canonical_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_payload_hash(action_type: str, payload: Dict[str, Any]) -> str:
    digest = hashlib.sha256(
        canonical_json({"action_type": action_type, "payload": payload}).encode("utf-8")
    ).hexdigest()
    return digest


def compute_audit_hash(
    *,
    seq_id: int,
    prev_hash: str,
    approval_id: str,
    event_type: str,
    actor: str,
    timestamp_gst: str,
    details_json: str,
) -> str:
    raw = canonical_json(
        {
            "seq_id": seq_id,
            "prev_hash": prev_hash,
            "approval_id": approval_id,
            "event_type": event_type,
            "actor": actor,
            "timestamp_gst": timestamp_gst,
            "details": details_json,
        }
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def classify_risk_tier(action_type: str, payload: Dict[str, Any]) -> RiskTier:
    """Deterministically classify action risk for concierge supervisor review."""
    act = action_type.strip().lower()
    if act in {"advisory_broadcast", "bulk_whatsapp_dispatch"}:
        return RiskTier.CRITICAL

    warnings = [str(w).lower() for w in payload.get("warnings", [])]
    has_high_policy_warning = any(
        token in w
        for w in warnings
        for token in ("21+", "strictly", "door policy", "tight capacity", "minimum spend", "unverified")
    )
    has_direct_phone = bool(str(payload.get("guest_phone") or "").strip())

    if act == "vip_booking_hold":
        return RiskTier.HIGH
    if act == "whatsapp_dispatch":
        if has_direct_phone or has_high_policy_warning:
            return RiskTier.HIGH
        return RiskTier.MEDIUM
    return RiskTier.LOW


class HITLStore:
    """SQLite-backed transactional HITL approval & hash-chained audit store."""

    def __init__(self, db_path: str | Path = DEFAULT_HITL_DB_PATH) -> None:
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
        except HITLError as exc:
            if exc.code == "APPROVAL_EXPIRED":
                conn.execute("COMMIT")
            else:
                conn.execute("ROLLBACK")
            raise
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._tx() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS hitl_approvals (
                    approval_id TEXT PRIMARY KEY,
                    idempotency_key TEXT NOT NULL UNIQUE,
                    action_type TEXT NOT NULL,
                    risk_tier TEXT NOT NULL,
                    status TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    requested_by TEXT NOT NULL,
                    created_at_gst TEXT NOT NULL,
                    expires_at_gst TEXT NOT NULL,
                    reviewed_by TEXT,
                    reviewed_at_gst TEXT,
                    decision_reason TEXT,
                    executed_at_gst TEXT,
                    execution_receipt_json TEXT
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS hitl_audit_log (
                    seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    approval_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    timestamp_gst TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    record_hash TEXT NOT NULL
                )
                """
            )

    def _append_audit(
        self,
        conn: sqlite3.Connection,
        *,
        approval_id: str,
        event_type: str,
        actor: str,
        timestamp_gst: str,
        details: Dict[str, Any],
    ) -> str:
        row = conn.execute(
            "SELECT seq_id, record_hash FROM hitl_audit_log ORDER BY seq_id DESC LIMIT 1"
        ).fetchone()
        next_seq = (row["seq_id"] + 1) if row else 1
        prev_hash = row["record_hash"] if row else ("0" * 64)
        details_json = canonical_json(details)
        record_hash = compute_audit_hash(
            seq_id=next_seq,
            prev_hash=prev_hash,
            approval_id=approval_id,
            event_type=event_type,
            actor=actor,
            timestamp_gst=timestamp_gst,
            details_json=details_json,
        )
        conn.execute(
            """
            INSERT INTO hitl_audit_log
                (seq_id, approval_id, event_type, actor, timestamp_gst, details_json, prev_hash, record_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                next_seq,
                approval_id,
                event_type,
                actor,
                timestamp_gst,
                details_json,
                prev_hash,
                record_hash,
            ),
        )
        return record_hash

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> Dict[str, Any]:
        return {
            "approval_id": row["approval_id"],
            "idempotency_key": row["idempotency_key"],
            "action_type": row["action_type"],
            "risk_tier": row["risk_tier"],
            "status": row["status"],
            "payload": json.loads(row["payload_json"]),
            "payload_hash": row["payload_hash"],
            "requested_by": row["requested_by"],
            "created_at_gst": row["created_at_gst"],
            "expires_at_gst": row["expires_at_gst"],
            "reviewed_by": row["reviewed_by"],
            "reviewed_at_gst": row["reviewed_at_gst"],
            "decision_reason": row["decision_reason"],
            "executed_at_gst": row["executed_at_gst"],
            "execution_receipt": (
                json.loads(row["execution_receipt_json"])
                if row["execution_receipt_json"]
                else None
            ),
        }

    def _expire_if_needed(
        self, conn: sqlite3.Connection, row: sqlite3.Row, now_gst: datetime
    ) -> sqlite3.Row:
        if row["status"] in {ApprovalStatus.PENDING.value, ApprovalStatus.APPROVED.value}:
            expires_at = datetime.fromisoformat(row["expires_at_gst"])
            if now_gst >= expires_at:
                now_iso = now_gst.isoformat(timespec="seconds")
                conn.execute(
                    "UPDATE hitl_approvals SET status = ? WHERE approval_id = ?",
                    (ApprovalStatus.EXPIRED.value, row["approval_id"]),
                )
                self._append_audit(
                    conn,
                    approval_id=row["approval_id"],
                    event_type="AUTO_EXPIRED",
                    actor="system:gst_ttl_guard",
                    timestamp_gst=now_iso,
                    details={"expired_at_gst": row["expires_at_gst"]},
                )
                row = conn.execute(
                    "SELECT * FROM hitl_approvals WHERE approval_id = ?",
                    (row["approval_id"],),
                ).fetchone()
        return row

    def stage_action(
        self,
        *,
        action_type: str,
        payload: Dict[str, Any],
        requested_by: str = "concierge-agent",
        idempotency_key: Optional[str] = None,
        ttl_minutes: int = DEFAULT_APPROVAL_TTL_MINUTES,
        now_gst: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Idempotently stage a side-effect action for human supervisor approval."""
        now = (now_gst or datetime.now(DUBAI_TZ)).astimezone(DUBAI_TZ)
        now_iso = now.isoformat(timespec="seconds")
        expires_iso = (now + timedelta(minutes=max(1, ttl_minutes))).isoformat(
            timespec="seconds"
        )
        payload_hash = compute_payload_hash(action_type, payload)
        eff_idem_key = (idempotency_key or "").strip() or f"sha256:{payload_hash[:32]}"
        risk_tier = classify_risk_tier(action_type, payload).value

        with self._tx() as conn:
            existing = conn.execute(
                "SELECT * FROM hitl_approvals WHERE idempotency_key = ?",
                (eff_idem_key,),
            ).fetchone()
            if existing:
                existing = self._expire_if_needed(conn, existing, now)
                record = self._row_to_dict(existing)
                record["idempotent_replay"] = True
                return record

            approval_id = f"hitl_{uuid.uuid4().hex[:16]}"
            conn.execute(
                """
                INSERT INTO hitl_approvals (
                    approval_id, idempotency_key, action_type, risk_tier, status,
                    payload_json, payload_hash, requested_by, created_at_gst, expires_at_gst
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    approval_id,
                    eff_idem_key,
                    action_type,
                    risk_tier,
                    ApprovalStatus.PENDING.value,
                    canonical_json(payload),
                    payload_hash,
                    requested_by,
                    now_iso,
                    expires_iso,
                ),
            )
            self._append_audit(
                conn,
                approval_id=approval_id,
                event_type="STAGED",
                actor=requested_by,
                timestamp_gst=now_iso,
                details={
                    "action_type": action_type,
                    "risk_tier": risk_tier,
                    "payload_hash": payload_hash,
                    "idempotency_key": eff_idem_key,
                },
            )
            created = conn.execute(
                "SELECT * FROM hitl_approvals WHERE approval_id = ?", (approval_id,)
            ).fetchone()
            record = self._row_to_dict(created)
            record["idempotent_replay"] = False
            return record

    def list_approvals(
        self,
        *,
        status_filter: Optional[str] = None,
        now_gst: Optional[datetime] = None,
    ) -> List[Dict[str, Any]]:
        now = (now_gst or datetime.now(DUBAI_TZ)).astimezone(DUBAI_TZ)
        with self._tx() as conn:
            rows = conn.execute(
                "SELECT * FROM hitl_approvals ORDER BY created_at_gst DESC"
            ).fetchall()
            results: List[Dict[str, Any]] = []
            for row in rows:
                updated = self._expire_if_needed(conn, row, now)
                if status_filter and updated["status"] != status_filter.upper():
                    continue
                results.append(self._row_to_dict(updated))
            return results

    def decide_approval(
        self,
        *,
        approval_id: str,
        approve: bool,
        reviewer_id: str,
        decision_reason: Optional[str] = None,
        expected_payload_hash: Optional[str] = None,
        now_gst: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Atomically approve or reject a PENDING proposal."""
        now = (now_gst or datetime.now(DUBAI_TZ)).astimezone(DUBAI_TZ)
        now_iso = now.isoformat(timespec="seconds")

        with self._tx() as conn:
            row = conn.execute(
                "SELECT * FROM hitl_approvals WHERE approval_id = ?", (approval_id,)
            ).fetchone()
            if not row:
                raise HITLError(404, "APPROVAL_NOT_FOUND", f"Approval '{approval_id}' not found.")

            row = self._expire_if_needed(conn, row, now)
            if row["status"] == ApprovalStatus.EXPIRED.value:
                raise HITLError(
                    410,
                    "APPROVAL_EXPIRED",
                    f"Approval '{approval_id}' expired at {row['expires_at_gst']}.",
                )
            if row["status"] != ApprovalStatus.PENDING.value:
                raise HITLError(
                    409,
                    "INVALID_STATE_TRANSITION",
                    f"Approval '{approval_id}' is '{row['status']}', expected PENDING.",
                )
            if expected_payload_hash and expected_payload_hash != row["payload_hash"]:
                raise HITLError(
                    409,
                    "PAYLOAD_HASH_MISMATCH",
                    "Payload hash mismatch: proposal changed since inspection.",
                )

            new_status = (
                ApprovalStatus.APPROVED.value
                if approve
                else ApprovalStatus.REJECTED.value
            )
            conn.execute(
                """
                UPDATE hitl_approvals
                SET status = ?, reviewed_by = ?, reviewed_at_gst = ?, decision_reason = ?
                WHERE approval_id = ?
                """,
                (new_status, reviewer_id, now_iso, decision_reason, approval_id),
            )
            self._append_audit(
                conn,
                approval_id=approval_id,
                event_type=new_status,
                actor=reviewer_id,
                timestamp_gst=now_iso,
                details={
                    "decision_reason": decision_reason or "",
                    "payload_hash": row["payload_hash"],
                },
            )
            updated = conn.execute(
                "SELECT * FROM hitl_approvals WHERE approval_id = ?", (approval_id,)
            ).fetchone()
            return self._row_to_dict(updated)

    def execute_approved(
        self,
        *,
        approval_id: str,
        executor_id: str = "concierge-gateway",
        now_gst: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Atomically verify APPROVED state + payload integrity and record execution receipt."""
        now = (now_gst or datetime.now(DUBAI_TZ)).astimezone(DUBAI_TZ)
        now_iso = now.isoformat(timespec="seconds")

        with self._tx() as conn:
            row = conn.execute(
                "SELECT * FROM hitl_approvals WHERE approval_id = ?", (approval_id,)
            ).fetchone()
            if not row:
                raise HITLError(404, "APPROVAL_NOT_FOUND", f"Approval '{approval_id}' not found.")

            row = self._expire_if_needed(conn, row, now)
            if row["status"] == ApprovalStatus.EXPIRED.value:
                raise HITLError(
                    410,
                    "APPROVAL_EXPIRED",
                    f"Approval '{approval_id}' expired before execution.",
                )
            if row["status"] != ApprovalStatus.APPROVED.value:
                raise HITLError(
                    409,
                    "HITL_APPROVAL_REQUIRED",
                    f"Cannot execute '{approval_id}' in status '{row['status']}'; human APPROVED status required.",
                )

            payload = json.loads(row["payload_json"])
            recomputed_hash = compute_payload_hash(row["action_type"], payload)
            if recomputed_hash != row["payload_hash"]:
                raise HITLError(
                    409,
                    "INTEGRITY_VIOLATION",
                    "Stored payload hash verification failed; aborting execution.",
                )

            receipt = {
                "receipt_id": f"rcpt_{uuid.uuid4().hex[:12]}",
                "action_type": row["action_type"],
                "executed_at_gst": now_iso,
                "executed_by": executor_id,
                "approved_by": row["reviewed_by"],
                "payload_hash": row["payload_hash"],
                "dispatch_mode": "verified_handoff",
                "wa_me_url": payload.get("wa_me_url"),
            }
            conn.execute(
                """
                UPDATE hitl_approvals
                SET status = ?, executed_at_gst = ?, execution_receipt_json = ?
                WHERE approval_id = ?
                """,
                (
                    ApprovalStatus.EXECUTED.value,
                    now_iso,
                    canonical_json(receipt),
                    approval_id,
                ),
            )
            self._append_audit(
                conn,
                approval_id=approval_id,
                event_type="EXECUTED",
                actor=executor_id,
                timestamp_gst=now_iso,
                details=receipt,
            )
            updated = conn.execute(
                "SELECT * FROM hitl_approvals WHERE approval_id = ?", (approval_id,)
            ).fetchone()
            return self._row_to_dict(updated)

    def get_audit_trail(self) -> Dict[str, Any]:
        """Return all audit records and verify tamper-evident SHA-256 hash chain."""
        with self._tx() as conn:
            rows = conn.execute(
                "SELECT * FROM hitl_audit_log ORDER BY seq_id ASC"
            ).fetchall()

        events: List[Dict[str, Any]] = []
        expected_prev = "0" * 64
        chain_valid = True

        for row in rows:
            recomputed = compute_audit_hash(
                seq_id=row["seq_id"],
                prev_hash=row["prev_hash"],
                approval_id=row["approval_id"],
                event_type=row["event_type"],
                actor=row["actor"],
                timestamp_gst=row["timestamp_gst"],
                details_json=row["details_json"],
            )
            if row["prev_hash"] != expected_prev or recomputed != row["record_hash"]:
                chain_valid = False
            expected_prev = row["record_hash"]
            events.append(
                {
                    "seq_id": row["seq_id"],
                    "approval_id": row["approval_id"],
                    "event_type": row["event_type"],
                    "actor": row["actor"],
                    "timestamp_gst": row["timestamp_gst"],
                    "details": json.loads(row["details_json"]),
                    "prev_hash": row["prev_hash"],
                    "record_hash": row["record_hash"],
                }
            )

        return {
            "chain_valid": chain_valid,
            "total_events": len(events),
            "head_hash": expected_prev,
            "events": events,
        }
