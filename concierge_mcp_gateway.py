#!/usr/bin/env python3
"""
StayStandard-Compatible FastAPI-MCP Router & Standalone Gateway
Wraps `sheet_llm_bridge.py` to expose `Dubai Guest Guide — Live Updates` as:
  - Public probes: GET /healthz, GET /api/health, GET /readyz (SIGTERM-aware)
  - Authenticated REST & MCP tools (X-StayStandard-Key):
      * GET  /api/concierge/advisories  (MCP tool: get_active_advisories)
      * POST /api/concierge/ask         (MCP tool: ask_concierge_advisories)
  - Mounted Streamable HTTP MCP server at /mcp (via fastapi-mcp, tag: mcp-tools)

Quick Start (Windows PowerShell):
    pip install fastapi uvicorn pydantic fastapi-mcp google-genai
    $env:ENV="dev"
    $env:STAYSTANDARD_API_KEY="ss_dev_local_test_key"
    $env:DUBAI_USE_SAMPLE="true"          # Remove or set "false" to read live Google Sheet
    $env:GEMINI_API_KEY="your_api_key"    # Only required for POST /api/concierge/ask
    uvicorn concierge_mcp_gateway:app --host 0.0.0.0 --port 8000 --reload

Verify:
    curl http://localhost:8000/healthz
    curl http://localhost:8000/readyz
    curl -H "X-StayStandard-Key: ss_dev_local_test_key" http://localhost:8000/api/concierge/advisories
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import signal
import time
import urllib.parse
import uuid
from contextlib import asynccontextmanager
from contextvars import ContextVar
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from fastapi import (
    APIRouter,
    Depends,
    FastAPI,
    Header,
    HTTPException,
    Query,
    Request,
    status,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from pydantic import BaseModel, Field

try:
    from dotenv import find_dotenv, load_dotenv

    _local_env = Path(__file__).resolve().parent / ".env"
    load_dotenv(_local_env if _local_env.exists() else find_dotenv(usecwd=False))
except ImportError:
    pass

import hitl_governance as hitl
import reliability_evals as rel_eval
import restaurants_catalog as dining_lib
import security_shield as shield
import sheet_llm_bridge as bridge
import venue_directory as venues_lib
import whatsapp_drafter as wa_lib

# ---------------------------------------------------------------------------
# Structured Logging & Runtime Config (StayStandard DESIGN.md Conventions)
# ---------------------------------------------------------------------------
trace_id: ContextVar[str] = ContextVar("trace_id", default="-")
TRACE_ID_CTX = trace_id


class TraceIdLogFilter(logging.Filter):
    """Inject active request trace_id from ContextVar into every log record."""

    def filter(self, record: logging.LogRecord) -> bool:
        record.trace_id = trace_id.get("-")
        return True


_old_log_record_factory = logging.getLogRecordFactory()


def _trace_log_record_factory(*args: Any, **kwargs: Any) -> logging.LogRecord:
    record = _old_log_record_factory(*args, **kwargs)
    record.trace_id = trace_id.get("-")
    return record


logging.setLogRecordFactory(_trace_log_record_factory)

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format='{"ts":"%(asctime)s","level":"%(levelname)s","logger":"%(name)s","trace_id":"%(trace_id)s","msg":"%(message)s"}',
)
_trace_filter = TraceIdLogFilter()
logger = logging.getLogger("staystandard.concierge_intel")
logger.addFilter(_trace_filter)
for _handler in logging.getLogger().handlers:
    _handler.addFilter(_trace_filter)

ENV = os.getenv("ENV", "dev").strip().lower()
API_KEY = os.getenv("STAYSTANDARD_API_KEY", "").strip()
ALLOWED_ORIGINS_RAW = os.getenv(
    "ALLOWED_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173"
)
ALLOWED_ORIGINS = [o.strip() for o in ALLOWED_ORIGINS_RAW.split(",") if o.strip()]

SHEET_ID = os.getenv("DUBAI_SHEET_ID", bridge.DEFAULT_SHEET_ID)
SHEET_TAB = os.getenv("DUBAI_SHEET_TAB", bridge.DEFAULT_SHEET_TAB)
LOCAL_CSV_PATH = os.getenv("DUBAI_CSV_PATH", "").strip()
SERVICE_ACCOUNT_JSON = os.getenv("GOOGLE_SERVICE_ACCOUNT_JSON", "").strip()
USE_SAMPLE = os.getenv("DUBAI_USE_SAMPLE", "false").strip().lower() in {
    "1",
    "true",
    "yes",
}
CACHE_TTL_SECONDS = int(os.getenv("ADVISORY_CACHE_TTL_SECONDS", "300"))
SECURITY_SHIELD_MODE = os.getenv(
    "SECURITY_SHIELD_MODE", shield.DEFAULT_SHIELD_MODE
).strip().lower()


def validate_security_config(
    env: Optional[str] = None,
    api_key: Optional[str] = None,
    allowed_origins: Optional[List[str]] = None,
) -> str:
    """Fail fast in production if API key is missing/weak or CORS has '*'."""
    eff_env = (ENV if env is None else env).strip().lower()
    eff_key = (API_KEY if api_key is None else api_key).strip()
    eff_origins = ALLOWED_ORIGINS if allowed_origins is None else allowed_origins

    if eff_env == "prod":
        if not eff_key or len(eff_key) < 16:
            raise RuntimeError(
                "FATAL: STAYSTANDARD_API_KEY must be set (>= 16 chars) when ENV=prod."
            )
        if "*" in eff_origins:
            raise RuntimeError(
                "FATAL: ALLOWED_ORIGINS must not contain '*' when ENV=prod."
            )
        return eff_key

    if not eff_key:
        dev_key = "ss_dev_local_key"
        logger.warning(
            "STAYSTANDARD_API_KEY not set in dev mode; using default local key."
        )
        return dev_key
    return eff_key


EFFECTIVE_API_KEY = validate_security_config()


# ---------------------------------------------------------------------------
# Graceful Drain State & Last-Known-Good Advisory Cache
# ---------------------------------------------------------------------------
class RuntimeState:
    def __init__(self) -> None:
        self.draining: bool = False
        self.cached_rows: List[dict[str, str]] = []
        self.cached_source: str = "uninitialized"
        self.cached_at: float = 0.0
        self.last_error: Optional[str] = None
        self.cached_venues: List[venues_lib.VenueRecord] = []
        self.cached_venues_source: str = "uninitialized"
        self.cached_venues_at: float = 0.0
        self.hitl_store: hitl.HITLStore = hitl.HITLStore()
        self.shield_store: shield.SecurityShieldAuditStore = (
            shield.SecurityShieldAuditStore()
        )


STATE = RuntimeState()


def get_venues_with_fallback(
    force_refresh: bool = False,
) -> Tuple[List[venues_lib.VenueRecord], str]:
    """Return cached MICHELIN + Nightlife venue directory with automatic sample fallback."""
    now_mono = time.monotonic()
    is_fresh = (
        bool(STATE.cached_venues)
        and (now_mono - STATE.cached_venues_at) < CACHE_TTL_SECONDS
    )
    if is_fresh and not force_refresh:
        return STATE.cached_venues, STATE.cached_venues_source

    venues, source_label, used_fallback = venues_lib.load_venue_index(
        use_sample=USE_SAMPLE
    )
    if used_fallback and STATE.cached_venues:
        return STATE.cached_venues, f"{STATE.cached_venues_source} (stale fallback)"

    STATE.cached_venues = venues
    STATE.cached_venues_source = source_label
    STATE.cached_venues_at = now_mono
    return venues, source_label


def _fetch_raw_rows() -> Tuple[List[dict[str, str]], str]:
    if USE_SAMPLE:
        return bridge.SAMPLE_ROWS, "built-in sample rows"
    if LOCAL_CSV_PATH:
        return bridge.load_rows_from_csv(Path(LOCAL_CSV_PATH)), f"local CSV ({LOCAL_CSV_PATH})"
    if SERVICE_ACCOUNT_JSON:
        return (
            bridge.load_rows_from_service_account(
                SHEET_ID, SHEET_TAB, SERVICE_ACCOUNT_JSON
            ),
            f"private Google Sheet ({SHEET_TAB})",
        )
    return (
        bridge.load_rows_from_public_sheet(SHEET_ID, SHEET_TAB),
        f"public Google Sheet ({SHEET_TAB})",
    )


def get_rows_with_fallback(force_refresh: bool = False) -> Tuple[List[dict[str, str]], str, bool]:
    """Return (rows, source_label, served_stale) with last-known-good fallback."""
    now_mono = time.monotonic()
    is_fresh = bool(STATE.cached_rows) and (now_mono - STATE.cached_at) < CACHE_TTL_SECONDS
    if is_fresh and not force_refresh:
        return STATE.cached_rows, STATE.cached_source, False

    try:
        rows, source_label = _fetch_raw_rows()
        STATE.cached_rows = rows
        STATE.cached_source = source_label
        STATE.cached_at = now_mono
        STATE.last_error = None
        return rows, source_label, False
    except Exception as exc:
        STATE.last_error = str(exc)
        logger.error("Upstream sheet fetch failed: %s", exc)
        if STATE.cached_rows:
            return STATE.cached_rows, f"{STATE.cached_source} (stale fallback)", True
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Unable to load Dubai Guest Guide advisories: {exc}",
        ) from exc


# ---------------------------------------------------------------------------
# Auth Dependency (X-StayStandard-Key)
# ---------------------------------------------------------------------------
def require_staystandard_key(
    x_staystandard_key: Optional[str] = Header(default=None, alias="X-StayStandard-Key"),
) -> str:
    if not x_staystandard_key or not secrets.compare_digest(
        x_staystandard_key, EFFECTIVE_API_KEY
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing X-StayStandard-Key header.",
        )
    return x_staystandard_key


# ---------------------------------------------------------------------------
# Pydantic v2 Contracts
# ---------------------------------------------------------------------------
class AdvisoryItem(BaseModel):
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


class ActiveAdvisoriesResponse(BaseModel):
    dubai_time_gst: str = Field(description="Current Asia/Dubai (+04:00) timestamp")
    source: str
    served_stale: bool = False
    total_loaded: int
    active_count: int
    expired_filtered: int
    advisories: List[AdvisoryItem]


class ConciergeAskRequest(BaseModel):
    question: str = Field(..., min_length=3, max_length=1000)
    topic: Optional[str] = Field(
        default=None,
        description="Optional topic filter (e.g. 'Getting Around', 'Weather & Safety')",
    )
    model: str = Field(default=bridge.DEFAULT_MODEL)
    json_mode: bool = Field(default=False)


class ConciergeAskResponse(BaseModel):
    dubai_time_gst: str
    source: str
    active_advisories_count: int
    model: str
    answer: str


class VenueVerifyResponse(BaseModel):
    matched: bool
    venue_name: str
    date_gst: str
    source: str
    category: Optional[str] = None
    district: Optional[str] = None
    distinction: Optional[str] = None
    dress_code_and_door_policy: Optional[str] = None
    booking_advisory: Optional[str] = None
    warnings: List[str] = Field(default_factory=list)


class WhatsAppDraftRequest(BaseModel):
    guest_request: str = Field(..., min_length=3, max_length=1000)
    guest_name: Optional[str] = Field(default=None, max_length=120)
    guest_phone: Optional[str] = Field(
        default=None,
        max_length=40,
        description="Optional E.164 phone number (e.g. '+971 50 123 4567') for wa.me deep link.",
    )
    venue_name: Optional[str] = Field(
        default=None,
        max_length=200,
        description="Optional Dubai venue name to verify and include in the draft.",
    )
    date_gst: Optional[str] = Field(
        default=None,
        description="Optional target date in Asia/Dubai (YYYY-MM-DD) for venue dark-day checks.",
    )
    topic: Optional[str] = Field(
        default=None,
        description="Optional advisory topic filter.",
    )
    language: str = Field(
        default="en",
        description="Language preset (en, ar, ru, fr, zh) or language name.",
    )
    tone: str = Field(
        default="ultra_luxury",
        description="Tone preset: ultra_luxury, concise_vip, or formal_protocol.",
    )
    model: str = Field(default=bridge.DEFAULT_MODEL)
    use_llm: bool = Field(
        default=True,
        description="Use Gemini for polishing/translation when GEMINI_API_KEY is set; automatically falls back to deterministic template otherwise.",
    )


class WhatsAppDraftResponse(BaseModel):
    dubai_time_gst: str
    language: str
    language_label: str
    is_rtl: bool
    tone: str
    used_llm: bool
    venue_matched: bool
    venue_name: Optional[str] = None
    active_advisories_count: int
    warnings: List[str] = Field(default_factory=list)
    message_text: str
    wa_me_url: str


class HITLStageRequest(BaseModel):
    action_type: str = Field(..., min_length=2, max_length=64)
    payload: Dict[str, Any]
    requested_by: str = Field(default="concierge-agent", min_length=1, max_length=120)
    idempotency_key: Optional[str] = Field(default=None, max_length=128)
    ttl_minutes: int = Field(default=hitl.DEFAULT_APPROVAL_TTL_MINUTES, ge=1, le=1440)


class HITLDecisionRequest(BaseModel):
    approve: bool
    reviewer_id: str = Field(..., min_length=2, max_length=120)
    decision_reason: Optional[str] = Field(default=None, max_length=500)
    expected_payload_hash: Optional[str] = Field(default=None, max_length=64)


class HITLExecuteRequest(BaseModel):
    executor_id: str = Field(default="concierge-gateway", min_length=1, max_length=120)


class PassKEvalRequest(BaseModel):
    k: int = Field(default=3, ge=1, le=20)
    slo_threshold: float = Field(default=1.0, ge=0.0, le=1.0)


# ---------------------------------------------------------------------------
# Mountable StayStandard Router (`concierge_intel`)
# ---------------------------------------------------------------------------
router = APIRouter(
    prefix="/api/concierge",
    dependencies=[Depends(require_staystandard_key)],
)


@router.get(
    "/advisories",
    response_model=ActiveAdvisoriesResponse,
    operation_id="get_active_advisories",
    tags=["mcp-tools", "concierge-intel"],
    summary="Return active, non-expired Dubai Guest Guide advisories in Asia/Dubai (GST).",
)
def get_active_advisories(
    topic: Optional[str] = Query(
        default=None,
        description="Filter advisories by topic substring (e.g. 'Getting Around', 'Dining').",
    ),
    importance: Optional[str] = Query(
        default=None,
        description="Filter advisories by importance level (e.g. 'Urgent', 'Heads Up').",
    ),
    force_refresh: bool = Query(
        default=False,
        description="Bypass the in-memory TTL cache and fetch fresh rows from Google Sheets.",
    ),
) -> ActiveAdvisoriesResponse:
    now_gst = datetime.now(bridge.DUBAI_TZ)
    rows, source_label, served_stale = get_rows_with_fallback(
        force_refresh=force_refresh
    )
    advisories, stats = bridge.filter_active_advisories(rows, now_gst=now_gst)

    if topic:
        t_needle = topic.strip().lower()
        advisories = [a for a in advisories if t_needle in a.topic.lower()]
    if importance:
        i_needle = importance.strip().lower()
        advisories = [a for a in advisories if i_needle in a.importance.lower()]

    return ActiveAdvisoriesResponse(
        dubai_time_gst=now_gst.isoformat(timespec="seconds"),
        source=source_label,
        served_stale=served_stale,
        total_loaded=stats["total_rows"],
        active_count=len(advisories),
        expired_filtered=stats["expired"],
        advisories=[AdvisoryItem(**asdict(a)) for a in advisories],
    )


@router.post(
    "/ask",
    response_model=ConciergeAskResponse,
    operation_id="ask_concierge_advisories",
    tags=["mcp-tools", "concierge-intel"],
    summary="Answer a Dubai concierge question grounded strictly in active live advisories.",
)
def ask_concierge_advisories(payload: ConciergeAskRequest) -> ConciergeAskResponse:
    now_gst = datetime.now(bridge.DUBAI_TZ)
    rows, source_label, _ = get_rows_with_fallback(force_refresh=False)
    advisories, _ = bridge.filter_active_advisories(rows, now_gst=now_gst)

    if payload.topic:
        t_needle = payload.topic.strip().lower()
        advisories = [a for a in advisories if t_needle in a.topic.lower()]

    prompt = bridge.build_prompt(advisories, payload.question, now_gst)
    try:
        answer = bridge.ask_gemini(
            prompt, model=payload.model, json_mode=payload.json_mode
        )
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Gemini inference failed: {exc}",
        ) from exc

    return ConciergeAskResponse(
        dubai_time_gst=now_gst.isoformat(timespec="seconds"),
        source=source_label,
        active_advisories_count=len(advisories),
        model=payload.model,
        answer=answer,
    )


@router.get(
    "/venues/verify",
    response_model=VenueVerifyResponse,
    operation_id="verify_venue_status",
    tags=["mcp-tools", "concierge-intel"],
    summary="Verify a Dubai restaurant or nightlife venue against MICHELIN 2026 & Verified Nightlife 2026.",
)
def verify_venue_status(
    venue_name: str = Query(
        ...,
        min_length=1,
        max_length=200,
        description="Name of the Dubai restaurant, lounge, or nightlife venue to verify.",
    ),
    date_gst: Optional[str] = Query(
        default=None,
        description="Optional target date in Asia/Dubai (YYYY-MM-DD); defaults to today in GST.",
    ),
    force_refresh: bool = Query(
        default=False,
        description="Bypass the in-memory venue index TTL cache.",
    ),
) -> VenueVerifyResponse:
    venues, index_source = get_venues_with_fallback(force_refresh=force_refresh)
    try:
        result = venues_lib.verify_venue(
            venue_name=venue_name,
            venues=venues,
            date_gst=date_gst,
            index_source=index_source,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc
    return VenueVerifyResponse(**result)


@router.get(
    "/restaurants",
    operation_id="search_dubai_restaurants",
    tags=["mcp-tools", "concierge-intel", "dining-map"],
    summary="Search the curated 2026 Dubai MICHELIN Dining Map catalog by cuisine, location, budget, MICHELIN recognition, atmosphere, and indoor/outdoor seating.",
)
def search_dubai_restaurants(
    q: Optional[str] = Query(default=None, max_length=200, description="Free-text search across venue, chef, dish, or district."),
    cuisine: Optional[str] = Query(default=None, max_length=100, description="Cuisine filter (e.g. 'Modern Indian', 'Japanese & Omakase')."),
    location: Optional[str] = Query(default=None, max_length=120, description="Location/district group (e.g. 'Palm Jumeirah', 'DIFC & Za\\'abeel')."),
    budget: Optional[str] = Query(default=None, max_length=10, description="Budget tier: $$, $$$, $$$$, or $$$$$."),
    michelin: Optional[str] = Query(default=None, max_length=40, description="MICHELIN recognition: 3 Stars, 2 Stars, 1 Star, Bib Gourmand, Green Star, or Selected."),
    atmosphere: Optional[str] = Query(default=None, max_length=80, description="Dining atmosphere filter."),
    seating: Optional[str] = Query(default=None, max_length=30, description="Seating preference: Indoor, Outdoor, or Both."),
    sort_by: str = Query(default="michelin", max_length=20, description="Sort order: michelin, price-asc, price-desc, or name."),
) -> Dict[str, Any]:
    return dining_lib.search_restaurants(
        query=q,
        cuisine=cuisine,
        location=location,
        budget=budget,
        michelin=michelin,
        atmosphere=atmosphere,
        seating=seating,
        sort_by=sort_by,
    )


@router.post(
    "/whatsapp/draft",
    response_model=WhatsAppDraftResponse,
    operation_id="draft_whatsapp_reply",
    tags=["mcp-tools", "concierge-intel"],
    summary="Draft a multi-language WhatsApp concierge reply grounded in live GST advisories and optional venue verification, with a wa.me handoff link.",
)
def draft_whatsapp_reply(payload: WhatsAppDraftRequest) -> WhatsAppDraftResponse:
    now_gst = datetime.now(bridge.DUBAI_TZ)
    rows, _, _ = get_rows_with_fallback(force_refresh=False)
    advisories, _ = bridge.filter_active_advisories(rows, now_gst=now_gst)

    if payload.topic:
        t_needle = payload.topic.strip().lower()
        advisories = [a for a in advisories if t_needle in a.topic.lower()]

    venue_info = None
    if payload.venue_name and payload.venue_name.strip():
        venues, index_source = get_venues_with_fallback(force_refresh=False)
        try:
            venue_info = venues_lib.verify_venue(
                venue_name=payload.venue_name,
                venues=venues,
                date_gst=payload.date_gst,
                index_source=index_source,
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=str(exc),
            ) from exc

    draft = wa_lib.draft_whatsapp_message(
        guest_request=payload.guest_request,
        advisories=advisories,
        now_gst=now_gst,
        venue_info=venue_info,
        guest_name=payload.guest_name,
        guest_phone=payload.guest_phone,
        language=payload.language,
        tone=payload.tone,
        model=payload.model,
        use_llm=payload.use_llm,
    )
    return WhatsAppDraftResponse(**draft)


@router.post(
    "/hitl/stage",
    operation_id="stage_concierge_action",
    tags=["mcp-tools", "concierge-intel", "hitl-governance"],
    summary="Idempotently stage a side-effect action (e.g. WhatsApp dispatch or VIP hold) for human supervisor approval.",
)
def stage_concierge_action(
    payload: HITLStageRequest,
    x_idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
) -> Dict[str, Any]:
    eff_key = payload.idempotency_key or x_idempotency_key
    return STATE.hitl_store.stage_action(
        action_type=payload.action_type,
        payload=payload.payload,
        requested_by=payload.requested_by,
        idempotency_key=eff_key,
        ttl_minutes=payload.ttl_minutes,
    )


@router.get(
    "/hitl/pending",
    operation_id="list_pending_approvals",
    tags=["mcp-tools", "concierge-intel", "hitl-governance"],
    summary="List HITL approval records (auto-expiring stale GST proposals).",
)
def list_pending_approvals(
    status_filter: Optional[str] = Query(
        default="PENDING",
        description="Filter by status (PENDING, APPROVED, REJECTED, EXPIRED, EXECUTED) or empty for all.",
    ),
) -> Dict[str, Any]:
    eff_filter = status_filter.strip() if status_filter and status_filter.strip() else None
    items = STATE.hitl_store.list_approvals(status_filter=eff_filter)
    return {"count": len(items), "approvals": items}


@router.post(
    "/hitl/{approval_id}/decision",
    operation_id="decide_concierge_action",
    tags=["mcp-tools", "concierge-intel", "hitl-governance"],
    summary="Atomically approve or reject a PENDING HITL action with optional SHA-256 payload hash verification.",
)
def decide_concierge_action(
    approval_id: str, payload: HITLDecisionRequest
) -> Dict[str, Any]:
    try:
        return STATE.hitl_store.decide_approval(
            approval_id=approval_id,
            approve=payload.approve,
            reviewer_id=payload.reviewer_id,
            decision_reason=payload.decision_reason,
            expected_payload_hash=payload.expected_payload_hash,
        )
    except hitl.HITLError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc


@router.post(
    "/hitl/{approval_id}/execute",
    operation_id="execute_approved_action",
    tags=["mcp-tools", "concierge-intel", "hitl-governance"],
    summary="Execute an APPROVED HITL action atomically and record a hash-chained execution receipt.",
)
def execute_approved_action(
    approval_id: str, payload: Optional[HITLExecuteRequest] = None
) -> Dict[str, Any]:
    executor_id = payload.executor_id if payload else "concierge-gateway"
    try:
        return STATE.hitl_store.execute_approved(
            approval_id=approval_id,
            executor_id=executor_id,
        )
    except hitl.HITLError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc


@router.get(
    "/hitl/audit",
    operation_id="get_hitl_audit_trail",
    tags=["mcp-tools", "concierge-intel", "hitl-governance"],
    summary="Return the tamper-evident SHA-256 hash-chained HITL audit trail and chain integrity status.",
)
def get_hitl_audit_trail() -> Dict[str, Any]:
    return STATE.hitl_store.get_audit_trail()


@router.get(
    "/security/audit",
    operation_id="get_security_shield_audit_trail",
    tags=["concierge-intel", "security-shield"],
    summary="Return the tamper-evident SHA-256 hash-chained Step 0 Security Shield audit trail (zero raw PII stored).",
)
def get_security_shield_audit_trail(
    limit: int = Query(default=100, ge=1, le=500),
) -> Dict[str, Any]:
    return STATE.shield_store.get_audit_trail(limit=limit)


@router.post(
    "/reliability/evaluate",
    operation_id="run_pass_k_reliability_check",
    tags=["mcp-tools", "concierge-intel", "reliability-evals"],
    summary="Run the offline pass^k reliability benchmark across k perturbed trials per concierge scenario.",
)
def run_pass_k_reliability_check(
    payload: Optional[PassKEvalRequest] = None,
) -> Dict[str, Any]:
    req = payload or PassKEvalRequest()
    report = rel_eval.evaluate_pass_k(k=req.k, slo_threshold=req.slo_threshold)
    return report.to_dict()


# ---------------------------------------------------------------------------
# FastAPI App, Lifespan (SIGTERM Drain), Public Probes & FastAPI-MCP Mount
# ---------------------------------------------------------------------------
def _handle_shutdown_signal(signum: int, _frame: object) -> None:
    STATE.draining = True
    logger.info("Received signal %s; flipping /readyz to 503 draining.", signum)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, _handle_shutdown_signal)
        except ValueError:
            pass  # Non-main thread (e.g., pytest TestClient)
    yield
    STATE.draining = True


app = FastAPI(
    title="StayStandard Concierge Intelligence MCP Gateway",
    version="0.1.0",
    lifespan=lifespan,
)


def _shield_should_inspect(path: str, method: str) -> bool:
    if method.upper() == "OPTIONS":
        return False
    return path.startswith("/api/concierge") or path.startswith("/mcp")


def _replace_request_body(request: Request, new_body: bytes) -> None:
    request._body = new_body  # type: ignore[attr-defined]
    sent = False

    async def _receive() -> Dict[str, Any]:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": new_body, "more_body": False}
        return {"type": "http.request", "body": b"", "more_body": False}

    request._receive = _receive  # type: ignore[attr-defined]
    new_headers = [
        (k, v)
        for (k, v) in request.scope.get("headers", [])
        if k.lower() != b"content-length"
    ]
    new_headers.append((b"content-length", str(len(new_body)).encode("ascii")))
    request.scope["headers"] = new_headers


@app.middleware("http")
async def step0_security_shield_middleware(request: Request, call_next):
    path = request.url.path
    method = request.method.upper()
    if not _shield_should_inspect(path, method):
        return await call_next(request)

    active_trace = trace_id.get("-")
    raw_qs = request.scope.get("query_string", b"")
    qs_pairs = urllib.parse.parse_qsl(
        raw_qs.decode("utf-8", errors="replace"), keep_blank_values=True
    )
    qs_res = shield.inspect_and_sanitize_value(
        [[k, v] for (k, v) in qs_pairs]
    )

    raw_body = b""
    body_is_json = False
    body_res = shield.ShieldInspectionResult()
    if method in {"POST", "PUT", "PATCH"}:
        raw_body = await request.body()
        if len(raw_body) > shield.MAX_INSPECT_BODY_BYTES:
            return JSONResponse(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                content={
                    "error": "payload_too_large",
                    "max_bytes": shield.MAX_INSPECT_BODY_BYTES,
                    "trace_id": active_trace,
                },
                headers={"X-Security-Shield": "blocked"},
            )
        if raw_body:
            decoded = raw_body.decode("utf-8", errors="replace")
            try:
                parsed = json.loads(decoded)
                body_is_json = True
                body_res = shield.inspect_and_sanitize_value(parsed)
            except json.JSONDecodeError:
                body_res = shield.inspect_and_sanitize_value(decoded)

    combined_blocked = qs_res.blocked or body_res.blocked
    combined_redacted = qs_res.redacted or body_res.redacted
    combined_rules = list(dict.fromkeys(qs_res.rule_ids + body_res.rule_ids))
    combined_cats = list(dict.fromkeys(qs_res.categories + body_res.categories))
    input_digest = shield.compute_input_sha256(raw_qs + b"\n" + raw_body)

    if combined_blocked:
        block_only_rules = [r for r in combined_rules if not r.startswith("SHIELD_PII_")]
        block_only_cats = [c for c in combined_cats if c != "pii_redaction"]
        action_label = "BLOCKED" if SECURITY_SHIELD_MODE != "audit" else "AUDIT_BLOCK"
        audit_rec = STATE.shield_store.record_event(
            action=action_label,
            rule_ids=block_only_rules or combined_rules,
            categories=block_only_cats or combined_cats,
            route=path,
            method=method,
            trace_id=active_trace,
            input_sha256=input_digest,
        )
        if SECURITY_SHIELD_MODE != "audit":
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={
                    "error": "security_shield_blocked",
                    "rule_ids": block_only_rules or combined_rules,
                    "categories": block_only_cats or combined_cats,
                    "trace_id": active_trace,
                    "audit_event_id": audit_rec["event_id"],
                },
                headers={"X-Security-Shield": "blocked"},
            )

    if combined_redacted:
        pii_rules = [r for r in combined_rules if r.startswith("SHIELD_PII_")]
        STATE.shield_store.record_event(
            action="REDACTED",
            rule_ids=pii_rules or combined_rules,
            categories=["pii_redaction"],
            route=path,
            method=method,
            trace_id=active_trace,
            input_sha256=input_digest,
        )
        if qs_res.redacted and isinstance(qs_res.sanitized_value, list):
            clean_pairs = [
                (str(pair[0]), str(pair[1]))
                for pair in qs_res.sanitized_value
                if isinstance(pair, list) and len(pair) == 2
            ]
            request.scope["query_string"] = urllib.parse.urlencode(
                clean_pairs, doseq=True
            ).encode("utf-8")
            if hasattr(request, "_query_params"):
                delattr(request, "_query_params")
        if body_res.redacted and raw_body:
            sanitized_bytes = (
                json.dumps(body_res.sanitized_value, ensure_ascii=False).encode("utf-8")
                if body_is_json
                else str(body_res.sanitized_value).encode("utf-8")
            )
            _replace_request_body(request, sanitized_bytes)

    response = await call_next(request)
    shield_status = "sanitized" if combined_redacted else "pass"

    # Belt-and-suspenders outbound PII redaction on non-audit JSON API responses
    content_type = (response.headers.get("content-type") or "").lower()
    if (
        path.startswith("/api/concierge/")
        and not path.endswith("/audit")
        and "application/json" in content_type
    ):
        chunks = [chunk async for chunk in response.body_iterator]
        resp_bytes = b"".join(chunks)
        try:
            resp_obj = json.loads(resp_bytes.decode("utf-8"))
            out_res = shield.inspect_and_sanitize_value(resp_obj)
            if out_res.redacted:
                out_pii_rules = [
                    r for r in out_res.rule_ids if r.startswith("SHIELD_PII_")
                ]
                STATE.shield_store.record_event(
                    action="REDACTED_OUTBOUND",
                    rule_ids=out_pii_rules or out_res.rule_ids,
                    categories=["pii_redaction"],
                    route=path,
                    method=method,
                    trace_id=active_trace,
                    input_sha256=shield.compute_input_sha256(resp_bytes),
                )
                resp_bytes = json.dumps(
                    out_res.sanitized_value, ensure_ascii=False
                ).encode("utf-8")
                shield_status = "sanitized"
        except (UnicodeDecodeError, json.JSONDecodeError):
            pass

        rebuilt_headers = {
            k: v
            for k, v in response.headers.items()
            if k.lower() != "content-length"
        }
        rebuilt_headers["X-Security-Shield"] = shield_status
        return Response(
            content=resp_bytes,
            status_code=response.status_code,
            headers=rebuilt_headers,
            media_type=response.media_type,
        )

    response.headers["X-Security-Shield"] = shield_status
    return response


app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=[
        "Content-Type",
        "X-StayStandard-Key",
        "X-Request-ID",
        "traceparent",
        "Idempotency-Key",
        "Authorization",
    ],
    expose_headers=["X-Request-ID", "X-Security-Shield"],
)


@app.middleware("http")
async def request_id_trace_middleware(request: Request, call_next):
    incoming_id = (request.headers.get("X-Request-ID") or "").strip()[:128]
    if not incoming_id:
        tp = (request.headers.get("traceparent") or "").strip()
        parts = tp.split("-")
        incoming_id = (
            parts[1]
            if len(parts) >= 3 and len(parts[1]) == 32
            else uuid.uuid4().hex
        )
    token = trace_id.set(incoming_id)
    try:
        response = await call_next(request)
        response.headers["X-Request-ID"] = incoming_id
        return response
    finally:
        trace_id.reset(token)


@app.get("/healthz", tags=["probes"], include_in_schema=True)
@app.get("/api/health", tags=["probes"], include_in_schema=False)
def healthz() -> dict[str, str]:
    """Zero-dependency liveness probe (remains 200 OK during graceful drain)."""
    return {"status": "ok", "service": "staystandard-concierge-intel"}


WORKBENCH_HTML = Path(__file__).resolve().parent / "static" / "index.html"
DINING_MAP_HTML = Path(__file__).resolve().parent / "static" / "dining-map.html"


@app.get("/", include_in_schema=False)
@app.get("/workbench", include_in_schema=False)
def serve_workbench() -> FileResponse:
    """Serve the StayStandard Concierge Workbench UI."""
    if not WORKBENCH_HTML.exists():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Concierge Workbench UI not found at static/index.html.",
        )
    return FileResponse(WORKBENCH_HTML, media_type="text/html; charset=utf-8")


@app.get("/dining-map", include_in_schema=False)
def serve_dining_map() -> FileResponse:
    """Serve the interactive Dubai Restaurant Finder Dining Map UI."""
    if not DINING_MAP_HTML.exists():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Dubai Dining Map UI not found at static/dining-map.html.",
        )
    return FileResponse(DINING_MAP_HTML, media_type="text/html; charset=utf-8")


@app.get("/readyz", tags=["probes"], include_in_schema=True)
def readyz() -> JSONResponse:
    """Readiness probe: 503 during SIGTERM drain; verifies advisory source availability."""
    if STATE.draining:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"status": "draining"},
        )
    try:
        rows, source_label, served_stale = get_rows_with_fallback(force_refresh=False)
    except HTTPException as exc:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"status": "not_ready", "error": exc.detail},
        )
    return JSONResponse(
        status_code=status.HTTP_200_OK,
        content={
            "status": "ready",
            "source": source_label,
            "served_stale": served_stale,
            "cached_rows": len(rows),
        },
    )


app.include_router(router)


def _mount_mcp(target_app: FastAPI) -> None:
    """Mount FastAPI-MCP on /mcp exposing only endpoints tagged 'mcp-tools'."""
    try:
        from fastapi_mcp import FastApiMCP  # type: ignore
    except ImportError:
        logger.warning(
            "fastapi-mcp not installed; /mcp endpoint disabled. "
            "Run: pip install fastapi-mcp"
        )
        return

    mcp = FastApiMCP(
        target_app,
        name="StayStandard Concierge Intelligence",
        include_tags=["mcp-tools"],
        headers=["authorization", "x-staystandard-key"],
    )
    if hasattr(mcp, "mount_http"):
        mcp.mount_http()
    else:
        mcp.mount()
    logger.info("Mounted FastAPI-MCP endpoint at /mcp (tag: mcp-tools).")


_mount_mcp(app)
