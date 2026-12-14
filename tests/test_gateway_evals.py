"""
Deterministic Security & Golden Eval Suite for StayStandard Dubai Concierge MCP Gateway.
Runs 100% offline with zero Gemini API token usage.
"""

from __future__ import annotations

import os
import signal
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import List

import pytest
from fastapi.testclient import TestClient

# Ensure repo root is importable regardless of working directory
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

os.environ["ENV"] = "dev"
os.environ["STAYSTANDARD_API_KEY"] = "ss_dev_local_key"
os.environ["DUBAI_USE_SAMPLE"] = "true"

import concierge_mcp_gateway as gateway  # noqa: E402
import sheet_llm_bridge as bridge  # noqa: E402
import venue_directory as venues_lib  # noqa: E402

AUTH_HEADERS = {"X-StayStandard-Key": gateway.EFFECTIVE_API_KEY}


class _FrozenGatewayDateTime(datetime):
    """Deterministic pre-expiry reference clock (2026-12-13 20:00 GST) for SAMPLE_ROWS HTTP evals."""

    @classmethod
    def now(cls, tz=None):  # type: ignore[override]
        ref = datetime.fromisoformat("2026-12-13T20:00:00+04:00")
        return ref.astimezone(tz) if tz is not None else ref.replace(tzinfo=None)


@pytest.fixture(autouse=True)
def reset_gateway_state(monkeypatch: pytest.MonkeyPatch) -> None:
    """Guarantee deterministic, isolated runtime state for every test."""
    gateway.STATE.draining = False
    gateway.STATE.cached_rows = []
    gateway.STATE.cached_source = "uninitialized"
    gateway.STATE.cached_at = 0.0
    gateway.STATE.last_error = None
    gateway.STATE.cached_venues = []
    gateway.STATE.cached_venues_source = "uninitialized"
    gateway.STATE.cached_venues_at = 0.0
    monkeypatch.setattr(gateway, "USE_SAMPLE", True)
    monkeypatch.setattr(gateway, "datetime", _FrozenGatewayDateTime)


@pytest.fixture
def client() -> TestClient:
    return TestClient(gateway.app)


# ===========================================================================
# 1. StayStandard Security & Operational Invariants
# ===========================================================================


def test_auth_rejects_missing_and_invalid_key(client: TestClient) -> None:
    """Missing or invalid X-StayStandard-Key must return 401 on protected routes."""
    for path in (
        "/api/concierge/advisories",
        "/api/concierge/venues/verify?venue_name=Galaxy+Bar",
    ):
        assert client.get(path).status_code == 401
        assert (
            client.get(path, headers={"X-StayStandard-Key": "wrong_key"}).status_code
            == 401
        )
        assert client.get(path, headers=AUTH_HEADERS).status_code == 200


def test_prod_security_config_fail_fast() -> None:
    """ENV=prod must fail fast on missing/short API keys or wildcard CORS."""
    with pytest.raises(RuntimeError, match="STAYSTANDARD_API_KEY"):
        gateway.validate_security_config(
            env="prod", api_key="", allowed_origins=["https://concierge.staystandard.ae"]
        )

    with pytest.raises(RuntimeError, match="STAYSTANDARD_API_KEY"):
        gateway.validate_security_config(
            env="prod",
            api_key="short_key_123",
            allowed_origins=["https://concierge.staystandard.ae"],
        )

    with pytest.raises(RuntimeError, match="ALLOWED_ORIGINS"):
        gateway.validate_security_config(
            env="prod",
            api_key="ss_prod_super_secure_key_2026",
            allowed_origins=["*"],
        )

    valid_key = gateway.validate_security_config(
        env="prod",
        api_key="ss_prod_super_secure_key_2026",
        allowed_origins=["https://concierge.staystandard.ae"],
    )
    assert valid_key == "ss_prod_super_secure_key_2026"


def test_probes_healthz_200_vs_readyz_503_on_sigterm_drain(client: TestClient) -> None:
    """On SIGTERM drain, /healthz stays 200 OK while /readyz flips to 503 draining."""
    assert client.get("/healthz").status_code == 200
    assert client.get("/readyz").status_code == 200

    gateway._handle_shutdown_signal(signal.SIGTERM, None)

    health_resp = client.get("/healthz")
    ready_resp = client.get("/readyz")
    assert health_resp.status_code == 200
    assert health_resp.json()["status"] == "ok"
    assert ready_resp.status_code == 503
    assert ready_resp.json()["status"] == "draining"


def test_last_known_good_stale_cache_fallback(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Upstream fetch failure after warm cache must serve stale data with served_stale=True."""
    # 1. Warm the cache
    warm_resp = client.get("/api/concierge/advisories", headers=AUTH_HEADERS)
    assert warm_resp.status_code == 200
    assert warm_resp.json()["served_stale"] is False

    # 2. Expire cache TTL (independent of VM uptime) and break upstream fetch
    gateway.STATE.cached_at = time.monotonic() - gateway.CACHE_TTL_SECONDS - 10.0

    def _boom():
        raise RuntimeError("Simulated Google Sheets 503 outage")

    monkeypatch.setattr(gateway, "_fetch_raw_rows", _boom)

    # 3. Verify graceful stale fallback
    stale_resp = client.get("/api/concierge/advisories", headers=AUTH_HEADERS)
    assert stale_resp.status_code == 200
    body = stale_resp.json()
    assert body["served_stale"] is True
    assert "stale fallback" in body["source"]
    assert body["total_loaded"] == len(bridge.SAMPLE_ROWS)


def test_cold_cache_upstream_failure_returns_503(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With an empty cache, upstream failure must return 503 Service Unavailable."""
    def _boom():
        raise RuntimeError("Upstream unreachable")

    monkeypatch.setattr(gateway, "_fetch_raw_rows", _boom)
    resp = client.get("/api/concierge/advisories", headers=AUTH_HEADERS)
    assert resp.status_code == 503


# ===========================================================================
# 2. Dubai Desk Golden Eval Cases (12+ Deterministic Evals)
# ===========================================================================


def test_golden_01_expired_gst_advisories_filtered_to_zero_percent() -> None:
    """Golden #1: 100% of advisories whose Expires At < now_gst must be excluded."""
    now_gst = datetime.fromisoformat("2026-12-14T11:00:00+04:00")
    advisories, stats = bridge.filter_active_advisories(
        bridge.SAMPLE_ROWS, now_gst=now_gst
    )
    assert len(advisories) == 0
    assert stats["active"] == 0
    assert stats["expired"] == len(bridge.SAMPLE_ROWS)


def test_golden_02_gst_timezone_normalization_naive_and_utc() -> None:
    """Golden #2: Naive timestamps default to +04:00 and UTC 'Z' converts to GST accurately."""
    now_gst = datetime.fromisoformat("2026-12-14T08:00:00+04:00")  # 04:00Z
    rows = [
        {
            "Title": "UTC Expired Advisory",
            "What Guests Should Know": "Expired at 03:30Z (07:30 GST)",
            "Active": "TRUE",
            "Expires At": "2026-12-14T03:30:00Z",
        },
        {
            "Title": "Naive GST Active Advisory",
            "What Guests Should Know": "Active until 09:00 GST",
            "Active": "TRUE",
            "Expires At": "2026-12-14T09:00:00",
        },
    ]
    advisories, stats = bridge.filter_active_advisories(rows, now_gst=now_gst)
    assert stats["expired"] == 1
    assert stats["active"] == 1
    assert advisories[0].title == "Naive GST Active Advisory"


def test_golden_03_inactive_rows_excluded_and_blank_active_defaults_true() -> None:
    """Golden #3: Active=FALSE/0/no/inactive excluded; blank Active defaults to True."""
    now_gst = datetime.fromisoformat("2026-12-13T20:00:00+04:00")
    rows = [
        {"Title": "Flag False", "What Guests Should Know": "Skip", "Active": "FALSE"},
        {"Title": "Flag Zero", "What Guests Should Know": "Skip", "Active": "0"},
        {"Title": "Flag No", "What Guests Should Know": "Skip", "Active": "no"},
        {"Title": "Flag Blank", "What Guests Should Know": "Keep", "Active": ""},
    ]
    advisories, stats = bridge.filter_active_advisories(rows, now_gst=now_gst)
    assert stats["inactive"] == 3
    assert stats["active"] == 1
    assert advisories[0].title == "Flag Blank"


def test_golden_04_blank_rows_skipped_cleanly() -> None:
    """Golden #4: Trailing empty spreadsheet rows must not pollute active advisories."""
    rows = [
        {"Title": "", "What Guests Should Know": "", "Active": ""},
        {"Title": "   ", "What Guests Should Know": "   ", "Active": "TRUE"},
    ]
    advisories, stats = bridge.filter_active_advisories(rows)
    assert stats["blank"] == 2
    assert advisories == []


def test_golden_05_al_maktoum_bridge_mon_fri_advisory_match(client: TestClient) -> None:
    """Golden #5: Querying Getting Around returns the Mon/Fri Al Maktoum Bridge advisory."""
    resp = client.get(
        "/api/concierge/advisories",
        params={"topic": "Getting Around"},
        headers=AUTH_HEADERS,
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["active_count"] == 1
    adv = data["advisories"][0]
    assert "Al Maktoum Bridge" in adv["title"]
    assert "Mondays and Fridays" in adv["summary"]
    assert "Al Garhoud Bridge" in adv["helpful_tip"]


def test_golden_06_importance_and_weather_filter(client: TestClient) -> None:
    """Golden #6: Filtering by topic=Weather and importance=Heads Up isolates fog advisory."""
    resp = client.get(
        "/api/concierge/advisories",
        params={"topic": "Weather", "importance": "Heads Up"},
        headers=AUTH_HEADERS,
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["active_count"] == 1
    assert "Fog Risk" in data["advisories"][0]["title"]


def test_golden_07_prompt_payload_contains_gst_and_advisories() -> None:
    """Golden #7: build_prompt() embeds GST timestamp, advisory JSON, and question."""
    now_gst = datetime.fromisoformat("2026-12-13T22:00:00+04:00")
    advisories, _ = bridge.filter_active_advisories(bridge.SAMPLE_ROWS, now_gst=now_gst)
    prompt = bridge.build_prompt(
        advisories, "Any fog alerts tomorrow morning?", now_gst
    )
    assert "Current Dubai Time (GST): 2026-12-13T22:00+04:00" in prompt
    assert "ACTIVE LIVE ADVISORIES (2 items):" in prompt
    assert "Al Maktoum Bridge" in prompt
    assert "Any fog alerts tomorrow morning?" in prompt


def test_golden_08_michelin_venue_lookup_with_diacritic_folding(
    client: TestClient,
) -> None:
    """Golden #8: ASCII query 'Tresind Studio' matches MICHELIN 3-Star 'Trèsind Studio'."""
    resp = client.get(
        "/api/concierge/venues/verify",
        params={"venue_name": "Tresind Studio", "date_gst": "2026-12-14"},
        headers=AUTH_HEADERS,
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["matched"] is True
    assert body["venue_name"] == "Trèsind Studio"
    assert "3 Stars" in body["distinction"]
    assert "One&Only Royal Mirage" in body["district"]
    assert any("Dark-day check" in w for w in body["warnings"])


def test_golden_09_michelin_fzn_lookup_and_monday_dark_day_warning(
    client: TestClient,
) -> None:
    """Golden #9: 'FZN by Bjorn Frantzen' resolves and flags Monday dark-day volatility."""
    resp = client.get(
        "/api/concierge/venues/verify",
        params={"venue_name": "FZN by Bjorn Frantzen", "date_gst": "2026-12-14"},
        headers=AUTH_HEADERS,
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["matched"] is True
    assert "Frantzén" in body["venue_name"]
    assert "Atlantis The Palm" in body["district"]
    assert any("Dark-day check" in w for w in body["warnings"])


def test_golden_10_galaxy_bar_strict_door_policy_and_21_plus_warnings(
    client: TestClient,
) -> None:
    """Golden #10: Galaxy Bar triggers 21+, strict door/concierge clearance, and capacity warnings."""
    resp = client.get(
        "/api/concierge/venues/verify",
        params={"venue_name": "Galaxy Bar", "date_gst": "2026-12-14"},
        headers=AUTH_HEADERS,
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["matched"] is True
    assert body["district"] == "DIFC"
    assert "Upscale Glamour" in body["dress_code_and_door_policy"]
    assert any("21+ age cutoff" in w for w in body["warnings"])
    assert any("door policy / concierge clearance" in w for w in body["warnings"])
    assert any("Tight capacity" in w for w in body["warnings"])


def test_golden_11_hush_hush_celebrity_door_host_warning(client: TestClient) -> None:
    """Golden #11: Hush Hush triggers 21+ and strict door host / concierge clearance warnings."""
    resp = client.get(
        "/api/concierge/venues/verify",
        params={"venue_name": "Hush Hush", "date_gst": "2026-12-15"},
        headers=AUTH_HEADERS,
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["matched"] is True
    assert body["district"] == "DIFC"
    assert "Fashionably Elegant" in body["dress_code_and_door_policy"]
    assert any("21+ age cutoff" in w for w in body["warnings"])
    assert any("door policy / concierge clearance" in w for w in body["warnings"])


def test_golden_12_atmosphere_burj_khalifa_security_gate_warning(
    client: TestClient,
) -> None:
    """Golden #12: At.mosphere flags Strictly Smart Elegant, security gate, and minimum spend."""
    resp = client.get(
        "/api/concierge/venues/verify",
        params={"venue_name": "At.mosphere", "date_gst": "2026-12-14"},
        headers=AUTH_HEADERS,
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["matched"] is True
    assert "Burj Khalifa" in body["district"] or "Downtown Dubai" in body["district"]
    assert "Strictly Smart Elegant" in body["dress_code_and_door_policy"]
    assert any("door policy / concierge clearance" in w for w in body["warnings"])
    assert any("minimum spend" in w.lower() or "capacity" in w.lower() for w in body["warnings"])


def test_golden_13_unknown_venue_graceful_response(client: TestClient) -> None:
    """Golden #13: Unknown venue returns HTTP 200 with matched=False and verification warning."""
    resp = client.get(
        "/api/concierge/venues/verify",
        params={"venue_name": "Nonexistent Atlantis Underwater Club 999"},
        headers=AUTH_HEADERS,
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["matched"] is False
    assert body["category"] is None
    assert "not found" in body["booking_advisory"].lower()
    assert any("Unverified venue" in w for w in body["warnings"])


def test_golden_14_invalid_date_gst_returns_422(client: TestClient) -> None:
    """Golden #14: Malformed date_gst returns 422 Unprocessable Entity."""
    resp = client.get(
        "/api/concierge/venues/verify",
        params={"venue_name": "Galaxy Bar", "date_gst": "14-12-2026"},
        headers=AUTH_HEADERS,
    )
    assert resp.status_code == 422


def test_golden_15_venue_loader_offline_fallback_to_sample_fixtures(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Golden #15: When live venue sheets fail offline, loader falls back to SAMPLE_VENUES."""
    def _offline():
        raise RuntimeError("No network connection")

    monkeypatch.setattr(venues_lib, "_load_michelin_venues", _offline)
    monkeypatch.setattr(venues_lib, "_load_nightlife_venues", _offline)

    venues, source_label, used_fallback = venues_lib.load_venue_index(use_sample=False)
    assert used_fallback is True
    assert "offline fallback" in source_label
    assert len(venues) == len(venues_lib.SAMPLE_VENUES)


def test_golden_16_ask_concierge_advisories_grounded_mock(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Golden #16: POST /api/concierge/ask returns grounded response without spending tokens."""
    captured_prompts: List[str] = []

    def _fake_gemini(prompt: str, model: str = bridge.DEFAULT_MODEL, json_mode: bool = False) -> str:
        captured_prompts.append(prompt)
        return "Al Maktoum Bridge switches to Mondays and Fridays starting Dec 14; use Al Garhoud Bridge."

    monkeypatch.setattr(bridge, "ask_gemini", _fake_gemini)
    resp = client.post(
        "/api/concierge/ask",
        json={"question": "What should guests know about Al Maktoum Bridge tomorrow?"},
        headers=AUTH_HEADERS,
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["active_advisories_count"] == 2
    assert "Al Garhoud Bridge" in body["answer"]
    assert len(captured_prompts) == 1
    assert "Al Maktoum Bridge" in captured_prompts[0]


# ===========================================================================
# 3. WhatsApp Reply Drafter & Concierge Workbench UI Evals
# ===========================================================================


def test_whatsapp_draft_requires_auth(client: TestClient) -> None:
    """POST /api/concierge/whatsapp/draft must reject missing/invalid keys with 401."""
    payload = {"guest_request": "Tell us about Al Maktoum Bridge tomorrow."}
    assert client.post("/api/concierge/whatsapp/draft", json=payload).status_code == 401
    assert (
        client.post(
            "/api/concierge/whatsapp/draft",
            json=payload,
            headers={"X-StayStandard-Key": "invalid"},
        ).status_code
        == 401
    )


def test_whatsapp_draft_combined_advisory_and_venue_template_fallback(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When GEMINI_API_KEY is absent, draft uses deterministic template grounded in advisories + venue."""
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)

    resp = client.post(
        "/api/concierge/whatsapp/draft",
        json={
            "guest_request": "Can we visit Galaxy Bar and any Al Maktoum Bridge alerts tomorrow?",
            "guest_name": "Mr. Al-Mansoor",
            "guest_phone": "+971 50 123-4567",
            "venue_name": "Galaxy Bar",
            "date_gst": "2026-12-14",
            "language": "en",
            "tone": "ultra_luxury",
        },
        headers=AUTH_HEADERS,
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["used_llm"] is False
    assert body["language"] == "en"
    assert body["is_rtl"] is False
    assert body["venue_matched"] is True
    assert body["venue_name"] == "Galaxy Bar"
    assert "Mr. Al-Mansoor" in body["message_text"]
    assert "Galaxy Bar" in body["message_text"]
    assert "Al Maktoum Bridge" in body["message_text"]
    assert body["wa_me_url"].startswith("https://wa.me/971501234567?text=")
    assert any("21+ age cutoff" in w for w in body["warnings"])


def test_whatsapp_draft_arabic_rtl_and_no_phone_wa_me(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Arabic preset sets is_rtl=True and omits phone segment in wa.me URL when not provided."""
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)

    resp = client.post(
        "/api/concierge/whatsapp/draft",
        json={
            "guest_request": "Bridge closure update tomorrow",
            "language": "ar",
            "tone": "formal_protocol",
        },
        headers=AUTH_HEADERS,
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["language"] == "ar"
    assert body["is_rtl"] is True
    assert body["wa_me_url"].startswith("https://wa.me/?text=")
    assert "مكتب الكونسيرج" in body["message_text"]


def test_whatsapp_draft_gemini_polish_mock(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When GEMINI_API_KEY is present, Gemini polishes the draft and sets used_llm=True."""
    monkeypatch.setenv("GEMINI_API_KEY", "AIza_mock_test_key")

    def _fake_gemini(prompt: str, model: str = bridge.DEFAULT_MODEL, json_mode: bool = False) -> str:
        assert "French" in prompt
        assert "Galaxy Bar" in prompt
        return "Bonjour! Pour Galaxy Bar (DIFC), une tenue Upscale Glamour est exigée (21+)."

    monkeypatch.setattr(bridge, "ask_gemini", _fake_gemini)
    resp = client.post(
        "/api/concierge/whatsapp/draft",
        json={
            "guest_request": "Info sur Galaxy Bar ce soir",
            "venue_name": "Galaxy Bar",
            "language": "fr",
            "tone": "concise_vip",
            "guest_phone": "00971509998877",
        },
        headers=AUTH_HEADERS,
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["used_llm"] is True
    assert body["language"] == "fr"
    assert body["wa_me_url"].startswith("https://wa.me/971509998877?text=")
    assert "Upscale Glamour" in body["message_text"]


def test_workbench_served_at_root_and_workbench_alias(client: TestClient) -> None:
    """GET / and GET /workbench must serve the StayStandard light-mode editorial UI."""
    for path in ("/", "/workbench"):
        resp = client.get(path)
        assert resp.status_code == 200
        assert "text/html" in resp.headers.get("content-type", "")
        assert "Concierge Desk Workbench" in resp.text
        assert "#FAF8F5" in resp.text
        assert "sessionStorage" in resp.text
