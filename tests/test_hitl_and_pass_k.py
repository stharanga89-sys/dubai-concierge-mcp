"""
Offline Tests for Transactional HITL Approval Layer & pass^k Reliability Engine
for StayStandard Dubai Concierge MCP Gateway.
"""

from __future__ import annotations

import os
import sqlite3
import sys
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

os.environ["ENV"] = "dev"
os.environ["STAYSTANDARD_API_KEY"] = "ss_dev_local_key"
os.environ["DUBAI_USE_SAMPLE"] = "true"

import concierge_mcp_gateway as gateway  # noqa: E402
import hitl_governance as hitl  # noqa: E402
import reliability_evals as rel_eval  # noqa: E402

AUTH_HEADERS = {"X-StayStandard-Key": gateway.EFFECTIVE_API_KEY}


@pytest.fixture(autouse=True)
def isolated_hitl_store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> hitl.HITLStore:
    store = hitl.HITLStore(tmp_path / "test_hitl_vault.db")
    monkeypatch.setattr(gateway.STATE, "hitl_store", store)
    return store


@pytest.fixture
def client() -> TestClient:
    return TestClient(gateway.app)


# ===========================================================================
# 1. Transactional HITL Approval & Audit Chain Tests
# ===========================================================================


def test_hitl_endpoints_require_auth(client: TestClient) -> None:
    """All HITL and reliability endpoints must reject missing X-StayStandard-Key."""
    assert client.get("/api/concierge/hitl/pending").status_code == 401
    assert client.get("/api/concierge/hitl/audit").status_code == 401
    assert (
        client.post(
            "/api/concierge/hitl/stage",
            json={"action_type": "whatsapp_dispatch", "payload": {"msg": "hi"}},
        ).status_code
        == 401
    )
    assert client.post("/api/concierge/reliability/evaluate", json={"k": 2}).status_code == 401


def test_hitl_risk_classification_and_idempotent_staging(client: TestClient) -> None:
    """High-risk venue/phone dispatches classify as HIGH and deduplicate by Idempotency-Key."""
    body = {
        "action_type": "whatsapp_dispatch",
        "requested_by": "concierge-agent",
        "payload": {
            "guest_name": "Mr. Al-Mansoor",
            "guest_phone": "+971501234567",
            "venue_name": "Galaxy Bar",
            "warnings": ["21+ age cutoff strictly enforced."],
            "wa_me_url": "https://wa.me/971501234567?text=Greetings",
        },
    }
    first = client.post(
        "/api/concierge/hitl/stage",
        json=body,
        headers={**AUTH_HEADERS, "Idempotency-Key": "dispatch-001"},
    )
    assert first.status_code == 200
    data1 = first.json()
    assert data1["status"] == "PENDING"
    assert data1["risk_tier"] == "HIGH"
    assert data1["idempotent_replay"] is False

    second = client.post(
        "/api/concierge/hitl/stage",
        json=body,
        headers={**AUTH_HEADERS, "Idempotency-Key": "dispatch-001"},
    )
    assert second.status_code == 200
    data2 = second.json()
    assert data2["approval_id"] == data1["approval_id"]
    assert data2["idempotent_replay"] is True

    assert hitl.classify_risk_tier("advisory_broadcast", {}) == hitl.RiskTier.CRITICAL
    assert hitl.classify_risk_tier("whatsapp_dispatch", {"message": "plain"}) == hitl.RiskTier.MEDIUM


def test_hitl_blocks_unapproved_rejected_and_double_execution(client: TestClient) -> None:
    """Execution must fail for PENDING, REJECTED, and already-EXECUTED actions."""
    staged = client.post(
        "/api/concierge/hitl/stage",
        json={
            "action_type": "whatsapp_dispatch",
            "payload": {"guest_phone": "+971501234567", "wa_me_url": "https://wa.me/971501234567?text=Hi"},
        },
        headers=AUTH_HEADERS,
    ).json()
    aid = staged["approval_id"]

    # Cannot execute while PENDING
    unapproved_exec = client.post(f"/api/concierge/hitl/{aid}/execute", headers=AUTH_HEADERS)
    assert unapproved_exec.status_code == 409

    # Payload hash mismatch on approval must fail with 409
    bad_hash = client.post(
        f"/api/concierge/hitl/{aid}/decision",
        json={
            "approve": True,
            "reviewer_id": "supervisor@raffles.com",
            "expected_payload_hash": "0" * 64,
        },
        headers=AUTH_HEADERS,
    )
    assert bad_hash.status_code == 409

    # Valid approval with matching hash succeeds
    approved = client.post(
        f"/api/concierge/hitl/{aid}/decision",
        json={
            "approve": True,
            "reviewer_id": "supervisor@raffles.com",
            "decision_reason": "Verified 21+ advisory with guest",
            "expected_payload_hash": staged["payload_hash"],
        },
        headers=AUTH_HEADERS,
    )
    assert approved.status_code == 200
    assert approved.json()["status"] == "APPROVED"

    # First execution succeeds
    executed = client.post(f"/api/concierge/hitl/{aid}/execute", headers=AUTH_HEADERS)
    assert executed.status_code == 200
    ex_body = executed.json()
    assert ex_body["status"] == "EXECUTED"
    assert ex_body["execution_receipt"]["approved_by"] == "supervisor@raffles.com"

    # Double execution is blocked (409)
    replay_exec = client.post(f"/api/concierge/hitl/{aid}/execute", headers=AUTH_HEADERS)
    assert replay_exec.status_code == 409

    # Rejected action cannot execute
    staged_2 = client.post(
        "/api/concierge/hitl/stage",
        json={"action_type": "vip_booking_hold", "payload": {"venue": "FZN"}},
        headers=AUTH_HEADERS,
    ).json()
    aid2 = staged_2["approval_id"]
    rej = client.post(
        f"/api/concierge/hitl/{aid2}/decision",
        json={"approve": False, "reviewer_id": "supervisor@raffles.com", "decision_reason": "Dark day"},
        headers=AUTH_HEADERS,
    )
    assert rej.status_code == 200
    assert rej.json()["status"] == "REJECTED"
    assert client.post(f"/api/concierge/hitl/{aid2}/execute", headers=AUTH_HEADERS).status_code == 409


def test_hitl_gst_ttl_expiration_and_hash_chain_tamper_detection(
    isolated_hitl_store: hitl.HITLStore,
) -> None:
    """Stale approvals expire in Asia/Dubai (+04:00) and DB tampering breaks chain_valid."""
    t0 = datetime.fromisoformat("2026-12-14T10:00:00+04:00")
    staged = isolated_hitl_store.stage_action(
        action_type="whatsapp_dispatch",
        payload={"msg": "Test"},
        ttl_minutes=15,
        now_gst=t0,
    )
    aid = staged["approval_id"]

    # Attempting to approve after TTL returns 410 Gone
    t_expired = t0 + timedelta(minutes=20)
    with pytest.raises(hitl.HITLError) as exc_info:
        isolated_hitl_store.decide_approval(
            approval_id=aid,
            approve=True,
            reviewer_id="supervisor@raffles.com",
            now_gst=t_expired,
        )
    assert exc_info.value.status_code == 410
    assert exc_info.value.code == "APPROVAL_EXPIRED"

    audit_ok = isolated_hitl_store.get_audit_trail()
    assert audit_ok["chain_valid"] is True
    assert audit_ok["total_events"] == 2  # STAGED + AUTO_EXPIRED

    # Tamper directly with SQLite audit row and verify chain_valid flips to False
    conn = sqlite3.connect(isolated_hitl_store.db_path)
    conn.execute("UPDATE hitl_audit_log SET actor = 'attacker' WHERE seq_id = 1")
    conn.commit()
    conn.close()

    audit_tampered = isolated_hitl_store.get_audit_trail()
    assert audit_tampered["chain_valid"] is False


# ===========================================================================
# 2. pass^k Reliability Layer Tests
# ===========================================================================


def test_pass_pow_k_vs_pass_at_k_math_and_fault_detection() -> None:
    """pass^k requires ALL k trials to succeed; a single flaky trial drops pass^k to 0."""
    assert rel_eval.comb_pass_at_k(5, 4, 3) == 1.0
    assert abs(rel_eval.comb_pass_pow_k(5, 4, 3) - 0.4) < 1e-9

    def _flaky_runner(trial_idx: int) -> None:
        if trial_idx == 1:
            raise RuntimeError("Simulated intermittent hallucination")

    report = rel_eval.evaluate_pass_k(
        k=3,
        slo_threshold=0.95,
        scenarios=[("flaky_scenario", "fault_injection", _flaky_runner)],
    )
    assert report.slo_passed is False
    assert report.mean_pass_at_k == 1.0
    assert report.mean_pass_pow_k == 0.0
    assert report.scenarios[0].passed_trials == 2


def test_pass_k_gateway_endpoint_and_default_suite(client: TestClient) -> None:
    """POST /api/concierge/reliability/evaluate runs k=5 trials with 100% pass^5."""
    resp = client.post(
        "/api/concierge/reliability/evaluate",
        json={"k": 5, "slo_threshold": 1.0},
        headers=AUTH_HEADERS,
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["k"] == 5
    assert body["total_scenarios"] == 4
    assert body["mean_pass_pow_k"] == 1.0
    assert body["slo_passed"] is True


def test_evaluate_project_ingests_pass_k_score() -> None:
    """evaluate_project.py maps live pass^k benchmark onto the 1-3 rubric scale."""
    import importlib.util

    script_path = REPO_ROOT / ".github" / "scripts" / "evaluate_project.py"
    spec = importlib.util.spec_from_file_location("evaluate_project", script_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["evaluate_project"] = mod
    spec.loader.exec_module(mod)

    # Healthy live run -> 3/3
    dim_ok, report_ok = mod.evaluate_pass_k_dimension(k=3)
    assert dim_ok.key == "pass_k_reliability"
    assert dim_ok.score == 3
    assert report_ok is not None and report_ok["mean_pass_pow_k"] == 1.0

    # Degraded report -> 2/3
    dim_warn, _ = mod.evaluate_pass_k_dimension(
        k=5,
        report_override={
            "k": 5,
            "mean_pass_pow_k": 0.75,
            "mean_pass_at_k": 1.0,
            "slo_threshold": 1.0,
            "slo_passed": False,
            "scenarios": [
                {"scenario_id": "rel_01", "all_passed": True},
                {"scenario_id": "rel_02", "all_passed": True},
                {"scenario_id": "rel_03", "all_passed": True},
                {"scenario_id": "rel_04", "all_passed": False},
            ],
        },
    )
    assert dim_warn.score == 2
    assert "rel_04" in dim_warn.evidence

    # Critical failure -> 1/3 and surfaces in rendered report
    dim_fail, rep_fail = mod.evaluate_pass_k_dimension(
        k=5,
        report_override={
            "k": 5,
            "mean_pass_pow_k": 0.50,
            "mean_pass_at_k": 1.0,
            "slo_threshold": 1.0,
            "slo_passed": False,
            "scenarios": [
                {"scenario_id": "rel_01", "all_passed": True},
                {"scenario_id": "rel_04", "all_passed": False},
            ],
        },
    )
    assert dim_fail.score == 1
    rendered = mod.build_report(
        [dim_fail],
        [dim_fail],
        {
            "repo": "stharanga89-sys/dubai-concierge-mcp",
            "evaluated_at": "2026-12-14 15:00 UTC",
            "today_utc": "2026-12-14",
            "merged_pr_count": 0,
            "open_backlog_count": 0,
            "stale_unlabeled": [],
            "pass_k_report": rep_fail,
        },
    )
    assert "Agent Reliability (pass^5)" in rendered
    assert "SLO `1.0`: **FAIL**" in rendered


def test_workbench_exposes_hitl_queue_and_pass_k_badge(client: TestClient) -> None:
    """Concierge Workbench UI includes the Supervisor HITL Queue, Audit Chain, and live pass^k badge."""
    resp = client.get("/")
    assert resp.status_code == 200
    html = resp.text
    for marker in (
        'id="passKPill"',
        'id="panel-hitl"',
        'id="panel-map"',
        'id="copyMcpUrlBtn"',
        'id="stageWaHitlBtn"',
        'id="hitlQueueList"',
        'id="auditChainBadge"',
        "/api/concierge/hitl/stage",
        "/api/concierge/hitl/pending",
        "/api/concierge/hitl/audit",
        "/api/concierge/reliability/evaluate",
    ):
        assert marker in html, f"Missing workbench marker: {marker}"


def test_dining_map_route_and_restaurants_mcp_search(client: TestClient) -> None:
    """GET /dining-map serves interactive atlas and GET /api/concierge/restaurants filters all 6 dimensions."""
    page = client.get("/dining-map")
    assert page.status_code == 200
    assert "Dubai Restaurant Finder" in page.text
    assert 'id="dubaiMapCanvas"' in page.text

    # Auth required on FastAPI /api/concierge/restaurants
    assert client.get("/api/concierge/restaurants").status_code == 401

    all_resp = client.get("/api/concierge/restaurants", headers=AUTH_HEADERS)
    assert all_resp.status_code == 200
    all_data = all_resp.json()
    assert all_data["total_catalog"] == 26
    assert all_data["count"] == 26

    filtered = client.get(
        "/api/concierge/restaurants",
        params={"michelin": "3 Stars", "location": "Palm Jumeirah"},
        headers=AUTH_HEADERS,
    )
    assert filtered.status_code == 200
    f_data = filtered.json()
    assert f_data["count"] == 2
    names = {r["name"] for r in f_data["restaurants"]}
    assert "FZN by Björn Frantzén" in names
    assert "Trèsind Studio" in names

    outdoor_bib = client.get(
        "/api/concierge/restaurants",
        params={"michelin": "Bib Gourmand", "seating": "Outdoor", "budget": "$$"},
        headers=AUTH_HEADERS,
    )
    assert outdoor_bib.status_code == 200
    assert outdoor_bib.json()["count"] >= 3
