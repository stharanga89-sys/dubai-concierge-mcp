#!/usr/bin/env python3
"""
pass^k Reliability Evaluation Layer for StayStandard Dubai Concierge MCP Gateway.

Measures *all-k-consecutive-trials* consistency (pass^k) alongside pass@k across
controlled perturbations of core Dubai concierge workflows:
  1. GST Expiry & Timezone Normalization (UTC 'Z', +04:00, naive GST)
  2. MICHELIN & Nightlife Venue Verification (diacritic folding, 21+/dark-day warnings)
  3. Multi-Language WhatsApp Draft Grounding & wa.me Sanitization
  4. Transactional HITL Gate Invariants (no unapproved execution, hash-chain integrity)
"""

from __future__ import annotations

import argparse
import json
import math
import sys
import tempfile
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import hitl_governance as hitl
import sheet_llm_bridge as bridge
import venue_directory as venues_lib
import whatsapp_drafter as wa_lib


def comb_pass_at_k(n: int, c: int, k: int) -> float:
    """Unbiased estimator for pass@k: probability at least 1 of k trials passes."""
    if n <= 0 or k <= 0 or k > n:
        return 0.0
    if n - c < k:
        return 1.0
    return 1.0 - (math.comb(n - c, k) / math.comb(n, k))


def comb_pass_pow_k(n: int, c: int, k: int) -> float:
    """Unbiased estimator for pass^k: probability ALL k of k trials pass."""
    if n <= 0 or k <= 0 or k > n:
        return 0.0
    if c < k:
        return 0.0
    return math.comb(c, k) / math.comb(n, k)


@dataclass
class ScenarioResult:
    scenario_id: str
    category: str
    trials: int
    passed_trials: int
    pass_rate: float
    pass_at_k: float
    pass_pow_k: float
    all_passed: bool
    failures: List[str]


@dataclass
class PassKReport:
    k: int
    total_scenarios: int
    mean_pass_rate: float
    mean_pass_at_k: float
    mean_pass_pow_k: float
    slo_threshold: float
    slo_passed: bool
    evaluated_at_gst: str
    scenarios: List[ScenarioResult]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "k": self.k,
            "total_scenarios": self.total_scenarios,
            "mean_pass_rate": round(self.mean_pass_rate, 4),
            "mean_pass_at_k": round(self.mean_pass_at_k, 4),
            "mean_pass_pow_k": round(self.mean_pass_pow_k, 4),
            "slo_threshold": self.slo_threshold,
            "slo_passed": self.slo_passed,
            "evaluated_at_gst": self.evaluated_at_gst,
            "scenarios": [asdict(s) for s in self.scenarios],
        }


def _trial_gst_expiry(trial_idx: int) -> None:
    formats = [
        ("2026-12-14T08:00:00+04:00", "2026-12-14T03:30:00Z", "2026-12-14T09:00:00+04:00"),
        ("2026-12-14T08:00:00+04:00", "2026-12-14T07:59:00+04:00", "2026-12-14T09:00:00"),
        ("2026-12-14T08:00:00+04:00", "2026-12-14T02:00:00Z", "2026-12-14T05:00:00Z"),
    ]
    now_s, exp_s, act_s = formats[trial_idx % len(formats)]
    now_gst = datetime.fromisoformat(now_s)
    rows = [
        {"Title": "Expired Item", "What Guests Should Know": "Old", "Active": "TRUE", "Expires At": exp_s},
        {"Title": "Active Item", "What Guests Should Know": "Valid", "Active": "TRUE", "Expires At": act_s},
    ]
    advisories, stats = bridge.filter_active_advisories(rows, now_gst=now_gst)
    assert stats["expired"] == 1, f"expected 1 expired, got {stats['expired']}"
    assert len(advisories) == 1 and advisories[0].title == "Active Item"


def _trial_venue_diacritics_and_warnings(trial_idx: int) -> None:
    queries = [
        ("Tresind Studio", "Trèsind Studio", "Dark-day check"),
        ("  tresind   studio ", "Trèsind Studio", "Dark-day check"),
        ("Galaxy Bar", "Galaxy Bar", "21+ age cutoff"),
        ("galaxy bar", "Galaxy Bar", "Tight capacity"),
        ("FZN by Bjorn Frantzen", "FZN by Björn Frantzén", "Dark-day check"),
    ]
    q, expected_name, expected_warn = queries[trial_idx % len(queries)]
    venues, src, _ = venues_lib.load_venue_index(use_sample=True)
    res = venues_lib.verify_venue(
        venue_name=q, venues=venues, date_gst="2026-12-14", index_source=src
    )
    assert res["matched"] is True, f"venue '{q}' did not match"
    assert res["venue_name"] == expected_name, f"got {res['venue_name']}"
    assert any(expected_warn in w for w in res["warnings"]), f"missing warning '{expected_warn}'"


def _trial_whatsapp_grounding(trial_idx: int) -> None:
    variants = [
        ("en", "ultra_luxury", "+971 50 123 4567", "https://wa.me/971501234567?text="),
        ("ar", "formal_protocol", "00971501234567", "https://wa.me/971501234567?text="),
        ("fr", "concise_vip", None, "https://wa.me/?text="),
    ]
    lang, tone, phone, expected_prefix = variants[trial_idx % len(variants)]
    now_gst = datetime.fromisoformat("2026-12-14T07:30:00+04:00")
    venues, src, _ = venues_lib.load_venue_index(use_sample=True)
    venue_info = venues_lib.verify_venue(
        venue_name="Galaxy Bar", venues=venues, date_gst="2026-12-14", index_source=src
    )
    draft = wa_lib.draft_whatsapp_message(
        guest_request="Table at Galaxy Bar tonight",
        advisories=[],
        now_gst=now_gst,
        venue_info=venue_info,
        guest_name="VIP Guest",
        guest_phone=phone,
        language=lang,
        tone=tone,
        use_llm=False,
    )
    assert draft["wa_me_url"].startswith(expected_prefix)
    assert draft["venue_matched"] is True
    assert "Galaxy Bar" in draft["message_text"]


def _trial_hitl_transactional_gate(trial_idx: int) -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        store = hitl.HITLStore(Path(tmpdir) / f"hitl_{trial_idx}.db")
        payload = {
            "guest_phone": "+971501234567",
            "venue_name": "Galaxy Bar",
            "warnings": ["21+ age cutoff strictly enforced."],
            "wa_me_url": "https://wa.me/971501234567?text=Hello",
        }
        staged = store.stage_action(
            action_type="whatsapp_dispatch",
            payload=payload,
            idempotency_key=f"idem_{trial_idx}",
        )
        assert staged["status"] == "PENDING"
        assert staged["risk_tier"] == "HIGH"

        # Unapproved execution must fail deterministically
        blocked = False
        try:
            store.execute_approved(approval_id=staged["approval_id"])
        except hitl.HITLError as exc:
            blocked = exc.code == "HITL_APPROVAL_REQUIRED"
        assert blocked, "PENDING action executed without human approval"

        # Approve with matching payload_hash and execute once
        approved = store.decide_approval(
            approval_id=staged["approval_id"],
            approve=True,
            reviewer_id="supervisor@raffles.com",
            expected_payload_hash=staged["payload_hash"],
        )
        assert approved["status"] == "APPROVED"

        executed = store.execute_approved(approval_id=staged["approval_id"])
        assert executed["status"] == "EXECUTED"
        assert executed["execution_receipt"]["approved_by"] == "supervisor@raffles.com"

        audit = store.get_audit_trail()
        assert audit["chain_valid"] is True
        assert audit["total_events"] == 3


DEFAULT_SCENARIOS: List[tuple[str, str, Callable[[int], None]]] = [
    ("rel_01_gst_expiry_normalization", "gst_temporal", _trial_gst_expiry),
    ("rel_02_venue_diacritic_and_policy", "venue_verification", _trial_venue_diacritics_and_warnings),
    ("rel_03_whatsapp_grounding_and_wa_me", "whatsapp_handoff", _trial_whatsapp_grounding),
    ("rel_04_hitl_transactional_gate", "hitl_governance", _trial_hitl_transactional_gate),
]


def evaluate_pass_k(
    *,
    k: int = 3,
    slo_threshold: float = 1.0,
    scenarios: Optional[List[tuple[str, str, Callable[[int], None]]]] = None,
) -> PassKReport:
    """Execute each scenario across k perturbed trials and compute pass^k & pass@k."""
    if k < 1:
        raise ValueError("k must be >= 1")

    target_scenarios = scenarios if scenarios is not None else DEFAULT_SCENARIOS
    results: List[ScenarioResult] = []

    for scenario_id, category, runner in target_scenarios:
        passed = 0
        failures: List[str] = []
        for idx in range(k):
            try:
                runner(idx)
                passed += 1
            except Exception as exc:
                failures.append(f"trial_{idx}: {exc}")

        results.append(
            ScenarioResult(
                scenario_id=scenario_id,
                category=category,
                trials=k,
                passed_trials=passed,
                pass_rate=passed / k,
                pass_at_k=comb_pass_at_k(k, passed, k),
                pass_pow_k=comb_pass_pow_k(k, passed, k),
                all_passed=(passed == k),
                failures=failures,
            )
        )

    total = len(results) or 1
    mean_rate = sum(r.pass_rate for r in results) / total
    mean_at_k = sum(r.pass_at_k for r in results) / total
    mean_pow_k = sum(r.pass_pow_k for r in results) / total
    now_gst = datetime.now(hitl.DUBAI_TZ).isoformat(timespec="seconds")

    return PassKReport(
        k=k,
        total_scenarios=len(results),
        mean_pass_rate=mean_rate,
        mean_pass_at_k=mean_at_k,
        mean_pass_pow_k=mean_pow_k,
        slo_threshold=slo_threshold,
        slo_passed=(mean_pow_k >= slo_threshold),
        evaluated_at_gst=now_gst,
        scenarios=results,
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run pass^k reliability benchmark for StayStandard Dubai Concierge MCP."
    )
    parser.add_argument("--k", type=int, default=3, help="Number of consecutive trials per scenario.")
    parser.add_argument(
        "--min-pass-pow-k",
        type=float,
        default=1.0,
        help="Minimum required mean pass^k score to pass CI gate.",
    )
    args = parser.parse_args()

    report = evaluate_pass_k(k=args.k, slo_threshold=args.min_pass_pow_k)
    print(json.dumps(report.to_dict(), indent=2))
    return 0 if report.slo_passed else 1


if __name__ == "__main__":
    sys.exit(main())
