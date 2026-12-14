#!/usr/bin/env python3
"""Automated Rubric & Goal Generator for GitHub repositories.

Evaluates the last 10 merged PRs and open backlog items against four rubric
dimensions (1-3 scale) via the GitHub REST API, writes a summary report, and
opens a Sprint Retrospective issue for the top 2 lowest-scoring goals (score <= 2).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

USER_AGENT = "stharanga89-auto-goals/1.0"
API_VERSION = "2022-11-28"
MAX_MERGED_PRS = 10
MAX_DIFF_LINES = 400
STALE_HOURS = 48
PASS_K_TRIALS = int(os.environ.get("PASS_K_TRIALS", "5"))

SCOPE_PATTERN = re.compile(
    r"(#\d+|summary|scope|context|why|problem|changes|what)",
    re.IGNORECASE,
)
HANDOFF_PATTERN = re.compile(
    r"(verif(y|ied|ication)|test(s|ed|ing| plan)|how to test|validation|handoff|rollout|- \[x\])",
    re.IGNORECASE,
)
RETRO_PREFIX = "Sprint Retrospective:"


@dataclass
class DimensionResult:
    index: int
    key: str
    title: str
    score: int
    evidence: str
    recommendations: list[str]
    target_metric: str


def parse_iso(ts: str) -> datetime:
    if ts.endswith("Z"):
        ts = ts[:-1] + "+00:00"
    dt = datetime.fromisoformat(ts)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def gh_request(
    method: str,
    url: str,
    token: str,
    payload: dict[str, Any] | None = None,
) -> tuple[int, Any]:
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": API_VERSION,
        "User-Agent": USER_AGENT,
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    data: bytes | None = None
    if payload is not None:
        headers["Content-Type"] = "application/json; charset=utf-8"
        data = json.dumps(payload).encode("utf-8")

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read().decode("utf-8")
            body = json.loads(raw) if raw.strip() else None
            return resp.status, body
    except urllib.error.HTTPError as exc:
        err_raw = exc.read().decode("utf-8", errors="replace")
        try:
            err_body = json.loads(err_raw) if err_raw.strip() else {"message": exc.reason}
        except json.JSONDecodeError:
            err_body = {"message": err_raw or str(exc.reason)}
        return exc.code, err_body


def gh_get_json(url: str, token: str) -> Any:
    status, data = gh_request("GET", url, token)
    if status < 200 or status >= 300:
        msg = data.get("message", data) if isinstance(data, dict) else data
        raise RuntimeError(f"GET {url} failed with HTTP {status}: {msg}")
    return data


def gh_get_open_issues(api_base: str, token: str, max_pages: int = 3) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for page in range(1, max_pages + 1):
        url = f"{api_base}/issues?state=open&per_page=100&page={page}"
        batch = gh_get_json(url, token)
        if not isinstance(batch, list) or not batch:
            break
        items.extend(batch)
        if len(batch) < 100:
            break
    return items


def score_from_ratio(passed: int, total: int) -> int:
    if total == 0:
        return 1
    ratio = passed / total
    if ratio >= 0.8:
        return 3
    if ratio >= 0.5:
        return 2
    return 1


def status_label(score: int) -> str:
    if score >= 3:
        return "Healthy (3/3)"
    if score == 2:
        return "Needs Attention (2/3)"
    return "Critical Gap (1/3)"


def evaluate_pass_k_dimension(
    k: int = PASS_K_TRIALS,
    report_override: dict[str, Any] | None = None,
) -> tuple[DimensionResult, dict[str, Any] | None]:
    """Run local reliability_evals.py (or load precomputed report) and map pass^k to 1-3 rubric."""
    report_data: dict[str, Any] | None = report_override
    eval_error: str | None = None

    if report_data is None:
        report_path_env = os.environ.get("PASS_K_REPORT_PATH", "").strip()
        if report_path_env and Path(report_path_env).is_file():
            try:
                report_data = json.loads(Path(report_path_env).read_text(encoding="utf-8"))
            except Exception as exc:
                eval_error = f"Failed to read PASS_K_REPORT_PATH: {exc}"
        else:
            repo_root = Path(__file__).resolve().parents[2]
            if str(repo_root) not in sys.path:
                sys.path.insert(0, str(repo_root))
            try:
                import reliability_evals as rel_eval  # type: ignore

                report_data = rel_eval.evaluate_pass_k(k=k, slo_threshold=1.0).to_dict()
            except Exception as exc:
                eval_error = str(exc)

    if report_data is None:
        return (
            DimensionResult(
                index=4,
                key="pass_k_reliability",
                title=f"Agent Reliability (pass^{k})",
                score=1,
                evidence=f"pass^{k} benchmark failed to execute: {eval_error or 'unknown error'}",
                recommendations=[
                    f"Fix reliability_evals.py execution so `python reliability_evals.py --k {k} --min-pass-pow-k 1.0` runs cleanly offline.",
                    "Verify all HITL and GST timezone scenario dependencies are available in CI.",
                ],
                target_metric=f"mean pass^{k} >= 0.95 with all reliability scenarios passing (score 3/3).",
            ),
            None,
        )

    eff_k = int(report_data.get("k", k))
    mean_pow_k = float(report_data.get("mean_pass_pow_k", 0.0))
    mean_at_k = float(report_data.get("mean_pass_at_k", 0.0))
    scenarios = report_data.get("scenarios") or []
    passed_scenarios = sum(1 for s in scenarios if s.get("all_passed"))
    total_scenarios = len(scenarios)
    failed_ids = [str(s.get("scenario_id")) for s in scenarios if not s.get("all_passed")]

    if mean_pow_k >= 0.95:
        rel_score = 3
    elif mean_pow_k >= 0.70:
        rel_score = 2
    else:
        rel_score = 1

    fail_note = f" — flaky/failing: {', '.join(failed_ids[:5])}" if failed_ids else ""
    evidence = (
        f"mean pass^{eff_k}={mean_pow_k:.2f} (pass@{eff_k}={mean_at_k:.2f}; "
        f"{passed_scenarios}/{total_scenarios} scenarios passed all {eff_k} trials){fail_note}"
    )

    dim = DimensionResult(
        index=4,
        key="pass_k_reliability",
        title=f"Agent Reliability (pass^{eff_k})",
        score=rel_score,
        evidence=evidence,
        recommendations=[
            f"Eliminate non-deterministic failures in {', '.join(failed_ids) if failed_ids else 'reliability scenarios'} until pass^{eff_k} reaches 1.00.",
            "Keep transactional HITL approval gates and GST expiry edge cases deterministic across perturbed trials.",
        ],
        target_metric=f"mean pass^{eff_k} >= 0.95 across all concierge reliability scenarios (score 3/3).",
    )
    return dim, report_data


def evaluate_repo(repo: str, token: str) -> tuple[list[DimensionResult], dict[str, Any], list[dict[str, Any]]]:
    api_base = f"https://api.github.com/repos/{repo}"
    now_utc = datetime.now(timezone.utc)

    closed_pulls = gh_get_json(
        f"{api_base}/pulls?state=closed&sort=updated&direction=desc&per_page=50",
        token,
    )
    merged_candidates = [pr for pr in closed_pulls if pr.get("merged_at")]
    merged_candidates.sort(key=lambda pr: pr["merged_at"], reverse=True)
    merged_candidates = merged_candidates[:MAX_MERGED_PRS]

    pr_details: list[dict[str, Any]] = []
    for pr in merged_candidates:
        number = pr["number"]
        detail = gh_get_json(f"{api_base}/pulls/{number}", token)
        head_sha = (detail.get("head") or {}).get("sha", "")
        check_runs: list[dict[str, Any]] = []
        if head_sha:
            checks_resp = gh_get_json(
                f"{api_base}/commits/{head_sha}/check-runs?per_page=100",
                token,
            )
            check_runs = checks_resp.get("check_runs") or []
        pr_details.append(
            {
                "number": detail["number"],
                "html_url": detail.get("html_url", ""),
                "title": detail.get("title") or "",
                "body": detail.get("body") or "",
                "additions": int(detail.get("additions") or 0),
                "deletions": int(detail.get("deletions") or 0),
                "head_sha": head_sha,
                "check_runs": check_runs,
            }
        )

    open_issues_raw = gh_get_open_issues(api_base, token)
    non_retro_open: list[dict[str, Any]] = []
    existing_retro_open: list[dict[str, Any]] = []
    for item in open_issues_raw:
        title = (item.get("title") or "").strip()
        if title.startswith(RETRO_PREFIX):
            existing_retro_open.append(item)
        else:
            non_retro_open.append(item)

    stale_unlabeled: list[dict[str, Any]] = []
    for item in non_retro_open:
        labels = item.get("labels") or []
        created_at = parse_iso(item["created_at"])
        age_hours = (now_utc - created_at).total_seconds() / 3600.0
        if len(labels) == 0 and age_hours > STALE_HOURS:
            stale_unlabeled.append(
                {
                    "number": item["number"],
                    "title": item.get("title") or "",
                    "html_url": item.get("html_url", ""),
                    "age_hours": round(age_hours, 1),
                    "kind": "PR" if "pull_request" in item else "Issue",
                }
            )

    total_prs = len(pr_details)

    # 1. Scope Clarity
    if total_prs == 0:
        scope_score = 1
        scope_evidence = "0 merged PRs found (changes pushed directly or PRs unmerged; no PR scope trail)"
    else:
        scope_passed = []
        scope_failed = []
        for pr in pr_details:
            title_ok = len(pr["title"].strip()) >= 12
            body_text = pr["body"].strip()
            body_ok = len(body_text) >= 80 or bool(SCOPE_PATTERN.search(body_text))
            if title_ok and body_ok:
                scope_passed.append(pr["number"])
            else:
                scope_failed.append(f"#{pr['number']}")
        scope_score = score_from_ratio(len(scope_passed), total_prs)
        failed_note = f" — missing detail on {', '.join(scope_failed[:5])}" if scope_failed else ""
        scope_evidence = f"{len(scope_passed)}/{total_prs} merged PRs have clear titles (>=12 chars) and scope context{failed_note}"

    # 2. Execution Quality (diff <= 400 lines + CI check runs)
    if total_prs == 0:
        exec_score = 1
        exec_evidence = "0 merged PRs with verified <=400-line diffs and green CI check runs"
    else:
        exec_passed = []
        exec_failed_reasons = []
        for pr in pr_details:
            diff_size = pr["additions"] + pr["deletions"]
            diff_ok = diff_size <= MAX_DIFF_LINES
            runs = pr["check_runs"]
            completed_runs = [r for r in runs if r.get("status") == "completed"]
            ci_ok = (
                len(runs) > 0
                and all(r.get("conclusion") in {"success", "neutral", "skipped"} for r in completed_runs)
                and any(r.get("conclusion") == "success" for r in completed_runs)
            )
            if diff_ok and ci_ok:
                exec_passed.append(pr["number"])
            else:
                reasons = []
                if not diff_ok:
                    reasons.append(f"diff={diff_size}L")
                if not ci_ok:
                    reasons.append(f"checks={len(runs)}")
                exec_failed_reasons.append(f"#{pr['number']} ({', '.join(reasons)})")
        exec_score = score_from_ratio(len(exec_passed), total_prs)
        fail_note = f" — gaps on {', '.join(exec_failed_reasons[:5])}" if exec_failed_reasons else ""
        exec_evidence = f"{len(exec_passed)}/{total_prs} merged PRs stayed <= {MAX_DIFF_LINES} lines with green CI checks{fail_note}"

    # 3. Stale Unlabeled Issues/PRs (> 48h)
    stale_count = len(stale_unlabeled)
    if stale_count == 0:
        triage_score = 3
    elif stale_count <= 2:
        triage_score = 2
    else:
        triage_score = 1
    if stale_count == 0:
        triage_evidence = f"0 unlabeled open issues/PRs older than {STALE_HOURS}h (out of {len(non_retro_open)} open items)"
    else:
        sample_refs = ", ".join(f"{item['kind']} #{item['number']} ({item['age_hours']}h)" for item in stale_unlabeled[:5])
        triage_evidence = f"{stale_count} unlabeled open issues/PRs older than {STALE_HOURS}h: {sample_refs}"

    # 4. Handoff & Verification Notes
    if total_prs == 0:
        handoff_score = 1
        handoff_evidence = "0 merged PRs containing verification or handoff checklists"
    else:
        handoff_passed = []
        handoff_failed = []
        for pr in pr_details:
            if HANDOFF_PATTERN.search(pr["body"]):
                handoff_passed.append(pr["number"])
            else:
                handoff_failed.append(f"#{pr['number']}")
        handoff_score = score_from_ratio(len(handoff_passed), total_prs)
        fail_note = f" — missing notes on {', '.join(handoff_failed[:5])}" if handoff_failed else ""
        handoff_evidence = f"{len(handoff_passed)}/{total_prs} merged PRs include test/verification or handoff notes{fail_note}"

    dimensions = [
        DimensionResult(
            index=0,
            key="scope_clarity",
            title="Scope Clarity",
            score=scope_score,
            evidence=scope_evidence,
            recommendations=[
                "Route changes through scoped pull requests instead of direct commits to the default branch.",
                "Use a pull request template requiring a descriptive title (>=12 chars), summary, and linked issue reference (`#123`).",
            ],
            target_metric=">= 80% of the next 10 merged PRs include clear titles and scope context (score 3/3).",
        ),
        DimensionResult(
            index=1,
            key="execution_quality",
            title="Execution Quality (Diff <= 400L & CI Checks)",
            score=exec_score,
            evidence=exec_evidence,
            recommendations=[
                f"Split large changes into small, reviewable PRs of <= {MAX_DIFF_LINES} changed lines.",
                "Ensure branch CI workflows run on pull requests and report passing check runs prior to merge.",
            ],
            target_metric=f">= 80% of the next 10 merged PRs have diff <= {MAX_DIFF_LINES} lines and >= 1 green check run (score 3/3).",
        ),
        DimensionResult(
            index=2,
            key="stale_triage",
            title="Backlog Triage (Unlabeled > 48h)",
            score=triage_score,
            evidence=triage_evidence,
            recommendations=[
                "Triage and apply area/priority labels to all open issues and PRs older than 48 hours.",
                "Close or assign stale items during weekly sprint grooming so unlabeled items > 48h stay at 0.",
            ],
            target_metric=f"0 unlabeled open issues or PRs older than {STALE_HOURS}h (score 3/3).",
        ),
        DimensionResult(
            index=3,
            key="handoff_verification",
            title="Handoff & Verification Notes",
            score=handoff_score,
            evidence=handoff_evidence,
            recommendations=[
                "Require a Verification / How to Test section with checked validation steps (`- [x]`) in every PR description.",
                "Document runtime commands, API checks, or rollout notes before merging.",
            ],
            target_metric=">= 80% of the next 10 merged PRs contain explicit verification or handoff notes (score 3/3).",
        ),
    ]

    pass_k_dim, pass_k_report = evaluate_pass_k_dimension(k=PASS_K_TRIALS)
    dimensions.append(pass_k_dim)

    meta = {
        "repo": repo,
        "evaluated_at": now_utc.strftime("%Y-%m-%d %H:%M UTC"),
        "today_utc": now_utc.strftime("%Y-%m-%d"),
        "merged_pr_count": total_prs,
        "open_backlog_count": len(non_retro_open),
        "stale_unlabeled": stale_unlabeled,
        "pass_k_report": pass_k_report,
    }
    return dimensions, meta, existing_retro_open


def build_report(
    dimensions: list[DimensionResult],
    top_goals: list[DimensionResult],
    meta: dict[str, Any],
) -> str:
    lines = [
        f"## Automated Rubric & Sprint Goals — `{meta['repo']}`",
        "",
        f"- **Evaluated at:** {meta['evaluated_at']}",
        f"- **Merged PR Sample:** {meta['merged_pr_count']}/{MAX_MERGED_PRS} most recent merged PRs",
        f"- **Open Backlog Items (excluding retrospectives):** {meta['open_backlog_count']}",
    ]
    pk = meta.get("pass_k_report")
    if isinstance(pk, dict):
        pk_k = pk.get("k", PASS_K_TRIALS)
        pk_pow = float(pk.get("mean_pass_pow_k", 0.0))
        pk_slo = "PASS" if pk.get("slo_passed") else "FAIL"
        lines.append(
            f"- **Agent Reliability (`pass^{pk_k}`):** `{pk_pow:.2f}` (SLO `{pk.get('slo_threshold', 1.0)}`: **{pk_slo}**)"
        )
    lines.extend([
        "",
        "### Rubric Scorecard (1–3 Scale)",
        "",
        "| Dimension | Score | Status | Evidence |",
        "| :--- | :---: | :--- | :--- |",
    ])
    for dim in dimensions:
        lines.append(f"| {dim.title} | **{dim.score}/3** | {status_label(dim.score)} | {dim.evidence} |")

    lines.append("")
    if top_goals:
        lines.append("### Top 2 Sprint Goals (`score <= 2`)")
        lines.append("")
        for rank, goal in enumerate(top_goals, start=1):
            lines.append(f"#### Goal {rank}: {goal.title} (Current Score: {goal.score}/3)")
            lines.append(f"- **Current Finding:** {goal.evidence}")
            lines.append(f"- **Target to Reach 3/3:** {goal.target_metric}")
            lines.append("- **Action Items:**")
            for rec in goal.recommendations:
                lines.append(f"  - [ ] {rec}")
            lines.append("")
    else:
        lines.append("### Sprint Status")
        lines.append("")
        lines.append("All rubric dimensions scored **3/3**. No corrective goals required this cycle.")
        lines.append("")

    if meta["stale_unlabeled"]:
        lines.append("<details>")
        lines.append(f"<summary>Stale Unlabeled Items (&gt; {STALE_HOURS}h) — {len(meta['stale_unlabeled'])} found</summary>")
        lines.append("")
        for item in meta["stale_unlabeled"][:25]:
            lines.append(f"- {item['kind']} [#{item['number']}]({item['html_url']}) — {item['title']} ({item['age_hours']}h old)")
        lines.append("")
        lines.append("</details>")
        lines.append("")

    lines.append("_Generated automatically by `.github/scripts/evaluate_project.py`._")
    return "\n".join(lines)


def write_step_summary(report: str) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_path:
        return
    try:
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write(report + "\n")
    except OSError as exc:
        print(f"Warning: could not write GITHUB_STEP_SUMMARY: {exc}", file=sys.stderr)


def main() -> int:
    repo = os.environ.get("GITHUB_REPOSITORY") or (sys.argv[1] if len(sys.argv) > 1 else "")
    repo = repo.strip()
    if not repo or "/" not in repo:
        print("Error: GITHUB_REPOSITORY (owner/repo) is required.", file=sys.stderr)
        return 1

    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""
    dry_run = os.environ.get("DRY_RUN", "false").lower() == "true"

    dimensions, meta, existing_retro_open = evaluate_repo(repo, token)
    low_scoring = [d for d in dimensions if d.score <= 2]
    low_scoring.sort(key=lambda d: (d.score, d.index))
    top_goals = low_scoring[:2]

    report = build_report(dimensions, top_goals, meta)
    print(report)
    write_step_summary(report)

    if not top_goals:
        print("All rubric dimensions scored 3/3; skipping Sprint Retrospective issue creation.")
        return 0

    if dry_run:
        print("DRY_RUN=true; skipping Sprint Retrospective issue creation.")
        return 0

    issue_title = f"{RETRO_PREFIX} Automated Rubric & Next Goals ({meta['today_utc']})"
    for existing in existing_retro_open:
        if (existing.get("title") or "").strip() == issue_title:
            print(f"Open Sprint Retrospective issue already exists for today: {existing.get('html_url')}")
            return 0

    api_base = f"https://api.github.com/repos/{repo}"
    status, resp = gh_request(
        "POST",
        f"{api_base}/issues",
        token,
        payload={"title": issue_title, "body": report},
    )
    if 200 <= status < 300 and isinstance(resp, dict):
        print(f"Created Sprint Retrospective issue: {resp.get('html_url')}")
        return 0

    msg = resp.get("message", resp) if isinstance(resp, dict) else resp
    if status in (403, 410):
        print(
            f"Warning: could not create Sprint Retrospective issue (HTTP {status}: {msg}).",
            file=sys.stderr,
        )
        return 0

    print(
        f"Error: failed to create Sprint Retrospective issue (HTTP {status}: {msg}).",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
