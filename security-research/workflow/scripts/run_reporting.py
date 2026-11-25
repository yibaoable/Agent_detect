"""Run-level statistics and human-readable status reports."""
import json
import hashlib
import os
import re

import yaml
from pathlib import Path

from .workflow_utils import write_json
from .scheduler_policy import default_progress, high_priority_unverified


def next_action(work, run_status):
    progress = work.get("progress", {})
    if progress.get("target_drift"):
        return "Restore the recorded target source identity or start a new run for the changed source"
    pipeline = next((item for item in work.get("finding_queue", [])
                     if item.get("status") == "CONFIRMED"
                     and item.get("submission_workflow", {}).get("status") not in
                     ("SUBMISSION_READY", "NOT_APPLICABLE")), None)
    if pipeline:
        detail = pipeline.get("submission_workflow", {})
        if detail.get("status") == "BLOCKED":
            return f"Resolve report workflow blocker for {pipeline.get('id', 'candidate')}: " + \
                   "; ".join(detail.get("blockers", []))
        if detail.get("status") == "REWORK_REQUIRED":
            return f"Continue {detail.get('rework_stage', 'requested')} rework for {pipeline.get('id', 'candidate')}"
        return f"Resume report workflow for {pipeline.get('id', 'candidate')} at {detail.get('status')}"
    active = next((item for item in work.get("exploration_queue", [])
                   if item.get("status") == "in_progress"), None)
    if active:
        return f"Resume {active.get('id', 'active task')}: {active.get('question', '')}"
    candidates = high_priority_unverified(work)
    if candidates:
        candidate = max(candidates, key=lambda item: int(item.get("priority", 0)))
        return f"Independently verify candidate {candidate.get('id', 'unknown')}"
    if progress.get("global_rediscovery", {}).get("pending"):
        return "Run global rediscovery"
    queued = [item for item in work.get("exploration_queue", [])
              if item.get("status") == "open"]
    if queued:
        item = max(queued, key=lambda entry: int(entry.get("priority", 0)))
        return f"{item.get('id', 'Explore')}: {item.get('question', '')}"
    blocked = next((item for item in work.get("exploration_queue", [])
                    if item.get("status") == "blocked" and item.get("retry_block")), None)
    if blocked:
        detail = blocked["retry_block"]
        return (f"Review round {detail.get('round', '?')} repeated dynamic failure; correct its checkpoint, "
                "then run resume --retry-blocked")
    if run_status == "PAUSED_BUDGET":
        return "Extend the round or Codex-call budget to resume"
    if progress.get("blockers"):
        return "Resolve coverage blockers"
    if progress.get("status") == "COMPLETE":
        return "Complete"
    if progress.get("status") == "BLOCKED":
        return "Review blocked coverage"
    return "No queued work"


def compact_text(value, limit=180):
    text = " ".join(str(value or "").replace("|", "\\|").split())
    return text if len(text) <= limit else text[:limit - 1] + "…"


def latest_result_link(run, constraint, work):
    completed = sorted(work.get("rounds", []), key=lambda item: int(item.get("round", 0)), reverse=True)
    for record in completed:
        number = int(record.get("round", 0))
        candidates = (run / "constraints" / constraint / f"round-{number:02d}" / "result.json",
                     run / f"round-{number:02d}" / "result.json")
        for path in candidates:
            if path.is_file():
                return number, path.relative_to(run).as_posix(), path
    return None


def artifact_ref(run, reference):
    if isinstance(reference, dict):
        relative = reference.get("path")
        expected = reference.get("sha256")
    else:
        relative, expected = reference, None
    if not isinstance(relative, str):
        return None
    path = Path(relative)
    if path.is_absolute() or ".." in path.parts:
        return None
    absolute = run / path
    if not absolute.is_file():
        return None
    actual = hashlib.sha256(absolute.read_bytes()).hexdigest()
    item = {"path": path.as_posix(), "sha256": actual}
    if expected:
        item["expected_sha256"] = expected
        item["hash_matches"] = actual == expected
    return item


def write_run_manifest(run, state):
    """Build a derived artifact index without copying queue or scheduler state."""
    rounds = []
    for constraint, work in state.get("constraint_states", {}).items():
        completed_records = {int(item.get("round", 0)): item for item in work.get("rounds", [])}
        indexed_rounds = dict(completed_records)
        current = work.get("current_round")
        if current is not None:
            indexed_rounds.setdefault(int(current), {"round": int(current), "constraint": constraint,
                                                      "status": "IN_PROGRESS"})
        for item in work.get("exploration_queue", []):
            detail = item.get("retry_block")
            if item.get("status") == "blocked" and detail and detail.get("round") is not None:
                number = int(detail["round"])
                indexed_rounds.setdefault(number, {"round": number, "constraint": constraint,
                    "status": "BLOCKED", "exploration_id": item.get("id"),
                    "blocked_reason": detail.get("reason")})
        for number, record in sorted(indexed_rounds.items()):
            if number <= 0:
                continue
            candidates = (run / "constraints" / constraint / f"round-{number:02d}",
                          run / f"round-{number:02d}")
            directory = next((path for path in candidates if path.is_dir()), candidates[0])
            prefix = directory.relative_to(run).as_posix()
            result_ref = artifact_ref(run, f"{prefix}/result.json")
            round_item = {"constraint": constraint, "round": number,
                          "status": record.get("status", "COMPLETE" if number in completed_records
                                               else "IN_PROGRESS")}
            if result_ref:
                round_item["result"] = result_ref
                try:
                    result = json.loads((run / result_ref["path"]).read_text())
                except (OSError, ValueError):
                    result = {}
                for key in ("analysis", "test_plan", "dynamic_result", "review", "retry_state",
                            "finding_report"):
                    reference = result.get(key)
                    if reference:
                        if key == "finding_report":
                            ref = artifact_ref(run, reference)
                        elif isinstance(reference, str):
                            ref = artifact_ref(run, f"{prefix}/{reference}")
                        else:
                            ref = artifact_ref(run, {**reference,
                                "path": f"{prefix}/{reference.get('path', '')}"})
                        if ref:
                            round_item[key] = ref
            else:
                present = []
                for name in ("analysis.json", "discovery.json", "test-plan.json", "analysis-gap.json",
                             "dynamic-result.json", "retry-state.json", "review.json"):
                    ref = artifact_ref(run, f"{prefix}/{name}")
                    if ref:
                        present.append(ref)
                round_item["checkpoints"] = present
            rounds.append(round_item)

    manifest = {
        "schema_version": 1,
        "generated_at": state.get("updated_at"),
        "run": {key: state.get(key) for key in
                ("run_id", "project", "target", "target_commit", "target_initial_snapshot",
                 "environment_id", "run_status", "constraints", "budget")},
        "state": artifact_ref(run, "state.json"),
        "events": {"path": "events.jsonl"} if (run / "events.jsonl").is_file() else None,
        "reports": {name: artifact_ref(run, name) for name in
                    ("report.md", "summary.md", "summary.json")},
        "shared": {name: artifact_ref(run, f"shared/{name}") for name in
                   ("project-baseline.json", "source-index.json", "environment.json")},
        "rounds": rounds,
    }
    manifest = {key: value for key, value in manifest.items() if value is not None}
    manifest["reports"] = {key: value for key, value in manifest["reports"].items() if value}
    manifest["shared"] = {key: value for key, value in manifest["shared"].items() if value}
    write_json(run / "manifest.json", manifest)


def statistics(state):
    result = {}
    for constraint, work in state["constraint_states"].items():
        findings = work.get("finding_queue", [])
        classes = {key: sum(x.get("status") == key for x in findings)
                   for key in ("PENDING", "CONFIRMED", "REJECTED", "UNVERIFIED", "KNOWN")}

        def review_status(finding, field):
            review = finding.get("review")
            return review.get(field) if isinstance(review, dict) else None

        defects = {key: sum(review_status(x, "defect_status") == key for x in findings)
                   for key in ("DEFECT", "NO_DEFECT", "UNVERIFIED")}
        security = {key: sum(review_status(x, "security_status") == key for x in findings)
                    for key in ("VULNERABILITY", "NON_SECURITY", "UNVERIFIED", "KNOWN")}
        coverage = {}
        for item in work.get("coverage", {}).values():
            key = item.get("status", "unknown")
            coverage[key] = coverage.get(key, 0) + 1
        progress = work.get("progress", default_progress())
        lifecycle = {
            "REWORK_REQUIRED": sum(x.get("submission_workflow", {}).get("status") == "REWORK_REQUIRED"
                                    for x in findings),
            "E2E_PENDING": sum(x.get("submission_workflow", {}).get("status") in
                ("E2E_PENDING", "POLICY_PENDING", "REPORT_GENERATION_PENDING", "REPORT_QA_PENDING", "RUNNING")
                for x in findings),
            "READY_FOR_REVIEW": sum(x.get("submission_workflow", {}).get("status") == "READY_FOR_REVIEW"
                                    for x in findings),
            "SUBMISSION_READY": sum(x.get("submission_workflow", {}).get("status") == "SUBMISSION_READY"
                                     for x in findings),
            "BLOCKED": sum(x.get("submission_workflow", {}).get("status") == "BLOCKED"
                            for x in findings),
        }
        result[constraint] = {
            "status": progress.get("status", "CONTINUE"),
            "blockers": list(progress.get("blockers", [])),
            "next_action": next_action(work, state.get("run_status")),
            "rounds_started": work.get("rounds_started", 0),
            "rounds_completed": len(work.get("rounds", [])),
            "discovered_mechanisms": len(work.get("discovered_candidates", {})),
            "findings": len(findings), "classifications": classes,
            "report_lifecycle": lifecycle,
            "defect_assessments": defects, "security_assessments": security,
            "confirmed_mechanisms": classes["CONFIRMED"], "pending_candidates": classes["PENDING"],
            "deduplicated_candidates": len(work.get("deduplicated_candidates", [])),
            "exploration": {key: sum(x.get("status") == key for x in work.get("exploration_queue", []))
                            for key in ("open", "in_progress", "explored")},
            "covered_boundaries": len(work.get("coverage", {})), "coverage_statuses": coverage,
            "new_security_boundaries": len(progress.get("boundaries", {})),
            "new_testable_hypotheses": len(progress.get("testable_hypotheses", {})),
            "effective_dynamic_validations": len(progress.get("effective_dynamic_validations", {})),
            "consecutive_no_gain_rounds": progress.get("consecutive_no_gain_rounds", 0),
            "global_rediscovery": progress.get("global_rediscovery", {})}
    return result


def unique_confirmed_finding_count(state):
    """Count confirmed finding records without assigning or inferring root-cause classes."""
    keys = set()
    for constraint, work in state.get("constraint_states", {}).items():
        for index, finding in enumerate(work.get("finding_queue", [])):
            if finding.get("status") == "CONFIRMED":
                identity = finding.get("fingerprint") or finding.get("id") or f"row-{index}"
                keys.add((constraint, identity))
    return len(keys)


def write_run_summaries(run, state, stats, unique_confirmed):
    """Write the detailed machine companion and the compact run entry point."""
    rows = ["# Constraint results", "", "| Constraint | Status | Rounds | New boundaries | New hypotheses | Effective validations | Pending | Confirmed | Rejected | Unverified | Known |",
            "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for cid, item in stats.items():
        counts = item["classifications"]
        rows.append(f"| {cid} | {item['status']} | {item['rounds_completed']} | "
                    f"{item['new_security_boundaries']} | {item['new_testable_hypotheses']} | "
                    f"{item['effective_dynamic_validations']} | {counts['PENDING']} | {counts['CONFIRMED']} | "
                    f"{counts['REJECTED']} | {counts['UNVERIFIED']} | {counts['KNOWN']} |")
    rows.extend(["", "## Defect and security assessments", "",
                 "| Constraint | Defect | No defect | Defect unknown | Vulnerability | Non-security defect | Security unknown |",
                 "|---|---:|---:|---:|---:|---:|---:|"])
    for cid, item in stats.items():
        defects, security = item["defect_assessments"], item["security_assessments"]
        rows.append(f"| {cid} | {defects['DEFECT']} | {defects['NO_DEFECT']} | {defects['UNVERIFIED']} | "
                    f"{security['VULNERABILITY']} | {security['NON_SECURITY']} | {security['UNVERIFIED']} |")
    rows.extend(["", "## Report readiness", "",
                 "| Constraint | Rework required | E2E pending | Ready for review | Submission ready | Blocked |",
                 "|---|---:|---:|---:|---:|---:|"])
    for cid, item in stats.items():
        lifecycle = item["report_lifecycle"]
        rows.append(f"| {cid} | {lifecycle['REWORK_REQUIRED']} | {lifecycle['E2E_PENDING']} | {lifecycle['READY_FOR_REVIEW']} | "
                    f"{lifecycle['SUBMISSION_READY']} | {lifecycle['BLOCKED']} |")
    rows.extend(["", f"Confirmed finding records across constraints: {unique_confirmed}",
                 "", "| Constraint | Coverage status counts |", "|---|---|"])
    for cid, item in stats.items():
        detail = ", ".join(f"{key}: {count}" for key, count in sorted(item["coverage_statuses"].items())) or "none"
        rows.append(f"| {cid} | {detail} |")
    (run / "summary.md").write_text("\n".join(rows) + "\n", encoding="utf-8")

    report = [f"# Run {state['run_id']}", "",
              f"- Project: `{state.get('project')}` at `{state.get('target_commit')}`",
              f"- Source snapshot: `{state.get('target_initial_snapshot') or 'unrecorded'}`",
              f"- Test environment: `{state.get('environment_id') or 'not recorded'}`",
              f"- Status: **{state.get('run_status')}**",
              f"- Budget: {state.get('budget', {}).get('rounds_started', 0)}/"
              f"{state.get('budget', {}).get('max_rounds', 0)} rounds; "
              f"{state.get('budget', {}).get('codex_calls', 0)}/"
              f"{state.get('budget', {}).get('max_codex_calls', 0)} Codex calls"]
    drift = state.get("target_drift")
    if drift:
        expected = drift.get("expected", {})
        observed = drift.get("observed", {})
        report.extend(["", "## Target source drift", "",
            f"Expected commit `{expected.get('target_commit')}` and snapshot `{expected.get('target_snapshot')}`.",
            f"Observed commit `{observed.get('target_commit')}` and snapshot `{observed.get('target_snapshot')}`.",
            "Restore the recorded source identity or start a new run for the changed source."])
    report.extend(["", "| Constraint | Status | Rounds | Confirmed | Pending | Blockers |",
                   "|---|---|---:|---:|---:|---|"])
    for cid, item in stats.items():
        counts = item["classifications"]
        all_blockers = item.get("blockers", [])
        visible_blockers = [str(value).replace("|", "\\|").replace("\n", " ")
                            for value in all_blockers[:3]]
        if len(all_blockers) > 3:
            visible_blockers.append(f"+{len(all_blockers) - 3} more in summary.json")
        blockers = "; ".join(visible_blockers) or "—"
        report.append(f"| {cid} | {item['status']} | {item['rounds_completed']} | "
                      f"{counts['CONFIRMED']} | {counts['PENDING']} | {blockers} |")
    report.extend(["", "Detailed evidence: `constraints/<ID>/round-NN/`; "
                   "attempt logs: `logs/<ID>/`; independent review: `batch-review/`."])
    report.extend(["", "## Next actions", ""])
    for cid, item in stats.items():
        work = state.get("constraint_states", {}).get(cid, {})
        latest = latest_result_link(run, cid, work)
        if latest:
            round_no, result_rel, result_path = latest
            result = {}
            try:
                result = json.loads(result_path.read_text())
            except (OSError, ValueError):
                pass
            classification = compact_text(result.get("classification", "unknown"), 40)
            references = [f"[Round {round_no:02d} result: {classification}]({result_rel})"]
            try:
                finding_report = result.get("finding_report")
                if finding_report and (run / finding_report).is_file():
                    references.append(f"[finding report]({Path(finding_report).as_posix()})")
            except (OSError, TypeError, ValueError):
                pass
            report.append(f"- **{cid}:** {' · '.join(references)}; "
                          f"next: {compact_text(item['next_action'])}")
        else:
            report.append(f"- **{cid}:** No completed result; "
                          f"next: {compact_text(item['next_action'])}")
    (run / "report.md").write_text("\n".join(report) + "\n", encoding="utf-8")
    write_run_manifest(run, state)


def confirmed_report_path(run, constraint, candidate_id):
    safe_id = re.sub(r"[^A-Za-z0-9_.-]+", "-", str(candidate_id)).strip("-.") or "finding"
    return run / "reports" / "confirmed" / constraint / safe_id / "internal-report.md"

def _report_run_link(report_path, run, rel_path, label=None):
    if not rel_path:
        return ""
    target = run / rel_path
    link = Path(os.path.relpath(target, report_path.parent)).as_posix()
    return f"[{label or rel_path}]({link})"

def render_confirmed_report(run, state, constraint, round_no, discovery, dynamic, review, rdir):
    """Write the private evidence-oriented report, separate from a submission report."""
    candidate_id = review["candidate_id"]
    candidate = next((x for x in discovery["discovery"]["candidates"]
                      if x.get("candidate_id") == candidate_id), discovery["discovery"]["candidates"][0])
    analysis = discovery.get("analysis", {})
    report = confirmed_report_path(run, constraint, candidate_id)
    report.parent.mkdir(parents=True, exist_ok=True)
    constraint_yaml = yaml.safe_load(state.get("constraint_snapshot", {}).get(constraint, "")) or {}
    dynamic_rel = str((rdir / "dynamic-result.json").relative_to(run))
    review_rel = str((rdir / "review.json").relative_to(run))
    discovery_name = "analysis.json" if (rdir / "analysis.json").is_file() else "discovery.json"
    discovery_rel = str((rdir / discovery_name).relative_to(run))
    evidence_rows = []
    for item in review.get("evidence", []):
        source = Path(state["target"]) / item["path"]
        lines = item.get("lines", [])
        line_label = f"{lines[0]}–{lines[-1]}" if lines else "source"
        source_rel = Path(os.path.relpath(source, report.parent)).as_posix()
        anchor = f"#L{lines[0]}-L{lines[-1]}" if lines else ""
        claim = str(item.get("claim", "")).replace("|", "\\|").replace("\n", " ")
        evidence_rows.append(f"| [`{item['path']}:{line_label}`]({source_rel}{anchor}) | {claim} |")
    trace_rows = []
    for step in analysis.get("trace", []):
        principal = str(step.get("principal", "")).replace("|", "\\|").replace("\n", " ")
        resource = str(step.get("resource", "")).replace("|", "\\|").replace("\n", " ")
        basis = str(step.get("authorization", "")).replace("|", "\\|").replace("\n", " ")
        trace_rows.append(f"| {step.get('component','')} | {principal} | {resource} | {basis} |")
    test_sections = []
    for result in dynamic.get("results", []):
        test_sections.extend([
            f"### {result.get('purpose') or '定向动态测试'}",
            "",
            f"- 执行测试：{_report_run_link(report, run, result.get('test_file'))}",
            f"- 测试源码：{_report_run_link(report, run, result.get('source_test_file'))}",
            f"- 命令：`{' '.join(result.get('argv', []))}`",
            f"- 工作目录：`{result.get('cwd','')}`；退出码：`{result.get('exit_code')}`；通过用例数：`{result.get('reported_test_count')}`；目标源码未变化：`{result.get('target_unchanged')}`",
            f"- 正向对照：effect `{result.get('control_effects', {}).get('positive', dynamic.get('control_effects', {}).get('positive', 'UNKNOWN'))}`；控制标记 `{result.get('control_observations', {}).get('positive')}`",
            f"- 负向对照：effect `{result.get('control_effects', {}).get('negative', dynamic.get('control_effects', {}).get('negative', 'UNKNOWN'))}`；控制标记 `{result.get('control_observations', {}).get('negative')}`",
            f"- 输出：{_report_run_link(report, run, result.get('stdout'))} / {_report_run_link(report, run, result.get('stderr'))}",
            ""
        ])
        observation = result.get("toctou_observation") or {}
        if observation.get("cases"):
            test_sections.extend(["#### Check–Mutation–Use 运行时记录", ""])
            for case in observation["cases"]:
                test_sections.append(
                    f"- `{case.get('name')}`：事件 `{ ' → '.join(case.get('events', [])) }`；"
                    f"Check 状态 `{case.get('check_state')}` → Use 状态 `{case.get('use_state')}`；"
                    f"授权依据：{case.get('authorization_basis')}; Sink：`{case.get('sink_effect')}`")
            test_sections.append("")
    alternatives = review.get("alternative_explanations", [])
    if isinstance(alternatives, str):
        alternatives = [alternatives]
    blockers = review.get("completion_blockers", [])
    limitations = [str(x) for x in alternatives] + [str(x) for x in blockers]
    if not limitations:
        limitations = ["语义复核未记录额外限制。"]
    confidence = review.get("confidence")
    lines = [
        "<!-- INTERNAL EVIDENCE REPORT: do not submit this file to maintainers. -->",
        f"# 已确认：{candidate.get('mechanism_key', candidate_id).replace('_', ' ').capitalize()}",
        "",
        f"> 本报告由 Agent_detect Orchestrator 根据本轮源码分析、动态运行记录和语义复核生成。结论范围限定在固定源码快照及下述本地验证条件。",
        "",
        "## 结论与范围",
        "",
        f"- **分类：** `{review.get('classification')}`（约束 {constraint}：{constraint_yaml.get('name', constraint)}）",
        f"- **缺陷判定：** `{review.get('defect_status', 'UNVERIFIED')}`；**安全漏洞判定：** `{review.get('security_status', 'UNVERIFIED')}`",
        f"- **项目快照：** `{state.get('project')}@{state.get('target_commit')}`；运行：`{state.get('run_id')}`；轮次：{round_no}；候选：`{candidate_id}`",
        f"- **机制键：** `{candidate.get('mechanism_key', '')}`；**置信度：** {confidence if confidence is not None else '未提供'}",
        f"- **关联约束：** {', '.join(candidate.get('related_constraints', [])) or '无'}",
        "- **严重程度 / CWE：** 本次研究未评估，不据此推断 CVSS 或 CWE。",
        f"- **入口：** {candidate.get('entrypoint_family', '未记录')}",
        f"- **敏感效果：** {candidate.get('sink', analysis.get('sink', '未记录'))}",
        f"- **候选/分析记录：** {_report_run_link(report, run, discovery_rel)}；复核：{_report_run_link(report, run, review_rel)}；动态结果：{_report_run_link(report, run, dynamic_rel)}",
        "",
        "## 漏洞摘要",
        "",
        str(candidate.get("suspected_failure", "未记录候选描述")),
        "",
        "### 触发路径",
        "",
        str(candidate.get("transition", "未记录入口到敏感操作的路径。")),
        "",
        "## 授权语义与影响",
        "",
        str(review.get("authorization_semantics", "未记录授权语义复核。")),
        "",
        "### 执行上下文追踪",
        "",
        "| 组件/边界 | 主体 | 资源 | 授权依据及转换 |",
        "|---|---|---|---|",
        *(trace_rows or ["| 未记录 | | | |"]),
        "",
        "### 源码证据",
        "",
        "| 位置 | 支持的事实 |",
        "|---|---|",
        *(evidence_rows or ["| 未记录 | |"]),
        "",
        "## 动态验证",
        "",
        "正负对照结果是运行时观察；`CONFIRMED` 分类来自其后的授权语义复核。下列链接指向实际执行的测试快照、原始测试、stdout/stderr 与机器可读运行结果。",
        "",
        *test_sections,
        "## 运行时结果解读",
        "",
        str(review.get("dynamic_basis", "语义复核未提供动态结果解读。")),
        "",
        "## 限制与审查事项",
        "",
        *(f"- {item}" for item in limitations),
        "",
        "## 复核记录",
        "",
        "- 语义复核原文：见本轮 `review.json` 及 `evidence/" + constraint + "/` 下带时间戳的 Codex 原始复核记录。",
        f"- 本轮目录：`constraints/{constraint}/round-{round_no:02d}/`",
        ""
    ]
    report.write_text("\n".join(lines), encoding="utf-8")
    review["confirmed_report"] = str(report.relative_to(run))
    return report

def refresh_confirmed_report_index(run, state):
    entries = []
    for constraint, work in state.get("constraint_states", {}).items():
        for finding in work.get("finding_queue", []):
            if finding.get("status") != "CONFIRMED" or not finding.get("report"):
                continue
            entries.append((constraint, finding))
    report_dir = run / "reports" / "confirmed"
    report_dir.mkdir(parents=True, exist_ok=True)
    lines = ["# Confirmed findings", "", f"Run: `{state.get('run_id')}`; project snapshot: `{state.get('project')}@{state.get('target_commit')}`.", "",
             "Internal evidence reports are separate from submission reports. Only `SUBMISSION_READY` candidates have passed E2E, Report QA and Submission QA.",
             "", "| Constraint | Candidate | Mechanism | Lifecycle | Internal report | Submission report | PoC |", "|---|---|---|---|---|---|---|"]
    for constraint, finding in sorted(entries, key=lambda x: (x[0], x[1].get("id", ""))):
        target = run / finding["report"]
        link = Path(os.path.relpath(target, report_dir)).as_posix()
        workflow = finding.get("submission_workflow", {})
        submission = finding.get("submission_report")
        poc = finding.get("poc")
        submission_link = (Path(os.path.relpath(run / submission, report_dir)).as_posix()
                           if submission else None)
        poc_link = (Path(os.path.relpath(run / poc, report_dir)).as_posix() if poc else None)
        submission_cell = f"[{Path(submission).name}]({submission_link})" if submission and submission_link else "—"
        poc_cell = f"[{Path(poc).name}]({poc_link})" if poc and poc_link else "—"
        lines.append(f"| {constraint} | `{finding.get('id','')}` | `{finding.get('mechanism_key','')}` | "
            f"{workflow.get('status', 'LOCAL_ONLY')} | [Internal]({link}) | {submission_cell} | {poc_cell} |")
    if not entries:
        lines.append("| — | — | No confirmed findings | — |")
    (report_dir / "README.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
