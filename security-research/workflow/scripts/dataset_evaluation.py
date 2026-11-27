"""Post-freeze independent matching of native-engine findings to benchmark truth."""
import json
import subprocess
from pathlib import Path

from .workflow_utils import offline_codex_args, parse_message, write_json as save

def dataset_evaluate_command(args, engine):
    """Match frozen engine findings to ground truth after detection has stopped."""
    dataset_root, batch_path, output = args.dataset.resolve(), args.batch_index.resolve(), args.output.resolve()
    if not batch_path.is_file():
        raise SystemExit(f"Batch index is missing: {batch_path}")
    batch = json.loads(batch_path.read_text())
    if not batch.get("detection_frozen"):
        raise SystemExit("Ground-truth evaluation requires a frozen dataset-batch index")
    jobs = batch.get("jobs", [])
    expected_constraints = set(engine.DATASET_CONSTRAINTS)
    terminal_job_statuses = {"COMPLETE", "BLOCKED", "PAUSED_BUDGET",
                             "SOURCE_UNAVAILABLE", "FAILED"}
    identities = {(job.get("repository"), job.get("revision")) for job in jobs}
    for identity in identities:
        subset = [job for job in jobs if (job.get("repository"), job.get("revision")) == identity]
        if {job.get("constraint") for job in subset} != expected_constraints:
            raise SystemExit(f"Incomplete frozen constraint matrix for {identity}")
        for job in subset:
            if job.get("status") not in terminal_job_statuses:
                raise SystemExit(f"Detection is not frozen for {job.get('repository')}@{job.get('revision')} "
                                 f"{job.get('constraint')}: {job.get('status')}")
            if job.get("run"):
                saved_state = json.loads((Path(job["run"]) / "state.json").read_text())
                if saved_state.get("run_status") in {"RUNNING", "CONTINUE"}:
                    raise SystemExit(f"Detection is not frozen for {job['run']}")
    gt_path = dataset_root / "detection_ground_truth.jsonl"
    if not gt_path.is_file():
        raise SystemExit(f"Ground truth is missing: {gt_path}")
    truth = [json.loads(line) for line in gt_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    input_identities = {}
    for line in (dataset_root / "detection_inputs.jsonl").read_text(encoding="utf-8").splitlines():
        if line.strip():
            item = json.loads(line)
            input_identities[item.get("example_id")] = (item.get("repository"), item.get("revision"))
    candidates_by_identity = {}
    job_by_identity = {}
    for job in jobs:
        key = (job.get("repository"), job.get("revision"))
        job_by_identity.setdefault(key, []).append(job)
        if not job.get("run"):
            continue
        run = Path(job["run"])
        try:
            state = json.loads((run / "state.json").read_text())
        except (OSError, ValueError):
            continue
        findings = {}
        for finding in state.get("finding_queue", []):
            if finding.get("constraint") != job.get("constraint"):
                continue
            report = finding.get("dataset_artifacts", {}).get("report")
            report_path = run / report if report else None
            if report_path and report_path.is_file():
                findings[str(finding.get("id"))] = {
                    "candidate_id": finding.get("id"), "constraint": finding.get("constraint"),
                    "validation_status": finding.get("status"),
                    "failure_reason": finding.get("verification_reason") or
                        "; ".join(finding.get("review", {}).get("completion_blockers", [])),
                    "report": report_path.read_text(encoding="utf-8", errors="replace"),
                    "artifact": str(report_path)}
        # Dataset-mode findings are persisted as one artifact directory per
        # finding, rather than in the legacy finding_queue. Include those
        # artifacts so evaluation sees the exact reports produced by this run.
        findings_root = run / "dataset-findings"
        if findings_root.is_dir():
            for finding_path in findings_root.glob("*/finding.json"):
                try:
                    finding = json.loads(finding_path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                if finding.get("constraint") != job.get("constraint"):
                    continue
                report_path = run / finding.get("report", "")
                if not report_path.is_file():
                    continue
                findings[str(finding.get("id"))] = {
                    "candidate_id": finding.get("id"), "constraint": finding.get("constraint"),
                    "validation_status": finding.get("status"),
                    "failure_reason": finding.get("verification_reason") or
                        "; ".join(finding.get("review", {}).get("completion_blockers", [])),
                    "report": report_path.read_text(encoding="utf-8", errors="replace"),
                    "artifact": str(report_path)}
        if findings:
            candidates_by_identity.setdefault(key, []).extend(findings.values())
    payload = []
    for example in truth:
        key = input_identities.get(example.get("example_id"),
                                  (example.get("repository"), example.get("revision")))
        subset = candidates_by_identity.get(key, [])
        jobs_for = job_by_identity.get(key, [])
        runnable = bool(jobs_for) and all(job.get("run") and job.get("status") == "COMPLETE"
                                         for job in jobs_for)
        dynamic_environment = runnable
        if runnable:
            for job in jobs_for:
                status = json.loads((Path(job["run"]) / "state.json").read_text())
                if status.get("dataset_mode", {}).get("execution_mode") == "source_only":
                    dynamic_environment = False
                    break
        payload.append({"example_id": example.get("example_id"),
            "repository": key[0], "revision": key[1],
            "ground_truth": {field: example.get(field) for field in
                             ("family", "l2_patterns", "locations", "description")},
            "detection_ran": runnable, "dynamic_environment_available": dynamic_environment,
            "candidates": subset})
    output.mkdir(parents=True, exist_ok=True)
    eval_input = output / "matching-input.json"
    save(eval_input, payload)
    prompt = ("You are an independent benchmark evaluator. Detection is frozen; do not suggest fixes or "
        "return information to the detector. For each example, compare only the supplied candidates "
        "against the supplied ground truth by vulnerability mechanism, execution path, root cause, trigger, "
        "constraint violation and impact. Do not infer missing candidate claims from ground truth. "
        "Return one JSON object with key results, an array containing exactly one object per example_id. "
        "Each object must have example_id, candidate_id (or null), ground_truth_match (FULL_MATCH, "
        "PARTIAL_MATCH, MISMATCH, NOT_FOUND, or NOT_ASSESSED), rationale, validation_status, constraint, "
        "report_location (or null), detection_result (TP or FN), confirmation_result (TP or FN), and failure_reason. Mark NOT_ASSESSED "
        "when detection_ran is false. FULL_MATCH is detection TP even if validation is UNVERIFIED; then "
        "confirmation is FN. Only FULL_MATCH plus CONFIRMED is confirmation TP. PARTIAL_MATCH, MISMATCH, "
        "REJECTED, and NOT_FOUND are FN for both. Keep candidate_id null for NOT_FOUND/NOT_ASSESSED. "
        "If detection_ran is false, mark NOT_ASSESSED. If it ran source analysis but "
        "dynamic_environment_available is false and there is no substantive candidate, mark "
        "NOT_ASSESSED instead of NOT_FOUND. A supplied candidate may still be FULL_MATCH or "
        "PARTIAL_MATCH based only on its report. No markdown fences. Input follows:\n" +
        eval_input.read_text(encoding="utf-8"))
    prompt_path = output / "evaluator-prompt.txt"
    prompt_path.write_text("NETWORK POLICY: do not use web search, browser, MCP or any network command.\n\n" + prompt)
    result_path, stream_path, stderr_path = (output / "matches.json", output / "codex-events.jsonl",
                                              output / "codex.stderr")
    cmd = engine.CODEX + ["exec", "--json", "--skip-git-repo-check", "-C", str(output), "-s", "read-only",
                   *offline_codex_args(), "--model", args.model, "-o", str(result_path), prompt_path.read_text()]
    with stream_path.open("w") as so, stderr_path.open("w") as se:
        completed = subprocess.run(cmd, cwd=output, stdout=so, stderr=se, text=True,
                                   timeout=args.codex_timeout_seconds)
    if completed.returncode or not result_path.is_file():
        raise SystemExit(f"Independent matching failed; inspect {stderr_path}")
    decision = parse_message(result_path)
    valid_matches = {"FULL_MATCH", "PARTIAL_MATCH", "MISMATCH", "NOT_FOUND", "NOT_ASSESSED"}
    raw_results = decision.get("results") if isinstance(decision, dict) else None
    raw_results = raw_results if isinstance(raw_results, list) else []
    payload_by_id = {str(item["example_id"]): item for item in payload}
    raw_by_id = {}
    unknown_ids = 0
    invalid_rows = 0
    for item in raw_results:
        if not isinstance(item, dict) or str(item.get("example_id")) not in payload_by_id:
            unknown_ids += 1
            continue
        if item.get("ground_truth_match") not in valid_matches:
            invalid_rows += 1
            continue
        raw_by_id.setdefault(str(item["example_id"]), []).append(item)

    match_priority = {"NOT_ASSESSED": 0, "NOT_FOUND": 1, "MISMATCH": 2,
                      "PARTIAL_MATCH": 3, "FULL_MATCH": 4}
    results = []
    missing_decisions = 0
    duplicate_rows = sum(max(0, len(items) - 1) for items in raw_by_id.values())
    for example_id, example_payload in payload_by_id.items():
        candidates = example_payload.get("candidates", [])
        valid_candidate_ids = {str(candidate.get("candidate_id")) for candidate in candidates
                               if candidate.get("candidate_id") is not None}
        rows = raw_by_id.get(example_id, [])
        if not example_payload.get("detection_ran"):
            chosen = {"example_id": example_id, "candidate_id": None,
                      "ground_truth_match": "NOT_ASSESSED",
                      "rationale": "Detection did not run for this repository revision.",
                      "failure_reason": "DETECTION_NOT_RUN"}
        else:
            usable = []
            for item in rows:
                candidate_id = item.get("candidate_id")
                match = item.get("ground_truth_match")
                if match in {"FULL_MATCH", "PARTIAL_MATCH", "MISMATCH"}:
                    if candidate_id is None or str(candidate_id) not in valid_candidate_ids:
                        invalid_rows += 1
                        continue
                elif candidate_id is not None:
                    invalid_rows += 1
                    continue
                usable.append(item)
            if usable:
                # Multiple rows are commonly repeated model output or per-candidate
                # decisions. Keep the strongest supported match for the one ground-
                # truth instance, and its corresponding supplied candidate.
                chosen = max(usable, key=lambda item: (
                    match_priority[item["ground_truth_match"]],
                    bool(item.get("candidate_id")),
                    len(str(item.get("rationale") or ""))))
            else:
                missing_decisions += 1
                no_candidate_assessable = (not example_payload.get("dynamic_environment_available")
                                           and not candidates)
                chosen = {"example_id": example_id, "candidate_id": None,
                          "ground_truth_match": "NOT_ASSESSED" if no_candidate_assessable else "NOT_FOUND",
                          "rationale": "No usable evaluator decision was returned for this example.",
                          "failure_reason": "EVALUATOR_DECISION_MISSING"}
        chosen = dict(chosen)
        chosen["example_id"] = example_id
        results.append(chosen)

    truth_by_id = {item.get("example_id"): item for item in truth}
    for item in results:
        example_payload = payload_by_id[str(item.get("example_id"))]
        item["repository"] = example_payload.get("repository")
        item["revision"] = example_payload.get("revision")
        matched_candidate = next((candidate for candidate in example_payload.get("candidates", [])
                                 if candidate.get("candidate_id") == item.get("candidate_id")), None)
        if matched_candidate:
            item["validation_status"] = matched_candidate.get("validation_status")
            item["constraint"] = matched_candidate.get("constraint")
            item["report_location"] = matched_candidate.get("artifact")
            if not item.get("failure_reason"):
                item["failure_reason"] = matched_candidate.get("failure_reason")
        elif item.get("candidate_id") is not None:
            raise SystemExit(f"Evaluator selected an unknown candidate for {item.get('example_id')}")
        else:
            item["report_location"] = None
            item.setdefault("validation_status", None)
            item.setdefault("constraint", None)
            if item.get("ground_truth_match") in {"NOT_FOUND", "NOT_ASSESSED"}:
                item.setdefault("failure_reason", None)
        if item["ground_truth_match"] == "NOT_ASSESSED":
            item["detection_result"] = item["confirmation_result"] = "FN"
        elif item["ground_truth_match"] == "FULL_MATCH":
            item["detection_result"] = "TP"
            item["confirmation_result"] = "TP" if item.get("validation_status") == "CONFIRMED" else "FN"
        else:
            item["detection_result"] = item["confirmation_result"] = "FN"
        item["example_id"] = str(item["example_id"])
    denominator = len(truth_by_id)
    per_constraint = {}
    for item in results:
        constraint = item.get("constraint") or "NO_MATCHED_CANDIDATE"
        record = per_constraint.setdefault(constraint, {"examples": 0, "detection_tp": 0,
            "detection_fn": 0, "confirmation_tp": 0, "confirmation_fn": 0,
            "validation_status": {}, "ground_truth_match": {}})
        record["examples"] += 1
        record["detection_tp"] += int(item["detection_result"] == "TP")
        record["detection_fn"] += int(item["detection_result"] == "FN")
        record["confirmation_tp"] += int(item["confirmation_result"] == "TP")
        record["confirmation_fn"] += int(item["confirmation_result"] == "FN")
        for bucket, field in (("validation_status", "validation_status"),
                              ("ground_truth_match", "ground_truth_match")):
            value = item.get(field) or "NONE"
            record[bucket][value] = record[bucket].get(value, 0) + 1
    job_stats = []
    total_calls, total_elapsed, token_totals = 0, 0.0, {}
    for job in jobs:
        item = {key: job.get(key) for key in ("repository", "revision", "constraint", "status", "run")}
        usage_sum, elapsed = {}, 0.0
        if job.get("run") and (Path(job["run"]) / "state.json").is_file():
            run_path = Path(job["run"])
            state = json.loads((run_path / "state.json").read_text())
            item["codex_calls"] = state.get("budget", {}).get("codex_calls", 0)
            total_calls += item["codex_calls"]
            event_file = run_path / "events.jsonl"
            if event_file.is_file():
                for line in event_file.read_text(encoding="utf-8", errors="replace").splitlines():
                    try:
                        record = json.loads(line)
                    except ValueError:
                        continue
                    if record.get("event") != "codex_finished":
                        continue
                    elapsed += float(record.get("elapsed_seconds", 0) or 0)
                    for name, value in (record.get("token_usage") or {}).items():
                        if isinstance(value, (int, float)):
                            usage_sum[name] = usage_sum.get(name, 0) + value
            item["codex_elapsed_seconds"] = round(elapsed, 3)
            item["token_usage"] = usage_sum
            total_elapsed += elapsed
            for name, value in usage_sum.items():
                token_totals[name] = token_totals.get(name, 0) + value
        else:
            item.update({"codex_calls": 0, "codex_elapsed_seconds": None, "token_usage": {}})
        job_stats.append(item)
    metrics = {"ground_truth_instances": denominator,
        "detection_tp": sum(item["detection_result"] == "TP" for item in results),
        "confirmation_tp": sum(item["confirmation_result"] == "TP" for item in results),
        "not_assessed": sum(item["ground_truth_match"] == "NOT_ASSESSED" for item in results),
        "evaluator_output_normalization": {
            "raw_decisions": len(raw_results), "duplicate_rows_ignored": duplicate_rows,
            "unknown_ids_ignored": unknown_ids, "invalid_rows_ignored": invalid_rows,
            "fallback_decisions": missing_decisions},
        "per_constraint": per_constraint,
        "validation_status_distribution": {},
        "ground_truth_match_distribution": {},
        "failure_reasons": {},
        "execution": {"jobs": job_stats, "codex_calls": total_calls,
                      "codex_elapsed_seconds": round(total_elapsed, 3),
                      "reported_token_usage": token_totals}}
    for item in results:
        for bucket, field in (("validation_status_distribution", "validation_status"),
                              ("ground_truth_match_distribution", "ground_truth_match")):
            value = item.get(field) or "NONE"
            metrics[bucket][value] = metrics[bucket].get(value, 0) + 1
        if item.get("failure_reason"):
            reason = str(item["failure_reason"])
            metrics["failure_reasons"][reason] = metrics["failure_reasons"].get(reason, 0) + 1
    metrics["detection_recall"] = metrics["detection_tp"] / denominator if denominator else 0
    metrics["confirmed_recall"] = metrics["confirmation_tp"] / denominator if denominator else 0
    save(output / "match-results.json", {"results": results})
    save(output / "metrics.json", metrics)
    print(f"Detection recall {metrics['detection_recall']:.3f}; confirmed recall {metrics['confirmed_recall']:.3f}; metrics: {output / 'metrics.json'}")
    return 0

