"""Pure, persistence-friendly progress and stopping policy for the orchestrator."""
import difflib
import hashlib
import json
import re
import unicodedata
from pathlib import Path

NO_GAIN_ROUNDS = 4
HIGH_PRIORITY_THRESHOLD = 80
IDENTICAL_DYNAMIC_FAILURE_LIMIT = 2
EFFECTIVE_COVERAGE_STATUSES = {"COVERED", "RULED_OUT", "NOT_APPLICABLE", "COMPLETE"}


def default_progress():
    return {"boundaries": {}, "testable_hypotheses": {}, "effective_dynamic_validations": {},
            "baseline_boundary_keys": [],
            "round_deltas": [], "consecutive_no_gain_rounds": 0,
            "global_rediscovery": {"pending": False, "attempted": False,
                "completed": False, "new_tasks": 0, "at_round": None},
            "status": "CONTINUE", "blockers": []}


def normalized_text(value):
    value = unicodedata.normalize("NFKC", str(value or "")).casefold()
    return " ".join(re.findall(r"[\w\u4e00-\u9fff]+", value, flags=re.UNICODE))


def text_similarity(left, right):
    a, b = normalized_text(left), normalized_text(right)
    return difflib.SequenceMatcher(None, a, b).ratio() if a and b else 0.0


def same_exploration(left, right):
    left_q, right_q = normalized_text(left.get("question")), normalized_text(right.get("question"))
    left_b, right_b = normalized_text(left.get("boundary")), normalized_text(right.get("boundary"))
    if left_b and right_b:
        tokens = set(left_b.split()), set(right_b.split())
        containment = len(tokens[0] & tokens[1]) / max(1, min(map(len, tokens)))
        same_boundary = (left_b == right_b or text_similarity(left_b, right_b) >= 0.82
                         or containment >= 0.82)
    else:
        same_boundary = not left_b and not right_b
    if not same_boundary:
        return False
    if left_q and left_q == right_q:
        return True
    tokens = set(left_q.split()), set(right_q.split())
    containment = len(tokens[0] & tokens[1]) / max(1, min(map(len, tokens)))
    return text_similarity(left_q, right_q) >= 0.82 or containment >= 0.88


def merge_exploration(existing, incoming):
    if existing.get("question") != incoming.get("question"):
        alternates = existing.setdefault("alternate_questions", [])
        if incoming.get("question") and incoming["question"] not in alternates:
            alternates.append(incoming["question"])
    merged_ids = existing.setdefault("merged_ids", [])
    incoming_id = incoming.get("id")
    if incoming_id and incoming_id != existing.get("id") and incoming_id not in merged_ids:
        merged_ids.append(incoming_id)
    sources = existing.setdefault("sources", [existing.get("source", "unspecified")])
    for source in ([incoming.get("source")] + incoming.get("sources", [])):
        if source and source not in sources:
            sources.append(source)
    existing["priority"] = max(int(existing.get("priority", 0)), int(incoming.get("priority", 0)))
    statuses = {existing.get("status"), incoming.get("status")}
    existing["status"] = ("in_progress" if "in_progress" in statuses else
                           "explored" if "explored" in statuses else "open")


def compact_exploration_queue(queue):
    compact, merges = [], []
    for item in queue:
        match = next((current for current in compact if same_exploration(current, item)), None)
        if match is None:
            compact.append(item)
            continue
        merge_exploration(match, item)
        merges.append({"merged_id": item.get("id"), "into_id": match.get("id"),
                       "question": item.get("question"), "boundary": item.get("boundary")})
    return compact, merges


def add_feedback_explorations(state, items, round_no):
    queue, merges = compact_exploration_queue(state["exploration_queue"])
    state["exploration_queue"] = queue
    ids = [int(match.group(1)) for item in queue
           if (match := re.fullmatch(r"E-(\d+)", str(item.get("id", ""))))]
    next_id, added = max(ids, default=0) + 1, 0
    for item in items:
        question = str(item.get("question", "")).strip()
        if not question:
            continue
        incoming = {"id": f"E-{next_id:03d}", "question": question,
            "boundary": item.get("boundary", "unspecified"), "priority": int(item.get("priority", 50)),
            "status": "open", "source": f"round-{round_no}-feedback"}
        for field in ("kind", "candidate_id"):
            if item.get(field):
                incoming[field] = item[field]
        duplicate = next((existing for existing in state["exploration_queue"]
                          if same_exploration(existing, incoming)), None)
        if duplicate:
            merge_exploration(duplicate, incoming)
            merges.append({"merged_id": incoming["id"], "into_id": duplicate["id"],
                           "question": question, "boundary": incoming["boundary"]})
        else:
            state["exploration_queue"].append(incoming)
            added += 1
        next_id += 1
    state["exploration_queue"], final_merges = compact_exploration_queue(state["exploration_queue"])
    return added, merges + final_merges


def queue_high_priority_verifications(state):
    for work in state["constraint_states"].values():
        for finding in high_priority_unverified(work):
            if any(item.get("kind") == "candidate_verification"
                   and item.get("candidate_id") == finding.get("id")
                   and item.get("status") in ("open", "in_progress")
                   for item in work["exploration_queue"]):
                continue
            add_feedback_explorations(work, [{"question":
                "Verify high-priority candidate " + str(finding.get("id")) +
                " through an independent boundary and dynamic control pair.",
                "boundary": finding.get("mechanism_key", "candidate-verification"),
                "priority": int(finding.get("priority", 50)),
                "kind": "candidate_verification", "candidate_id": finding.get("id")}],
                work.get("rounds_started", 0))


def select_next_exploration(state, skip_pending=()):
    """Choose work by pending status, candidate verification, novelty, priority, then rotation."""
    number = state.get("current_round")
    if number:
        constraint = state["current_constraint"]
        work = state["constraint_states"][constraint]
        item = next((item for item in work["exploration_queue"]
                     if item.get("status") == "in_progress"), None)
        if item is None:
            raise RuntimeError("Interrupted round has no in-progress exploration item")
        return constraint, work, item, number, None

    eligible = []
    count = len(state["constraints"])
    for cursor, constraint in enumerate(state["constraints"]):
        work = state["constraint_states"][constraint]
        pending = work.get("current_round")
        if constraint in skip_pending:
            continue
        candidates = [item for item in work["exploration_queue"]
                      if item.get("status") == ("in_progress" if pending else "open")]
        if not candidates:
            continue
        budget = state["budget"]
        if not pending and (budget["rounds_started"] >= budget["max_rounds"]
                            or budget["codex_calls"] >= budget["max_codex_calls"]):
            continue
        item = max(candidates, key=lambda item: int(item.get("priority", 0)))
        progress = work.get("progress", default_progress())
        last = progress.get("round_deltas", [])[-1] if progress.get("round_deltas") else {}
        novelty = sum(int(last.get(key, 0)) for key in
                      ("boundaries", "testable_hypotheses", "effective_dynamic_validations"))
        verify = int(item.get("kind") == "candidate_verification")
        rotation = (cursor - state.get("constraint_cursor", -1)) % max(1, count)
        score = (int(bool(pending)), verify, novelty, int(item.get("priority", 0)), -rotation)
        eligible.append((score, cursor, constraint, work, item, pending))
    if not eligible:
        return None
    _, cursor, constraint, work, item, pending = max(eligible, key=lambda entry: entry[0])
    return constraint, work, item, pending, cursor


def semantic_key(*parts):
    return " ".join(filter(None, (normalized_text(part) for part in parts)))


def add_semantic_item(bucket, key, value=None):
    key = semantic_key(key)
    if not key:
        return False
    for existing in bucket:
        if existing == key:
            return False
        # Stable mechanism keys usually match exactly; this conservative fallback
        # collapses minor wording/formatting variation without merging broad labels.
        if min(len(existing), len(key)) >= 18 and difflib.SequenceMatcher(None, existing, key).ratio() >= 0.92:
            return False
    bucket[key] = value or {}
    return True


def coverage_blockers(work, baseline):
    """Explain each baseline/discovered boundary missing an effective disposition."""
    targets = baseline.get("surfaces", []) if isinstance(baseline, dict) else []
    if not targets:
        return ["No cached baseline surfaces are available"]
    coverage = work.get("coverage", {})
    dispositions = {}
    for item in coverage.values():
        if str(item.get("status", "")).upper() in EFFECTIVE_COVERAGE_STATUSES:
            dispositions[semantic_key(item.get("boundary"))] = True
    all_targets = [(x.get("entrypoint_family"), x.get("transition")) for x in targets]
    for meta in work.get("progress", {}).get("boundaries", {}).values():
        if meta.get("entrypoint_family") or meta.get("transition"):
            all_targets.append((meta.get("entrypoint_family"), meta.get("transition")))
    for meta in work.get("progress", {}).get("testable_hypotheses", {}).values():
        all_targets.append((meta.get("mechanism_key"), meta.get("hypothesis")))
    blockers = []
    for family_value, transition_value in all_targets:
        key = semantic_key(family_value, transition_value)
        if not key:
            blockers.append("A discovered boundary or mechanism has no usable label")
            continue
        covered = any(key in disposition or disposition in key for disposition in dispositions)
        if not covered:
            family = semantic_key(family_value)
            transition = semantic_key(transition_value)
            covered = any(family in disposition or transition in disposition
                          for disposition in dispositions)
        if not covered:
            label = " — ".join(str(value).strip() for value in (family_value, transition_value) if value)
            blockers.append(f"Missing disposition: {label or 'unlabeled boundary'}")
    return list(dict.fromkeys(blockers))


def coverage_complete(work, baseline):
    """Require dispositions for every independent baseline/discovered boundary."""
    return not coverage_blockers(work, baseline)


def high_priority_unverified(work):
    return [x for x in work.get("finding_queue", [])
            if x.get("status") in ("PENDING", "UNVERIFIED")
            and int(x.get("priority", 50)) >= HIGH_PRIORITY_THRESHOLD
            and not x.get("verification_attempted")]


def has_high_priority_unverified(state):
    return any(high_priority_unverified(work)
               for work in state.get("constraint_states", {}).values())


def constraint_status(work, baseline, budget_paused=False):
    progress = work.setdefault("progress", default_progress())
    if progress.get("target_drift"):
        reason = "Target source identity changed; restore the recorded snapshot or start a new run."
        progress["blockers"] = [reason]
        progress["status"] = "BLOCKED"
        return "BLOCKED"
    submission_workflows = [x.get("submission_workflow", {}) for x in work.get("finding_queue", [])
                            if x.get("status") == "CONFIRMED"]
    workflow_blockers = [
        f"Candidate {finding.get('id', 'unknown')} report workflow: " +
        "; ".join(finding.get("submission_workflow", {}).get("blockers", []))
        for finding in work.get("finding_queue", [])
        if finding.get("status") == "CONFIRMED"
        and (finding.get("submission_workflow", {}).get("status") == "BLOCKED"
             or (finding.get("submission_workflow", {}).get("status") == "READY_FOR_REVIEW"
                 and not finding.get("submission_workflow", {}).get("submission_ready")))
    ]
    if any(item.get("status") in ("E2E_PENDING", "POLICY_PENDING", "REPORT_GENERATION_PENDING",
                                    "REPORT_QA_PENDING", "RUNNING")
           for item in submission_workflows):
        return "CONTINUE"
    retry_blockers = workflow_blockers + [
        f"Round {item.get('retry_block', {}).get('round', '?')}: "
        f"{item.get('retry_block', {}).get('reason', 'repeated identical dynamic failure')}"
        for item in work.get("exploration_queue", [])
        if item.get("status") == "blocked" and item.get("retry_block")
    ]
    if budget_paused:
        work.setdefault("progress", default_progress())["blockers"] = retry_blockers
        return "PAUSED_BUDGET"
    progress["blockers"] = retry_blockers
    if high_priority_unverified(work):
        return "CONTINUE"
    if any(x.get("status") in ("open", "in_progress") for x in work.get("exploration_queue", [])):
        return "CONTINUE"
    if progress.get("global_rediscovery", {}).get("pending"):
        return "CONTINUE"
    if retry_blockers:
        if progress.get("global_rediscovery", {}).get("completed"):
            progress["blockers"].extend(coverage_blockers(work, baseline))
        return "BLOCKED"
    rediscovery = progress.get("global_rediscovery", {})
    if progress.get("consecutive_no_gain_rounds", 0) >= NO_GAIN_ROUNDS and not rediscovery.get("completed"):
        return "CONTINUE"
    if rediscovery.get("completed"):
        progress["blockers"].extend(coverage_blockers(work, baseline))
        return "BLOCKED" if progress["blockers"] else "COMPLETE"
    return "CONTINUE"


def dynamic_failure_signature(dynamic, run=None):
    """Fingerprint the observed failure cause without attempt-specific paths/timing."""
    rows = []
    for result in dynamic.get("results", []):
        controls = result.get("control_observations", {})
        effects = result.get("control_effects", {})
        failures = []
        if result.get("exit_code") != 0:
            failures.append("nonzero_exit")
        if int(result.get("reported_test_count") or 0) <= 0:
            failures.append("no_reported_tests")
        if not result.get("target_unchanged"):
            failures.append("target_changed")
        failures.extend(f"missing_{name}_control" for name, passed in sorted(controls.items()) if not passed)
        failures.extend(f"invalid_{name}_effect" for name, effect in sorted(effects.items())
                        if effect not in ("OBSERVED", "BLOCKED"))
        if result.get("runner_error"):
            failures.append("runner_error")
        if result.get("toctou_contract_error"):
            failures.append("toctou_contract_error")
        output = ""
        if run is not None:
            fragments = []
            for key in ("stdout", "stderr"):
                relative = result.get(key)
                if not relative:
                    continue
                try:
                    fragments.append((Path(run) / relative).read_text(errors="replace"))
                except OSError:
                    continue
            output = "\n".join(fragments)
            output = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", output)
            output = output.replace(str(Path(run).resolve()), "<RUN>")
            output = re.sub(r"attempt-\d+", "attempt-N", output)
            output = re.sub(r"\b\d+(?:\.\d+)?s\b", "<TIME>", output)
            output = "\n".join(line.rstrip() for line in output.splitlines()[-80:])[-6000:]
        rows.append({
            "test": Path(str(result.get("source_test_file") or result.get("test_file") or "")).name,
            "failures": failures,
            "exit_code": result.get("exit_code"),
            "reported_test_count": result.get("reported_test_count"),
            "target_unchanged": result.get("target_unchanged"),
            "control_observations": controls,
            "control_effects": effects,
            "effect_marker_counts": result.get("effect_marker_counts", {}),
            "runner_error": result.get("runner_error"),
            "toctou_contract_error": result.get("toctou_contract_error"),
            "failure_output": output,
        })
    encoded = json.dumps(rows, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def update_round_progress(work, discovery, dynamic, review, round_no):
    progress = work.setdefault("progress", default_progress())
    before = {k: len(progress[k]) for k in ("boundaries", "testable_hypotheses", "effective_dynamic_validations")}
    for surface in discovery.get("discovery", {}).get("surfaces", []):
        key = semantic_key(surface.get("entrypoint_family"), surface.get("transition"))
        if key in progress.get("baseline_boundary_keys", []):
            continue
        add_semantic_item(progress["boundaries"], key, {"first_round": round_no,
            "entrypoint_family": surface.get("entrypoint_family"), "transition": surface.get("transition")})
    for candidate in discovery.get("discovery", {}).get("candidates", []):
        key = semantic_key(candidate.get("mechanism_key"), candidate.get("suspected_failure"))
        add_semantic_item(progress["testable_hypotheses"], key, {"first_round": round_no,
            "candidate_id": candidate.get("candidate_id"),
            "mechanism_key": candidate.get("mechanism_key"),
            "hypothesis": candidate.get("suspected_failure")})
    if (dynamic.get("evidence_valid", dynamic.get("all_passed", False)) is True and dynamic.get("results")
            and all(x.get("target_unchanged") and x.get("exit_code") == 0
                    and x.get("control_effects", {}).get("positive") in ("OBSERVED", "BLOCKED")
                    and x.get("control_effects", {}).get("negative") in ("OBSERVED", "BLOCKED")
                    and x.get("control_observations", {}).get("positive")
                    and x.get("control_observations", {}).get("negative")
                    for x in dynamic["results"])):
        candidate = next((x for x in discovery.get("discovery", {}).get("candidates", [])
                          if x.get("candidate_id") == discovery.get("analysis", {}).get("candidate_id")), {})
        key = semantic_key(candidate.get("mechanism_key"), candidate.get("suspected_failure"))
        add_semantic_item(progress["effective_dynamic_validations"], key,
                          {"round": round_no, "attempt": dynamic.get("attempt")})
    delta = {k: len(progress[k]) - before[k] for k in before}
    delta["round"] = round_no
    progress["round_deltas"].append(delta)
    gained = any(delta[k] for k in before)
    progress["consecutive_no_gain_rounds"] = 0 if gained else progress.get("consecutive_no_gain_rounds", 0) + 1
    if gained:
        progress["global_rediscovery"] = {"pending": False, "attempted": False,
            "completed": False, "new_tasks": 0, "at_round": None}
    elif progress["consecutive_no_gain_rounds"] >= NO_GAIN_ROUNDS:
        rediscovery = progress.setdefault("global_rediscovery", {})
        if not rediscovery.get("attempted"):
            rediscovery.update({"pending": True, "attempted": False, "completed": False,
                                "at_round": round_no})
    return delta


def refresh_run_status(state, budget_paused=False):
    statuses = []
    baseline = state.get("project_baseline", {})
    for work in state.get("constraint_states", {}).values():
        status = constraint_status(work, baseline, budget_paused)
        work.setdefault("progress", default_progress())["status"] = status
        statuses.append(status)
    if statuses and all(x == "COMPLETE" for x in statuses):
        state["run_status"] = "COMPLETE"
    elif budget_paused:
        state["run_status"] = "PAUSED_BUDGET"
    elif statuses and all(x in ("COMPLETE", "BLOCKED") for x in statuses):
        state["run_status"] = "BLOCKED" if "BLOCKED" in statuses else "COMPLETE"
    else:
        state["run_status"] = "CONTINUE"
    return state["run_status"]


def refund_unproductive_round(state, work, exploration, round_no, reason):
    """Release a round when Codex produced no artifact, keeping the task resumable."""
    if state.get("current_round") != round_no or work.get("current_round") != round_no:
        return False
    state["budget"]["rounds_started"] = max(0, state["budget"].get("rounds_started", 0) - 1)
    work["rounds_started"] = max(0, work.get("rounds_started", 0) - 1)
    state["current_round"] = None
    state["current_constraint"] = None
    state["current_stage"] = None
    work["current_round"] = None
    if exploration is not None:
        exploration["status"] = "open"
        exploration["last_attempt"] = {"round": round_no, "result": "no_artifact", "reason": reason}
    state["run_status"] = "CONTINUE"
    return True


def defer_constraint_once(state, constraint):
    """Avoid repeating a no-artifact call for this constraint in the next invocation."""
    if not constraint:
        return
    pending = state.setdefault("scheduler_skip_constraints_once", [])
    if constraint not in pending:
        pending.append(constraint)
