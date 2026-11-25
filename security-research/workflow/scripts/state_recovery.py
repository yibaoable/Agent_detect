"""Run state schema migration and crash recovery."""
import copy
import json
from datetime import datetime
from pathlib import Path

from .workflow_utils import write_json as save
from .scheduler_policy import (default_progress, defer_constraint_once,
    refund_unproductive_round, semantic_key, update_round_progress)
from .test_runner import result_evidence_valid


def stage_key(phase):
    phase = str(phase or "")
    if phase.startswith("source-analysis"):
        return "source_analysis"
    if phase.startswith("test-generation"):
        return "test_generation"
    if phase.startswith("dynamic-test-repair"):
        return "test_generation_repair"
    if phase.startswith("dynamic-attempt-diagnosis"):
        return "dynamic_diagnosis"
    if phase.startswith("dynamic") or phase == "dynamic-validation":
        return "dynamic_validation"
    if phase.startswith("semantic-review"):
        return "semantic_review"
    if phase == "global-rediscovery":
        return "global_rediscovery"
    return phase.replace("-", "_")


def set_stage_status(state, phase, status, updated_at=None, **metadata):
    """Record the latest lifecycle and metadata for one run stage."""
    constraint = state.get("current_constraint") or "shared"
    round_no = state.get("current_round")
    key = f"{constraint}:{round_no if round_no is not None else 'shared'}"
    stages = state.setdefault("round_stages", {}).setdefault(key, {})
    item = stages.setdefault(stage_key(phase), {})
    item.update({"status": status,
                 "updated_at": updated_at or datetime.now().astimezone().isoformat(timespec="seconds"),
                 **metadata})
    return item


def round_directory(run, state, number):
    legacy = run / f"round-{number:02d}"
    return legacy if legacy.is_dir() else run / "constraints" / state["current_constraint"] / f"round-{number:02d}"

def backfill_progress_from_history(run, state, constraint, work):
    """Rebuild scheduler novelty from prior completed artifacts during schema migration."""
    progress = default_progress()
    baseline = state.get("project_baseline")
    baseline_path = run / "shared" / "project-baseline.json"
    if not baseline and baseline_path.is_file():
        try:
            baseline = json.loads(baseline_path.read_text())
        except (OSError, json.JSONDecodeError):
            baseline = None
    baseline_keys = [semantic_key(x.get("entrypoint_family"), x.get("transition"))
                     for x in (baseline or {}).get("surfaces", [])]
    progress["baseline_boundary_keys"] = sorted(set(baseline_keys))
    for record in sorted(work.get("rounds", []), key=lambda x: int(x.get("round", 0))):
        round_no = int(record.get("round", 0))
        if round_no <= 0:
            continue
        rdir = run / "constraints" / constraint / f"round-{round_no:02d}"
        legacy_dir = run / f"round-{round_no:02d}"
        if not rdir.is_dir() and legacy_dir.is_dir():
            rdir = legacy_dir
        discovery_path = rdir / "discovery.json"
        if not discovery_path.is_file():
            continue
        try:
            discovery = json.loads(discovery_path.read_text())
        except (OSError, json.JSONDecodeError):
            continue
        dynamic_path = rdir / "dynamic-result.json"
        if record.get("dynamic_result"):
            linked = run / record["dynamic_result"]
            if linked.is_file():
                dynamic_path = linked
        dynamic = {}
        if dynamic_path.is_file():
            try:
                dynamic = json.loads(dynamic_path.read_text())
            except (OSError, json.JSONDecodeError):
                dynamic = {}
        if not dynamic:
            attempts = sorted(rdir.glob("dynamic-attempt-*.json"))
            for attempt in reversed(attempts):
                try:
                    candidate_result = json.loads(attempt.read_text())
                except (OSError, json.JSONDecodeError):
                    continue
                if result_evidence_valid(candidate_result):
                    dynamic = candidate_result
                    break
        update_round_progress(work | {"progress": progress}, discovery, dynamic, {}, round_no)
    progress["reconstructed_through_round"] = len(work.get("rounds", []))
    work["progress"] = progress

def upgrade_state(state, run):
    """Split legacy shared queues without rewriting historical round artifacts."""
    if "constraint_states" in state:
        state.setdefault("round_stages", {})
        for cid, work in state["constraint_states"].items():
            work.setdefault("current_round", None)
            work.setdefault("rounds_started", len(work.get("rounds", [])))
            work.setdefault("discovered_candidates", {})
            work.setdefault("progress", default_progress())
            for finding in work.get("finding_queue", []):
                finding.setdefault("priority", 50)
            if "reconstructed_through_round" not in work["progress"]:
                backfill_progress_from_history(run, state, cid, work)
                state["_scheduler_policy_migrated"] = True
        state.setdefault("current_constraint", None)
        state.setdefault("constraint_cursor", -1)
        legacy_status = state.get("run_status")
        if legacy_status == "budget_exhausted":
            state["run_status"] = "PAUSED_BUDGET"
        elif legacy_status in ("ready", "running", "awaiting_dynamic", "paused"):
            state["run_status"] = "CONTINUE"
        elif legacy_status in ("needs_repair",):
            state["run_status"] = "BLOCKED"
        state["schema_version"] = 3
        return state
    primary = state["constraints"][0]
    state["constraint_states"] = {}
    for constraint in state["constraints"]:
        findings = [copy.deepcopy(x) for x in state.get("finding_queue", [])
                    if x.get("constraint", primary) == constraint]
        history = [x for x in state.get("history_index", []) if x.get("constraint") == constraint]
        queue = copy.deepcopy(state.get("exploration_queue", [])) if constraint == primary else [{
            "id": "E-001", "question": state["question"], "boundary": "discover-from-source",
            "priority": 100, "status": "open", "source": "user-seed"}]
        records = [x for x in state.get("rounds", []) if x.get("constraint", primary) == constraint]
        fingerprints = {x.get("fingerprint") for x in findings + history if x.get("fingerprint")}
        if len(state["constraints"]) == 1:
            fingerprints.update(state.get("fingerprints", []))
        state["constraint_states"][constraint] = {
            "exploration_queue": queue, "finding_queue": findings,
            "deduplicated_candidates": copy.deepcopy(state.get("deduplicated_candidates", []))
                if constraint == primary else [],
            "coverage": {k: v for k, v in state.get("coverage", {}).items()
                         if k.startswith(constraint + ":")},
            "fingerprints": sorted(fingerprints), "history_index": copy.deepcopy(history),
            "rounds": copy.deepcopy(records),
            "rounds_started": len(records) + int(bool(state.get("current_round")) and constraint == primary),
            "current_round": state.get("current_round") if constraint == primary else None,
            "progress": default_progress(),
            "discovered_candidates": {x["fingerprint"]: {
                "candidate_id": x.get("id"), "mechanism_key": x.get("mechanism_key"),
                "rounds": []} for x in findings if x.get("fingerprint")}}
    state.setdefault("current_constraint", primary if state.get("current_round") else None)
    state.setdefault("constraint_cursor", -1)
    # Reuse the already completed initial understanding of an old run.
    first_discovery = next(iter(sorted(run.glob("round-*/discovery.json"))), None)
    if first_discovery and not state.get("project_baseline"):
        old = json.loads(first_discovery.read_text())
        if old.get("understanding") and old.get("discovery", {}).get("surfaces"):
            state["project_baseline"] = {"understanding": old["understanding"],
                "surfaces": old["discovery"]["surfaces"], "reused_from": str(first_discovery.relative_to(run))}
    for key in ("exploration_queue", "finding_queue", "deduplicated_candidates", "coverage",
                "fingerprints", "history_index"):
        state.pop(key, None)
    state["schema_version"] = 3
    state.setdefault("round_stages", {})
    state["_scheduler_policy_migrated"] = True
    return state

def load_state(run):
    """Read and normalize state in memory without writing state or events."""
    state = upgrade_state(json.loads((run / "state.json").read_text()), run)
    state.pop("_scheduler_policy_migrated", None)
    return state

def migrate_state(run, event_writer):
    """Persist an explicit schema/scheduler migration before workflow execution."""
    original = json.loads((run / "state.json").read_text())
    state = upgrade_state(copy.deepcopy(original), run)
    migrated = state.pop("_scheduler_policy_migrated", False)
    if state != original:
        save(run / "state.json", state)
    if migrated:
        event_writer(run, "scheduler_policy_state_migrated", schema_version=state.get("schema_version"))
    return state

def recover_pending_without_discovery(run, state):
    """Reopen a crashed/refused discovery call that never wrote its JSON artifact."""
    number = state.get("current_round")
    constraint = state.get("current_constraint")
    if number is None or constraint not in state.get("constraint_states", {}):
        return None
    work = state["constraint_states"][constraint]
    if work.get("current_round") != number:
        return None
    rdir = round_directory(run, {**state, "current_constraint": constraint}, number)
    # New-format rounds persist validated analysis and test plan independently.
    # Preserve those checkpoints and resume at the next incomplete stage.
    if any((rdir / name).is_file() for name in ("discovery.json", "analysis.json", "test-plan.json")):
        return None
    exploration = next((x for x in work.get("exploration_queue", [])
                        if x.get("status") == "in_progress"), None)
    stage = state.get("current_stage")
    reason = "recovered pending round without discovery.json"
    if not refund_unproductive_round(state, work, exploration, number, reason):
        return None
    defer_constraint_once(state, constraint)
    return {"constraint": constraint, "exploration_id": exploration.get("id") if exploration else None,
            "round": number, "previous_stage": stage, "round_refunded": True,
            "queue_reopened": True, "finding_created": False}

def recover_state(run, state, event_writer):
    """Apply crash recovery as a separate, auditable state transition."""
    recovered = recover_pending_without_discovery(run, state)
    if recovered:
        save(run / "state.json", state)
        event_writer(run, "orphaned_round_reopened_no_discovery_artifact", **recovered)
    return state
