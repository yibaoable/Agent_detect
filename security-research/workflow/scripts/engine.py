#!/usr/bin/env python3
"""Constraint-driven local Agent security research runner."""
import argparse, copy, fcntl, hashlib, json, os, re, shlex, shutil, subprocess, sys, time
from datetime import datetime
from pathlib import Path
import yaml

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    __package__ = "scripts"
from .workflow_utils import (write_json as save, render_prompt, current_target_identity,
    target_snapshot, parse_message, offline_codex_args)
from .state_recovery import (load_state, recover_pending_without_discovery,
    round_directory, upgrade_state, set_stage_status,
    migrate_state as _migrate_state, recover_state as _recover_state)
from .artifact_contracts import (check_evidence, normalize_toctou, validate_baseline,
    validate_discovery as _validate_discovery, validate_repaired_artifacts, validate_review)
from .scheduler_policy import (
    HIGH_PRIORITY_THRESHOLD, IDENTICAL_DYNAMIC_FAILURE_LIMIT, add_feedback_explorations,
    add_semantic_item, compact_exploration_queue, constraint_status, coverage_complete,
    default_progress, defer_constraint_once, dynamic_failure_signature,
    has_high_priority_unverified, high_priority_unverified, queue_high_priority_verifications,
    refresh_run_status, select_next_exploration,
    refund_unproductive_round, semantic_key, update_round_progress)
from .run_reporting import (confirmed_report_path, refresh_confirmed_report_index, render_confirmed_report, statistics,
    unique_confirmed_finding_count, write_run_summaries, export_dataset_candidate)
from .test_runner import (aggregate_effect, effect_marker, effects_valid_for_result,
    environment_snapshot, parse_toctou_observation, result_evidence_valid,
    run_submission_poc, run_tests as _execute_tests)
from . import dataset_engine
from .submission_qa import (checkpoint_status, validate_e2e_result,
    validate_policy, validate_qa_decision, validate_submission_package)

BASE = Path(__file__).resolve().parents[1]
RESEARCH = BASE.parent
WORKSPACE = RESEARCH.parent
RUNS = RESEARCH / "runs"

def load_constraint_registry():
    registry = {}
    for path in sorted((BASE / "constraints").glob("*.yaml")):
        try:
            data = yaml.safe_load(path.read_text())
        except yaml.YAMLError as exc:
            raise RuntimeError(f"Invalid constraint YAML {path}: {exc}") from exc
        if not isinstance(data, dict):
            raise RuntimeError(f"Constraint file must contain a YAML mapping: {path}")
        constraint_id = str(data.get("id", "")).strip().upper()
        if not re.fullmatch(r"[A-Z][A-Z0-9_-]*", constraint_id):
            raise RuntimeError(f"Constraint id must use letters, digits, underscores or hyphens: {path}")
        if not data.get("name") or not data.get("invariant"):
            raise RuntimeError(f"Constraint file needs id, name, and invariant: {path}")
        if constraint_id in registry:
            raise RuntimeError(
                f"Duplicate constraint id {constraint_id}: {path} and {registry[constraint_id]}")
        registry[constraint_id] = path
    if not registry:
        raise RuntimeError(f"No constraint YAML files found in {BASE / 'constraints'}")
    return registry

CONSTRAINTS = load_constraint_registry()
PROJECTS = yaml.safe_load((BASE / "config/projects.yaml").read_text())["projects"]
HISTORICAL = yaml.safe_load((BASE / "history.yaml").read_text()).get("candidates", [])
CODEX = shlex.split(os.environ.get("AGENT_HUNT_CODEX", "")) or [shutil.which("codex") or "codex"]
PROPERTY_ANALYSIS_WORKFLOWS = """\
Shared analyses (reuse the same local evidence instead of rebuilding per family):
- Authority/Credential Provenance: principal, grants/delegation, credential/assertion issuer and audience through transforms to recipient and sink.
- State/Context Lifecycle: create, mutate, serialize, key, store, retrieve, resume and consume; bind identity, tenant, runtime and generation.
- Approval–Execution Binding: trusted pending event and action snapshot through decision, restore and final dispatch/effect.
- Policy/Execution Equivalence: compare policy-side and executor-side parsed, canonical and resolved targets and guards.
- Configuration/Serialization Provenance: writer trust and bytes/fields/types/defaults from config or artifact admission to process, network or filesystem effect.
Select only the workflows relevant to the active family and follow each concrete source edge once.
"""


class CodexCallError(RuntimeError):
    def __init__(self, message, *, output_path, stderr_path, artifact_created=False):
        super().__init__(message)
        self.output_path = output_path
        self.stderr_path = stderr_path
        self.artifact_created = artifact_created

def codex_usage(path):
    """Return actual usage fields when emitted by Codex; never infer token counts."""
    usage = None
    try:
        for line in path.read_text(errors="replace").splitlines():
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if row.get("type") == "turn.completed" and isinstance(row.get("usage"), dict):
                usage = row["usage"]
    except OSError:
        pass
    return usage

def stamp():
    return datetime.now().astimezone().isoformat(timespec="seconds")

def save_analysis_gap(rdir, gap):
    save(rdir / "analysis-gap.json", {**gap, "status": "OPEN"})

def mark_test_plan_stale(rdir, reason, attempt=None):
    plan_path = rdir / "test-plan.json"
    if not plan_path.is_file():
        return
    plan = json.loads(plan_path.read_text())
    plan["status"] = "STALE"
    plan["stale_reason"] = reason
    if attempt is not None:
        plan["stale_after_attempt"] = attempt
    save(plan_path, plan)

def resolve_analysis_gap(rdir, analysis_path):
    gap_path = rdir / "analysis-gap.json"
    if not gap_path.is_file():
        return
    gap = json.loads(gap_path.read_text())
    gap["status"] = "RESOLVED"
    gap["resolved_analysis_sha256"] = hashlib.sha256(analysis_path.read_bytes()).hexdigest()
    save(gap_path, gap)


def migrate_state(run):
    return _migrate_state(run, event)

def recover_state(run, state):
    return _recover_state(run, state, event)

def apply_rediscovery(work, result, round_no):
    progress = work.setdefault("progress", default_progress())
    added_boundaries = 0
    added_hypotheses = 0
    novel_surfaces = []
    novel_hypotheses = []
    for surface in result.get("surfaces", []):
        key = semantic_key(surface.get("entrypoint_family"), surface.get("transition"))
        if key in progress.get("baseline_boundary_keys", []):
            continue
        is_new = add_semantic_item(progress["boundaries"], key, {"first_round": round_no,
            "entrypoint_family": surface.get("entrypoint_family"), "transition": surface.get("transition")})
        added_boundaries += is_new
        if is_new:
            novel_surfaces.append(surface)
    for hypothesis in result.get("testable_hypotheses", []):
        key = semantic_key(hypothesis.get("mechanism_key"), hypothesis.get("hypothesis"))
        is_new = add_semantic_item(progress["testable_hypotheses"], key, {"first_round": round_no,
            "mechanism_key": hypothesis.get("mechanism_key"),
            "hypothesis": hypothesis.get("hypothesis")})
        added_hypotheses += is_new
        if is_new:
            novel_hypotheses.append(hypothesis)
    added, merges = add_feedback_explorations(work, result.get("tasks", []), round_no)
    generated = [{"question": f"Analyze the newly discovered hypothesis: {x.get('hypothesis')}",
                  "boundary": x.get("entrypoint_family") or x.get("mechanism_key"),
                  "priority": 70} for x in novel_hypotheses]
    generated.extend({"question": f"Map authorization and sensitive effects for newly discovered boundary: "
                      f"{x.get('entrypoint_family')} / {x.get('transition')}",
                      "boundary": x.get("entrypoint_family") or x.get("transition"), "priority": 65}
                     for x in novel_surfaces)
    if generated:
        extra, extra_merges = add_feedback_explorations(work, generated, round_no)
        added += extra
        merges.extend(extra_merges)
    rediscovery = progress["global_rediscovery"]
    effective_work = bool(added or added_boundaries or added_hypotheses)
    rediscovery.update({"pending": False, "attempted": not effective_work, "completed": True,
                        "new_tasks": added, "at_round": round_no,
                        "new_boundaries": added_boundaries, "new_hypotheses": added_hypotheses,
                        "effective_work": effective_work})
    if effective_work:
        progress["consecutive_no_gain_rounds"] = 0
    return {"new_boundaries": added_boundaries, "new_hypotheses": added_hypotheses,
            "new_tasks": added, "merged_tasks": len(merges)}

def constraint_state(state, constraint=None):
    return state["constraint_states"][constraint or state["current_constraint"]]


def event(run, name, **kw):
    with (run / "events.jsonl").open("a") as stream:
        stream.write(json.dumps({"at": stamp(), "event": name, **kw}, ensure_ascii=False) + "\n")

def persist(run, state, name=None, **kw):
    state["updated_at"] = stamp()
    save(run / "state.json", state)
    if "constraint_states" in state:
        rebuild_derived_outputs(run, state)
    if name:
        event(run, name, **kw)


def rebuild_derived_outputs(run, state):
    """Regenerate summary and report indexes from state without changing the ledger."""
    stats = statistics(state)
    unique_confirmed = unique_confirmed_finding_count(state)
    save(run / "summary.json", {"run_id": state["run_id"], "run_status": state["run_status"],
         "updated_at": state.get("updated_at"), "constraints": stats,
         "unique_confirmed_findings": unique_confirmed})
    write_run_summaries(run, state, stats, unique_confirmed)


def rebuild_command(run):
    run = run.resolve()
    with (run / ".orchestrator.lock").open("w") as lock_file:
        try:
            fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RuntimeError(f"This run is already active: {run}") from exc
        state = load_state(run)
        rebuild_derived_outputs(run, state)
    print(f"Rebuilt summary, report and manifest for {run}")

def init_run(a):
    target_override = os.environ.get("AGENT_HUNT_TARGET_DIR")
    root = (Path(target_override).resolve() if target_override else
            (WORKSPACE / PROJECTS[a.project]["path"]).resolve())
    blind_mode = bool(getattr(a, "blind", False))
    if blind_mode and (not getattr(a, "model", None) or a.max_rounds is None or a.max_codex_calls is None):
        raise SystemExit("Blind runs require an explicit --model, --max-rounds and --max-codex-calls")
    dataset_mode = bool(getattr(a, "dataset_mode", False))
    if not root.is_dir() or (not (root / ".git").exists() and not dataset_mode):
        raise SystemExit(f"Not a local Git repository: {root}")
    constraints = list(dict.fromkeys(x.strip().upper() for raw in a.constraint
                                    for x in raw.split(",") if x.strip()))
    if not constraints:
        raise SystemExit("At least one constraint must be selected")
    for c in constraints:
        if c not in CONSTRAINTS:
            raise SystemExit(f"Unknown constraint {c}; available: {', '.join(CONSTRAINTS)}")
    label = re.sub(r"[^a-z0-9-]+", "-", a.label.lower()).strip("-")[:30] or a.project
    run = RUNS / f"{datetime.now().strftime('%Y%m%d-%H%M%S')}-{time.time_ns() % 1000000:06d}-{a.project}-{label}"
    for d in ("tests", "logs", "evidence", "config", "shared/graphs", "constraints", "scratch"):
        (run / d).mkdir(parents=True, exist_ok=True)
    constraint_snapshot = {c: CONSTRAINTS[c].read_text() for c in constraints}
    for c, content in constraint_snapshot.items():
        (run / "config" / f"{c}.yaml").write_text(content)
    (run / "config" / "projects.yaml").write_text((BASE / "config" / "projects.yaml").read_text())
    (run / "config" / "submission-policies.json").write_text(
        (BASE / "config" / "submission-policies.json").read_text())
    target_identity = current_target_identity({"target": str(root)})
    commit = target_identity["target_commit"]
    history = []
    historical_fingerprints = []
    if not blind_mode:
        for item in HISTORICAL:
            if item.get("project") == a.project and item.get("constraint") in constraints:
                fp = fingerprint(a.project, item["constraint"], {"mechanism_key": item["mechanism_key"]})
                historical_fingerprints.append(fp)
                history.append({**item, "fingerprint": fp, "run_id": "imported-history"})
        for prior_state_path in RUNS.glob("*/state.json"):
            try:
                prior = json.loads(prior_state_path.read_text())
            except (OSError, json.JSONDecodeError):
                continue
            if prior.get("project") != a.project:
                continue
            if not set(constraints).intersection(prior.get("constraints", [])):
                continue
            prior_findings = (sum((x.get("finding_queue", []) for x in prior["constraint_states"].values()), [])
                              if "constraint_states" in prior else prior.get("finding_queue", []))
            for finding in prior_findings:
                if finding.get("status") == "PENDING":
                    continue
                if finding.get("constraint") not in constraints:
                    continue
                historical_fingerprints.append(finding.get("fingerprint"))
                history.append({"run_id": prior.get("run_id"), "id": finding.get("id"),
                    "constraint": finding.get("constraint"), "mechanism_key": finding.get("mechanism_key"),
                    "fingerprint": finding.get("fingerprint"), "status": finding.get("status")})
    max_rounds = a.max_rounds if a.max_rounds is not None else 3 * len(constraints)
    # Three core calls per round plus E2E design, report generation, optional
    # policy refresh and independent submission QA for confirmed findings.
    max_calls = a.max_codex_calls if a.max_codex_calls is not None else 1 + 8 * max_rounds
    if max_rounds < 1 or max_calls < 1:
        raise SystemExit("Round and Codex-call budgets must be positive")
    state = {
        "schema_version": 1, "run_id": run.name, "created_at": stamp(), "updated_at": stamp(),
        "run_status": "CONTINUE", "project": a.project, "target": str(root),
        "target_commit": commit, "target_initial_snapshot": target_identity["target_snapshot"],
        "constraints": constraints, "question": a.question, "blind_mode": blind_mode,
        "model": getattr(a, "model", None),
        "constraint_snapshot": constraint_snapshot,
        "project_test_profile": (getattr(a, "project_test_profile", None)
            or PROJECTS.get(a.project, {}).get("test", {})),
        "prior_notes": str(Path(a.prior_notes).resolve()) if a.prior_notes else None,
        "budget": {"max_rounds": max_rounds, "rounds_started": 0, "codex_calls": 0, "max_codex_calls": max_calls},
        "current_round": None, "current_stage": None,
        "exploration_queue": [{"id": "E-001", "question": a.question, "boundary": "discover-from-source", "priority": 100, "status": "open", "source": "user-seed"}],
        "finding_queue": [], "deduplicated_candidates": [], "coverage": {}, "rounds": [],
        "fingerprints": sorted({x for x in historical_fingerprints if x}),
        "history_index": history
    }
    state = upgrade_state(state, run)
    persist(run, state, "initialized", project=a.project, constraints=constraints)
    return run

def read_constraints(state):
    selected = [state["current_constraint"]] if state.get("current_constraint") else state["constraints"]
    snapshots = state.get("constraint_snapshot", {})
    return "\n".join(snapshots[c] if c in snapshots else CONSTRAINTS[c].read_text() for c in selected)

def write_codex_trajectory(stream_path, phase, *, prompt_path=None):
    """Render the observable Codex event stream as a readable execution trace.

    The raw JSONL remains the lossless record. This view includes visible messages,
    tool/command attempts, exit states, and returned output; it does not attempt to
    capture private model reasoning, which the CLI does not expose as an artifact.
    """
    stream_path = Path(stream_path)
    trajectory_path = stream_path.with_suffix(".trajectory.md")
    rows = [f"# Codex execution trajectory: {phase}", "",
            f"Raw event stream: `{stream_path.name}`"]
    if prompt_path:
        rows.extend([f"Input prompt: `{os.path.relpath(prompt_path, stream_path.parent)}`"])
    rows.append("")
    try:
        events = [json.loads(line) for line in stream_path.read_text(encoding="utf-8").splitlines()
                  if line.strip()]
    except (OSError, json.JSONDecodeError) as exc:
        rows.extend([f"Trajectory parse error: `{exc}`", ""])
        trajectory_path.write_text("\n".join(rows), encoding="utf-8")
        return trajectory_path
    for event_record in events:
        event_type = event_record.get("type", "event")
        item = event_record.get("item") or {}
        item_type = item.get("type")
        if event_type.startswith("item."):
            # Private reasoning events are deliberately excluded. Visible tool
            # inputs/outputs and final user-facing messages are retained below.
            if item_type in {"reasoning", "reasoning_summary"}:
                continue
            rows.append(f"## {event_type}: {item_type or 'item'} ({item.get('id', '-')})")
            command = item.get("command")
            if command:
                rows.extend(["", "Command:", "```sh", str(command), "```"])
            name = item.get("name") or item.get("tool_name")
            if name:
                rows.extend(["", f"Tool: `{name}`"])
            arguments = item.get("arguments") or item.get("input")
            if arguments:
                rows.extend(["", "Input:", "```json",
                             json.dumps(arguments, ensure_ascii=False, indent=2), "```"])
            status = item.get("status")
            if status or "exit_code" in item:
                rows.extend(["", f"Status: `{status or 'completed'}`",
                             f"Exit code: `{item.get('exit_code', 'n/a')}`"])
            output = item.get("aggregated_output") or item.get("text") or item.get("output")
            if output:
                rows.extend(["", "Output:", "```text", str(output).rstrip(), "```"])
            rows.append("")
        elif event_type in {"turn.started", "turn.completed", "turn.failed", "error"}:
            detail = event_record.get("error") or event_record.get("message")
            rows.append(f"- {event_type}" + (f": {detail}" if detail else ""))
    rows.extend(["", "Note: This trace records observable execution events, not private chain-of-thought.", ""])
    trajectory_path.write_text("\n".join(rows), encoding="utf-8")
    return trajectory_path


def call_codex(run, state, phase, prompt):
    if state["budget"]["codex_calls"] >= state["budget"]["max_codex_calls"]:
        raise RuntimeError("Codex call budget exhausted")
    token = str(time.time_ns())
    namespace = state.get("current_constraint") or "shared"
    out = run / "evidence" / namespace / f"{phase}-{token}.json"
    stdout = run / "logs" / namespace / f"{phase}-{token}.jsonl"
    stderr = run / "logs" / namespace / f"{phase}-{token}.stderr"
    prompt_path = run / "prompts" / namespace / f"{phase}-{token}.txt"
    out.parent.mkdir(parents=True, exist_ok=True)
    stdout.parent.mkdir(parents=True, exist_ok=True)
    prompt_path.parent.mkdir(parents=True, exist_ok=True)
    # Blind experiments may point Codex at a staged target-only workspace. Keep the
    # normal shared workspace as the default for existing research runs.
    codex_workspace = Path(os.environ.get("AGENT_HUNT_CODEX_WORKSPACE", WORKSPACE)).resolve()
    if not codex_workspace.is_dir():
        raise RuntimeError(f"AGENT_HUNT_CODEX_WORKSPACE is not a directory: {codex_workspace}")
    cmd = CODEX + ["exec", "--json", "--skip-git-repo-check", "-C", str(codex_workspace),
        "-s", "read-only", *offline_codex_args(), "-o", str(out)]
    if state.get("model"):
        cmd.extend(["--model", state["model"]])
    network_policy = (
        "NETWORK POLICY: This is an offline source-only investigation. Do not access external "
        "networks, use web search/browser/MCP tools, or run commands that access the Internet. "
        "Do not fetch dependencies or remote source. Inspect only the supplied local workspace "
        "and the provided local container image. If an operation would need network access, stop "
        "and report that limitation.\n\n"
    )
    prompt = network_policy + prompt
    prompt_path.write_text(prompt, encoding="utf-8")
    cmd.append(prompt)
    state["current_stage"] = phase
    state["run_status"] = "CONTINUE"
    state["budget"]["codex_calls"] += 1
    set_stage_status(state, phase, "RUNNING", output=str(out.relative_to(run)))
    started = time.monotonic()
    persist(run, state, "codex_started", phase=phase, argv=cmd[:-1], prompt_chars=len(prompt),
        prompt_path=str(prompt_path.relative_to(run)), output_path=str(out.relative_to(run)),
        event_stream=str(stdout.relative_to(run)), stderr_path=str(stderr.relative_to(run)),
        constraint=state.get("current_constraint"), round=state.get("current_round"),
        codex_workspace=str(codex_workspace),
        network_policy="MCP/browser/search/plugins disabled; model shell is read-only and outbound network denied")
    try:
        with stdout.open("w") as so, stderr.open("w") as se:
            timeout = int((state.get("dataset_mode") or {}).get("codex_timeout_seconds", 1800))
            p = subprocess.run(cmd, cwd=codex_workspace, stdout=so, stderr=se, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as exc:
        set_stage_status(state, phase, "FAILED", failure_category="MODEL_CALL", error=str(exc))
        state["current_stage"] = None
        persist(run, state, "codex_failed", phase=phase, error=str(exc),
            elapsed_seconds=round(time.monotonic() - started, 3), token_usage=codex_usage(stdout))
        raise CodexCallError(f"Codex could not complete {phase}: {exc}; see {stderr}",
            output_path=out, stderr_path=stderr, artifact_created=out.is_file() and out.stat().st_size > 0) from exc
    finally:
        write_codex_trajectory(stdout, phase, prompt_path=prompt_path)
    event(run, "codex_finished", phase=phase, exit_code=p.returncode,
        elapsed_seconds=round(time.monotonic() - started, 3), token_usage=codex_usage(stdout))
    if p.returncode:
        set_stage_status(state, phase, "FAILED", failure_category="MODEL_CALL", exit_code=p.returncode)
        state["current_stage"] = None
        persist(run, state, "codex_failed", phase=phase, exit_code=p.returncode)
        raise CodexCallError(f"Codex failed; see {stderr}", output_path=out, stderr_path=stderr,
            artifact_created=out.is_file() and out.stat().st_size > 0)
    if not out.is_file() or out.stat().st_size == 0:
        set_stage_status(state, phase, "FAILED", failure_category="NO_ARTIFACT")
        state["current_stage"] = None
        persist(run, state, "codex_failed", phase=phase, failure_category="NO_ARTIFACT")
        raise CodexCallError(f"Codex exited successfully without an artifact; see {stderr}",
            output_path=out, stderr_path=stderr, artifact_created=False)
    try:
        response = parse_message(out)
    except (ValueError, json.JSONDecodeError) as exc:
        set_stage_status(state, phase, "FAILED", failure_category="OUTPUT_PARSE", error=str(exc))
        state["current_stage"] = None
        persist(run, state, "codex_output_invalid", phase=phase, error=str(exc))
        raise RuntimeError(f"Codex output for {phase} was not valid structured JSON: {exc}") from exc
    state["current_stage"] = None
    set_stage_status(state, phase, "SUCCEEDED", output=str(out.relative_to(run)))
    persist(run, state, "codex_output_saved", phase=phase, output=str(out))
    return response

def ensure_project_baseline(run, state):
    shared = run / "shared"
    (shared / "graphs").mkdir(parents=True, exist_ok=True)
    if not (shared / "source-index.json").is_file():
        target_root = Path(state["target"]).resolve()
        git_root = subprocess.run(["git", "rev-parse", "--show-toplevel"], cwd=target_root,
                                  text=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        tracked_result = (subprocess.run(["git", "ls-files", "-z"], cwd=target_root,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                          if git_root.returncode == 0 and
                          Path(git_root.stdout.strip()).resolve() == target_root else None)
        if tracked_result and tracked_result.returncode == 0:
            tracked_files = [os.fsdecode(x) for x in tracked_result.stdout.split(b"\0") if x]
        else:
            tracked_files = [path.relative_to(target_root).as_posix()
                for path in target_root.rglob("*")
                if path.is_file() and ".git" not in path.relative_to(target_root).parts]
        save(shared / "source-index.json", {"target_commit": state["target_commit"],
             "target_snapshot": state["target_initial_snapshot"],
             "files": tracked_files})
    environment = environment_snapshot(state, PROJECTS, target_snapshot)
    previous_environment_id = state.get("environment_id")
    environment_path = shared / "environment.json"
    prior_snapshot = json.loads(environment_path.read_text()) if environment_path.is_file() else None
    if prior_snapshot and prior_snapshot.get("environment_id") != environment["environment_id"]:
        history_path = shared / "environment-history" / f"{prior_snapshot.get('environment_id', 'legacy')}.json"
        if not history_path.exists():
            save(history_path, prior_snapshot)
    state["environment_id"] = environment["environment_id"]
    save(environment_path, environment)
    if previous_environment_id != environment["environment_id"]:
        persist(run, state, "test_environment_changed" if previous_environment_id else "test_environment_recorded",
                previous_environment_id=previous_environment_id,
                environment_id=environment["environment_id"])
    blind_shared = None
    if (state.get("blind_mode") and not state.get("dataset_mode")
            and os.environ.get("AGENT_HUNT_CODEX_WORKSPACE")):
        blind_shared = (Path(os.environ["AGENT_HUNT_CODEX_WORKSPACE"]).resolve()
                        / ".agent-hunt-shared" / run.name)
        blind_shared.mkdir(parents=True, exist_ok=True)
        shutil.copy2(shared / "source-index.json", blind_shared / "source-index.json")
    state["shared_context"] = str(blind_shared) if blind_shared else str(shared.relative_to(run))
    baseline_path = shared / "project-baseline.json"
    if state.get("project_baseline"):
        baseline = state["project_baseline"]
    elif baseline_path.is_file():
        baseline = json.loads(baseline_path.read_text())
    else:
        prompt = render_prompt("project-baseline", TARGET=state["target"], PROJECT=state["project"],
            COMMIT=state["target_commit"], SOURCE_INDEX=(blind_shared / "source-index.json"
                if blind_shared else shared / "source-index.json"),
            CONSTRAINTS=", ".join(state["constraints"]))
        baseline = call_codex(run, state, "project-baseline", prompt)
        errors = validate_baseline(baseline, Path(state["target"]))
        if errors:
            baseline = call_codex(run, state, "project-baseline-repair",
                                 prompt + "\nCorrect these contract errors: " + json.dumps(errors))
    errors = validate_baseline(baseline, Path(state["target"]))
    if errors:
        raise RuntimeError("Project baseline contract failed: " + "; ".join(errors))
    state["project_baseline"] = baseline
    baseline_keys = [semantic_key(x.get("entrypoint_family"), x.get("transition"))
                     for x in baseline.get("surfaces", [])]
    for work in state.get("constraint_states", {}).values():
        progress = work.setdefault("progress", default_progress())
        progress["baseline_boundary_keys"] = sorted(set(baseline_keys))
    save(baseline_path, baseline)
    if blind_shared:
        save(blind_shared / "project-baseline.json", baseline)
    persist(run, state, "project_baseline_ready", path=str(baseline_path.relative_to(run)))


def attach_baseline(state, data):
    data = copy.deepcopy(data)
    baseline = state["project_baseline"]
    data["understanding"] = baseline["understanding"]
    discovery = data.setdefault("discovery", {})
    if isinstance(discovery, dict):
        normalize_toctou(data)
        surfaces = []
        known = set()
        for surface in baseline["surfaces"]:
            item = {**surface, "_baseline_surface": True}
            key = semantic_key(surface.get("entrypoint_family"), surface.get("transition"))
            if key and key not in known:
                surfaces.append(item)
                known.add(key)
        for surface in discovery.get("surfaces", []):
            key = semantic_key(surface.get("entrypoint_family"), surface.get("transition"))
            if key and key not in known:
                surfaces.append(surface)
                known.add(key)
        discovery["surfaces"] = surfaces
    return data


def record_discovery(run, state, discovery, number):
    work = constraint_state(state)
    for candidate in discovery["discovery"]["candidates"]:
        candidate["constraint"] = state["current_constraint"]
        fp = fingerprint(state["project"], state["current_constraint"], candidate)
        item = work["discovered_candidates"].setdefault(fp, {
            "candidate_id": candidate["candidate_id"], "mechanism_key": candidate["mechanism_key"], "rounds": []})
        if number not in item["rounds"]:
            item["rounds"].append(number)
        if (fp not in work["fingerprints"]
                and not any(x["fingerprint"] == fp for x in work["finding_queue"])):
            round_dir = round_directory(run, state, number)
            analysis_name = "analysis.json" if is_new_format_round(state, round_dir) else "discovery.json"
            work["finding_queue"].append({"id": candidate["candidate_id"], "fingerprint": fp,
                "constraint": state["current_constraint"], "mechanism_key": candidate["mechanism_key"],
                "related_constraints": candidate.get("related_constraints", []),
                "priority": int(candidate.get("priority", 50)),
                "status": "PENDING", "evidence": candidate.get("evidence", []),
                "discovery": str((round_dir / analysis_name).relative_to(run))})
    for graph in discovery.get("analysis", {}).get("local_graphs", []):
        if (not isinstance(graph, dict) or not graph.get("question")
                or not isinstance(graph.get("nodes"), list) or not isinstance(graph.get("edges"), list)
                or len(graph["nodes"]) > 200 or len(graph["edges"]) > 500
                or check_evidence(graph.get("evidence"), Path(state["target"]), "local_graph")):
            raise RuntimeError("Local graph must be bounded, question-driven and source-grounded")
        graph_id = hashlib.sha256(json.dumps({"commit": state["target_commit"], "graph": graph},
                                sort_keys=True).encode()).hexdigest()[:16]
        path = run / "shared" / "graphs" / f"{graph_id}.json"
        if not path.exists():
            save(path, graph)
        state.setdefault("shared_graphs", {})[graph_id] = {
            "question": graph["question"], "path": str(path.relative_to(run)),
            "constraint": state["current_constraint"]}

def validate_discovery(data, target, allowed_constraints=None, require_tests=True,
                       allow_no_candidate=False, allow_missing_validation_intent=False):
    return _validate_discovery(data, target, allowed_constraints, require_tests,
                               configured_constraints=CONSTRAINTS,
                               allow_no_candidate=allow_no_candidate,
                               allow_missing_validation_intent=allow_missing_validation_intent)


def is_dataset_no_candidate(state, discovery):
    if not state.get("dataset_mode") or not isinstance(discovery, dict):
        return False
    section = discovery.get("discovery")
    analysis = discovery.get("analysis")
    has_candidate_reference = (isinstance(analysis, dict)
                               and bool(analysis.get("candidate_id")))
    return (isinstance(section, dict)
            and section.get("candidates") == []
            and not has_candidate_reference)

def run_tests(run, state, artifacts, round_no, attempt_no, *, local_network_only=False):
    """Execute an immutable attempt snapshot while retaining one editable source."""
    return _execute_tests(run, state, artifacts, round_no, attempt_no,
        project_profiles=PROJECTS, make_round_directory=round_directory,
        snapshot_target=target_snapshot, save_json=save, emit_event=event, timestamp=stamp,
        local_network_only=local_network_only)


def save_submission_checkpoint(run, state, path, checkpoint, event_name):
    checkpoint["updated_at"] = stamp()
    save(path, checkpoint)
    persist(run, state, event_name, status=checkpoint.get("status"),
            resume_stage=checkpoint.get("resume_stage"),
            rework_used=checkpoint.get("rework_used", 0))

def block_submission_call(run, state, path, checkpoint, stage, resume_stage, error):
    prior = [x for x in checkpoint.get("attempts", []) if x.get("stage") == stage]
    failure = {"stage": stage, "attempt": len(prior) + 1, "status": "BLOCKED",
               "error": str(error)}
    if isinstance(error, CodexCallError):
        try:
            failure["stderr"] = str(error.stderr_path.relative_to(run))
        except ValueError:
            failure["stderr"] = str(error.stderr_path)
    checkpoint.setdefault("attempts", []).append(failure)
    checkpoint.update({"status": "BLOCKED", "blocked_stage": stage,
                       "resume_stage": resume_stage, "last_failure": failure,
                       "blockers": [str(error)]})
    save_submission_checkpoint(run, state, path, checkpoint,
                               f"submission_{stage.lower()}_blocked")
    return checkpoint


def run_confirmed_candidate_pipeline(run, state, rdir, discovery, dynamic, review):
    """Run resumable E2E, policy-aware report generation and independent QA gates."""
    if review.get("classification") != "CONFIRMED":
        return {"status": "NOT_APPLICABLE"}
    path = rdir / "submission-workflow.json"
    checkpoint = checkpoint_status(json.loads(path.read_text()) if path.is_file() else None)
    if checkpoint.get("status") == "BLOCKED":
        return checkpoint
    checkpoint.setdefault("e2e_attempts", 0)
    checkpoint.setdefault("max_e2e_attempts", 2)
    checkpoint["round"] = round_no = int(state["current_round"])
    checkpoint["local_status"] = "LOCALLY_CONFIRMED"
    checkpoint.setdefault("status", "E2E_PENDING")
    constraint = state["current_constraint"]
    report_dir = confirmed_report_path(run, constraint, review["candidate_id"]).parent
    report_dir.mkdir(parents=True, exist_ok=True)

    while checkpoint["status"] == "E2E_PENDING":
        if checkpoint["e2e_attempts"] >= checkpoint["max_e2e_attempts"]:
            checkpoint.update({"status": "BLOCKED", "blockers": [
                "E2E retry budget exhausted; inspect retained test and runner evidence"]})
            save_submission_checkpoint(run, state, path, checkpoint, "submission_e2e_blocked")
            return checkpoint
        checkpoint["e2e_attempts"] += 1
        e2e_no = checkpoint["e2e_attempts"]
        prompt = render_prompt("e2e-validation", PROJECT=state["project"],
            CONSTRAINT=constraint, COMMIT=state.get("target_commit"), TARGET=state["target"],
            ANALYSIS=json.dumps(discovery, ensure_ascii=False),
            LOCAL_EVIDENCE=json.dumps({"dynamic": dynamic, "review": review,
                "previous_attempts": checkpoint.get("attempts", [])}, ensure_ascii=False),
            ROUND_PADDED=f"{round_no:02d}")
        checkpoint["resume_stage"] = "E2E_PENDING"
        save_submission_checkpoint(run, state, path, checkpoint, "submission_e2e_started")
        try:
            response = call_codex(run, state, f"e2e-validation-design-{e2e_no:02d}", prompt)
        except CodexCallError as exc:
            return block_submission_call(run, state, path, checkpoint, "E2E",
                                         "E2E_PENDING", exc)
        spec, artifacts = response.get("e2e_spec"), response.get("test_artifacts")
        errors = validate_repaired_artifacts(artifacts)
        if not errors:
            for artifact in artifacts:
                if "e2e" not in Path(artifact["path"]).parts:
                    errors.append("E2E test source must be stored under an e2e/ directory")
        result = {"e2e_spec": spec, "status": "FAILED", "errors": errors}
        if not errors:
            attempt_ids = []
            for artifact in rdir.glob("dynamic-attempt-*.json"):
                match = re.fullmatch(r"dynamic-attempt-(\d+)\.json", artifact.name)
                if match:
                    attempt_ids.append(int(match.group(1)))
            attempt_no = max(attempt_ids, default=0) + 1
            runner_result = run_tests(run, state, artifacts, round_no, attempt_no,
                                      local_network_only=True)
            errors = validate_e2e_result(spec or {}, runner_result, run)
            result = {"e2e_spec": spec, "runner_result": runner_result,
                      "status": "PASSED" if not errors else "FAILED", "errors": errors}
            machine_record = rdir / f"dynamic-attempt-{attempt_no:02d}.json"
            if machine_record.is_file():
                machine_record.replace(rdir / f"submission-e2e-attempt-{e2e_no:02d}.json")
        checkpoint.setdefault("attempts", []).append({"stage": "E2E", "attempt": e2e_no,
            "status": result["status"], "errors": errors})
        save(rdir / f"e2e-validation-{e2e_no:02d}.json", result)
        checkpoint["last_e2e"] = f"e2e-validation-{e2e_no:02d}.json"
        if result["status"] == "PASSED":
            checkpoint.update({"e2e_status": "PASSED", "status": "POLICY_PENDING"})
            save_submission_checkpoint(run, state, path, checkpoint, "submission_e2e_passed")
        elif e2e_no < checkpoint["max_e2e_attempts"]:
            checkpoint["e2e_status"] = "FAILED"
            checkpoint["last_failure"] = {"stage": "E2E", "errors": errors}
            save_submission_checkpoint(run, state, path, checkpoint, "submission_e2e_rework")
        else:
            checkpoint.update({"status": "BLOCKED", "e2e_status": "FAILED", "blockers": errors})
            save_submission_checkpoint(run, state, path, checkpoint, "submission_e2e_blocked")
            return checkpoint

    policy_file = BASE / "config" / "submission-policies.json"
    policies = json.loads(policy_file.read_text()) if policy_file.is_file() else {}
    policy = policies.get("projects", {}).get(state["project"])
    stale_policy = bool(checkpoint.pop("force_policy_research", False))
    if isinstance(policy, dict) and policy.get("checked_at"):
        try:
            checked = datetime.fromisoformat(str(policy["checked_at"]).replace("Z", "+00:00"))
            stale_policy = stale_policy or (datetime.now().astimezone() - checked.astimezone()).days > int(
                policies.get("max_age_days", 30))
        except (TypeError, ValueError):
            stale_policy = True
    if (not isinstance(policy, dict) or stale_policy
            or policy.get("template_status") == "UNVERIFIED" or validate_policy(policy)):
        checkpoint.update({"status": "RUNNING", "resume_stage": "POLICY_RESEARCH"})
        save_submission_checkpoint(run, state, path, checkpoint, "submission_policy_research_started")
        try:
            answer = call_codex(run, state, "submission-policy-research", render_prompt(
                "submission-policy-research", PROJECT=state["project"],
                REPOSITORY=PROJECTS[state["project"]].get("repository", "unknown"),
                POLICY=json.dumps(policy or {}, ensure_ascii=False, indent=2)))
        except (CodexCallError, RuntimeError) as exc:
            return block_submission_call(run, state, path, checkpoint, "POLICY_RESEARCH",
                                         "POLICY_RESEARCH", exc)
        policy = answer.get("policy") or {}
        policy_errors = validate_policy(policy)
        if policy_errors:
            checkpoint.update({"status": "BLOCKED", "blocked_stage": "POLICY_RESEARCH",
                               "blockers": policy_errors})
            save_submission_checkpoint(run, state, path, checkpoint, "submission_policy_blocked")
            return checkpoint
        policies.setdefault("projects", {})[state["project"]] = policy
        save(policy_file, policies)
    else:
        policy_errors = validate_policy(policy)
    if policy_errors:
        checkpoint.update({"status": "BLOCKED", "blocked_stage": "POLICY_RESEARCH",
                           "blockers": policy_errors})
        save_submission_checkpoint(run, state, path, checkpoint, "submission_policy_blocked")
        return checkpoint
    save(run / "shared" / f"submission-policy-{state['project']}.json", policy)
    checkpoint["policy"] = policy
    checkpoint["status"] = "REPORT_GENERATION_PENDING"

    evidence = []
    repository = PROJECTS[state["project"]].get("repository")
    for item in review.get("evidence", []):
        lines = item.get("lines", [])
        if isinstance(lines, int): lines = [lines]
        if isinstance(lines, str): lines = [int(x) for x in re.findall(r"\d+", lines)]
        suffix = f"#L{lines[0]}-L{lines[-1]}" if lines else ""
        url = f"https://github.com/{repository}/blob/{state['target_commit']}/{item.get('path')}{suffix}" if repository else None
        evidence.append({"path": item.get("path"), "lines": lines,
                         "claim": item.get("claim"), "permalink": url})
    e2e_path = rdir / checkpoint["last_e2e"]
    e2e = json.loads(e2e_path.read_text())
    poc_executions = checkpoint.setdefault("poc_executions", [])
    generation = 0
    while checkpoint.get("status") != "REPORT_QA_PENDING":
        generation += 1
        checkpoint["resume_stage"] = "REPORT_GENERATION_PENDING"
        save_submission_checkpoint(run, state, path, checkpoint, "submission_report_generation_started")
        context = {"analysis": discovery, "review": review, "local_dynamic": dynamic,
                   "target_commit": state.get("target_commit"), "e2e": e2e,
                   "source_evidence": evidence}
        try:
            generated = call_codex(run, state, "submission-report-generation",
                render_prompt("submission-report-generation", PROJECT=state["project"],
                    REPOSITORY=repository or "unknown", COMMIT=state.get("target_commit"),
                    POLICY=json.dumps(policy, ensure_ascii=False),
                EVIDENCE=json.dumps(context, ensure_ascii=False), E2E=json.dumps(e2e, ensure_ascii=False),
                POC_EXECUTION_FAILURES=json.dumps([x for x in poc_executions
                    if x.get("status") != "PASSED"], ensure_ascii=False, indent=2)))
        except (CodexCallError, RuntimeError) as exc:
            return block_submission_call(run, state, path, checkpoint, "REPORT_GENERATION",
                                         "REPORT_GENERATION_PENDING", exc)
        internal, submission, poc = (generated.get("internal_report"),
                                     generated.get("submission_report"), generated.get("poc"))
        attachments = generated.get("attachments", [])
        errors = validate_submission_package(submission, poc, policy, evidence,
            attachments=attachments, expected_commit=state.get("target_commit"))
        if not isinstance(internal, str) or not internal.strip():
            errors.append("internal-report.md is missing or empty")
        if not errors:
            try:
                poc_name = Path(str(poc.get("name", "poc.py")))
                if poc_name.is_absolute() or ".." in poc_name.parts or len(poc_name.parts) != 1:
                    raise ValueError("PoC name must be a single safe file name")
                (report_dir / "internal-report.md").write_text(internal, encoding="utf-8")
                (report_dir / "submission-report.md").write_text(submission, encoding="utf-8")
                poc_path = report_dir / poc_name.name
                poc_path.write_text(poc["content"], encoding="utf-8")
                for attachment in attachments:
                    name = Path(attachment["name"])
                    if name.is_absolute() or ".." in name.parts or len(name.parts) != 1:
                        raise ValueError("attachment name must be a single safe file name")
                    (report_dir / name.name).write_text(attachment["content"], encoding="utf-8")
            except (KeyError, TypeError, ValueError) as exc:
                errors.append(str(exc))
        if not errors:
            poc_attempt = len(poc_executions) + 1
            try:
                execution = run_submission_poc(run, state, poc_path, poc_attempt, target_snapshot)
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                execution = {"attempt": poc_attempt, "status": "FAILED",
                    "errors": [f"{type(exc).__name__}: {exc}"]}
            poc_executions.append(execution)
            save(rdir / f"submission-poc-attempt-{poc_attempt:02d}.json", execution)
            save(rdir / "submission-poc-execution.json", execution)
            if execution.get("network_isolation", {}).get("status") != "ENFORCED":
                checkpoint.update({"status": "BLOCKED", "blocked_stage": "POC_ISOLATION",
                    "resume_stage": "REPORT_GENERATION_PENDING", "last_failure": execution,
                    "blockers": execution.get("errors", ["loopback-only process sandbox was not enforced"])})
                save_submission_checkpoint(run, state, path, checkpoint, "submission_poc_isolation_blocked")
                return checkpoint
            if execution.get("status") != "PASSED":
                errors.extend(execution.get("errors", ["submission PoC execution failed"]))
            else:
                e2e["submission_poc_execution"] = execution
        if not errors:
            checkpoint.update({"status": "REPORT_QA_PENDING", "internal_report": str(
                (report_dir / "internal-report.md").relative_to(run)), "submission_report": str(
                (report_dir / "submission-report.md").relative_to(run)), "poc": str(
                (report_dir / Path(poc["name"]).name).relative_to(run)),
                "attachments": [str((report_dir / Path(x["name"]).name).relative_to(run))
                                for x in attachments]})
            save(rdir / "submission-source-evidence.json", {"items": evidence})
            save_submission_checkpoint(run, state, path, checkpoint, "submission_report_generated")
            break
        checkpoint.setdefault("attempts", []).append({"stage": "REPORT_GENERATION",
            "attempt": generation, "status": "REWORK_REQUIRED", "errors": errors})
        checkpoint["last_failure"] = {"stage": "REPORT_GENERATION", "errors": errors}
        checkpoint["rework_used"] = checkpoint.get("rework_used", 0) + 1
        if checkpoint["rework_used"] > checkpoint.get("max_rework_attempts", 2):
            checkpoint.update({"status": "BLOCKED", "blockers": errors})
            save_submission_checkpoint(run, state, path, checkpoint, "submission_report_blocked")
            return checkpoint
        save_submission_checkpoint(run, state, path, checkpoint, "submission_report_rework")

    report_path, poc_path = run / checkpoint["submission_report"], run / checkpoint["poc"]
    poc_hash = hashlib.sha256(poc_path.read_bytes()).hexdigest()
    latest_poc_execution = poc_executions[-1] if poc_executions else {}
    if (latest_poc_execution.get("status") != "PASSED"
            or latest_poc_execution.get("poc_sha256_before") != poc_hash):
        poc_attempt = len(poc_executions) + 1
        try:
            execution = run_submission_poc(run, state, poc_path, poc_attempt, target_snapshot)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            execution = {"attempt": poc_attempt, "status": "FAILED",
                "errors": [f"{type(exc).__name__}: {exc}"]}
        poc_executions.append(execution)
        save(rdir / f"submission-poc-attempt-{poc_attempt:02d}.json", execution)
        save(rdir / "submission-poc-execution.json", execution)
        if execution.get("network_isolation", {}).get("status") != "ENFORCED":
            checkpoint.update({"status": "BLOCKED", "blocked_stage": "POC_ISOLATION",
                "resume_stage": "REPORT_QA_PENDING", "last_failure": execution,
                "blockers": execution.get("errors", ["loopback-only process sandbox was not enforced"])})
            save_submission_checkpoint(run, state, path, checkpoint, "submission_poc_isolation_blocked")
            return checkpoint
        if execution.get("status") != "PASSED":
            checkpoint["rework_used"] = checkpoint.get("rework_used", 0) + 1
            checkpoint["last_failure"] = {"stage": "REPORT_GENERATION",
                                          "errors": execution.get("errors", [])}
            if checkpoint["rework_used"] <= checkpoint.get("max_rework_attempts", 2):
                checkpoint["status"] = "REPORT_GENERATION_PENDING"
                save_submission_checkpoint(run, state, path, checkpoint,
                                           "submission_poc_rework")
                return run_confirmed_candidate_pipeline(run, state, rdir, discovery, dynamic, review)
            checkpoint.update({"status": "BLOCKED", "blocked_stage": "REPORT_GENERATION",
                               "blockers": execution.get("errors", ["submission PoC execution failed"])})
            save_submission_checkpoint(run, state, path, checkpoint, "submission_poc_blocked")
            return checkpoint
        latest_poc_execution = execution
    e2e["submission_poc_execution"] = latest_poc_execution

    evidence = json.loads((rdir / "submission-source-evidence.json").read_text())["items"]
    machine_errors = validate_submission_package(report_path.read_text(),
        {"content": poc_path.read_text()}, policy, evidence,
        attachments=[{"name": Path(x).name, "content": (run / x).read_text()}
                     for x in checkpoint.get("attachments", [])],
        expected_commit=state.get("target_commit"))
    try:
        decision = call_codex(run, state, "submission-report-qa", render_prompt(
            "submission-report-qa", PROJECT=state["project"], COMMIT=state.get("target_commit"),
            REPOSITORY=repository or "unknown", POLICY=json.dumps(policy, ensure_ascii=False),
            E2E=json.dumps(e2e, ensure_ascii=False), EVIDENCE=json.dumps({"review": review,
                "source_evidence": evidence}, ensure_ascii=False),
            INTERNAL_REPORT=(run / checkpoint["internal_report"]).read_text(),
            SUBMISSION_REPORT=report_path.read_text(), POC=poc_path.read_text(),
            MACHINE_ERRORS=json.dumps(machine_errors, ensure_ascii=False)))
    except (CodexCallError, RuntimeError) as exc:
        return block_submission_call(run, state, path, checkpoint, "REPORT_QA",
                                     "REPORT_QA_PENDING", exc)
    save(rdir / "submission-report-qa.json", decision)
    qa_errors = validate_qa_decision(decision)
    if qa_errors:
        decision = {"report_qa": {"status": "BLOCKED", "blockers": qa_errors},
            "submission_qa": {"status": "BLOCKED", "blockers": qa_errors},
            "rework_stage": "NONE", "reviewer_basis": "QA schema validation failed"}
    report_qa, submission_qa = decision["report_qa"], decision["submission_qa"]
    if report_qa.get("status") == "PASS":
        checkpoint.update({"status": "READY_FOR_REVIEW", "ready_for_review": True,
                           "report_qa_status": "PASS"})
        save_submission_checkpoint(run, state, path, checkpoint, "candidate_ready_for_review")
    blockers = machine_errors + report_qa.get("blockers", []) + submission_qa.get("blockers", [])
    if not blockers and report_qa.get("status") == "PASS" and submission_qa.get("status") == "PASS":
        checkpoint.update({"status": "SUBMISSION_READY", "ready_for_review": True,
            "submission_ready": True, "report_qa_status": "PASS", "submission_qa_status": "PASS",
            "blockers": []})
    else:
        checkpoint.update({"status": "READY_FOR_REVIEW" if report_qa.get("status") == "PASS" else "BLOCKED",
            "ready_for_review": report_qa.get("status") == "PASS", "submission_ready": False,
            "blockers": blockers or ["independent QA gates did not pass"],
            "rework_stage": decision.get("rework_stage")})
        stage = decision.get("rework_stage")
        checkpoint["rework_used"] = checkpoint.get("rework_used", 0) + 1
        if stage == "SOURCE_ANALYSIS" and checkpoint["rework_used"] <= checkpoint.get("max_rework_attempts", 2):
            candidate = next((item for item in discovery.get("discovery", {}).get("candidates", [])
                              if item.get("candidate_id") == review.get("candidate_id")), {})
            queue_source_reanalysis(run, state, constraint, review.get("candidate_id"),
                decision.get("reviewer_basis", "Report QA found source-analysis gaps"),
                blockers or decision.get("missing_evidence", []), candidate=candidate,
                request_id=f"report-qa:{review.get('candidate_id')}:{checkpoint['rework_used']}")
            checkpoint.update({"status": "REWORK_REQUIRED", "rework_stage": "SOURCE_ANALYSIS",
                "resume_stage": "SOURCE_ANALYSIS", "blockers": blockers or ["Source analysis must be revised"]})
            save_submission_checkpoint(run, state, path, checkpoint, "submission_source_analysis_rework")
            return checkpoint
        if stage in {"E2E", "REPORT_GENERATION"} and checkpoint["rework_used"] <= checkpoint.get("max_rework_attempts", 2):
            checkpoint["status"] = "E2E_PENDING" if stage == "E2E" else "REPORT_GENERATION_PENDING"
            save_submission_checkpoint(run, state, path, checkpoint, "submission_qa_rework")
            return run_confirmed_candidate_pipeline(run, state, rdir, discovery, dynamic, review)
        if stage == "POLICY_RESEARCH" and checkpoint["rework_used"] <= checkpoint.get("max_rework_attempts", 2):
            checkpoint.update({"status": "POLICY_PENDING", "resume_stage": "POLICY_RESEARCH",
                               "force_policy_research": True})
            save_submission_checkpoint(run, state, path, checkpoint, "submission_qa_policy_rework")
            return run_confirmed_candidate_pipeline(run, state, rdir, discovery, dynamic, review)
    save_submission_checkpoint(run, state, path, checkpoint,
        "submission_qa_passed" if checkpoint["status"] == "SUBMISSION_READY" else "submission_qa_blocked")
    return checkpoint

def is_new_format_round(state, rdir):
    return rdir.parent.name == state["current_constraint"]

ANALYSIS_ARTIFACT_FIELDS = (
    "understanding", "discovery", "analysis", "validation_intent", "proposed_feedback", "toctou")

def canonical_analysis(discovery):
    return {key: discovery.get(key) for key in ANALYSIS_ARTIFACT_FIELDS}

def analysis_checkpoint_path(state, rdir):
    name = "analysis.json" if is_new_format_round(state, rdir) else "discovery.json"
    return rdir / name

def dynamic_result_matches_current(state, discovery, rdir, dynamic):
    """Reject a successful result whose analysis or executed source is no longer current."""
    if not result_evidence_valid(dynamic):
        return False, "evidence_invalid"
    target_commit = dynamic.get("target_commit")
    if state.get("target_commit") and target_commit != state.get("target_commit"):
        return False, "target_commit_changed"
    dynamic_environment_id = dynamic.get("environment_id")
    if state.get("environment_id") and dynamic_environment_id != state["environment_id"]:
        return False, "test_environment_changed"
    if not is_new_format_round(state, rdir):
        analysis_path = rdir / "discovery.json"
        if not analysis_path.is_file():
            return False, "legacy_analysis_missing"
        analysis_sha = hashlib.sha256(analysis_path.read_bytes()).hexdigest()
        if dynamic.get("analysis_sha256") != analysis_sha:
            return False, "legacy_analysis_hash_missing_or_changed"
        expected = [(item.get("path"), hashlib.sha256(item.get("content", "").encode()).hexdigest())
                    for item in discovery.get("test_artifacts", [])
                    if isinstance(item, dict) and isinstance(item.get("path"), str)
                    and isinstance(item.get("content"), str)]
        results = dynamic.get("results", [])
        if not isinstance(results, list):
            results = []
        observed = [(item.get("source_test_file"), item.get("test_sha256"))
                    for item in results if isinstance(item, dict)
                    and isinstance(item.get("source_test_file"), str)
                    and isinstance(item.get("test_sha256"), str)]
        if (not expected or len(expected) != len(discovery.get("test_artifacts", []))
                or not observed or sorted(expected) != sorted(observed)):
            return False, "legacy_test_source_hash_missing_or_changed"
        return True, None
    analysis_path = rdir / "analysis.json"
    plan_path = rdir / "test-plan.json"
    if not analysis_path.is_file() or not plan_path.is_file():
        return False, "canonical_analysis_or_test_plan_missing"
    analysis_sha = hashlib.sha256(analysis_path.read_bytes()).hexdigest()
    if dynamic.get("analysis_sha256") != analysis_sha:
        return False, "analysis_hash_changed"
    plan = json.loads(plan_path.read_text())
    artifacts = plan.get("test_artifacts")
    if plan.get("status") == "STALE" or not isinstance(artifacts, list) or not artifacts:
        return False, "test_plan_stale_or_missing"
    if plan.get("analysis_sha256") != analysis_sha:
        return False, "test_plan_analysis_hash_changed"
    plan_behavior_sha = test_plan_behavior_sha256(plan)
    saved_plan_behavior_sha = dynamic.get("test_plan_behavior_sha256")
    if saved_plan_behavior_sha and saved_plan_behavior_sha != plan_behavior_sha:
        return False, "test_plan_behavior_changed"
    # Read attempts created before the behavior-only binding was introduced.
    legacy_plan_sha = dynamic.get("test_plan_sha256")
    if legacy_plan_sha and legacy_plan_sha != hashlib.sha256(plan_path.read_bytes()).hexdigest():
        return False, "test_plan_hash_changed"
    analysis = json.loads(analysis_path.read_text())
    if dynamic.get("analysis_revision") is not None and dynamic["analysis_revision"] != analysis.get("analysis_revision"):
        return False, "analysis_revision_changed"
    expected_sources = []
    for artifact in artifacts:
        if (not isinstance(artifact, dict) or not isinstance(artifact.get("path"), str)
                or not isinstance(artifact.get("content"), str)):
            return False, "test_plan_artifacts_invalid"
        expected_sources.append((artifact["path"], hashlib.sha256(
            artifact["content"].encode()).hexdigest()))
    results = dynamic.get("results")
    if not isinstance(results, list):
        return False, "dynamic_result_sources_missing"
    observed_sources = []
    for result in results:
        if (not isinstance(result, dict) or not isinstance(result.get("source_test_file"), str)
                or not isinstance(result.get("test_sha256"), str)):
            return False, "dynamic_result_sources_missing"
        observed_sources.append((result["source_test_file"], result["test_sha256"]))
    expected_sources.sort()
    observed_sources.sort()
    if expected_sources != observed_sources:
        return False, "test_source_hash_changed"
    if dynamic.get("attempt") is not None:
        attempt_path = rdir / f"dynamic-attempt-{int(dynamic['attempt']):02d}.json"
        if attempt_path.is_file() and json.loads(attempt_path.read_text()) != dynamic:
            return False, "dynamic_attempt_mismatch"
    return True, None


def bind_dynamic_attempt(rdir, dynamic):
    """Bind a completed execution attempt to the exact current stage revisions."""
    analysis_path = rdir / "analysis.json"
    if not analysis_path.is_file():
        analysis_path = rdir / "discovery.json"
    plan_path = rdir / "test-plan.json"
    if analysis_path.is_file():
        analysis = json.loads(analysis_path.read_text())
        dynamic["analysis_sha256"] = hashlib.sha256(analysis_path.read_bytes()).hexdigest()
        dynamic["analysis_revision"] = analysis.get("analysis_revision")
    if plan_path.is_file():
        plan = json.loads(plan_path.read_text())
        dynamic["test_plan_revision"] = plan.get("revision")
        dynamic["test_plan_behavior_sha256"] = test_plan_behavior_sha256(plan)
    if dynamic.get("attempt") is not None:
        save(rdir / f"dynamic-attempt-{int(dynamic['attempt']):02d}.json", dynamic)


def current_review_bindings(state, rdir, dynamic):
    """Return hashes/revisions a current semantic review must cite for new rounds."""
    if not is_new_format_round(state, rdir):
        return None
    analysis_path = rdir / "analysis.json"
    plan_path = rdir / "test-plan.json"
    dynamic_path = rdir / "dynamic-result.json"
    if not all(path.is_file() for path in (analysis_path, plan_path, dynamic_path)):
        return None
    analysis = json.loads(analysis_path.read_text())
    plan = json.loads(plan_path.read_text())
    return {"analysis_revision": analysis.get("analysis_revision"),
        "analysis_sha256": hashlib.sha256(analysis_path.read_bytes()).hexdigest(),
        "test_plan_behavior_sha256": test_plan_behavior_sha256(plan),
        "dynamic_attempt": dynamic.get("attempt"),
        "dynamic_result_sha256": hashlib.sha256(dynamic_path.read_bytes()).hexdigest()}


def test_plan_behavior_sha256(plan):
    """Hash test behavior inputs while ignoring descriptive labels and revision numbers."""
    artifacts = []
    for artifact in plan.get("test_artifacts", []):
        content = artifact.get("content", "") if isinstance(artifact, dict) else ""
        artifacts.append({"path": artifact.get("path") if isinstance(artifact, dict) else None,
            "content_sha256": hashlib.sha256(str(content).encode("utf-8")).hexdigest()})
    material = {"analysis_sha256": plan.get("analysis_sha256"), "test_artifacts": artifacts}
    encoded = json.dumps(material, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()

def save_round_checkpoint(state, discovery, rdir):
    """Persist only canonical stage files for new rounds; retain legacy discovery files."""
    if is_new_format_round(state, rdir):
        path = rdir / "analysis.json"
        current = canonical_analysis(discovery)
        material = json.dumps(current, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        revision = "A-" + hashlib.sha256(material.encode("utf-8")).hexdigest()[:12]
        save(path, {**current, "analysis_revision": revision})
    else:
        save(rdir / "discovery.json", discovery)

def sync_round_test_artifacts(run, state, discovery, round_no, rdir):
    """Keep the current analysis package and mutable test plan on one artifact path."""
    constraint = state["current_constraint"]
    if not is_new_format_round(state, rdir):
        return
    analysis_path = rdir / "analysis.json"
    plan_path = rdir / "test-plan.json"
    save_round_checkpoint(state, discovery, rdir)
    analysis_sha = hashlib.sha256(analysis_path.read_bytes()).hexdigest() if analysis_path.is_file() else None
    plan = json.loads(plan_path.read_text()) if plan_path.is_file() else {}
    plan_is_current = (analysis_sha is not None and plan.get("analysis_sha256") == analysis_sha
                       and isinstance(plan.get("test_artifacts"), list)
                       and bool(plan.get("test_artifacts")))
    artifacts = (plan["test_artifacts"] if plan_is_current
                 else discovery.get("test_artifacts", []))
    canonical = []
    root = Path("tests") / constraint / f"round-{round_no:02d}" / "source"
    for index, artifact in enumerate(artifacts, 1):
        relative = Path(str(artifact.get("path", "")))
        if relative.is_absolute() or ".." in relative.parts or not str(relative).startswith("tests/"):
            raise ValueError(f"unsafe test artifact path {relative}")
        if relative.parts[:4] == root.parts:
            destination = relative
        else:
            destination = root / f"test_{index:02d}_{relative.name}"
        canonical.append({**artifact, "path": str(destination)})
    discovery["test_artifacts"] = canonical
    discovery["artifact_namespace"] = constraint
    prior_revision = int(plan.get("revision", 0))
    plan["revision"] = max(1, prior_revision if plan_is_current else prior_revision + 1)
    plan["analysis_sha256"] = analysis_sha
    plan["test_artifacts"] = copy.deepcopy(canonical)
    if canonical:
        plan.pop("status", None)
        plan.pop("stale_reason", None)
        plan.pop("stale_after_attempt", None)
    save(plan_path, plan)

def fingerprint(project, constraint, candidate):
    key = candidate.get("mechanism_key") or "|".join(str(candidate.get(k, "")) for k in
        ("entrypoint_family", "transition", "suspected_failure"))
    return hashlib.sha256(f"{project}|{constraint}|{key.lower()}".encode()).hexdigest()[:16]

def round_prompt(state, exploration, *, dataset_path_probe=False):
    work = constraint_state(state)
    verification = next((x for x in work.get("finding_queue", [])
                         if x.get("id") == exploration.get("candidate_id")), None)
    notes = ""
    if not state.get("blind_mode") and state.get("prior_notes") and Path(state["prior_notes"]).is_file():
        notes = Path(state["prior_notes"]).read_text(errors="replace")[:12000]
    property_family = str(state["current_constraint"]).startswith("F")
    property_workflows = PROPERTY_ANALYSIS_WORKFLOWS if property_family else ""
    prompt = render_prompt("source-analysis", TARGET=state["target"], PROJECT=state["project"],
        ROUND=state["current_round"], ROUND_PADDED=f"{int(state['current_round']):02d}",
        CONSTRAINT=state["current_constraint"], CONSTRAINT_YAML=read_constraints(state),
        PROPERTY_WORKFLOWS=property_workflows,
        BASELINE=json.dumps(state["project_baseline"], ensure_ascii=False),
        SHARED_CONTEXT=state.get("shared_context", "shared"),
        LOCAL_GRAPHS=json.dumps(state.get("shared_graphs", {}), ensure_ascii=False),
        EXPLORATION=json.dumps(exploration, ensure_ascii=False),
        VERIFICATION=json.dumps(verification, ensure_ascii=False),
        PRIOR_ROUNDS=json.dumps(work["rounds"][-3:], ensure_ascii=False),
        HISTORY=json.dumps(work.get("history_index", []), ensure_ascii=False),
        NOTES=notes or "(none)")
    if not property_family:
        prompt = prompt.replace("\n\nCached project understanding", "\nCached project understanding")
    if dataset_path_probe and state.get("dataset_mode"):
        prompt += ("\n\nDataset path handling: always include discovery.candidates as an array in the output. "
            "If this explored path yields no candidate, do not invent one. "
            "Return discovery.candidates as an empty array and add discovery.no_candidate_reason with a "
            "brief source-grounded explanation. In that case omit candidate-specific analysis and "
            "validation_intent. This records only that this path had no candidate; the orchestrator "
            "will move to another path. If a candidate exists, return the normal candidate and source "
            "analysis, but omit validation_intent; the separate test-generation stage will derive its "
            "positive and negative controls from the source analysis. Whenever analysis.candidate_id "
            "is present, discovery.candidates must include a complete candidate object with that exact "
            "candidate_id. Do not mix the no-candidate and candidate result shapes.")
    return prompt

def test_generation_prompt(state, discovery):
    """Generate tests from validated source analysis without changing its contract."""
    suffix = state.get("dataset_mode", {}).get("test_suffix") or (
        ".test.ts" if state["project"] in {"n8n", "flowise", "openclaw"} else ".py")
    test_target = ("/workspace/source" if state.get("dataset_mode", {}).get("execution_mode") == "image"
                   else state["target"])
    if state.get("dataset_mode"):
        return ("Generate a local regression test or PoC for the source-grounded candidate below. "
            "Reproduce the specific defect through the narrowest deterministic path; assert the "
            "incorrect behavior before emitting exactly one `AGENT_DETECT_POC_TRIGGERED` marker. "
            "Emit the marker only after an assertion or observation proves the claimed behavior. "
            "Also print exactly one `AGENT_HUNT:TEST_COUNT=<positive integer>` after successful "
            "execution. Do not require authorization positive/negative controls or E2E service "
            "validation. Keep tests outside the target tree, do not modify target files, and use "
            "local fakes only; do not access external networks. If the candidate cannot be "
            "triggered with a deterministic local test, return needs_analysis with the missing "
            "precondition or evidence.\n\nProject: " + state["project"] +
            "; constraint: " + state["current_constraint"] + "; target: " + test_target +
            "; runner: " + json.dumps(state.get("project_test_profile", {}), ensure_ascii=False) +
            "; test suffix: " + suffix + "; round: " +
            f"{int(state['current_round']):02d}" +
            "\nAnalysis package:\n" + json.dumps(discovery, ensure_ascii=False) +
            "\n\nReturn JSON only: {\"needs_analysis\":false,\"test_artifacts\":[{\"path\":\"tests/" +
            state["current_constraint"] + "/round-" + f"{int(state['current_round']):02d}" +
            "/test_candidate" + suffix + "\",\"purpose\":\"...\",\"content\":\"complete test source\"}]}.")
    return render_prompt("test-generation", PROJECT=state["project"],
        CONSTRAINT=state["current_constraint"], TARGET=test_target,
        RUNNER_PROFILE=json.dumps(state.get("project_test_profile", {}), ensure_ascii=False),
        ANALYSIS=json.dumps(discovery, ensure_ascii=False),
        ROUND_PADDED=f"{int(state['current_round']):02d}", TEST_SUFFIX=suffix)

def run_global_rediscovery(run, state, constraint):
    work = constraint_state(state, constraint)
    progress = work.setdefault("progress", default_progress())
    baseline = state.get("project_baseline", {})
    prompt = render_prompt("global-rediscovery",
        CONSTRAINT_YAML=read_constraints({**state, "current_constraint": constraint}),
        BASELINE_SURFACES=json.dumps(baseline.get("surfaces", []), ensure_ascii=False),
        PROGRESS=json.dumps(progress, ensure_ascii=False),
        EXPLORATION_QUEUE=json.dumps(work.get("exploration_queue", []), ensure_ascii=False),
        TARGET=state["target"], COMMIT=state["target_commit"])
    state["current_constraint"] = constraint
    state["current_stage"] = "global-rediscovery"
    persist(run, state, "global_rediscovery_started", constraint=constraint)
    try:
        result = call_codex(run, state, "global-rediscovery", prompt)
    except CodexCallError as exc:
        if exc.artifact_created:
            raise
        progress["global_rediscovery"].update({"pending": True, "attempted": False,
            "completed": False, "last_failure": str(exc), "last_failure_log": str(exc.stderr_path.relative_to(run))})
        defer_constraint_once(state, constraint)
        state["current_stage"] = None
        state["run_status"] = "CONTINUE"
        persist(run, state, "global_rediscovery_no_artifact", constraint=constraint,
            log=str(exc.stderr_path.relative_to(run)), output=str(exc.output_path.relative_to(run)))
        return {"codex_unavailable_constraint": constraint}
    errors = []
    target = Path(state["target"])
    for section in ("surfaces", "testable_hypotheses", "tasks"):
        if not isinstance(result.get(section), list):
            errors.append(f"{section} must be an array")
    for i, surface in enumerate(result.get("surfaces", [])):
        if not surface.get("entrypoint_family") or not surface.get("transition"):
            errors.append(f"surface {i} needs entrypoint_family and transition")
        errors += check_evidence(surface.get("evidence"), target, f"rediscovery.surface[{i}]")
    for i, hypothesis in enumerate(result.get("testable_hypotheses", [])):
        if not hypothesis.get("mechanism_key") or not hypothesis.get("hypothesis"):
            errors.append(f"hypothesis {i} needs mechanism_key and hypothesis")
        errors += check_evidence(hypothesis.get("evidence"), target, f"rediscovery.hypothesis[{i}]")
    for i, task in enumerate(result.get("tasks", [])):
        if not task.get("question") or not task.get("boundary"):
            errors.append(f"task {i} needs question and boundary")
    if errors:
        raise RuntimeError("Global rediscovery contract failed: " + "; ".join(errors))
    delta = apply_rediscovery(work, result, progress["global_rediscovery"].get("at_round") or work["rounds_started"])
    progress["status"] = "CONTINUE"
    state["current_stage"] = None
    state["run_status"] = "CONTINUE"
    persist(run, state, "global_rediscovery_finished", constraint=constraint, **delta)
    return {"rediscovery_constraint": constraint}

def normalize_dataset_review_coverage(review):
    """Keep coverage metadata from blocking dataset findings on formatting alone."""
    if not isinstance(review, dict):
        return review, []
    normalized = copy.deepcopy(review)
    updates = normalized.get("coverage_updates", [])
    changes = []
    if updates is None:
        updates = []
        changes.append({"item": None, "reason": "missing coverage updates defaulted to empty"})
    elif not isinstance(updates, list):
        updates = [{"boundary": "unstructured coverage update", "status": "PARTIAL",
                    "evidence": str(updates)}]
        changes.append({"item": None, "reason": "non-list coverage updates wrapped as PARTIAL"})

    allowed = {"COVERED", "RULED_OUT", "NOT_APPLICABLE", "PARTIAL"}
    result = []
    for index, value in enumerate(updates, 1):
        if isinstance(value, dict):
            item = dict(value)
            raw_status = item.get("status")
            status = str(raw_status or "").strip().upper()
            if status not in allowed:
                item["status"] = "PARTIAL"
                detail = f"Original free-form coverage status: {raw_status}" if raw_status else "Coverage status was missing."
                prior_evidence = item.get("evidence")
                item["evidence"] = (f"{prior_evidence}; {detail}" if prior_evidence else detail)
                changes.append({"item": index, "reason": "invalid or missing status normalized to PARTIAL"})
            else:
                item["status"] = status
            if not item.get("boundary"):
                item["boundary"] = (item.get("description") or item.get("claim")
                                    or f"Unspecified coverage update {index}")
                changes.append({"item": index, "reason": "missing boundary supplied from description or default"})
            result.append(item)
        elif isinstance(value, str):
            result.append({"boundary": value.strip()[:200] or f"Coverage update {index}",
                           "status": "PARTIAL", "evidence": value})
            changes.append({"item": index, "reason": "free-form update wrapped as PARTIAL"})
        else:
            result.append({"boundary": f"Unstructured coverage update {index}",
                           "status": "PARTIAL", "evidence": repr(value)})
            changes.append({"item": index, "reason": "unstructured update wrapped as PARTIAL"})
    normalized["coverage_updates"] = result
    return normalized, changes


def review_round(run, state, discovery, dynamic):
    if state.get("dataset_mode"):
        prompt = ("Review this dataset candidate using the pinned source, test source and actual "
            "runner output. A defect may be a security vulnerability or an ordinary functional "
            "bug. Return CONFIRMED only when source evidence supports a violated product contract "
            "and the executed local PoC produced exactly one AGENT_DETECT_POC_TRIGGERED marker "
            "after observing the defect. Confirmation does not require security impact, paired "
            "authorization controls, or E2E service validation. Set defect_status=DEFECT and set "
            "security_status to VULNERABILITY or NON_SECURITY as appropriate. If the PoC did not "
            "trigger, return UNVERIFIED or REJECTED according to the evidence; missing/invalid "
            "dynamic evidence cannot be CONFIRMED. Cite target source only with relative paths and "
            "numeric lines. Keep one expansion question in next_explorations. Return JSON only with "
            "candidate_id, classification (CONFIRMED, REJECTED, UNVERIFIED, KNOWN), defect_status "
            "(DEFECT, NO_DEFECT, UNVERIFIED), security_status (VULNERABILITY, NON_SECURITY, "
            "UNVERIFIED, KNOWN), effect_observed, positive_control_passed, negative_control_passed, "
            "positive_effect_observed, negative_effect_observed, negative_effect_blocked, "
            "authorization_semantics, alternative_explanations, evidence, dynamic_basis, confidence, "
            "coverage_updates, next_explorations, completion_blockers, impact. Control and security "
            "effect fields remain booleans for compatibility and may be false/not applicable for a "
            "non-security defect.\n\nConstraint specification:\n" + read_constraints(state) +
            "\nCandidate analysis and test:\n" + json.dumps(discovery, ensure_ascii=False) +
            "\nActual runner result:\n" + json.dumps(dynamic, ensure_ascii=False) +
            "\nTarget: " + state["target"])
    else:
        prompt = render_prompt("semantic-review",
            CONSTRAINT_YAML=read_constraints(state),
            ANALYSIS=json.dumps(discovery, ensure_ascii=False),
            DYNAMIC_RESULT=json.dumps(dynamic, ensure_ascii=False), TARGET=state["target"])
    dataset_mode = bool(state.get("dataset_mode"))
    review = call_codex(run, state, "semantic-review", prompt)
    if dataset_mode:
        review, changes = normalize_dataset_review_coverage(review)
        if changes:
            event(run, "dataset_review_coverage_normalized", changes=changes)
    errors = validate_review(review, Path(state["target"]), dataset_mode=dataset_mode)
    if errors:
        repair_prompt = (prompt + "\n\nThe previous JSON failed review-contract validation. Correct its shape and evidence only; "
            "do not change conclusions unless the recorded dynamic result requires it. "
            "The evidence array must contain target-source citations only, with paths relative to "
            "the target repository root (for example `src/foo.ts`); never prefix the target directory "
            "or workspace path. Errors: " + json.dumps(errors))
        review = call_codex(run, state, "semantic-review-repair", repair_prompt)
        if dataset_mode:
            review, changes = normalize_dataset_review_coverage(review)
            if changes:
                event(run, "dataset_review_coverage_normalized", changes=changes,
                      source="semantic-review-repair")
        errors = validate_review(review, Path(state["target"]), dataset_mode=dataset_mode)
    if errors:
        save(round_directory(run, state, state["current_round"]) /
             "semantic-review-contract-errors.json", {"errors": errors})
        set_stage_status(state, "semantic-review", "FAILED",
                         failure_category="REVIEW_CONTRACT", errors=errors)
        persist(run, state, "semantic_review_contract_failed", errors=errors)
        raise RuntimeError("Semantic review output failed its contract: " + "; ".join(errors))
    return review


def repair_failed_tests(run, state, discovery, dynamic):
    """Improve one editable test source; keep executed snapshots immutable."""
    if state["budget"]["codex_calls"] >= state["budget"]["max_codex_calls"]:
        event(run, "dynamic_repair_deferred", round=dynamic["round"],
              attempt=dynamic["attempt"], reason="codex_budget_exhausted")
        return
    details = []
    for result in dynamic.get("results", []):
        details.append({key: result.get(key) for key in (
            "test_file", "test_sha256", "purpose", "exit_code", "reported_test_count",
            "control_observations", "control_effects", "effect_marker_counts", "runner_error",
            "toctou_observation", "toctou_contract_error", "stdout", "stderr")})
        details[-1]["executed_source"] = (run / result["test_file"]).read_text(errors="replace")
    test_target = ("/workspace/source" if state.get("dataset_mode", {}).get("execution_mode") == "image"
                   else state["target"])
    prompt = render_prompt("dynamic-attempt-diagnosis", TARGET=test_target,
        RUN_DIR=run, CONSTRAINT=state["current_constraint"],
        ANALYSIS=json.dumps(discovery.get("analysis"), ensure_ascii=False),
        VALIDATION_INTENT=json.dumps(discovery.get("validation_intent"), ensure_ascii=False),
        CURRENT_TESTS=json.dumps(discovery.get("test_artifacts"), ensure_ascii=False),
        FAILED_ATTEMPT=json.dumps(details, ensure_ascii=False))
    repaired = call_codex(run, state, "dynamic-attempt-diagnosis-and-repair", prompt)
    diagnosis = str(repaired.get("diagnosis", "INCONCLUSIVE")).upper()
    if diagnosis not in {"ANALYSIS_GAP", "TEST_IMPLEMENTATION", "ENVIRONMENT", "INCONCLUSIVE"}:
        repaired["reason"] = (str(repaired.get("reason", "")).strip() +
                               f" Unknown diagnosis value: {diagnosis}").strip()
        diagnosis = "INCONCLUSIVE"
    set_stage_status(state, "dynamic-attempt-diagnosis", "SUCCEEDED",
                     diagnosis=diagnosis, failed_attempt=dynamic.get("attempt"))
    persist(run, state, "dynamic_attempt_diagnosed", round=dynamic.get("round"),
            attempt=dynamic.get("attempt"), diagnosis=diagnosis)
    if diagnosis == "ANALYSIS_GAP":
        rdir = round_directory(run, state, dynamic["round"])
        gap = {"diagnosis": diagnosis, "reason": repaired.get("reason", ""),
               "missing_evidence": repaired.get("missing_evidence", []),
               "failed_attempt": dynamic.get("attempt")}
        save_analysis_gap(rdir, gap)
        mark_test_plan_stale(rdir, "dynamic diagnosis found a source-analysis gap",
                             dynamic.get("attempt"))
        revision_prompt = (round_prompt(state, next((x for x in
            constraint_state(state).get("exploration_queue", []) if x.get("status") == "in_progress"), {})) +
            "\nRevise the existing source analysis in response to this execution finding. Return analysis only, "
            "without test source. Recheck every changed claim against the target source: " +
            json.dumps(gap, ensure_ascii=False))
        revised = attach_baseline(state, call_codex(run, state, "source-analysis-revision", revision_prompt))
        errors = validate_discovery(revised, Path(state["target"]),
                                    [state["current_constraint"]], require_tests=False,
                                    allow_no_candidate=bool(state.get("dataset_mode")),
                                    allow_missing_validation_intent=bool(state.get("dataset_mode")))
        if errors and state.get("dataset_mode"):
            repaired_revision = call_codex(run, state, "source-analysis-revision-repair",
                revision_prompt + "\nReturn the complete source-analysis object. Correct only these "
                "contract errors, keep discovery.candidates as an array, and recheck every cited claim: "
                + json.dumps(errors, ensure_ascii=False))
            revised = attach_baseline(state, repaired_revision)
            errors = validate_discovery(revised, Path(state["target"]),
                [state["current_constraint"]], require_tests=False,
                allow_no_candidate=True, allow_missing_validation_intent=True)
        if errors:
            save(rdir / "analysis-revision-errors.json", {"errors": errors})
            event(run, "source_analysis_revision_invalid", round=dynamic["round"], errors=errors)
            return
        # Invalidate the legacy combined cache before changing analysis. New-format
        # rounds resume from analysis.json and a test plan bound to its hash.
        (rdir / "discovery.json").unlink(missing_ok=True)
        save_round_checkpoint(state, revised, rdir)
        resolve_analysis_gap(rdir, analysis_checkpoint_path(state, rdir))
        revised_tests = call_codex(run, state, "test-generation-after-analysis-revision",
                                   test_generation_prompt(state, revised))
        test_errors = validate_repaired_artifacts(revised_tests.get("test_artifacts", []))
        if revised_tests.get("needs_analysis") or test_errors:
            save_analysis_gap(rdir, {"diagnosis": "ANALYSIS_GAP",
                "reason": revised_tests.get("reason", "analysis remains insufficient"),
                "missing_evidence": revised_tests.get("missing_evidence", test_errors)})
            event(run, "source_analysis_revision_incomplete", round=dynamic["round"])
            return
        revised["test_artifacts"] = revised_tests["test_artifacts"]
        checkpoint_path = analysis_checkpoint_path(state, rdir)
        plan_path = rdir / "test-plan.json"
        prior_plan = json.loads(plan_path.read_text()) if plan_path.is_file() else {}
        save(plan_path, {"revision": int(prior_plan.get("revision", 0)) + 1,
            "analysis_sha256": hashlib.sha256(checkpoint_path.read_bytes()).hexdigest(),
            "test_artifacts": revised["test_artifacts"]})
        save_round_checkpoint(state, revised, rdir)
        event(run, "source_analysis_revised_after_dynamic", round=dynamic["round"],
              failed_attempt=dynamic.get("attempt"))
        return
    if diagnosis in ("ENVIRONMENT", "INCONCLUSIVE"):
        rdir = round_directory(run, state, dynamic["round"])
        status_path = ("environment-issue.json" if diagnosis == "ENVIRONMENT"
                       else "dynamic-repair-status.json")
        save(rdir / status_path, {"diagnosis": diagnosis, "reason": repaired.get("reason", ""),
             "missing_evidence": repaired.get("missing_evidence", []),
             "attempt": dynamic.get("attempt")})
        event(run, "dynamic_repair_deferred", round=dynamic["round"],
              attempt=dynamic.get("attempt"), diagnosis=diagnosis)
        return
    errors = validate_repaired_artifacts(repaired.get("test_artifacts"))
    if errors:
        repair_prompt = prompt + "\n\nCorrect only the artifact JSON contract errors: " + json.dumps(errors)
        repaired = call_codex(run, state, "dynamic-test-repair-contract", repair_prompt)
        errors = validate_repaired_artifacts(repaired.get("test_artifacts"))
    if errors:
        save(round_directory(run, state, dynamic["round"]) /
             f"dynamic-repair-contract-errors-attempt-{dynamic['attempt']:02d}.json",
             {"errors": errors})
        event(run, "dynamic_repair_contract_failed", round=dynamic["round"],
              attempt=dynamic["attempt"], errors=errors)
        return
    # Reuse the same editable path. Each attempt already has its own immutable
    # executed source snapshot and digest in dynamic-attempt-NN.json.
    current = discovery.get("test_artifacts", [])
    updated = []
    for i, art in enumerate(repaired["test_artifacts"]):
        prior = current[i] if i < len(current) else {}
        rel = Path(prior.get("path", art["path"]))
        if rel.is_absolute() or ".." in rel.parts or not str(rel).startswith("tests/"):
            raise ValueError(f"unsafe repaired test path {rel}")
        source = (run / rel).resolve()
        source.relative_to((run / "tests").resolve())
        updated.append({**art, "path": str(rel)})
    discovery["test_artifacts"] = updated
    rdir = round_directory(run, state, dynamic["round"])
    plan_path = rdir / "test-plan.json"
    prior_plan = json.loads(plan_path.read_text()) if plan_path.is_file() else {}
    save(plan_path, {"revision": int(prior_plan.get("revision", 0)) + 1,
        "analysis_sha256": hashlib.sha256((rdir / "analysis.json").read_bytes()).hexdigest()
            if (rdir / "analysis.json").is_file() else None,
        "test_artifacts": updated})
    save_round_checkpoint(state, discovery, rdir)
    event(run, "dynamic_test_source_updated", round=dynamic["round"],
          failed_attempt=dynamic["attempt"], artifacts=[x["path"] for x in updated])


def record_dynamic_failure(run, state, rdir, exploration, dynamic, *, block_limit=None):
    """Persist consecutive identical dynamic failures and block repeated rework."""
    path = rdir / "retry-state.json"
    previous = json.loads(path.read_text()) if path.is_file() else {"history": []}
    signature = dynamic_failure_signature(dynamic, run)
    count = (int(previous.get("consecutive_count", 0)) + 1
             if previous.get("last_signature") == signature else 1)
    sources = [{"path": item.get("source_test_file") or item.get("test_file"),
                "sha256": item.get("test_sha256")}
               for item in dynamic.get("results", [])]
    record = {"attempt": dynamic.get("attempt"),
              "dynamic_attempt": f"dynamic-attempt-{int(dynamic['attempt']):02d}.json",
              "signature": signature,
              "source_tests": sources, "consecutive_count": count}
    history = [*previous.get("history", []), record]
    limit = IDENTICAL_DYNAMIC_FAILURE_LIMIT if block_limit is None else int(block_limit)
    blocked = count >= limit
    retry_state = {"schema_version": 1, "status": "BLOCKED" if blocked else "RETRY_ALLOWED",
        "limit": limit, "last_signature": signature,
        "consecutive_count": count, "history": history,
        "blocked_reason": (f"same dynamic failure observed {count} consecutive times" if blocked else None)}
    save(path, retry_state)
    if not blocked:
        return False

    constraint = state["current_constraint"]
    work = constraint_state(state, constraint)
    exploration["status"] = "blocked"
    exploration["retry_block"] = {"round": dynamic.get("round"), "attempt": dynamic.get("attempt"),
        "signature": signature, "reason": retry_state["blocked_reason"],
        "source_tests": sources, "instruction": "Review and correct the checkpoint, then resume with --retry-blocked."}
    work["current_round"] = None
    state["current_round"] = None
    state["current_constraint"] = None
    state["current_stage"] = None
    refresh_run_status(state)
    persist(run, state, "identical_dynamic_failure_blocked", constraint=constraint,
            round=dynamic.get("round"), attempt=dynamic.get("attempt"),
            consecutive_count=count, limit=IDENTICAL_DYNAMIC_FAILURE_LIMIT,
            failure_signature=signature)
    return True


def retry_block_directory(run, constraint, number):
    nested = run / "constraints" / constraint / f"round-{number:02d}"
    return nested if nested.is_dir() else run / f"round-{number:02d}"


def import_manual_test_edits(run, retry_state, plan):
    """Adopt direct edits to the single source file when the plan itself is unchanged."""
    if not isinstance(plan.get("test_artifacts"), list):
        return []
    last_sources = {}
    history = retry_state.get("history", [])
    if history:
        last_sources = {item.get("path"): item.get("sha256")
                        for item in history[-1].get("source_tests", []) if item.get("path")}
    imported = []
    for artifact in plan["test_artifacts"]:
        if not isinstance(artifact, dict) or not isinstance(artifact.get("path"), str):
            continue
        rel = Path(artifact["path"])
        if rel.is_absolute() or ".." in rel.parts or not str(rel).startswith("tests/"):
            continue
        source = (run / rel).resolve()
        try:
            source.relative_to((run / "tests").resolve())
            content_bytes = source.read_bytes()
        except (OSError, ValueError):
            continue
        attempted_sha = last_sources.get(str(rel))
        plan_sha = hashlib.sha256(str(artifact.get("content", "")).encode("utf-8")).hexdigest()
        source_sha = hashlib.sha256(content_bytes).hexdigest()
        if attempted_sha and source_sha != attempted_sha and plan_sha == attempted_sha:
            artifact["content"] = content_bytes.decode("utf-8", errors="replace")
            imported.append({"path": str(rel), "sha256": source_sha})
    if imported:
        plan["revision"] = int(plan.get("revision", 0)) + 1
    return imported


def reopen_blocked_dynamic_retries(run, state):
    """Require an explicit resume flag before retrying a manually reviewed task."""
    reopened = []
    for constraint, work in state.get("constraint_states", {}).items():
        for finding in work.get("finding_queue", []):
            checkpoint = finding.get("submission_workflow", {})
            if checkpoint.get("status") not in {"BLOCKED", "READY_FOR_REVIEW"}:
                continue
            if checkpoint.get("submission_ready"):
                continue
            stage = checkpoint.get("rework_stage") or checkpoint.get("blocked_stage")
            if not stage:
                last = checkpoint.get("last_failure", {}).get("stage")
                stage = "E2E" if last == "E2E" else "REPORT_GENERATION"
            checkpoint["status"] = {"E2E": "E2E_PENDING", "POLICY_RESEARCH": "POLICY_PENDING",
                "REPORT_GENERATION": "REPORT_GENERATION_PENDING", "REPORT_QA": "REPORT_QA_PENDING"}.get(
                    stage, "REPORT_GENERATION_PENDING")
            checkpoint["resume_stage"] = checkpoint["status"]
            checkpoint["blockers"] = []
            checkpoint["rework_used"] = 0
            checkpoint["max_rework_attempts"] = int(checkpoint.get("max_rework_attempts", 2)) + 1
            if checkpoint["status"] == "E2E_PENDING":
                checkpoint["max_e2e_attempts"] = int(checkpoint.get("max_e2e_attempts", 2)) + 1
            checkpoint["retry_released_at"] = stamp()
            finding["submission_workflow"] = checkpoint
            reopened.append({"constraint": constraint, "candidate": finding.get("id"),
                             "stage": checkpoint["status"]})
            rdir = round_directory(run, {**state, "current_constraint": constraint},
                                   int(checkpoint.get("round", 0)))
            save_submission_checkpoint(run, state, submission_checkpoint_path(rdir), checkpoint,
                                       "blocked_submission_retry_released")
        for item in work.get("exploration_queue", []):
            block = item.get("retry_block")
            if item.get("status") != "blocked" or not isinstance(block, dict):
                continue
            number = int(block["round"])
            retry_path = retry_block_directory(run, constraint, number) / "retry-state.json"
            retry_state = json.loads(retry_path.read_text()) if retry_path.is_file() else {}
            plan_path = retry_path.parent / "test-plan.json"
            if plan_path.is_file():
                plan = json.loads(plan_path.read_text())
                imported = import_manual_test_edits(run, retry_state, plan)
                if imported:
                    save(plan_path, plan)
                    event(run, "manual_test_source_edits_imported", constraint=constraint,
                          round=number, artifacts=imported)
            retry_state.update({"status": "REVIEW_RELEASED", "last_signature": None,
                                "consecutive_count": 0, "blocked_reason": None,
                                "released_at": stamp()})
            save(retry_path, retry_state)
            item["status"] = "in_progress"
            item.pop("retry_block", None)
            work["current_round"] = number
            reopened.append({"constraint": constraint, "round": number, "exploration_id": item.get("id")})
    if reopened:
        refresh_run_status(state)
        persist(run, state, "blocked_dynamic_retries_reopened", tasks=reopened)
    return reopened


def finish_round(run, state, round_no, exploration, discovery, dynamic, review):
    work = constraint_state(state)
    dataset_mode = bool(state.get("dataset_mode"))
    dataset_unverified = bool(state.get("dataset_mode")) and (
        review.get("classification") == "UNVERIFIED" and not result_evidence_valid(dynamic))
    if not result_evidence_valid(dynamic) and not dataset_unverified:
        raise RuntimeError("A round cannot finish before its candidate-specific dynamic differential passes")
    review_errors = validate_review(review, Path(state["target"]), dataset_mode=dataset_mode)
    if review_errors:
        raise RuntimeError("Semantic review contract invalid: " + "; ".join(review_errors))
    required = ("candidate_id", "classification", "defect_status", "security_status",
                "effect_observed", "positive_control_passed",
                "negative_control_passed", "positive_effect_observed", "negative_effect_observed",
                "negative_effect_blocked", "authorization_semantics", "evidence",
                "coverage_updates", "next_explorations")
    missing = [x for x in required if x not in review]
    if missing:
        raise RuntimeError(f"Semantic review missing fields: {missing}")
    target = Path(state["target"])
    evidence_errors = check_evidence(review.get("evidence"), target, "review")
    if evidence_errors:
        raise RuntimeError("Semantic review source evidence invalid: " + "; ".join(evidence_errors))
    if review["classification"] not in ("CONFIRMED", "REJECTED", "UNVERIFIED", "KNOWN"):
        review["classification"] = "UNVERIFIED"
    if review.get("defect_status") not in ("DEFECT", "NO_DEFECT", "UNVERIFIED"):
        review["defect_status"] = "UNVERIFIED"
    if review.get("security_status") not in ("VULNERABILITY", "NON_SECURITY", "UNVERIFIED", "KNOWN"):
        review["security_status"] = "UNVERIFIED"
    if (not dataset_mode and review["classification"] == "CONFIRMED"
            and review["security_status"] != "VULNERABILITY"):
        review["classification"] = "UNVERIFIED"
    if review["security_status"] in ("VULNERABILITY", "NON_SECURITY") and review["defect_status"] != "DEFECT":
        review["security_status"] = "UNVERIFIED"
    positive_effect = dynamic.get("control_effects", {}).get("positive", "UNKNOWN")
    negative_effect = dynamic.get("control_effects", {}).get("negative", "UNKNOWN")
    if dataset_mode and review["classification"] == "CONFIRMED":
        if not dataset_confirmation_valid(review, dynamic):
            review["classification"] = "UNVERIFIED"
            review.setdefault("completion_blockers", []).append(
                "dataset confirmation requires a source-supported defect and an executed PoC trigger")
    elif not dataset_mode and review["classification"] == "CONFIRMED" and not all(
            (positive_effect == "OBSERVED", negative_effect == "OBSERVED",
             review.get("effect_observed"), review.get("positive_effect_observed"),
             review.get("negative_effect_observed"), not review.get("negative_effect_blocked"),
             review.get("positive_control_passed"),
             review.get("negative_control_passed"), result_evidence_valid(dynamic))):
        review["classification"] = "UNVERIFIED"
        review.setdefault("completion_blockers", []).append(
            "confirmation requires separate positive and unauthorized-negative effect observations")
    if not dataset_mode and review["classification"] == "REJECTED" and not (
            positive_effect == "OBSERVED" and negative_effect == "BLOCKED"
            and review.get("positive_effect_observed") and not review.get("effect_observed")
            and not review.get("negative_effect_observed") and review.get("negative_effect_blocked")
            and review.get("positive_control_passed") and review.get("negative_control_passed")
            and result_evidence_valid(dynamic)):
        review["classification"] = "UNVERIFIED"
        review.setdefault("completion_blockers", []).append(
            "rejection requires an observed authorized positive effect and blocked unauthorized negative effect")
    if dataset_unverified:
        review["classification"] = "UNVERIFIED"
        review["defect_status"] = "UNVERIFIED"
        review["security_status"] = "UNVERIFIED"
        review.setdefault("completion_blockers", []).append(
            "Dataset candidate retained without a valid dynamic differential")
    if not result_evidence_valid(dynamic) or not review.get("next_explorations"):
        review["classification"] = "UNVERIFIED"
        review.setdefault("completion_blockers", []).append("dynamic result or feedback expansion missing")
    rdir = round_directory(run, state, round_no)
    # Canonical stage artifacts avoid a duplicate combined discovery file in new runs.
    # Legacy discovery.json remains readable and is retained for older runs.
    if is_new_format_round(state, rdir):
        save_round_checkpoint(state, discovery, rdir)
    else:
        save(rdir / "discovery.json", discovery)
        save(rdir / "test-plan.json", {"artifacts": [
             {"path": item.get("path"), "purpose": item.get("purpose"),
              "sha256": hashlib.sha256(item.get("content", "").encode()).hexdigest()}
             for item in discovery.get("test_artifacts", [])]})
    retry_state_path = rdir / "retry-state.json"
    if retry_state_path.is_file():
        retry_state = json.loads(retry_state_path.read_text())
        retry_state.update({"status": "COMPLETED", "completed_attempt": dynamic.get("attempt"),
                            "completed_at": stamp()})
        save(retry_state_path, retry_state)
    review["dynamic_attempt"] = dynamic.get("attempt")
    review["round"] = round_no
    review_bindings = current_review_bindings(state, rdir, dynamic)
    if review_bindings is not None:
        review["evidence_bindings"] = review_bindings
    candidate = next((c for c in discovery["discovery"]["candidates"]
                      if c["candidate_id"] == discovery["analysis"]["candidate_id"]),
                     discovery["discovery"]["candidates"][0])
    constraint = state["current_constraint"]
    report = None
    submission_workflow = {"status": "NOT_APPLICABLE"}
    if review["classification"] == "CONFIRMED":
        report = render_confirmed_report(run, state, constraint, round_no, discovery, dynamic, review, rdir)
        save(rdir / "review.json", review)
        if state.get("dataset_mode"):
            submission_workflow = {"status": "LOCALLY_CONFIRMED_DATASET",
                                   "dataset_mode": True, "e2e_status": "SKIPPED_BY_DATASET_POLICY"}
        else:
            submission_workflow = run_confirmed_candidate_pipeline(
                run, state, rdir, discovery, dynamic, review)
        review.update({"lifecycle_status": submission_workflow.get("status", "BLOCKED"),
            "internal_report": str(report.relative_to(run)),
            "submission_report": submission_workflow.get("submission_report"),
            "poc": submission_workflow.get("poc"),
            "report_qa_status": submission_workflow.get("report_qa_status", "NOT_RUN"),
            "submission_qa_status": submission_workflow.get("submission_qa_status", "NOT_RUN"),
            "submission_blockers": submission_workflow.get("blockers", [])})
        if submission_workflow.get("status") in {"SUBMISSION_READY", "READY_FOR_REVIEW", "BLOCKED"}:
            resolve_rework_requests(run, {"constraint": constraint, "id": candidate["candidate_id"]},
                                    submission_workflow)
    save(rdir / "review.json", review)
    test_sources = [{"path": item.get("path"),
                     "sha256": hashlib.sha256(item.get("content", "").encode()).hexdigest()}
                    for item in discovery.get("test_artifacts", [])]
    analysis_name = "analysis.json" if is_new_format_round(state, rdir) else "discovery.json"
    analysis_path = rdir / analysis_name
    analysis_record = json.loads(analysis_path.read_text())
    plan_record = json.loads((rdir / "test-plan.json").read_text())
    save(rdir / "result.json", {"schema_version": 3, "round": round_no,
         "constraint": state["current_constraint"], "candidate_id": discovery["analysis"]["candidate_id"],
         "target_commit": state.get("target_commit"),
         "analysis": {"path": analysis_name, "sha256": hashlib.sha256(
             analysis_path.read_bytes()).hexdigest()},
         "analysis_revision": analysis_record.get("analysis_revision"),
         "test_plan": {"path": "test-plan.json", "sha256": hashlib.sha256(
             (rdir / "test-plan.json").read_bytes()).hexdigest(), "sources": test_sources},
         "test_plan_revision": plan_record.get("revision"),
         "dynamic_result": {"path": "dynamic-result.json", "sha256": hashlib.sha256(
             (rdir / "dynamic-result.json").read_bytes()).hexdigest()},
         "review": {"path": "review.json", "sha256": hashlib.sha256(
             (rdir / "review.json").read_bytes()).hexdigest()},
         "retry_state": ({"path": "retry-state.json", "sha256": hashlib.sha256(
             retry_state_path.read_bytes()).hexdigest()} if retry_state_path.is_file() else None),
         "finding_report": str(report.relative_to(run)) if report else None,
         "internal_report": str(report.relative_to(run)) if report else None,
         "submission_report": submission_workflow.get("submission_report"),
         "poc": submission_workflow.get("poc"),
         "lifecycle_status": submission_workflow.get("status", "NOT_APPLICABLE"),
         "dynamic_attempt": dynamic.get("attempt"), "evidence_valid": result_evidence_valid(dynamic),
         "classification": review.get("classification"), "defect_status": review.get("defect_status"),
         "security_status": review.get("security_status")})
    fp = fingerprint(state["project"], constraint, candidate)
    if fp not in work["fingerprints"]:
        work["fingerprints"].append(fp)
        finding = {
            "id": candidate["candidate_id"], "fingerprint": fp,
            "constraint": constraint, "mechanism_key": candidate.get("mechanism_key"),
            "related_constraints": candidate.get("related_constraints", []),
            "priority": int(candidate.get("priority", 50)),
            "status": review["classification"], "evidence": candidate.get("evidence", []),
            "dynamic_result": str((rdir / "dynamic-result.json").relative_to(run)),
            "discovery": str((rdir / ("analysis.json" if is_new_format_round(state, rdir)
                               else "discovery.json")).relative_to(run)),
            "report": str(report.relative_to(run)) if report else None,
            "internal_report": str(report.relative_to(run)) if report else None,
            "submission_report": submission_workflow.get("submission_report"),
            "poc": submission_workflow.get("poc"),
            "lifecycle_status": submission_workflow.get("status", "NOT_APPLICABLE"),
            "submission_workflow": submission_workflow,
            "review": review
        }
        if state.get("dataset_mode") and finding["status"] == "UNVERIFIED":
            finding["verification_attempted"] = True
            finding["verification_reason"] = (review.get("failure_category")
                or "PRODUCT_SEMANTICS_UNCLEAR")
        existing = next((x for x in work["finding_queue"] if x["fingerprint"] == fp), None)
        if existing is None:
            existing = next((x for x in work["finding_queue"]
                if x.get("id") == candidate["candidate_id"]
                and x.get("lifecycle_status") == "REWORK_REQUIRED"), None)
        if existing is not None:
            if existing.get("fingerprint") != fp:
                work["fingerprints"] = [value for value in work.get("fingerprints", [])
                                        if value != existing.get("fingerprint")]
            existing.update(finding)
        else:
            work["finding_queue"].append(finding)
            existing = finding
        if state.get("dataset_mode"):
            bundle = export_dataset_candidate(run, state, finding, discovery, dynamic, review, rdir)
            finding["dataset_artifacts"] = bundle
            existing["dataset_artifacts"] = bundle
            save(Path(run) / bundle["finding"], {**existing,
                "repository": state["dataset_mode"].get("repository"),
                "revision": state["dataset_mode"].get("revision", state.get("target_commit")),
                "classification": review.get("classification"),
                "report": bundle["report"], "trajectory": bundle["trajectory"]})
        if submission_workflow.get("status") == "REWORK_REQUIRED":
            work["fingerprints"] = [value for value in work.get("fingerprints", []) if value != fp]
        if exploration.get("kind") == "external_rework":
            outcome = submission_workflow if review["classification"] == "CONFIRMED" else {
                "status": review["classification"], "blockers": review.get("completion_blockers", [])}
            resolve_rework_requests(run, {"constraint": constraint, "id": candidate["candidate_id"]}, outcome)
    else:
        work["deduplicated_candidates"].append({"id": candidate["candidate_id"], "fingerprint": fp,
            "duplicate_of": next((x for x in work.get("history_index", []) if x.get("fingerprint") == fp), None),
            "round": round_no})
        event(run, "finding_deduplicated", candidate=candidate["candidate_id"], fingerprint=fp)
    for item in review.get("coverage_updates", []):
        key = f"{constraint}:{item.get('boundary', 'unknown')}"
        work["coverage"][key] = {"status": item.get("status", "PARTIAL"),
            "boundary": item.get("boundary", "unknown"),
            "evidence": item.get("evidence", ""), "round": round_no}
    for item in work["exploration_queue"]:
        if item.get("id") == exploration["id"]:
            item["status"] = "explored"
            break
    added, queue_merges = add_feedback_explorations(
        work, review.get("next_explorations", []), round_no)
    progress_delta = update_round_progress(work, discovery, dynamic, review, round_no)
    for finding in work["finding_queue"]:
        if (not state.get("dataset_mode")
                and finding.get("status") in ("PENDING", "UNVERIFIED")
                and int(finding.get("priority", 50)) >= HIGH_PRIORITY_THRESHOLD
                and not finding.get("verification_attempted")
                and not any(x.get("kind") == "candidate_verification"
                            and x.get("candidate_id") == finding.get("id")
                            and x.get("status") in ("open", "in_progress")
                            for x in work["exploration_queue"])):
            added_verify, verify_merges = add_feedback_explorations(work, [{
                "question": "Prioritize independent verification of high-priority candidate "
                    + str(finding.get("id")) + " across its delegated execution boundary.",
                "boundary": finding.get("mechanism_key", "candidate-verification"),
                "priority": int(finding.get("priority", 50)), "kind": "candidate_verification",
                "candidate_id": finding.get("id")}], round_no)
            added += added_verify
            queue_merges.extend(verify_merges)
    if exploration.get("kind") == "candidate_verification":
        linked = next((x for x in work["finding_queue"] if x.get("id") == exploration.get("candidate_id")), None)
        if linked:
            linked["verification_attempted"] = True
            linked["verification_round"] = round_no
    if queue_merges:
        event(run, "exploration_items_merged", merges=queue_merges)
    record = {"round": round_no, "exploration_id": exploration["id"],
        "candidate_id": discovery["analysis"]["candidate_id"], "fingerprint": fp, "constraint": constraint,
        "discovery_contract": "passed", "dynamic_passed": result_evidence_valid(dynamic),
        "reported_test_count": dynamic["total_reported_tests"],
        "classification": review["classification"],
        "progress_delta": progress_delta,
        "next_explorations_added": added,
        "next_explorations_merged": len(queue_merges)}
    state["rounds"].append(record)
    work["rounds"].append(record)
    work["current_round"] = None
    state["current_round"] = None
    state["current_constraint"] = None
    state["current_stage"] = None
    state["run_status"] = "CONTINUE"
    refresh_confirmed_report_index(run, state)
    persist(run, state, "round_finished", **record)


def run_pending_submission_workflow(run, state, finding):
    """Resume one report pipeline job from its round artifacts and checkpoint."""
    constraint = finding["constraint"]
    checkpoint = finding.get("submission_workflow", {})
    round_no = int(checkpoint.get("round", 0))
    state["current_constraint"], state["current_round"] = constraint, round_no
    state["current_stage"] = None
    rdir = round_directory(run, state, round_no)
    discovery_file = rdir / ("analysis.json" if (rdir / "analysis.json").is_file() else "discovery.json")
    discovery = json.loads(discovery_file.read_text())
    plan_path = rdir / "test-plan.json"
    if plan_path.is_file():
        discovery["test_artifacts"] = json.loads(plan_path.read_text()).get("test_artifacts", [])
    dynamic = json.loads((rdir / "dynamic-result.json").read_text())
    review = json.loads((rdir / "review.json").read_text())
    result = run_confirmed_candidate_pipeline(run, state, rdir, discovery, dynamic, review)
    finding["submission_workflow"] = result
    finding["lifecycle_status"] = result.get("status")
    finding["submission_report"] = result.get("submission_report")
    finding["poc"] = result.get("poc")
    review.update({"lifecycle_status": result.get("status"),
        "submission_report": result.get("submission_report"), "poc": result.get("poc"),
        "report_qa_status": result.get("report_qa_status", "NOT_RUN"),
        "submission_qa_status": result.get("submission_qa_status", "NOT_RUN"),
        "submission_blockers": result.get("blockers", [])})
    save(rdir / "review.json", review)
    if result.get("status") in {"SUBMISSION_READY", "READY_FOR_REVIEW", "BLOCKED"}:
        resolve_rework_requests(run, finding, result)
    result_path = rdir / "result.json"
    if result_path.is_file():
        record = json.loads(result_path.read_text())
        record.update({"submission_report": result.get("submission_report"), "poc": result.get("poc"),
                       "lifecycle_status": result.get("status")})
        save(result_path, record)
    state["current_constraint"], state["current_round"], state["current_stage"] = None, None, None
    refresh_confirmed_report_index(run, state)
    persist(run, state, "candidate_submission_workflow_resumed", constraint=constraint,
            candidate=finding.get("id"), status=result.get("status"))
    return result


def rework_request_file(run):
    return Path(run) / "batch-review" / "rework-requests.json"


def queue_source_reanalysis(run, state, constraint, candidate_id, reason, missing_evidence,
                            *, candidate=None, finding=None, request_id=None):
    """Return one finding to the ordinary mining queue without root-cause grouping."""
    work = constraint_state(state, constraint)
    if candidate:
        fingerprint_value = fingerprint(state["project"], constraint, candidate)
        work["fingerprints"] = [x for x in work.get("fingerprints", []) if x != fingerprint_value]
    if finding is not None:
        finding["lifecycle_status"] = "REWORK_REQUIRED"
        finding["submission_workflow"] = {**finding.get("submission_workflow", {}),
            "status": "REWORK_REQUIRED", "rework_request_id": request_id,
            "rework_stage": "SOURCE_ANALYSIS", "blockers": list(missing_evidence or [])}
    request_id = request_id or f"source-analysis:{candidate_id}:{state.get('current_round', 'resume')}"
    question = (f"Reanalyze candidate {candidate_id} after independent review. Reason: {reason}. "
        f"Missing evidence to establish: {json.dumps(missing_evidence or [], ensure_ascii=False)}")
    return add_feedback_explorations(work, [{"question": question,
        "boundary": f"external-rework:{request_id}", "priority": 100,
        "kind": "external_rework", "candidate_id": candidate_id}],
        int(state.get("budget", {}).get("rounds_started", 0)))


def update_rework_request(run, request, status):
    request["status"] = status
    request["updated_at"] = stamp()
    path = rework_request_file(run)
    payload = json.loads(path.read_text()) if path.is_file() else {"items": []}
    for item in payload.get("items", []):
        if item.get("request_id") == request.get("request_id"):
            item.update(request)
    save(path, payload)
    manifest_path = Path(run) / "batch-review" / "manifest.json"
    if manifest_path.is_file():
        manifest = json.loads(manifest_path.read_text())
        for item in manifest.get("rework_requests", []):
            if item.get("request_id") == request.get("request_id"):
                item.update(request)
        for row in manifest.get("findings", []):
            if row.get("batch_key") == request.get("batch_key"):
                row["rework_request"] = request
        save(manifest_path, manifest)


def ingest_rework_requests(run, state):
    """Turn review handbacks into resumable mining work exactly once."""
    path = rework_request_file(run)
    if not path.is_file():
        return 0
    payload = json.loads(path.read_text())
    findings = {f"{finding.get('constraint', constraint)}:{finding.get('id', finding.get('fingerprint', 'unknown'))}": finding
        for constraint, work in state.get("constraint_states", {}).items()
        for finding in work.get("finding_queue", [])}
    queued = 0
    for request in payload.get("items", []):
        if request.get("status") != "OPEN":
            continue
        finding = findings.get(request.get("batch_key"))
        if finding is None:
            request["status"] = "BLOCKED"
            request["blocker"] = "candidate is no longer present in the mining finding queue"
            update_rework_request(run, request, "BLOCKED")
            continue
        stage = request.get("rework_stage")
        if stage == "SOURCE_ANALYSIS":
            queue_source_reanalysis(run, state, finding.get("constraint"), finding.get("id"),
                request.get("reason"), request.get("missing_evidence", []), finding=finding,
                request_id=request.get("request_id"))
            request["status"] = "IN_PROGRESS"
            request["queued_at"] = stamp()
            update_rework_request(run, request, "IN_PROGRESS")
            persist(run, state, "source_analysis_rework_queued", candidate=request["batch_key"],
                    request_id=request.get("request_id"))
            queued += 1
            continue
        round_no = int(finding.get("submission_workflow", {}).get("round", 0))
        state["current_constraint"], state["current_round"] = finding.get("constraint"), round_no
        workflow_path = round_directory(run, state, round_no) / "submission-workflow.json"
        workflow = json.loads(workflow_path.read_text()) if workflow_path.is_file() else dict(finding.get("submission_workflow", {}))
        used = int(workflow.get("rework_used", 0))
        rework_limit = int(workflow.get("max_rework_attempts", 2))
        if used >= rework_limit:
            request["status"] = "BLOCKED"
            request["blocker"] = "bounded independent-review rework budget exhausted"
            update_rework_request(run, request, "BLOCKED")
            continue
        if stage == "E2E":
            base_limit = int(workflow.get("initial_max_e2e_attempts", workflow.get("max_e2e_attempts", 2)))
            max_allowed = base_limit + rework_limit
            if int(workflow.get("e2e_attempts", 0)) >= int(workflow.get("max_e2e_attempts", base_limit)):
                workflow["max_e2e_attempts"] = min(max_allowed, int(workflow.get("max_e2e_attempts", base_limit)) + 1)
            workflow.update({"status": "E2E_PENDING", "resume_stage": "E2E_PENDING"})
        elif stage == "REPORT_GENERATION":
            workflow.update({"status": "REPORT_GENERATION_PENDING", "resume_stage": "REPORT_GENERATION_PENDING"})
        elif stage == "POLICY_RESEARCH":
            workflow.update({"status": "E2E_PENDING" if not workflow.get("e2e_status") == "PASSED" else "POLICY_PENDING",
                             "resume_stage": "POLICY_RESEARCH", "force_policy_research": True})
        else:
            request["status"] = "BLOCKED"
            request["blocker"] = f"unsupported rework stage: {stage}"
            update_rework_request(run, request, "BLOCKED")
            continue
        workflow["blockers"] = []
        workflow["rework_used"] = used + 1
        workflow.setdefault("attempts", []).append({"stage": "INDEPENDENT_REVIEW_REWORK",
            "request_id": request.get("request_id"), "reason": request.get("reason")})
        save(workflow_path, workflow)
        finding["submission_workflow"] = workflow
        request["status"] = "IN_PROGRESS"
        request["queued_at"] = stamp()
        update_rework_request(run, request, "IN_PROGRESS")
        queued += 1
    if queued:
        persist(run, state, "independent_review_rework_queued", requests=queued)
    return queued


def resolve_rework_requests(run, finding, outcome=None):
    path = rework_request_file(run)
    if not path.is_file():
        return
    payload = json.loads(path.read_text())
    changed = False
    for request in payload.get("items", []):
        if request.get("batch_key") == f"{finding.get('constraint')}:{finding.get('id')}" and request.get("status") == "IN_PROGRESS":
            blocked = (outcome or {}).get("status") in {"BLOCKED", "READY_FOR_REVIEW"}
            request.update({"status": "BLOCKED" if blocked else "RESOLVED",
                            "outcome": (outcome or {}).get("status", "RESOLVED"),
                            "blocker": "; ".join((outcome or {}).get("blockers", [])) or None,
                            "resolved_at": stamp()})
            changed = True
    if changed:
        save(path, payload)
        manifest_path = Path(run) / "batch-review" / "manifest.json"
        if manifest_path.is_file():
            manifest = json.loads(manifest_path.read_text())
            resolved = {x.get("request_id"): x for x in payload.get("items", [])}
            manifest["rework_requests"] = [resolved.get(x.get("request_id"), x)
                                            for x in manifest.get("rework_requests", [])]
            for row in manifest.get("findings", []):
                if row.get("batch_key") == f"{finding.get('constraint')}:{finding.get('id')}":
                    row["rework_request"] = resolved.get(row.get("rework_request", {}).get("request_id"), row.get("rework_request"))
            save(manifest_path, manifest)


def revise_source_analysis(run, state, exploration, rdir, gap, instruction, *, resolve_gap=True):
    prompt = (round_prompt(state, exploration,
              dataset_path_probe=bool(state.get("dataset_mode"))) + "\n" + instruction + " "
              + json.dumps(gap, ensure_ascii=False))
    revised = attach_baseline(state, call_codex(run, state, "source-analysis-revision", prompt))
    errors = validate_discovery(revised, Path(state["target"]),
                                [state["current_constraint"]], require_tests=False,
                                allow_no_candidate=bool(state.get("dataset_mode")),
                                allow_missing_validation_intent=bool(state.get("dataset_mode")))
    if errors and state.get("dataset_mode"):
        repaired_revision = call_codex(run, state, "source-analysis-revision-repair",
            prompt + "\nReturn the complete source-analysis object. Correct only these contract errors, "
            "keep discovery.candidates as an array, and recheck every cited claim: "
            + json.dumps(errors, ensure_ascii=False))
        revised = attach_baseline(state, repaired_revision)
        errors = validate_discovery(revised, Path(state["target"]),
            [state["current_constraint"]], require_tests=False,
            allow_no_candidate=True, allow_missing_validation_intent=True)
    if errors:
        save(rdir / "analysis-revision-errors.json", {"errors": errors})
        set_stage_status(state, "source-analysis-revision", "FAILED",
                         failure_category="ANALYSIS_CONTRACT", errors=errors)
        persist(run, state, "source_analysis_contract_failed", errors=errors)
        raise RuntimeError("Revised source analysis contract failed: " + "; ".join(errors))
    save_round_checkpoint(state, revised, rdir)
    if resolve_gap:
        resolve_analysis_gap(rdir, analysis_checkpoint_path(state, rdir))
    return revised


def prepare_round_discovery(run, state, work, exploration, n, rdir):
    discovery_path = rdir / "discovery.json"
    if discovery_path.is_file():
        discovery = json.loads(discovery_path.read_text())
        gap_path = rdir / "analysis-gap.json"
        gap = json.loads(gap_path.read_text()) if gap_path.is_file() else {}
        if gap.get("status") == "OPEN":
            revised = revise_source_analysis(run, state, exploration, rdir, gap,
                "Resume source-analysis revision for this recorded gap. Return analysis only, "
                "without test source. Recheck every claim against target source:", resolve_gap=False)
            if is_dataset_no_candidate(state, revised):
                set_stage_status(state, "source-analysis-revision", "SUCCEEDED",
                                 outcome="NO_CANDIDATE")
                save_round_checkpoint(state, revised, rdir)
                save(rdir / "no-candidate.json", {
                    "round": state.get("current_round"),
                    "constraint": state.get("current_constraint"),
                    "exploration_id": exploration.get("id"),
                    "reason": revised["discovery"].get("no_candidate_reason")
                        or "No candidate was returned for this source path."})
                persist(run, state, "dataset_path_no_candidate",
                    round=state.get("current_round"),
                    constraint=state.get("current_constraint"),
                    exploration=exploration.get("id"))
                return revised, {"dataset_no_candidate": True}
            generated_tests = call_codex(run, state, "test-generation-after-analysis-revision",
                                         test_generation_prompt(state, revised))
            if generated_tests.get("needs_analysis"):
                save_analysis_gap(rdir, generated_tests)
                if state.get("dataset_mode"):
                    revised["test_artifacts"] = []
                    return revised, {"analysis_gap": generated_tests}
                raise RuntimeError("Test designer still reports an unresolved analysis gap")
            artifacts = generated_tests.get("test_artifacts", [])
            errors = validate_repaired_artifacts(artifacts)
            if errors:
                generated_tests = call_codex(run, state, "test-generation-repair",
                    test_generation_prompt(state, revised) +
                    "\nCorrect only these test artifact contract errors: " + json.dumps(errors))
                artifacts = generated_tests.get("test_artifacts", [])
                errors = validate_repaired_artifacts(artifacts)
            if errors:
                set_stage_status(state, "test-generation", "FAILED",
                                 failure_category="TEST_CONTRACT", errors=errors)
                persist(run, state, "test_generation_contract_failed", errors=errors)
                raise RuntimeError("Test generation contract failed: " + "; ".join(errors))
            revised["test_artifacts"] = artifacts
            save_round_checkpoint(state, revised, rdir)
            resolve_analysis_gap(rdir, analysis_checkpoint_path(state, rdir))
            discovery = revised
    else:
        try:
            analysis_path = analysis_checkpoint_path(state, rdir)
            if analysis_path.is_file():
                discovery = json.loads(analysis_path.read_text())
            else:
                generated = call_codex(run, state, "source-analysis",
                    round_prompt(state, exploration, dataset_path_probe=bool(state.get("dataset_mode"))))
                discovery = attach_baseline(state, generated)
            allow_no_candidate = bool(state.get("dataset_mode"))
            errors = validate_discovery(discovery, Path(state["target"]),
                [state["current_constraint"]], require_tests=False,
                allow_no_candidate=allow_no_candidate,
                allow_missing_validation_intent=allow_no_candidate)
            if errors:
                generated = call_codex(run, state, "source-analysis-repair",
                    round_prompt(state, exploration, dataset_path_probe=allow_no_candidate) +
                    "\nCorrect only these analysis contract errors and recheck the cited source: " +
                    json.dumps(errors))
                discovery = attach_baseline(state, generated)
                errors = validate_discovery(discovery, Path(state["target"]),
                    [state["current_constraint"]], require_tests=False,
                    allow_no_candidate=allow_no_candidate,
                    allow_missing_validation_intent=allow_no_candidate)
            if errors:
                set_stage_status(state, "source-analysis", "FAILED",
                                 failure_category="ANALYSIS_CONTRACT", errors=errors)
                persist(run, state, "source_analysis_contract_failed", errors=errors)
                raise RuntimeError("Source analysis contract failed: " + "; ".join(errors))
            save_round_checkpoint(state, discovery, rdir)
            if is_dataset_no_candidate(state, discovery):
                set_stage_status(state, "source-analysis", "SUCCEEDED", outcome="NO_CANDIDATE")
                save(rdir / "no-candidate.json", {
                    "round": n, "constraint": state["current_constraint"],
                    "exploration_id": exploration.get("id"),
                    "reason": discovery["discovery"].get("no_candidate_reason")
                        or "No candidate was returned for this source path."})
                persist(run, state, "dataset_path_no_candidate", round=n,
                    constraint=state["current_constraint"], exploration=exploration.get("id"))
                return discovery, {"dataset_no_candidate": True}
            plan_path = rdir / "test-plan.json"
            plan = json.loads(plan_path.read_text()) if plan_path.is_file() else {}
            analysis_sha = hashlib.sha256(analysis_path.read_bytes()).hexdigest()
            gap_path = rdir / "analysis-gap.json"
            gap = json.loads(gap_path.read_text()) if gap_path.is_file() else {}
            if gap.get("status") == "OPEN":
                discovery = revise_source_analysis(run, state, exploration, rdir, gap,
                    "Resume source-analysis revision for this recorded gap. Return analysis only, "
                    "without test source. Recheck every claim against target source:")
                analysis_path = analysis_checkpoint_path(state, rdir)
                analysis_sha = hashlib.sha256(analysis_path.read_bytes()).hexdigest()
                mark_test_plan_stale(rdir, "source analysis revised after an unresolved gap")
            plan_is_current = (plan.get("analysis_sha256") == analysis_sha
                               and plan.get("status") != "STALE"
                               and isinstance(plan.get("test_artifacts"), list)
                               and bool(plan.get("test_artifacts")))
            if plan_is_current:
                artifacts = plan["test_artifacts"]
            else:
                generated_tests = call_codex(run, state, "test-generation",
                                             test_generation_prompt(state, discovery))
                if generated_tests.get("needs_analysis"):
                    save_analysis_gap(rdir, generated_tests)
                    mark_test_plan_stale(rdir, "test generation reported a source-analysis gap")
                    discovery = revise_source_analysis(run, state, exploration, rdir, generated_tests,
                        "This is a source-analysis revision. The test designer identified this gap; "
                        "resolve it from target source and return analysis only, without test source:")
                    generated_tests = call_codex(run, state, "test-generation-after-analysis-revision",
                                                 test_generation_prompt(state, discovery))
                    if generated_tests.get("needs_analysis"):
                        save_analysis_gap(rdir, generated_tests)
                        if state.get("dataset_mode"):
                            discovery["test_artifacts"] = []
                            return discovery, {"analysis_gap": generated_tests}
                        raise RuntimeError("Test designer still reports an unresolved analysis gap")
                artifacts = generated_tests.get("test_artifacts", [])
                errors = validate_repaired_artifacts(artifacts)
                if errors:
                    generated_tests = call_codex(run, state, "test-generation-repair",
                        test_generation_prompt(state, discovery) +
                        "\nCorrect only these test artifact contract errors: " + json.dumps(errors))
                    artifacts = generated_tests.get("test_artifacts", [])
                    errors = validate_repaired_artifacts(artifacts)
                if errors:
                    set_stage_status(state, "test-generation", "FAILED",
                                     failure_category="TEST_CONTRACT", errors=errors)
                    persist(run, state, "test_generation_contract_failed", errors=errors)
                    raise RuntimeError("Test generation contract failed: " + "; ".join(errors))
                plan = {"revision": int(plan.get("revision", 0)) + 1,
                        "analysis_sha256": hashlib.sha256(analysis_path.read_bytes()).hexdigest(),
                        "test_artifacts": artifacts}
                save(plan_path, plan)
            discovery["test_artifacts"] = artifacts
            save_round_checkpoint(state, discovery, rdir)
        except CodexCallError as exc:
            if exc.artifact_created:
                raise
            failed_constraint = state.get("current_constraint")
            # Keep the checkpoint if an earlier stage completed. On resume the
            # orchestrator reuses its analysis/test-plan and retries only the
            # stage whose model call produced no artifact.
            has_stage_checkpoint = any((rdir / name).is_file()
                                      for name in ("analysis.json", "discovery.json", "test-plan.json"))
            refunded = (False if has_stage_checkpoint else
                        refund_unproductive_round(state, work, exploration, n, str(exc)))
            if not refunded:
                if has_stage_checkpoint:
                    state["current_stage"] = None
                    state["run_status"] = "CONTINUE"
                    persist(run, state, "stage_call_failed_checkpoint_preserved",
                            round=n, constraint=failed_constraint,
                            log=str(exc.stderr_path.relative_to(run)))
                    return None, {"codex_unavailable_constraint": failed_constraint}
                raise RuntimeError("Cannot refund no-artifact Codex call: round state changed") from exc
            defer_constraint_once(state, failed_constraint)
            event(run, "discovery_no_artifact", constraint=failed_constraint,
                exploration_id=exploration["id"], round=n,
                log=str(exc.stderr_path.relative_to(run)), output=str(exc.output_path.relative_to(run)),
                round_refunded=True, codex_call_retained=True)
            persist(run, state, "discovery_no_artifact", round=n,
                exploration=exploration["id"], log=str(exc.stderr_path.relative_to(run)))
            return None, {"codex_unavailable_constraint": failed_constraint}
    # Separate the cumulative editable test plan from its immutable attempt snapshots.
    if discovery.get("test_artifacts") and not (rdir / "test-plan.json").is_file():
        save(rdir / "test-plan.json", {"revision": 1, "test_artifacts": discovery["test_artifacts"]})
    dataset_contract = bool(state.get("dataset_mode"))
    errors = validate_discovery(discovery, Path(state["target"]),
        [state["current_constraint"]], allow_missing_validation_intent=dataset_contract)
    if errors:
        repair_prompt = round_prompt(state, exploration) + (
            "\nPrevious JSON failed these machine evidence checks. Correct only the output shape/citations, "
            "reinspect source, and return corrected JSON. Errors: " + json.dumps(errors)
        )
        discovery = attach_baseline(state, call_codex(run, state, "discovery-repair", repair_prompt))
        save_round_checkpoint(state, discovery, rdir)
        errors = validate_discovery(discovery, Path(state["target"]),
            [state["current_constraint"]], allow_missing_validation_intent=dataset_contract)
    if errors:
        save(rdir / "contract-errors.json", {"errors": errors})
        set_stage_status(state, "discovery-validation", "FAILED",
                         failure_category="ANALYSIS_CONTRACT", errors=errors)
        state["run_status"] = "BLOCKED"
        persist(run, state, "contract_failed", errors=errors)
        raise RuntimeError("Discovery output failed the evidence contract")
    sync_round_test_artifacts(run, state, discovery, n, rdir)
    record_discovery(run, state, discovery, n)
    if is_new_format_round(state, rdir):
        discovery_path.unlink(missing_ok=True)
    else:
        save(discovery_path, discovery)
    persist(run, state, "discovery_recorded", round=n, constraint=state["current_constraint"])
    return discovery, None


def dataset_unverified_review(state, discovery, reason, failure_category):
    candidates = discovery.get("discovery", {}).get("candidates", [])
    wanted_id = discovery.get("analysis", {}).get("candidate_id")
    candidate = next((item for item in candidates if item.get("candidate_id") == wanted_id),
                     candidates[0] if candidates else {})
    evidence = candidate.get("evidence") or discovery.get("analysis", {}).get("evidence") or []
    if not evidence:
        for step in discovery.get("analysis", {}).get("trace", []):
            item = step.get("evidence")
            if isinstance(item, dict):
                evidence.append(item)
    feedback = discovery.get("proposed_feedback", {}).get("next_explorations", [])
    if not feedback:
        feedback = [{"question": "Explore a distinct entrypoint or boundary for this constraint after preserving the unresolved candidate.",
                     "boundary": "alternate-boundary:" + str(candidate.get("mechanism_key") or wanted_id or "unresolved"),
                     "priority": max(10, int(candidate.get("priority", 50)) - 10)}]
    return {
        "candidate_id": wanted_id or candidate.get("candidate_id", "UNASSIGNED"),
        "classification": "UNVERIFIED",
        "defect_status": "UNVERIFIED",
        "security_status": "UNVERIFIED",
        "effect_observed": False,
        "positive_control_passed": False,
        "negative_control_passed": False,
        "positive_effect_observed": False,
        "negative_effect_observed": False,
        "negative_effect_blocked": False,
        "authorization_semantics": "Not resolved because the dynamic differential or required source evidence was unavailable.",
        "alternative_explanations": [],
        "evidence": evidence,
        "dynamic_basis": reason,
        "confidence": 0,
        "coverage_updates": [],
        "next_explorations": feedback,
        "completion_blockers": [reason],
        "failure_category": failure_category,
        "semantic_review_status": "NOT_RUN_DYNAMIC_OR_EVIDENCE_UNAVAILABLE",
    }


def dataset_confirmation_valid(review, dynamic):
    """Dataset confirmation needs a supported defect and an executed PoC trigger."""
    return (review.get("defect_status") == "DEFECT"
            and review.get("security_status") in {"VULNERABILITY", "NON_SECURITY"}
            and result_evidence_valid(dynamic)
            and bool(dynamic.get("results"))
            and all(item.get("dataset_poc_triggered") is True
                    for item in dynamic.get("results", [])))


def dataset_unavailable_dynamic(state, round_no, reason, failure_category):
    return {"schema_version": 3, "recorded_at": stamp(), "project": state["project"],
        "target_commit": state.get("target_commit"),
        "environment_id": state.get("environment_id"),
        "round": round_no, "constraint": state["current_constraint"], "attempt": 0,
        "results": [], "control_effects": {"positive": "UNKNOWN", "negative": "UNKNOWN"},
        "network_isolation": {"status": "NOT_RUN"},
        "evidence_valid": False, "total_reported_tests": 0,
        "failure_category": failure_category, "failure_reason": reason}


def run_round(run, state, skip_pending=None):
    skip_pending = skip_pending or set()
    pending_pipeline = next((finding for work in state.get("constraint_states", {}).values()
        for finding in work.get("finding_queue", [])
        if finding.get("submission_workflow", {}).get("status") in {
            "E2E_PENDING", "POLICY_PENDING", "REPORT_GENERATION_PENDING", "REPORT_QA_PENDING"}), None)
    if pending_pipeline:
        run_pending_submission_workflow(run, state, pending_pipeline)
        return True
    if not state.get("dataset_mode"):
        queue_high_priority_verifications(state)
    rediscovery = next((cid for cid in state["constraints"]
        if constraint_state(state, cid).get("progress", {}).get("global_rediscovery", {}).get("pending")
        and not has_high_priority_unverified(state)
        and not constraint_state(state, cid).get("current_round")
        and cid not in skip_pending), None)
    if rediscovery:
        return run_global_rediscovery(run, state, rediscovery)
    selection = select_next_exploration(state, skip_pending)
    if selection is None and state.get("dataset_mode"):
        budget = state.get("budget", {})
        if (budget.get("rounds_started", 0) < budget.get("max_rounds", 0)
                and budget.get("codex_calls", 0) < budget.get("max_codex_calls", 0)):
            for cid in state["constraints"]:
                work = constraint_state(state, cid)
                if (work.get("current_round") is not None
                        or work.get("rounds_started", 0) >= budget.get("max_rounds", 0)
                        or any(item.get("status") in ("open", "in_progress")
                               for item in work.get("exploration_queue", []))):
                    continue
                next_round = work.get("rounds_started", 0) + 1
                continuation_paths = {
                    2: ("public-entrypoint", "Trace a separate public entry point and follow caller-controlled input to the constrained final effect."),
                    3: ("state-transition", "Inspect an independent state transition and identify who controls each value before the constrained effect."),
                    4: ("serialized-action", "Trace a separate serialization or persistence boundary and compare reconstructed action state with the constrained effect."),
                    5: ("error-retry-path", "Inspect a distinct error, retry, or delegation path for changes to the constrained effect."),
                }
                path_kind, path_question = continuation_paths.get(
                    next_round, (f"additional-path-{next_round}",
                                 "Inspect a distinct source path and trace its behavior to the constrained effect."))
                constraint_focus = ("final-effect authority" if cid == "F1"
                                    else "approval and deferred-action state")
                added, _ = add_feedback_explorations(work, [{
                    "question": (f"For constraint {cid} ({constraint_focus}), round {next_round}: "
                                 f"{path_question} Ground the analysis in exact local source evidence."),
                    "boundary": f"dataset-{path_kind}",
                    "priority": 50,
                }], next_round)
                if added:
                    persist(run, state, "dataset_fallback_exploration_added",
                            constraint=cid, round=next_round)
                    selection = select_next_exploration(state, skip_pending)
                break
    if selection is None:
        has_pending = any(work.get("current_round") is not None
                          for work in state["constraint_states"].values())
        has_open = has_unstarted_work(state)
        refresh_run_status(state, budget_paused=bool(has_open and
            (state["budget"]["rounds_started"] >= state["budget"]["max_rounds"] or
             state["budget"]["codex_calls"] >= state["budget"]["max_codex_calls"])))
        if has_pending and state["run_status"] != "PAUSED_BUDGET":
            state["run_status"] = "CONTINUE"
        persist(run, state, state["run_status"])
        return False
    constraint, work, exploration, n, cursor = selection
    state["current_constraint"] = constraint
    if cursor is not None:
        state["constraint_cursor"] = cursor
    if n is None:
        exploration["status"] = "in_progress"
        n = state["budget"]["rounds_started"] + 1
        state["budget"]["rounds_started"] = n
        work["rounds_started"] += 1
        work["current_round"] = n
    state["current_round"] = n
    state["run_status"] = "CONTINUE"
    persist(run, state, "round_started", round=n, constraint=state["current_constraint"], exploration=exploration["id"])
    rdir = round_directory(run, state, n)
    rdir.mkdir(parents=True, exist_ok=True)
    discovery, deferred = prepare_round_discovery(run, state, work, exploration, n, rdir)
    if deferred and deferred.get("dataset_no_candidate"):
        exploration["status"] = "explored"
        exploration["last_attempt"] = {"round": n, "result": "no_candidate"}
        work["current_round"] = None
        work.setdefault("progress", {}).setdefault("no_candidate_paths", 0)
        work["progress"]["no_candidate_paths"] += 1
        record = {"round": n, "exploration_id": exploration.get("id"),
                  "candidate_id": None, "constraint": constraint,
                  "discovery_contract": "dataset_no_candidate", "dynamic_passed": False,
                  "reported_test_count": 0, "classification": "NO_CANDIDATE",
                  "progress_delta": {"no_candidate_paths": 1}}
        state.setdefault("rounds", []).append(record)
        work.setdefault("rounds", []).append(record)
        state["current_round"] = None
        state["current_constraint"] = None
        state["current_stage"] = None
        state["run_status"] = "CONTINUE"
        persist(run, state, "dataset_no_candidate_path_finished", **record)
        return True
    if deferred and not (state.get("dataset_mode") and deferred.get("analysis_gap")):
        return deferred
    dataset = state.get("dataset_mode") or {}
    if deferred and deferred.get("analysis_gap"):
        reason = str(deferred["analysis_gap"].get("reason") or
                     "Source evidence remained insufficient after the bounded source review.")
        dynamic = dataset_unavailable_dynamic(state, n, reason, "SOURCE_EVIDENCE_INSUFFICIENT")
        save(rdir / "dynamic-result.json", dynamic)
        review = dataset_unverified_review(state, discovery, reason, "SOURCE_EVIDENCE_INSUFFICIENT")
        plan_path = rdir / "test-plan.json"
        if not plan_path.is_file():
            analysis_path = rdir / "analysis.json"
            save(plan_path, {"revision": 0, "analysis_sha256": (
                hashlib.sha256(analysis_path.read_bytes()).hexdigest() if analysis_path.is_file() else None),
                "test_artifacts": []})
        finish_round(run, state, n, exploration, discovery, dynamic, review)
        return True
    if dataset.get("execution_mode") == "source_only":
        reason = dataset.get("image_unavailable_reason") or "No network-isolated dynamic execution environment is available."
        dynamic = dataset_unavailable_dynamic(state, n, reason, "ENVIRONMENT_LIMITATION")
        save(rdir / "dynamic-result.json", dynamic)
        review = dataset_unverified_review(state, discovery, reason, "ENVIRONMENT_LIMITATION")
        plan_path = rdir / "test-plan.json"
        if not plan_path.is_file():
            analysis_path = rdir / "analysis.json"
            save(plan_path, {"revision": 0, "analysis_sha256": (
                hashlib.sha256(analysis_path.read_bytes()).hexdigest() if analysis_path.is_file() else None),
                "test_artifacts": discovery.get("test_artifacts", [])})
        finish_round(run, state, n, exploration, discovery, dynamic, review)
        return True
    dynamic_path = rdir / "dynamic-result.json"
    if dynamic_path.is_file():
        dynamic = json.loads(dynamic_path.read_text())
        current_result, stale_reason = dynamic_result_matches_current(state, discovery, rdir, dynamic)
        if not current_result and stale_reason == "evidence_invalid":
            # Migrate a legacy failed canonical result to an immutable attempt record.
            legacy_attempt = rdir / "dynamic-attempt-legacy.json"
            if not legacy_attempt.exists():
                legacy_attempt.write_text(dynamic_path.read_text())
            dynamic_path.unlink()
            event(run, "failed_dynamic_reopened", round=n, attempt=str(legacy_attempt.name))
            dynamic = None
        elif not current_result:
            evidence_dir = run / "evidence" / state["current_constraint"]
            evidence_dir.mkdir(parents=True, exist_ok=True)
            stale_path = evidence_dir / (
                f"stale-dynamic-result-round-{n:02d}-attempt-{dynamic.get('attempt', 'unknown')}"
                f"-{time.time_ns()}.json")
            dynamic_path.replace(stale_path)
            event(run, "stale_dynamic_result_archived", round=n,
                  attempt=dynamic.get("attempt"), reason=stale_reason,
                  archived=str(stale_path.relative_to(run)))
            dynamic = None
    else:
        dynamic = None
    if dynamic is None:
        attempt_ids = []
        for path in rdir.glob("dynamic-attempt-*.json"):
            match = re.fullmatch(r"dynamic-attempt-(\d+)\.json", path.name)
            if match:
                attempt_ids.append(int(match.group(1)))
        for path in (run / "logs" / state["current_constraint"]).glob(f"round-{n:02d}-attempt-*-test-*.stdout"):
            match = re.search(r"-attempt-(\d+)-test-", path.name)
            if match:
                attempt_ids.append(int(match.group(1)))
        artifacts = discovery["test_artifacts"]
        for path in (run / "tests" / state["current_constraint"] / f"round-{n:02d}").glob("attempt-*"):
            match = re.fullmatch(r"attempt-(\d+)", path.name)
            if match:
                attempt_ids.append(int(match.group(1)))
        attempt_no = max(attempt_ids, default=0) + 1
        state["current_stage"] = "dynamic-validation"
        set_stage_status(state, "dynamic-validation", "RUNNING", attempt=attempt_no)
        persist(run, state, "dynamic_started", round=n, attempt=attempt_no)
        if state.get("dataset_mode", {}).get("execution_mode") == "local":
            dynamic = run_tests(run, state, artifacts, n, attempt_no, local_network_only=True)
        else:
            dynamic = run_tests(run, state, artifacts, n, attempt_no)
        bind_dynamic_attempt(rdir, dynamic)
        state["current_stage"] = None
        state["run_status"] = "CONTINUE"
        failure_category = None
        if not dynamic["evidence_valid"]:
            results = dynamic.get("results", [])
            if (any(x.get("runner_error") or x.get("exit_code") in (124, 127)
                    or x.get("network_isolation", {}).get("status") != "ENFORCED" for x in results)):
                failure_category = "ENVIRONMENT_LIMITATION"
            else:
                failure_category = "TEST_CONSTRUCTION_ERROR"
            dynamic["failure_category"] = failure_category
            dynamic["failure_reason"] = "; ".join(
                filter(None, [x.get("runner_error") for x in results])) or (
                "Runner output did not satisfy the dynamic evidence contract")
            bind_dynamic_attempt(rdir, dynamic)
        set_stage_status(state, "dynamic-validation",
                         "SUCCEEDED" if dynamic["evidence_valid"] else "FAILED",
                         attempt=attempt_no, evidence_valid=dynamic["evidence_valid"],
                         failure_category=failure_category)
        persist(run, state, "dynamic_recorded", round=n, attempt=attempt_no,
                passed=result_evidence_valid(dynamic))
        if not result_evidence_valid(dynamic):
            persist(run, state, "round_waiting_for_dynamic_retry", round=n, attempt=attempt_no)
            if state["current_constraint"] == "D6":
                pair = next(iter(discovery.get("toctou", {}).get("check_use_pairs", [])), {})
                mutation = next(iter(pair.get("mutations", [])), {})
                timing_errors = [x.get("toctou_contract_error") for x in dynamic.get("results", [])
                                 if x.get("toctou_contract_error")]
                mutation_state = mutation.get("state", "unresolved-mutable-state")
                question = ("The prior deterministic Check–Mutation–Use attempt did not produce a valid "
                    "runtime record" + (": " + "; ".join(timing_errors) if timing_errors else
                    " or its controls failed") + ". Explore a distinct entry/phase and mutation path; "
                    "retain normal, changed-state and legitimate-exception controls.")
                added, merges = add_feedback_explorations(work, [{
                    "question": question,
                    "boundary": "D6-follow-up:" + semantic_key(pair.get("pair_id", "unknown-pair"), mutation_state),
                    "priority": max(60, int(exploration.get("priority", 50)) - 10),
                    "kind": "toctou_timing_followup"}], n)
                persist(run, state, "d6_timing_failure_feedback_queued", round=n, attempt=attempt_no,
                        added=added, merges=merges, errors=timing_errors)
            dataset_attempt_limit = int(dataset.get("max_dynamic_attempts", 3)) if dataset else None
            block_limit = (dataset_attempt_limit + 1 if dataset_attempt_limit else None)
            if record_dynamic_failure(run, state, rdir, exploration, dynamic,
                                      block_limit=block_limit):
                return {"dynamic_failed_constraint": dynamic["constraint"]}
            if dataset_attempt_limit and attempt_no >= dataset_attempt_limit:
                retry_path = rdir / "retry-state.json"
                retry = json.loads(retry_path.read_text()) if retry_path.is_file() else {}
                retry.update({"status": "EXHAUSTED", "max_dynamic_attempts": dataset_attempt_limit,
                              "exhausted_at_attempt": attempt_no,
                              "failure_category": failure_category,
                              "failure_reason": dynamic.get("failure_reason")})
                save(retry_path, retry)
                save(rdir / "dynamic-result.json", dynamic)
                review = dataset_unverified_review(state, discovery,
                    dynamic.get("failure_reason") or "Dynamic evidence was not validated within the configured attempt limit.",
                    failure_category or "TEST_CONSTRUCTION_ERROR")
                finish_round(run, state, n, exploration, discovery, dynamic, review)
                return True
            try:
                repair_failed_tests(run, state, discovery, dynamic)
            except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
                event(run, "dynamic_test_repair_deferred", round=n,
                      constraint=state["current_constraint"], error=str(exc))
            work["current_round"] = n
            state["current_round"] = None
            state["current_constraint"] = None
            state["current_stage"] = None
            state["run_status"] = "CONTINUE"
            persist(run, state, "constraint_round_awaiting_retry", round=n,
                    constraint=dynamic["constraint"], attempt=attempt_no)
            return {"dynamic_failed_constraint": dynamic["constraint"]}
        save(dynamic_path, dynamic)
    review_path = rdir / "review.json"
    if review_path.is_file():
        saved_review = json.loads(review_path.read_text())
        expected_bindings = current_review_bindings(state, rdir, dynamic)
        bindings_match = (expected_bindings is None if not is_new_format_round(state, rdir)
                          else saved_review.get("evidence_bindings") == expected_bindings)
        if (saved_review.get("dynamic_attempt") == dynamic.get("attempt")
                and bindings_match
                and not validate_review(saved_review, Path(state["target"]),
                                        dataset_mode=bool(state.get("dataset_mode")))):
            review = saved_review
        else:
            archive = run / "evidence" / state["current_constraint"] / (
                f"stale-review-round-{n:02d}-attempt-{time.time_ns()}.json")
            archive.parent.mkdir(parents=True, exist_ok=True)
            review_path.replace(archive)
            event(run, "stale_review_archived", round=n, archived=str(archive.relative_to(run)))
            review = review_round(run, state, discovery, dynamic)
    else:
        review = review_round(run, state, discovery, dynamic)
    finish_round(run, state, n, exploration, discovery, dynamic, review)
    return True

def run_command(run, rounds=None, *, add_rounds=0, add_codex_calls=0, retry_blocked=False):
    run = run.resolve()
    run.mkdir(parents=True, exist_ok=True)
    with (run / ".orchestrator.lock").open("w") as lock_file:
        try:
            fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RuntimeError(f"This run is already active: {run}") from exc
        state = load_state(run)
        dataset = state.get("dataset_mode") or {}
        prior_target = os.environ.get("AGENT_HUNT_TARGET_DIR")
        prior_workspace = os.environ.get("AGENT_HUNT_CODEX_WORKSPACE")
        if dataset:
            os.environ["AGENT_HUNT_TARGET_DIR"] = state["target"]
            os.environ["AGENT_HUNT_CODEX_WORKSPACE"] = state["target"]
        try:
            if dataset.get("execution_mode") == "image":
                try:
                    start_dataset_container(run, state)
                except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
                    stop_dataset_container(state)
                    if platform.system() == "Darwin" and shutil.which("sandbox-exec"):
                        dataset["execution_mode"] = "local"
                    else:
                        dataset["execution_mode"] = "source_only"
                    dataset["image_unavailable_reason"] = (
                        f"Image startup failed ({type(exc).__name__}): {exc}")
                    persist(run, state, "dataset_image_unavailable",
                            image=dataset.get("image"),
                            fallback=dataset["execution_mode"],
                            reason=dataset["image_unavailable_reason"])
            _run_command_locked(run, rounds, add_rounds=add_rounds,
                                add_codex_calls=add_codex_calls, retry_blocked=retry_blocked)
        finally:
            if dataset.get("execution_mode") == "image":
                stop_dataset_container(state)
            if prior_target is None:
                os.environ.pop("AGENT_HUNT_TARGET_DIR", None)
            else:
                os.environ["AGENT_HUNT_TARGET_DIR"] = prior_target
            if prior_workspace is None:
                os.environ.pop("AGENT_HUNT_CODEX_WORKSPACE", None)
            else:
                os.environ["AGENT_HUNT_CODEX_WORKSPACE"] = prior_workspace


def start_dataset_container(run, state):
    dataset = state["dataset_mode"]
    docker = shutil.which("docker")
    if not docker:
        raise RuntimeError("Docker is required for image-backed dataset mode")
    container = dataset["container_name"]
    image = dataset["image"]
    inspect = subprocess.run([docker, "image", "inspect", image], text=True,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if inspect.returncode:
        raise RuntimeError(f"Dataset image is not available locally: {image}")
    for path in (run / "tests", run / "scratch"):
        path.mkdir(parents=True, exist_ok=True)
    command = [docker, "run", "--pull=never", "-d", "--network", "none", "--cpus", "2",
        "--memory", "4g", "--pids-limit", "512", "--name", container,
        "-v", f"{Path(state['target']).resolve()}:/workspace/source:ro",
        "-v", f"{(run / 'tests').resolve()}:/workspace/run/tests:ro",
        "-v", f"{(run / 'scratch').resolve()}:/workspace/run/scratch:rw",
        "--entrypoint", "sh", image, "-lc", "while :; do sleep 3600; done"]
    result = subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if result.returncode:
        raise RuntimeError(f"Could not start isolated dataset image: {result.stdout.strip()}")
    event(run, "dataset_image_started", image=image, container=container,
          network="none", source_mount="read-only", run_tests_mount="read-only")


def stop_dataset_container(state):
    dataset = state.get("dataset_mode") or {}
    if dataset.get("container_name") and shutil.which("docker"):
        subprocess.run([shutil.which("docker"), "rm", "-f", dataset["container_name"]],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)

def guard_target_identity(run, state):
    if not state.get("target_commit") or not state.get("target_initial_snapshot"):
        # Older runs may predate identity capture. Make the compatibility boundary
        # visible in the event ledger instead of silently treating it as original.
        observed = current_target_identity(state)
        if not state.get("target_commit"):
            state["target_commit"] = observed["target_commit"]
        if not state.get("target_initial_snapshot"):
            state["target_initial_snapshot"] = observed["target_snapshot"]
        persist(run, state, "legacy_target_identity_captured",
                identity={"target_commit": state["target_commit"],
                          "target_snapshot": state["target_initial_snapshot"]})
    expected = {"target_commit": state.get("target_commit"),
                "target_snapshot": state.get("target_initial_snapshot")}
    observed = current_target_identity(state)
    if observed != expected:
        previous_drift = state.get("target_drift") or {}
        same_drift = (previous_drift.get("expected") == expected
                      and previous_drift.get("observed") == observed)
        if not same_drift:
            state["target_drift"] = {"expected": expected, "observed": observed,
                                     "detected_at": stamp()}
        state["run_status"] = "BLOCKED"
        state["current_stage"] = None
        reason = "Target source identity changed; restore the recorded snapshot or start a new run."
        for work in state.get("constraint_states", {}).values():
            progress = work.setdefault("progress", default_progress())
            progress["target_drift"] = True
            if reason not in progress.setdefault("blockers", []):
                progress["blockers"].append(reason)
            progress["status"] = "BLOCKED"
        if not same_drift:
            persist(run, state, "target_source_drift_detected", expected=expected, observed=observed)
        print(f"Run blocked: target source identity changed. Expected {expected}; observed {observed}.")
        print("Restore the recorded commit and working tree, or start a new run for the changed source.")
        return False
    if state.pop("target_drift", None):
        reason = "Target source identity changed; restore the recorded snapshot or start a new run."
        for work in state.get("constraint_states", {}).values():
            progress = work.setdefault("progress", default_progress())
            progress["target_drift"] = False
            progress["blockers"] = [item for item in progress.get("blockers", []) if item != reason]
        refresh_run_status(state)
        persist(run, state, "target_source_drift_cleared", identity=observed)
    return True

def _run_command_locked(run, rounds=None, *, add_rounds=0, add_codex_calls=0, retry_blocked=False):
    run = run.resolve()
    state = migrate_state(run)
    state = recover_state(run, state)
    if not guard_target_identity(run, state):
        return
    ingested_rework = ingest_rework_requests(run, state)
    if ingested_rework:
        state = load_state(run)
    if add_rounds or add_codex_calls:
        state["budget"]["max_rounds"] += max(0, add_rounds)
        state["budget"]["max_codex_calls"] += max(0, add_codex_calls)
        persist(run, state, "budget_extended", rounds=add_rounds, codex_calls=add_codex_calls)
    if retry_blocked:
        reopened = reopen_blocked_dynamic_retries(run, state)
        if not reopened:
            print("No tasks are blocked by repeated identical dynamic failures.")
    recovered_skip = set(state.pop("scheduler_skip_constraints_once", []))
    if recovered_skip:
        persist(run, state, "recovered_constraints_skipped_once", constraints=sorted(recovered_skip))
    if (not state.get("project_baseline")
            and state["budget"]["codex_calls"] >= state["budget"]["max_codex_calls"]):
        state["run_status"] = "PAUSED_BUDGET"
        state["current_stage"] = None
        persist(run, state, "codex_budget_exhausted_before_baseline")
        print("Run status: PAUSED_BUDGET; project baseline requires a Codex call but the saved call budget is exhausted.")
        return
    try:
        ensure_project_baseline(run, state)
    except CodexCallError as exc:
        if exc.artifact_created:
            raise
        state = load_state(run)
        state["run_status"] = "CONTINUE"
        state["current_stage"] = None
        persist(run, state, "codex_failed_without_artifact", log=str(exc.stderr_path.relative_to(run)),
                output=str(exc.output_path.relative_to(run)), task_preserved=True)
        print(f"Codex produced no artifact; task state preserved. Resume with: python3 {BASE / 'scripts' / 'engine.py'} resume {run}")
        return
    merged = []
    for constraint, work in state["constraint_states"].items():
        work["exploration_queue"], merges = compact_exploration_queue(work["exploration_queue"])
        merged.extend({"constraint": constraint, **item} for item in merges)
    if merged:
        persist(run, state, "exploration_queues_compacted", merges=merged)
    pending = sum(work.get("current_round") is not None for work in state["constraint_states"].values())
    remaining = state["budget"]["max_rounds"] - state["budget"]["rounds_started"]
    pending_submissions = sum(1 for work in state.get("constraint_states", {}).values()
        for finding in work.get("finding_queue", [])
        if finding.get("submission_workflow", {}).get("status") in {
            "E2E_PENDING", "POLICY_PENDING", "REPORT_GENERATION_PENDING", "REPORT_QA_PENDING"})
    active_extra = int(state.get("current_round") is not None and not any(
        work.get("current_round") == state["current_round"]
        for work in state["constraint_states"].values()))
    available = max(0, remaining) + pending + active_extra + pending_submissions
    count = min(available, rounds if rounds is not None else available)
    if count <= 0:
        refresh_run_status(state, budget_paused=has_unstarted_work(state))
        persist(run, state, state["run_status"])
        print(f"Run status: {state['run_status']}; queues remain resumable.")
        return
    try:
        attempted_pending = recovered_skip
        for _ in range(count):
            state = load_state(run)
            pending = any(work.get("current_round") is not None
                          for work in state["constraint_states"].values())
            has_open = has_unstarted_work(state)
            if (not pending and has_unstarted_round_work(state)
                    and state["budget"]["rounds_started"] >= state["budget"]["max_rounds"]):
                refresh_run_status(state, budget_paused=True)
                persist(run, state, "round_budget_exhausted")
                break
            if (has_unstarted_work(state) and
                    state["budget"]["codex_calls"] >= state["budget"]["max_codex_calls"]):
                refresh_run_status(state, budget_paused=True)
                persist(run, state, "codex_budget_exhausted")
                break
            outcome = run_round(run, state, attempted_pending)
            updated = load_state(run)
            if isinstance(outcome, dict) and outcome.get("dynamic_failed_constraint"):
                attempted_pending.add(outcome["dynamic_failed_constraint"])
            if isinstance(outcome, dict) and outcome.get("codex_unavailable_constraint"):
                attempted_pending.add(outcome["codex_unavailable_constraint"])
            if outcome is False and updated.get("run_status") in (
                    "COMPLETE", "BLOCKED", "PAUSED_BUDGET"):
                break
        state = load_state(run)
        pending = any(work.get("current_round") is not None
                      for work in state["constraint_states"].values())
        has_open = has_unstarted_work(state)
        budget_paused = (has_unstarted_round_work(state) and
            (state["budget"]["rounds_started"] >= state["budget"]["max_rounds"] or
             state["budget"]["codex_calls"] >= state["budget"]["max_codex_calls"]))
        refresh_run_status(state, budget_paused=budget_paused)
        if (state.get("dataset_mode") and not pending
                and state["budget"]["rounds_started"] >= state["budget"]["max_rounds"]):
            # The configured dataset round budget completes this constraint even if
            # feedback exploration items remain open beyond that declared budget.
            state["run_status"] = "COMPLETE"
            persist(run, state, "dataset_round_budget_completed",
                    rounds_started=state["budget"]["rounds_started"],
                    configured_rounds=state["budget"]["max_rounds"])
        if pending and state["run_status"] not in ("PAUSED_BUDGET", "COMPLETE", "BLOCKED"):
            state["run_status"] = "CONTINUE"
        persist(run, state, "checkpoint")
    except KeyboardInterrupt:
        state = load_state(run)
        state["run_status"] = "CONTINUE"
        persist(run, state, "interrupted", round=state.get("current_round"), stage=state.get("current_stage"))
        print(f"Paused. Resume with: python3 {BASE / 'scripts' / 'engine.py'} resume {run}")
        return
    except CodexCallError as exc:
        state = load_state(run)
        if exc.artifact_created:
            state["run_status"] = "BLOCKED"
            state["current_stage"] = None
            persist(run, state, "codex_failed_with_artifact", log=str(exc.stderr_path.relative_to(run)),
                    output=str(exc.output_path.relative_to(run)))
            raise
        state["run_status"] = "CONTINUE"
        state["current_stage"] = None
        persist(run, state, "codex_failed_without_artifact", log=str(exc.stderr_path.relative_to(run)),
                output=str(exc.output_path.relative_to(run)), task_preserved=True)
        print(f"Codex produced no artifact; task state preserved. Resume with: python3 {BASE / 'scripts' / 'engine.py'} resume {run}")
        return
    except Exception:
        state = load_state(run)
        state["run_status"] = "BLOCKED"
        persist(run, state, "error", round=state.get("current_round"), stage=state.get("current_stage"))
        raise
    print(f"Run status: {load_state(run)['run_status']}\nRun directory: {run}")

def has_unstarted_work(state):
    if has_unstarted_round_work(state):
        return True
    for work in state.get("constraint_states", {}).values():
        if any(x.get("submission_workflow", {}).get("status") in {
                "E2E_PENDING", "POLICY_PENDING", "REPORT_GENERATION_PENDING", "REPORT_QA_PENDING"}
               for x in work.get("finding_queue", [])):
            return True
    return False


def has_unstarted_round_work(state):
    for work in state.get("constraint_states", {}).values():
        if any(x.get("status") in ("open", "in_progress") for x in work.get("exploration_queue", [])):
            return True
        if work.get("progress", {}).get("global_rediscovery", {}).get("pending"):
            return True
        if high_priority_unverified(work):
            return True
    return False

def show_status(run):
    run = run.resolve()
    state = load_state(run)
    stage_key_for_round = (f"{state.get('current_constraint')}:{state.get('current_round')}"
                           if state.get("current_constraint") and state.get("current_round") is not None else None)
    print(json.dumps({k: state[k] for k in ("run_id", "run_status", "project", "constraints",
        "budget", "current_constraint", "current_round", "current_stage", "constraint_states")}
        | ({"target_drift": state["target_drift"]} if state.get("target_drift") else {})
        | {"active_round_stages": state.get("round_stages", {}).get(stage_key_for_round, {})
           if stage_key_for_round else {}, "statistics": statistics(state)},
        indent=2, ensure_ascii=False))


DATASET_CONSTRAINTS = dataset_engine.DATASET_CONSTRAINTS
dataset_matrix = dataset_engine.dataset_matrix


def dataset_command(args):
    return dataset_engine.dataset_command(args, sys.modules[__name__])


def dataset_batch_command(args):
    return dataset_engine.dataset_batch_command(args, sys.modules[__name__])


def dataset_evaluate_command(args):
    return dataset_engine.dataset_evaluate_command(args, sys.modules[__name__])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sp = p.add_subparsers(dest="cmd", required=True)
    i = sp.add_parser("init")
    i.add_argument("--project", required=True, choices=sorted(PROJECTS))
    i.add_argument("--constraint", required=True, action="append", metavar="ID[,ID...]")
    i.add_argument("--question", required=True)
    i.add_argument("--max-rounds", type=int, help="Total round budget across all selected constraints")
    i.add_argument("--max-codex-calls", type=int, help="Total Codex call budget")
    i.add_argument("--model", help="Pin the Codex model for reproducible runs")
    i.add_argument("--prior-notes")
    i.add_argument("--blind", action="store_true",
                   help="Do not import historical findings or prior notes into detector prompts")
    i.add_argument("--label", default="authorization-hunt")
    r = sp.add_parser("run")
    r.add_argument("run_dir", type=Path)
    r.add_argument("--rounds", type=int)
    rs = sp.add_parser("resume")
    rs.add_argument("run_dir", type=Path)
    rs.add_argument("--rounds", type=int)
    rs.add_argument("--add-rounds", type=int, default=0)
    rs.add_argument("--add-codex-calls", type=int, default=0)
    rs.add_argument("--retry-blocked", action="store_true",
                    help="After reviewing/correcting artifacts, reopen tasks blocked by repeated identical dynamic failures")
    dataset_engine.add_dataset_parsers(sp, RESEARCH)
    s = sp.add_parser("status")
    s.add_argument("run_dir", type=Path)
    rb = sp.add_parser("rebuild")
    rb.add_argument("run_dir", type=Path, help="Regenerate summary, report and manifest from saved state")
    a = p.parse_args()
    if a.cmd == "init":
        print(init_run(a))
    elif a.cmd == "dataset":
        dataset_command(a)
    elif a.cmd == "dataset-batch":
        dataset_batch_command(a)
    elif a.cmd == "dataset-evaluate":
        dataset_evaluate_command(a)
    elif a.cmd == "status":
        show_status(a.run_dir.resolve())
    elif a.cmd == "rebuild":
        rebuild_command(a.run_dir.resolve())
    else:
        run = a.run_dir.resolve()
        if a.cmd == "resume":
            run_command(run, a.rounds, add_rounds=a.add_rounds,
                        add_codex_calls=a.add_codex_calls, retry_blocked=a.retry_blocked)
        else:
            run_command(run, a.rounds)
    return 0

if __name__ == "__main__":
    sys.exit(main())
