#!/usr/bin/env python3
"""State and evidence utilities for the Codex-led confirmed-finding review Skill."""
import argparse
import copy
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
import yaml
try:
    from .workflow_utils import read_json as read, write_json as write, render_prompt, parse_message
    from .test_runner import sandbox_local_network
except ImportError:  # direct script execution
    from workflow_utils import read_json as read, write_json as write, render_prompt, parse_message
    from test_runner import sandbox_local_network

LABELS = {"KNOWN_FIXED", "KNOWN_UNFIXED", "POTENTIAL_DUPLICATE"}


def review_dir(run):
    return Path(run) / "batch-review"


def next_e2e_workspace(run_root, batch_key):
    """Allocate a unique per-finding E2E attempt directory; retries never overwrite evidence."""
    key = re.sub(r"[^A-Za-z0-9_.-]", "_", batch_key)
    parent = review_dir(run_root) / "e2e-workspaces" / key
    parent.mkdir(parents=True, exist_ok=True)
    attempts = [int(match.group(1)) for path in parent.iterdir()
                if path.is_dir() and (match := re.fullmatch(r"attempt-(\d+)", path.name))]
    workspace = parent / f"attempt-{max(attempts, default=0) + 1:02d}"
    workspace.mkdir()
    return workspace


def collect_findings(state):
    result = []
    states = state.get("constraint_states") or {"legacy": state}
    for constraint, work in states.items():
        for finding in work.get("finding_queue", []):
            item = dict(finding)
            item.setdefault("constraint", constraint)
            item["batch_key"] = f"{constraint}:{finding.get('id', finding.get('fingerprint', 'unknown'))}"
            result.append(item)
    result.sort(key=lambda x: x["batch_key"])
    keys = [x["batch_key"] for x in result]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate finding keys in Finding Queues; deduplicate before batch review")
    return result


def indexed_items(items, key_name="batch_key"):
    indexed = {}
    for item in items:
        key = item.get(key_name)
        if not key:
            raise ValueError(f"every review item requires {key_name}")
        if key in indexed:
            raise ValueError(f"duplicate review input for {key}")
        indexed[key] = item
    return indexed


def source_digest(row, target_commit=None, run_root=None):
    source = {key: row.get(key) for key in (
        "status", "mechanism_key", "related_constraints", "evidence",
        "discovery", "dynamic_result", "report", "internal_report", "submission_report",
        "poc", "lifecycle_status", "submission_workflow", "review", "source_finding", "pinned_target")}
    source["target_commit"] = target_commit
    # Review annotations are tied to evidence contents as well as their paths. A
    # regenerated log/report at the same path must force the finding back through review.
    evidence_hashes = {}
    if run_root is not None:
        refs = evidence_references(row.get("evidence", []))
        refs.update(references_in_path_fields(row.get("discovery")))
        refs.update(references_in_path_fields(row.get("dynamic_result")))
        report = row.get("report")
        if isinstance(report, str):
            refs.add(report)
        for key in ("internal_report", "submission_report", "poc"):
            value = row.get(key) or row.get("source_finding", {}).get(key)
            if isinstance(value, str):
                refs.add(value)
        refs.update(references_in_path_fields(row.get("source_finding")))
        for ref in sorted(refs):
            candidate = Path(ref)
            if not candidate.is_absolute():
                candidate = Path(run_root) / candidate
            if candidate.is_file():
                evidence_hashes[ref] = hashlib.sha256(candidate.read_bytes()).hexdigest()
    source["evidence_content_sha256"] = evidence_hashes
    encoded = json.dumps(source, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def evidence_references(evidence):
    """Return stable evidence references from both legacy strings and structured evidence."""
    refs = set()
    for item in evidence or []:
        if isinstance(item, str):
            refs.add(item)
        elif isinstance(item, dict) and isinstance(item.get("path"), str):
            refs.add(item["path"])
    return refs


def references_in_path_fields(value):
    """Find file references in structured artifacts without treating prose as paths."""
    refs = set()
    if isinstance(value, dict):
        for key, child in value.items():
            normalized = str(key).lower()
            if isinstance(child, str) and normalized.endswith(("path", "file", "log", "stdout", "stderr", "artifact")):
                refs.add(child)
            else:
                refs.update(references_in_path_fields(child))
    elif isinstance(value, list):
        for child in value:
            refs.update(references_in_path_fields(child))
    return refs


def write_stage_snapshot(root, stem, payload):
    attempt = 1
    while (root / f"{stem}-{attempt:03}.json").exists():
        attempt += 1
    write(root / f"{stem}-{attempt:03}.json", payload)
    write(root / f"{stem}.json", payload)


def e2e_runner_argv(profile, vals):
    """Build a runner command that leaves machine-readable E2E markers visible."""
    argv = [item.format(**vals) for item in profile["argv"]]
    if any(Path(item).name == "pytest" for item in profile["argv"]) and "-s" not in argv:
        try:
            argv.insert(argv.index("-q") + 1, "-s")
        except ValueError:
            argv.insert(0, "-s")
    return argv


def e2e_disposition(test_completed, dynamic_ok, decision):
    """Keep harness failure, insufficient E2E fidelity, and semantic rejection distinct."""
    if not test_completed:
        return "NOT_REPRODUCED"
    if dynamic_ok and decision == "CONFIRMED":
        return "REPRODUCED"
    if decision == "REJECTED":
        return "REJECTED"
    return "INCOMPLETE"


def prepare(run):
    run = Path(run).resolve()
    state = read(run / "state.json")
    root = review_dir(run)
    findings = collect_findings(state)
    existing = read(root / "manifest.json") if (root / "manifest.json").exists() else {}
    previous = {x["batch_key"]: x for x in existing.get("findings", [])}
    rows = []
    changed = False
    changed_keys = set()
    for f in findings:
        row = {"batch_key": f["batch_key"], "id": f.get("id"), "constraint": f.get("constraint"),
               "status": f.get("status"), "mechanism_key": f.get("mechanism_key"),
               "related_constraints": f.get("related_constraints", []),
               "evidence": f.get("evidence", []), "discovery": f.get("discovery"),
               "dynamic_result": f.get("dynamic_result"), "report": f.get("report"),
               "internal_report": f.get("internal_report"),
               "submission_report": f.get("submission_report"), "poc": f.get("poc"),
               "lifecycle_status": f.get("lifecycle_status"),
               "submission_workflow": f.get("submission_workflow", {}),
               "review": f.get("review", {}),
               "source_finding": {key: value for key, value in f.items()
                                  if key not in {"root_cause_key", "cluster_id",
                                                 "version_verification", "disclosure"}}}
        # Preserve progress and analyst annotations when new findings are imported.
        old = previous.get(row["batch_key"], {})
        pinned_target = f.get("pinned_target") or old.get("pinned_target")
        if pinned_target:
            row["pinned_target"] = pinned_target
        review_commit = (pinned_target or {}).get("commit") or state.get("target_commit")
        digest = source_digest(row, review_commit, run)
        row["source_digest"] = digest
        if old.get("source_digest") == digest:
            for key in ("version_verification", "e2e_verification",
                        "disclosure_review", "rework_request"):
                if key in old:
                    row[key] = old[key]
        else:
            changed = True
        rows.append(row)
    if set(previous) != {x["batch_key"] for x in rows}:
        changed = True
    stages = existing.get("stages", {})
    stages.pop("root_cause_clustering", None)
    if changed:
        for stage_name in ("version_verification", "e2e_verification",
                           "disclosure_search", "disclosure_review"):
            if stage_name in stages:
                stages[stage_name] = {**stages[stage_name], "status": "STALE"}
    manifest = {"schema_version": 1, "run_id": state.get("run_id"), "project": state.get("project"),
                "target_commit": state.get("target_commit"), "findings": rows,
                "stages": stages,
                **({"rework_requests": existing["rework_requests"]}
                   if existing.get("rework_requests") else {}),
                **({"disclosure_search": existing["disclosure_search"]}
                   if existing.get("disclosure_search") and not changed else {})}
    write(root / "manifest.json", manifest)
    if changed:
        if "disclosure_search" in manifest:
            manifest.pop("disclosure_search", None)
            manifest["stages"].pop("disclosure_search", None)
            manifest["stages"].pop("disclosure_review", None)
            write(root / "manifest.json", manifest)
    write(root / "version-verification.input.example.json", {"items": [
        {"batch_key": x["batch_key"], "version_status": "VERIFIED|UNVERIFIED|NOT_APPLICABLE",
         "verified_commit": (x.get("pinned_target") or {}).get("commit", state.get("target_commit")), "labels": [],
         "version_evidence": "", "version_impact": {
             "pinned_version": {
                 "version": (x.get("pinned_target") or {}).get("version", state.get("target_version", "")),
                 "commit": (x.get("pinned_target") or {}).get("commit", state.get("target_commit", "")),
                 "affected": None, "evidence": ""},
             "latest_supported_version": {"version": "", "commit": "", "affected": None, "evidence": ""},
             "development_branch": {"revision": "", "affected": None, "evidence": ""},
             "fix_commit": "", "fix_coverage": ""},
         "official_security_policy": "", "policy_checked": False} for x in rows]})
    write(root / "e2e-verification.input.example.json", {"items": [
        {"batch_key": x["batch_key"], "test_file": "tests/<legacy-candidate-test>",
         "poc_command": ["python3", "{poc_path}"],
         "target_path": "", "target_commit": "", "runtime_version": "",
         "positive_control": "", "negative_control": "", "sensitive_effect": "",
         "attacker_prerequisites": "", "steps": [], "evidence": []} for x in rows]})
    write(root / "disclosure-review.input.example.json", {"items": [
        {"batch_key": x["batch_key"], "decision": "NO_EQUIVALENT|EQUIVALENT|INCONCLUSIVE",
         "reviewer": "", "rationale": "", "matches": [], "evidence": [],
         "search_coverage": "", "differential_analysis": {
             "affected_behavior": "", "security_boundary": "", "execution_path": "",
             "why_no_public_record_covers_it": ""},
         "missing_evidence": []}
        for x in rows if x.get("status") == "CONFIRMED"]})
    return manifest


def load_manifest(run):
    path = review_dir(run) / "manifest.json"
    if not path.exists():
        raise ValueError("batch review not initialized; run prepare first")
    return read(path), path


def search_disclosures(args):
    """Launch one Codex search across public vulnerability and fix records."""
    manifest, path = load_manifest(args.run)
    root = review_dir(args.run)
    attempt_dir = root / "disclosure-search-attempts"
    attempt_dir.mkdir(parents=True, exist_ok=True)
    attempt = 1 + max((int(m.group(1)) for p in attempt_dir.glob("attempt-*.json")
                       if (m := re.fullmatch(r"attempt-(\d+)", p.stem))), default=0)
    for row in manifest.get("findings", []):
        row.pop("disclosure_review", None)
    manifest.get("stages", {}).pop("disclosure_review", None)
    hunt = read(Path(args.run) / "state.json")
    findings = {}
    for row in manifest.get("findings", []):
        if row.get("status") != "CONFIRMED":
            continue
        findings[row["batch_key"]] = row
    if not findings:
        raise ValueError("disclosure-search requires at least one CONFIRMED finding")

    search_items = []
    for key, row in sorted(findings.items()):
        finding = dict(row)
        search_items.append({"batch_key": key, "finding": finding})
    workspace = Path(__file__).resolve().parents[3]
    prompt = render_prompt("batch-public-record-search",
        PROJECT=str(manifest.get("project", "unknown")), REPOSITORY=args.repo,
        TARGET=str(hunt.get("target", "unknown")),
        TARGET_COMMIT=str(hunt.get("target_commit", "unknown")),
        FINDINGS=json.dumps(search_items, ensure_ascii=False, indent=2))

    output_path = attempt_dir / f"attempt-{attempt:03}.codex.json"
    stdout_path = attempt_dir / f"attempt-{attempt:03}.stdout.jsonl"
    stderr_path = attempt_dir / f"attempt-{attempt:03}.stderr"
    codex = shlex.split(os.environ.get("AGENT_HUNT_CODEX", "")) or [shutil.which("codex") or "codex"]
    cmd = codex + ["exec", "--json", "--skip-git-repo-check", "-C", str(workspace),
                   "-s", "read-only", "-o", str(output_path), prompt]
    errors = {}
    results = {}
    try:
        with stdout_path.open("w") as stdout, stderr_path.open("w") as stderr:
            proc = subprocess.run(cmd, cwd=workspace, stdout=stdout, stderr=stderr,
                                  text=True, timeout=1800)
        if proc.returncode:
            raise RuntimeError(f"Codex exited with status {proc.returncode}")
        if not output_path.is_file() or not output_path.stat().st_size:
            raise RuntimeError("Codex completed without a structured output file")
        response = parse_message(output_path)
        returned = response.get("results")
        if not isinstance(returned, dict):
            raise ValueError("Codex output must contain a results object keyed by batch_key")
        for batch_key, row in findings.items():
            item = returned.get(batch_key)
            public = item.get("public_search") if isinstance(item, dict) else None
            if not isinstance(public, dict) or not isinstance(public.get("search_complete"), bool):
                message = "Codex omitted this finding or returned an invalid public_search record"
                errors[batch_key] = message
                results[batch_key] = {"batch_key": batch_key, "repository": args.repo,
                    "public_search": {"search_complete": False, "queries": [], "sources": [],
                                      "failures": {"codex_output": message}},
                    "collection_errors": {"codex_output": message}}
                continue
            for field in ("queries", "sources", "search_scope", "coverage_notes"):
                if not isinstance(public.get(field), list):
                    public[field] = []
                    public["search_complete"] = False
            if not isinstance(public.get("failures"), dict):
                public["failures"] = {"codex_output": "failures must be an object"}
                public["search_complete"] = False
            item.update({"batch_key": batch_key, "repository": args.repo,
                         "public_search": public})
            item.setdefault("searched_at", datetime.now(timezone.utc).isoformat(timespec="seconds"))
            if not isinstance(item.get("collection_errors"), dict):
                item["collection_errors"] = {}
            if public["failures"]:
                item["collection_errors"].update(public["failures"])
                public["search_complete"] = False
            results[batch_key] = item
    except (OSError, subprocess.SubprocessError, ValueError, RuntimeError) as exc:
        errors["codex"] = f"{type(exc).__name__}: {exc}"
        for batch_key in findings:
            results.setdefault(batch_key, {"batch_key": batch_key, "repository": args.repo,
                "public_search": {"search_complete": False, "queries": [], "sources": [],
                                  "failures": {"codex": errors["codex"]}},
                "collection_errors": {"codex": errors["codex"]}})

    snapshot = {"attempt": attempt, "results": results, "errors": errors,
                "repo": args.repo, "recorded_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "codex_output": str(output_path.relative_to(root)),
                "stdout_log": str(stdout_path.relative_to(root)),
                "stderr_log": str(stderr_path.relative_to(root))}
    snapshot_path = attempt_dir / f"attempt-{attempt:03}.json"
    write(snapshot_path, snapshot)
    manifest["disclosure_search"] = snapshot
    manifest["stages"]["disclosure_search"] = {
        "status": "COMPLETE" if results and all(x["public_search"].get("search_complete") for x in results.values()) and not errors else "INCOMPLETE",
        "attempt": attempt, "path": str(snapshot_path.relative_to(root))}
    write(path, manifest)
    write_stage_snapshot(root, "disclosure-search", snapshot)
    print(json.dumps({"attempt": attempt, "findings": len(results),
                      "search_complete": manifest["stages"]["disclosure_search"]["status"] == "COMPLETE",
                      "errors": errors}, indent=2))


def apply_disclosure_review(args):
    manifest, path = load_manifest(args.run)
    if not manifest.get("disclosure_search"):
        raise ValueError("run batch-review disclosure-search before reviewing public overlap")
    indexed = indexed_items(read(args.input).get("items", []))
    known = {x["batch_key"] for x in manifest.get("findings", [])}
    extra = set(indexed) - known
    if extra:
        raise ValueError(f"unknown finding keys in disclosure review: {sorted(extra)}")
    changed = []
    results = manifest["disclosure_search"].get("results", {})
    for row in manifest.get("findings", []):
        decision = indexed.get(row["batch_key"])
        if decision is None:
            continue
        if row.get("status") != "CONFIRMED":
            raise ValueError(f"disclosure review is only for CONFIRMED findings: {row['batch_key']}")
        if decision.get("decision") not in {"NO_EQUIVALENT", "EQUIVALENT", "INCONCLUSIVE"}:
            raise ValueError(f"invalid disclosure decision for {row['batch_key']}")
        if not decision.get("reviewer") or not decision.get("rationale"):
            raise ValueError(f"reviewer and rationale required for {row['batch_key']}")
        search = results.get(row["batch_key"])
        if not search:
            raise ValueError(f"no collected public-search evidence for {row['batch_key']}")
        public = search.get("public_search", {})
        if decision["decision"] == "NO_EQUIVALENT" and not public.get("search_complete"):
            raise ValueError(f"NO_EQUIVALENT requires complete public searches: {row['batch_key']}")
        if decision["decision"] == "NO_EQUIVALENT" and (
                search.get("collection_errors") or public.get("failures")):
            raise ValueError(f"NO_EQUIVALENT requires resolving public-search failures: {row['batch_key']}")
        if decision["decision"] == "NO_EQUIVALENT":
            if not decision.get("search_coverage") or not isinstance(decision.get("differential_analysis"), dict):
                raise ValueError(f"NO_EQUIVALENT requires search coverage and behavior/boundary/path comparison: {row['batch_key']}")
            diff = decision["differential_analysis"]
            required_diff = ("affected_behavior", "security_boundary", "execution_path",
                             "why_no_public_record_covers_it")
            if any(not isinstance(diff.get(k), str) or not diff[k].strip() for k in required_diff):
                raise ValueError(f"NO_EQUIVALENT requires complete differential analysis: {row['batch_key']}")
        if decision["decision"] == "EQUIVALENT":
            matches = decision.get("matches")
            if not isinstance(matches, list) or not matches:
                raise ValueError(f"EQUIVALENT requires cited matching public records: {row['batch_key']}")
            fields = ("url", "title", "public_source_locations", "behavior_overlap",
                      "security_boundary_overlap", "execution_path_overlap", "coverage_scope",
                      "patch_coverage", "assessment_rationale")
            for i, match in enumerate(matches, 1):
                if not isinstance(match, dict) or any(
                        not isinstance(match.get(k), str) or not match[k].strip() for k in fields):
                    raise ValueError(f"EQUIVALENT match {i} requires URL, source locations, behavior/boundary/path overlap, patch coverage, and rationale evidence: {row['batch_key']}")
                if not match["url"].startswith(("https://", "http://")):
                    raise ValueError(f"EQUIVALENT match {i} requires a public record URL: {row['batch_key']}")
            if not decision.get("search_coverage"):
                raise ValueError(f"EQUIVALENT requires recorded search coverage: {row['batch_key']}")
        if decision["decision"] == "INCONCLUSIVE" and not decision.get("missing_evidence"):
            raise ValueError(f"INCONCLUSIVE requires listing the missing evidence: {row['batch_key']}")
        record = {k: decision.get(k) for k in (
            "decision", "reviewer", "rationale", "matches", "evidence", "search_coverage",
            "differential_analysis", "missing_evidence")}
        record["search_attempt"] = manifest["disclosure_search"].get("attempt")
        if row.get("disclosure_review") != record:
            changed.append(row["batch_key"])
        row["disclosure_review"] = record
    manifest["stages"]["disclosure_review"] = {
        "status": "COMPLETE" if all(
            x.get("status") != "CONFIRMED" or
            x.get("disclosure_review", {}).get("decision") in {"NO_EQUIVALENT", "EQUIVALENT", "INCONCLUSIVE"}
            for x in manifest.get("findings", [])) else "IN_PROGRESS",
        "reviewed": len(indexed), "changed": changed}
    write(path, manifest)
    write_stage_snapshot(review_dir(args.run), "disclosure-review", {"items": [
        {"batch_key": x["batch_key"], **x["disclosure_review"]}
        for x in manifest["findings"] if x.get("disclosure_review")]})


def rework_request(args):
    """Record mining-owned gaps as a structured, resumable handback."""
    manifest, path = load_manifest(args.run)
    payload = read(args.input)
    indexed = indexed_items(payload.get("items", []))
    findings = {row["batch_key"]: row for row in manifest.get("findings", [])}
    unknown = set(indexed) - set(findings)
    if unknown:
        raise ValueError(f"unknown finding keys in rework request: {sorted(unknown)}")
    requests = manifest.setdefault("rework_requests", [])
    for batch_key, item in indexed.items():
        stage = item.get("rework_stage")
        if stage not in {"SOURCE_ANALYSIS", "E2E", "REPORT_GENERATION", "POLICY_RESEARCH"}:
            raise ValueError(f"invalid rework_stage for {batch_key}")
        if not isinstance(item.get("reason"), str) or not item["reason"].strip():
            raise ValueError(f"reason is required for {batch_key}")
        missing = item.get("missing_evidence")
        if not isinstance(missing, list) or not missing or not all(isinstance(x, str) and x.strip() for x in missing):
            raise ValueError(f"missing_evidence must list concrete gaps for {batch_key}")
        record = {"request_id": f"{batch_key}:{len(requests) + 1:03d}", "batch_key": batch_key,
                  "constraint": findings[batch_key].get("constraint"),
                  "candidate_id": findings[batch_key].get("id"), "status": "OPEN",
                  "rework_stage": stage, "reason": item["reason"].strip(),
                  "missing_evidence": missing, "requested_by": item.get("reviewer", "confirmed-vulnerability-review"),
                  "requested_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        requests.append(record)
        findings[batch_key]["rework_request"] = record
    write(path, manifest)
    root = review_dir(args.run)
    write(root / "rework-requests.json", {"items": requests})
    write_stage_snapshot(root, "rework-requests", {"items": requests})


def verify_versions(args):
    manifest, path = load_manifest(args.run)
    indexed = indexed_items(read(args.input).get("items", []))
    known = {x["batch_key"] for x in manifest["findings"]}
    extra = set(indexed) - known
    if extra:
        raise ValueError(f"unknown finding keys in version review: {sorted(extra)}")
    for row in manifest["findings"]:
        decision = indexed.get(row["batch_key"])
        if not decision:
            continue
        lifecycle = row.get("lifecycle_status")
        if lifecycle and lifecycle != "SUBMISSION_READY":
            raise ValueError(f"mining report must be SUBMISSION_READY before independent fix review: {row['batch_key']}")
        labels = set(decision.get("labels", []))
        unknown = labels - LABELS
        if unknown:
            raise ValueError(f"unknown review labels for {row['batch_key']}: {sorted(unknown)}")
        if labels.issuperset({"KNOWN_FIXED", "KNOWN_UNFIXED"}):
            raise ValueError(f"KNOWN_FIXED and KNOWN_UNFIXED are mutually exclusive: {row['batch_key']}")
        if "POTENTIAL_DUPLICATE" in labels:
            duplicate_of = decision.get("duplicate_of")
            if duplicate_of not in known or duplicate_of == row["batch_key"]:
                raise ValueError(f"POTENTIAL_DUPLICATE requires another known finding in duplicate_of: {row['batch_key']}")
            if not decision.get("duplicate_evidence"):
                raise ValueError(f"POTENTIAL_DUPLICATE requires duplicate_evidence: {row['batch_key']}")
        if labels & {"KNOWN_FIXED", "KNOWN_UNFIXED"} and not decision.get("version_evidence"):
            raise ValueError(f"known-version labels require version evidence: {row['batch_key']}")
        if labels & {"KNOWN_FIXED", "KNOWN_UNFIXED"}:
            impact = decision.get("version_impact", {})
            pinned = impact.get("pinned_version", {})
            latest = impact.get("latest_supported_version", {})
            development = impact.get("development_branch", {})
            if not (pinned.get("version") and pinned.get("affected") is not None and pinned.get("evidence")):
                raise ValueError(f"known-version labels require pinned-version impact and evidence: {row['batch_key']}")
            if not (latest.get("version") and latest.get("affected") is not None and latest.get("evidence")):
                raise ValueError(f"known-version labels require latest-supported-version impact and evidence: {row['batch_key']}")
            if not (development.get("revision") and "affected" in development and development.get("evidence")):
                raise ValueError(f"known-version labels require development-branch impact or an evidenced unknown: {row['batch_key']}")
            if "KNOWN_UNFIXED" in labels and latest.get("affected") is not True:
                raise ValueError(f"KNOWN_UNFIXED requires the latest supported version to be affected: {row['batch_key']}")
            if "KNOWN_FIXED" in labels and latest.get("affected") is not False:
                raise ValueError(f"KNOWN_FIXED requires evidence the latest supported version is fixed: {row['batch_key']}")
        if labels & {"KNOWN_FIXED", "KNOWN_UNFIXED"} and decision.get("version_status") != "VERIFIED":
            raise ValueError(f"known-version labels require VERIFIED version status: {row['batch_key']}")
        if decision.get("version_status") not in {"VERIFIED", "UNVERIFIED", "NOT_APPLICABLE"}:
            raise ValueError(f"version_status required for {row['batch_key']}")
        if decision.get("version_status") == "VERIFIED":
            pinned_target = row.get("pinned_target") or {}
            expected_commit = pinned_target.get("commit") or manifest.get("target_commit")
            expected_version = pinned_target.get("version") or read(Path(args.run) / "state.json").get("target_version", "")
            if not expected_commit or decision.get("verified_commit") != expected_commit:
                raise ValueError(f"VERIFIED must name the finding's exact pinned commit ({expected_commit}) for {row['batch_key']}")
            if not decision.get("version_evidence"):
                raise ValueError(f"VERIFIED requires version_evidence for {row['batch_key']}")
            if not decision.get("official_security_policy") or not decision.get("policy_checked"):
                raise ValueError(f"VERIFIED requires checked official security policy for {row['batch_key']}")
            impact = decision.get("version_impact")
            if not isinstance(impact, dict):
                raise ValueError(f"VERIFIED requires impact records for pinned, latest-supported, and development versions: {row['batch_key']}")
            run_state = read(Path(args.run) / "state.json")
            pinned = impact.get("pinned_version")
            latest = impact.get("latest_supported_version")
            # Findings in one run can originate from different fixed snapshots.
            # Use the finding-level pin when available; legacy rows keep the
            # run-level target_commit fallback.
            if isinstance(pinned, dict):
                if not pinned.get("version"):
                    pinned["version"] = expected_version or run_state.get("target_version", "")
                elif pinned_target.get("version") and pinned["version"] != pinned_target["version"]:
                    raise ValueError(f"pinned version does not match the finding's recorded target ({pinned_target['version']}) for {row['batch_key']}")
                pinned["commit"] = expected_commit
            if isinstance(latest, dict) and (not latest.get("commit") or not latest.get("version")):
                raise ValueError(f"VERIFIED requires latest-supported version and exact commit for {row['batch_key']}")
            if isinstance(pinned, dict) and isinstance(latest, dict) and (
                    pinned.get("version") == latest.get("version") and
                    pinned.get("commit") == latest.get("commit")):
                # Same release and source revision means one impact assessment;
                # preserve identical evidence in both named fields.
                if (latest.get("affected") is not None and pinned.get("affected") is not None
                        and latest.get("affected") != pinned.get("affected")):
                    raise ValueError(f"same pinned/latest release has conflicting impact decisions: {row['batch_key']}")
                shared_source = pinned if pinned.get("affected") is not None else latest
                shared_pinned = copy.deepcopy(shared_source)
                shared_pinned["version"] = pinned.get("version")
                shared_pinned["commit"] = expected_commit
                shared_latest = copy.deepcopy(shared_pinned)
                shared_latest["same_as"] = "pinned_version"
                impact["pinned_version"] = shared_pinned
                impact["latest_supported_version"] = shared_latest
            for version_key, identity_key in (("pinned_version", "version"),
                                              ("latest_supported_version", "version"),
                                              ("development_branch", "revision")):
                item = impact.get(version_key)
                if (not isinstance(item, dict) or not item.get(identity_key)
                        or "affected" not in item or item.get("affected") not in {True, False, None}
                        or not isinstance(item.get("evidence"), str) or not item["evidence"].strip()):
                    raise ValueError(f"VERIFIED requires {version_key} identity, affected=true/false/null, and evidence: {row['batch_key']}")
        if row.get("version_verification") != decision:
            row.pop("e2e_verification", None)
        row["version_verification"] = decision
    confirmed = [x for x in manifest["findings"] if x.get("status") == "CONFIRMED"]
    manifest["stages"]["version_verification"] = {
        "status": "COMPLETE" if confirmed and all("version_verification" in x for x in confirmed)
        else "IN_PROGRESS", "input": str(Path(args.input).resolve())}
    write(path, manifest)
    version_snapshot = {"items": [
        {"batch_key": x["batch_key"], **x["version_verification"]}
        for x in manifest["findings"] if "version_verification" in x]}
    write_stage_snapshot(review_dir(args.run), "version-verification", version_snapshot)


def select_e2e_target(run_root, state, row, decision):
    """Select the E2E source revision from independently reviewed version impact."""
    pinned = row.get("version_verification", {}).get("version_impact", {}).get("pinned_version", {})
    latest = row.get("version_verification", {}).get("version_impact", {}).get("latest_supported_version", {})
    pinned_version = pinned.get("version") or state.get("target_version", "")
    pinned_commit = pinned.get("commit") or state.get("target_commit")
    latest_version = latest.get("version", "")
    latest_commit = latest.get("commit", "")
    same_release = bool(pinned_version and latest_version and pinned_commit and latest_commit
                        and pinned_version == latest_version and pinned_commit == latest_commit)

    if same_release:
        target = Path(state["target"]).resolve()
        expected_commit = pinned_commit
        selected_version = pinned_version
        selection = "PINNED_AND_LATEST_SUPPORTED_SAME_RELEASE"
        impact_roles = ["pinned_version", "latest_supported_version"]
    elif latest.get("affected") is True:
        target_value = decision.get("target_path")
        expected_commit = decision.get("target_commit")
        selected_version = decision.get("runtime_version")
        if not target_value or not expected_commit or not selected_version:
            raise ValueError(
                f"latest supported version is affected; E2E requires target_path, exact target_commit, "
                f"and runtime_version for {row['batch_key']}"
            )
        if expected_commit != latest_commit or selected_version != latest_version:
            raise ValueError(f"E2E target must match reviewed latest-supported release for {row['batch_key']}")
        target = Path(target_value)
        target = target if target.is_absolute() else run_root / target
        target = target.resolve()
        selection = "LATEST_SUPPORTED_AFFECTED"
        impact_roles = ["latest_supported_version"]
    else:
        target = Path(state["target"]).resolve()
        expected_commit = pinned_commit or state.get("target_commit")
        selected_version = pinned_version
        selection = "PINNED_VERSION"
        impact_roles = ["pinned_version"]

    if not target.is_dir() or not (target / ".git").exists():
        raise ValueError(f"E2E target checkout is missing or not a Git checkout: {target}")
    actual_commit = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=target, capture_output=True, text=True, check=True
    ).stdout.strip()
    if not expected_commit or actual_commit != expected_commit:
        raise ValueError(f"E2E checkout commit {actual_commit} does not match reviewed commit {expected_commit}")
    return target, selected_version, actual_commit, selection, impact_roles


def verify_e2e(args):
    manifest, path = load_manifest(args.run)
    indexed = indexed_items(read(args.input).get("items", []))
    state = read(Path(args.run) / "state.json")
    for row in manifest["findings"]:
        d = indexed.get(row["batch_key"])
        if d is None: continue
        if row.get("status") != "CONFIRMED":
            row["e2e_verification"] = {"status":"NOT_ELIGIBLE"}; continue
        lifecycle = row.get("lifecycle_status")
        if lifecycle and lifecycle != "SUBMISSION_READY":
            raise ValueError(f"mining report and PoC must be SUBMISSION_READY before independent E2E: {row['batch_key']}")
        run_root = Path(args.run).resolve()
        submitted_poc = bool(lifecycle)
        if submitted_poc:
            poc_path = Path(str(row.get("poc") or ""))
            test = (poc_path if poc_path.is_absolute() else run_root / poc_path).resolve()
            if not test.is_file():
                raise ValueError(f"submitted PoC does not exist: {row['batch_key']}")
            try:
                test.relative_to(run_root)
            except ValueError:
                raise ValueError("submitted PoC must be stored inside this run")
        else:
            test_path = d.get("test_file")
            if not test_path: raise ValueError(f"test_file required for legacy E2E verification: {row['batch_key']}")
            test = Path(test_path); test = test if test.is_absolute() else run_root / test
            test = test.resolve()
            if not test.is_file(): raise ValueError(f"end-to-end test does not exist: {test}")
            try: test.relative_to((run_root/"tests").resolve())
            except ValueError: raise ValueError("end-to-end test must be isolated under this run's tests/ directory")
        projects = yaml.safe_load((Path(__file__).resolve().parents[1]/"config/projects.yaml").read_text())["projects"]
        profile = state.get("project_test_profile") or projects[state["project"]]["test"]
        target, selected_version, selected_commit, target_selection, impact_roles = select_e2e_target(
            run_root, state, row, d)
        workspace = next_e2e_workspace(run_root, row["batch_key"])
        vals={"target":str(target),"run_dir":str(run_root),"test_dir":str(test.parent),"test_file":str(test),"poc_path":str(test),"test_workspace":str(workspace)}
        runner=shlex.split(os.environ.get(profile.get("runner_env", ""),profile["runner_default"]))
        # E2E verification consumes explicit control/effect markers from the
        # runner log; keep successful pytest output visible for that contract.
        if submitted_poc:
            command = d.get("poc_command")
            if command is None:
                suffix = test.suffix.lower()
                command = ([sys.executable, "{poc_path}"] if suffix == ".py" else
                           ["node", "{poc_path}"] if suffix in {".js", ".mjs", ".cjs"} else
                           ["bash", "{poc_path}"] if suffix == ".sh" else None)
            if not isinstance(command, list) or not command or not all(isinstance(x, str) for x in command):
                raise ValueError(f"poc_command must be an argv array for {row['batch_key']}")
            cmd=[item.format(**vals) for item in command]
            cwd=workspace
        else:
            argv=e2e_runner_argv(profile, vals)
            cmd=runner+argv; cwd=(target/profile.get("cwd",".")).resolve()
        poc_cmd=cmd
        try:
            cmd, network_isolation = sandbox_local_network(poc_cmd)
            sandbox_error = None
        except RuntimeError as exc:
            network_isolation = {"status":"UNAVAILABLE","network":"unverified"}
            sandbox_error = str(exc)
        env={k:v for k,v in os.environ.items() if not re.search(r"(TOKEN|SECRET|PASSWORD|API_KEY|CREDENTIAL|AWS_|AZURE_|GCP_)",k,re.I)}
        env.update({k:v.format(**vals) for k,v in profile.get("env",{}).items()})
        env.update({"HF_HUB_OFFLINE":"1","TRANSFORMERS_OFFLINE":"1","HTTP_PROXY":"http://127.0.0.1:9","HTTPS_PROXY":"http://127.0.0.1:9","NO_PROXY":"localhost,127.0.0.1,::1","TMPDIR":str(workspace),"TMP":str(workspace),"TEMP":str(workspace),"HOME":str(workspace),"USERPROFILE":str(workspace),"XDG_CONFIG_HOME":str(workspace/".config"),"XDG_CACHE_HOME":str(workspace/".cache"),"GIT_CONFIG_GLOBAL":"/dev/null","AGENT_HUNT_TEST_WORKSPACE":str(workspace),"AGENT_HUNT_TARGET_ROOT":str(target)})
        out=workspace/"stdout.log"; err=workspace/"stderr.log"
        before=subprocess.run(["git","rev-parse","HEAD"],cwd=target,capture_output=True,text=True,check=True).stdout.strip()
        worktree_before=subprocess.run(["git","status","--porcelain=v1","-z"],cwd=target,capture_output=True,check=True).stdout
        poc_hash_before=hashlib.sha256(test.read_bytes()).hexdigest()
        environment_sha256=hashlib.sha256(json.dumps({"profile":profile,"runner":runner,
            "target_commit":selected_commit,"runtime_version":selected_version,
            "network_isolation":network_isolation},sort_keys=True).encode()).hexdigest()
        if sandbox_error:
            out.write_text("",encoding="utf-8"); err.write_text(sandbox_error,encoding="utf-8")
            exit_code=126
        else:
            try:
                with out.open("w") as so,err.open("w") as se: proc=subprocess.run(cmd,cwd=cwd,env=env,stdout=so,stderr=se,text=True,timeout=900)
                exit_code=proc.returncode
            except (OSError,subprocess.TimeoutExpired) as exc:
                exit_code=124; err.write_text(str(exc),encoding="utf-8")
        after=subprocess.run(["git","rev-parse","HEAD"],cwd=target,capture_output=True,text=True,check=True).stdout.strip()
        worktree_after=subprocess.run(["git","status","--porcelain=v1","-z"],cwd=target,capture_output=True,check=True).stdout
        poc_hash_after=hashlib.sha256(test.read_bytes()).hexdigest()
        output=out.read_text(errors="replace")+"\n"+err.read_text(errors="replace")
        if "sandbox_apply: Operation not permitted" in output:
            network_isolation={**network_isolation,"status":"FAILED"}
        result_pattern=re.search(profile["result_pattern"],output)
        count=(1 if submitted_poc and exit_code == 0 else
               int(result_pattern.group(1)) if result_pattern and result_pattern.lastindex else 0)
        controls={"positive":output.count("AGENT_HUNT:POSITIVE_CONTROL=PASS")==1,"negative":output.count("AGENT_HUNT:NEGATIVE_CONTROL=PASS")==1}
        effects={}
        for control in ("POSITIVE","NEGATIVE"):
            obs=output.count(f"AGENT_HUNT:{control}_SENSITIVE_EFFECT=OBSERVED")
            blocked=output.count(f"AGENT_HUNT:{control}_SENSITIVE_EFFECT=BLOCKED")
            effects[control.lower()]="OBSERVED" if obs==1 and not blocked else "BLOCKED" if blocked==1 and not obs else "UNKNOWN"
        service_started=output.count("AGENT_HUNT:E2E_SERVICE_STARTED=PASS")==1
        request_reached=output.count("AGENT_HUNT:E2E_REQUEST_REACHED=PASS")==1
        real_response=output.count("AGENT_HUNT:E2E_RESPONSE_ASSERTED=PASS")==1
        poc_reproduced=output.count("AGENT_HUNT:VULNERABILITY_REPRODUCED=PASS")==1
        target_unchanged=before==after and worktree_before==worktree_after
        dynamic_ok=network_isolation.get("status")=="ENFORCED" and exit_code==0 and count>0 and target_unchanged and poc_hash_before==poc_hash_after and all(controls.values()) and effects["positive"]=="OBSERVED" and effects["negative"]=="OBSERVED" and service_started and request_reached and real_response and (not submitted_poc or poc_reproduced)
        # Independent AI review compares the submitted PoC with its executed output and source semantics.
        prompt=render_prompt("batch-e2e-review", FINDING=json.dumps(row, ensure_ascii=False),
            TEST_SOURCE=test, EXIT_CODE=exit_code, TEST_COUNT=count,
            NETWORK_ISOLATION=json.dumps(network_isolation, ensure_ascii=False),
            COMMIT_BEFORE=before, COMMIT_AFTER=after,
            CONTROLS=json.dumps(controls, ensure_ascii=False),
            EFFECTS=json.dumps(effects, ensure_ascii=False),
            SERVICE_STARTED=service_started, REQUEST_REACHED=request_reached,
            RESPONSE_ASSERTED=real_response, OUTPUT=output[:12000])
        codex=shlex.split(os.environ.get("AGENT_HUNT_CODEX","")) or [shutil.which("codex") or "codex"]
        review_file=workspace/"ai-review.json"; review_log=workspace/"ai-review.log"
        cp=subprocess.run(codex+["exec","--json","--skip-git-repo-check","-C",str(run_root.parent.parent.parent),"-s","read-only","-o",str(review_file),prompt],capture_output=True,text=True,timeout=900)
        ai={"exit_code":cp.returncode,"output":str(review_file.relative_to(run_root)),"stderr":cp.stderr}
        decision="UNVERIFIED"
        if cp.returncode==0 and review_file.is_file():
            try: ai["result"]=json.loads(review_file.read_text()); decision=ai["result"].get("decision","UNVERIFIED")
            except Exception: pass
        test_completed=network_isolation.get("status")=="ENFORCED" and exit_code==0 and count>0 and target_unchanged and poc_hash_before==poc_hash_after
        e2e_status = "INCOMPLETE" if exit_code != 0 and count == 0 else e2e_disposition(test_completed,dynamic_ok,decision)
        runner_diagnostic = ("Runner exited before reporting any test result; inspect the preserved stdout/stderr for environment or collection errors."
                             if exit_code != 0 and count == 0 else "")
        row["e2e_verification"]={"status":e2e_status,"runner_diagnostic":runner_diagnostic,"network_isolation":network_isolation,"test_completed":test_completed,"target_unchanged":target_unchanged,"poc_sha256_before":poc_hash_before,"poc_sha256_after":poc_hash_after,"environment_sha256":environment_sha256,"target_selection":target_selection,"version_impact_roles":impact_roles,"pinned_version":row.get("version_verification",{}).get("version_impact",{}).get("pinned_version"),"latest_supported_version":row.get("version_verification",{}).get("version_impact",{}).get("latest_supported_version"),"test_file":str(test.relative_to(run_root)),"poc_path":str(test.relative_to(run_root)) if submitted_poc else None,"command":cmd,"poc_command":poc_cmd,"test_command":shlex.join(cmd),"exit_code":exit_code,"reported_test_count":count,"target_commit_before":before,"target_commit_after":after,"runtime_version":d.get("runtime_version") or selected_version,"runtime_revision":selected_commit,"runtime_image":d.get("runtime_image",""),"disclosure_overlap":d.get("disclosure_overlap",""),"fix_status":d.get("fix_status",""),"service_started":service_started,"request_reached":request_reached,"response_asserted":real_response,"poc_reproduced":poc_reproduced,"controls":controls,"sensitive_effects":effects,"attacker_prerequisites":d.get("attacker_prerequisites",""),"steps":d.get("steps",[]),"sensitive_effect":d.get("sensitive_effect",""),"positive_control":d.get("positive_control",""),"negative_control":d.get("negative_control",""),"evidence":d.get("evidence",[]),"stdout":str(out.relative_to(run_root)),"stderr":str(err.relative_to(run_root)),"ai_review":ai}
    manifest["stages"]["e2e_verification"] = {"status": "COMPLETE" if all(x.get("status") != "CONFIRMED" or "e2e_verification" in x for x in manifest["findings"]) else "IN_PROGRESS", "input": str(Path(args.input).resolve())}
    write(path, manifest)
    write_stage_snapshot(review_dir(args.run), "e2e-verification", {"items": {x["batch_key"]:x.get("e2e_verification") for x in manifest["findings"]}})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("prepare", help="Import current Finding Queues into an independent batch workspace")
    p.add_argument("run", type=Path)
    p = sub.add_parser("verify-versions", help="Record version dispositions and separate review labels")
    p.add_argument("run", type=Path); p.add_argument("--input", required=True, type=Path)
    p = sub.add_parser("verify-e2e", help="Record controlled end-to-end reproduction")
    p.add_argument("run", type=Path); p.add_argument("--input", required=True, type=Path)
    p = sub.add_parser("disclosure-search", help="Launch one Codex search for public vulnerabilities, issues, and fixes")
    p.add_argument("run", type=Path); p.add_argument("--repo", required=True, help="GitHub owner/repository")
    p = sub.add_parser("disclosure-review", help="Record reviewed public-overlap decisions")
    p.add_argument("run", type=Path); p.add_argument("--input", required=True, type=Path)
    p = sub.add_parser("rework-request", help="Return missing mining evidence to the resumable hunt queue")
    p.add_argument("run", type=Path); p.add_argument("--input", required=True, type=Path)
    args = parser.parse_args()
    if args.cmd == "prepare":
        result = prepare(args.run)
        print(f"Imported {len(result['findings'])} findings into {review_dir(args.run)}")
    elif args.cmd == "verify-versions": verify_versions(args)
    elif args.cmd == "verify-e2e": verify_e2e(args)
    elif args.cmd == "disclosure-search": search_disclosures(args)
    elif args.cmd == "disclosure-review": apply_disclosure_review(args)
    elif args.cmd == "rework-request": rework_request(args)


if __name__ == "__main__":
    main()
