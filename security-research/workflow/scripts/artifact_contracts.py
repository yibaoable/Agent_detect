"""Source and phase artifact contracts, kept separate from run scheduling."""
import re
from pathlib import Path


def check_evidence(items, target, where):
    errors = []
    if isinstance(items, dict):
        items = [items]
    if not isinstance(items, list) or not items:
        return [f"{where} requires source evidence"]
    items = [part for item in items for part in (item if isinstance(item, list) else [item])]
    for item in items:
        if not isinstance(item, dict):
            errors.append(f"{where}: evidence item must be an object")
            continue
        rel = str(item.get("path", ""))
        lines = item.get("lines", "")
        if isinstance(lines, list) and lines and all(isinstance(line, int) for line in lines):
            lines = ",".join(map(str, lines))
        ranges = [part.strip() for part in str(lines).split(",")]
        if not rel or Path(rel).is_absolute() or ".." in Path(rel).parts:
            errors.append(f"{where}: unsafe path {rel!r}")
            continue
        if not (target / rel).is_file():
            errors.append(f"{where}: missing source file {rel}")
        if not ranges or any(not re.fullmatch(r"\d+(?:-\d+)?", part) for part in ranges):
            errors.append(f"{where}: concrete numeric lines required")
        if not item.get("claim"):
            errors.append(f"{where}: claim required")
    return errors


def validate_baseline(data, target):
    if not isinstance(data, dict) or not isinstance(data.get("understanding"), dict):
        return ["baseline.understanding must be an object"]
    errors = []
    for field in ("business_flow", "authorization_model", "trust_boundaries"):
        if not data["understanding"].get(field):
            errors.append(f"baseline.understanding.{field} required")
    errors.extend(check_evidence(data["understanding"].get("evidence"), target, "baseline"))
    surfaces = data.get("surfaces")
    if not isinstance(surfaces, list) or len(surfaces) < 2:
        return errors + ["baseline needs at least two source-grounded surfaces"]
    for index, surface in enumerate(surfaces):
        if not isinstance(surface, dict):
            errors.append(f"baseline.surface[{index}] must be an object")
            continue
        if not surface.get("entrypoint_family") or not surface.get("transition"):
            errors.append(f"baseline.surface[{index}] needs entrypoint_family and transition")
        errors.extend(check_evidence(surface.get("evidence"), target, f"baseline.surface[{index}]"))
    return errors


def normalize_toctou(data):
    """Accept the D6 section at the root or nested under discovery."""
    if not isinstance(data.get("toctou"), dict):
        discovery = data.get("discovery")
        if isinstance(discovery, dict) and isinstance(discovery.get("toctou"), dict):
            data["toctou"] = discovery["toctou"]
    return data


def validate_discovery(data, target, allowed_constraints=None, require_tests=True,
                       configured_constraints=(), allow_no_candidate=False,
                       allow_missing_validation_intent=False):
    if not isinstance(data, dict):
        return ["discovery output must be a JSON object"]
    normalize_toctou(data)
    discovery_section = data.get("discovery")
    candidate_list = (discovery_section.get("candidates")
                      if isinstance(discovery_section, dict) else None)
    analysis_section = data.get("analysis")
    has_candidate_reference = (isinstance(analysis_section, dict)
                               and bool(analysis_section.get("candidate_id")))
    no_candidate = (allow_no_candidate and isinstance(candidate_list, list)
                    and not candidate_list and not has_candidate_reference)
    errors = []
    required = ["understanding", "discovery"]
    if not no_candidate:
        required.append("analysis")
        if not allow_missing_validation_intent:
            required.append("validation_intent")
    if require_tests:
        required.append("test_artifacts")
    for key in required:
        if key not in data:
            errors.append(f"missing section {key}")
    if errors:
        return errors
    sections = (("understanding", "discovery") if no_candidate else
                (("understanding", "discovery", "analysis")
                 if allow_missing_validation_intent and "validation_intent" not in data else
                 ("understanding", "discovery", "analysis", "validation_intent")))
    for section in sections:
        if not isinstance(data.get(section), dict):
            errors.append(f"{section} must be a JSON object")
    if require_tests and not isinstance(data.get("test_artifacts"), list):
        errors.append("test_artifacts must be a JSON array")
    if errors:
        return errors

    understanding = data["understanding"]
    for field in ("business_flow", "authorization_model", "trust_boundaries"):
        if not understanding.get(field):
            errors.append(f"understanding.{field} required")
    errors.extend(check_evidence(understanding.get("evidence"), target, "understanding"))

    discovery = data["discovery"]
    surfaces = discovery.get("surfaces", [])
    if len(surfaces) < 2:
        errors.append("at least two entry/boundary surfaces required")
    for index, surface in enumerate(surfaces):
        if not surface.get("entrypoint_family") or not surface.get("transition"):
            errors.append(f"surface {index} needs entrypoint_family and transition")
        errors.extend(check_evidence(surface.get("evidence"), target, f"surface {index}"))
    candidates = discovery.get("candidates", [])
    if no_candidate:
        reason = discovery.get("no_candidate_reason")
        if reason is not None and not isinstance(reason, str):
            errors.append("discovery.no_candidate_reason must be a string")
        return errors
    if allow_no_candidate and not isinstance(candidate_list, list):
        errors.append("discovery.candidates must be an array; use [] to explicitly mark a no-candidate path")
        return errors
    if not candidates:
        errors.append("candidate or testable negative hypothesis required")
    candidate_ids = set()
    configured = {str(value).upper() for value in configured_constraints}
    selected = ({str(value).upper() for value in allowed_constraints}
                if allowed_constraints is not None else configured)
    requires_d6 = ("D6" in selected if allowed_constraints is not None
                   else str(data.get("constraint", "")).upper() == "D6")
    for index, candidate in enumerate(candidates):
        candidate_ids.add(candidate.get("candidate_id"))
        for field in ("candidate_id", "mechanism_key", "entrypoint_family", "transition",
                      "suspected_failure", "principal", "resource", "sink"):
            if not candidate.get(field):
                errors.append(f"candidate {index}.{field} required")
        priority = candidate.get("priority")
        if priority is not None and (not isinstance(priority, int) or not 0 <= priority <= 100):
            errors.append(f"candidate {index}.priority must be an integer from 0 to 100")
        constraint = candidate.get("constraint")
        if constraint and str(constraint).upper() not in selected:
            errors.append(f"candidate {index} uses a constraint not selected for this run: {constraint}")
        related = candidate.get("related_constraints", [])
        if not isinstance(related, list) or any(str(item).upper() not in configured for item in related):
            errors.append(f"candidate {index}.related_constraints must list configured constraint IDs")
        errors.extend(check_evidence(candidate.get("evidence"), target, f"candidate {index}"))

    analysis = data["analysis"]
    for field in ("candidate_id", "principal", "resource", "authorization_basis", "sink"):
        if not analysis.get(field):
            errors.append(f"analysis.{field} required")
    if analysis.get("candidate_id") not in candidate_ids:
        errors.append("analysis.candidate_id must refer to a discovered candidate")
    trace = analysis.get("trace", [])
    if len(trace) < 3:
        errors.append("analysis.trace must have at least three transitions")
    for index, step in enumerate(trace):
        for field in ("component", "principal", "resource", "authorization"):
            if not step.get(field):
                errors.append(f"analysis.trace[{index}].{field} required")
        errors.extend(check_evidence(step.get("evidence"), target, f"analysis.trace[{index}]"))
    errors.extend(check_evidence(analysis.get("evidence"), target, "analysis"))

    intent = data.get("validation_intent")
    if intent is None and not allow_missing_validation_intent:
        errors.append("validation_intent required")
    if isinstance(intent, dict):
        for field in ("positive_control", "negative_control", "sensitive_effect", "expected_observation"):
            if not intent.get(field):
                errors.append(f"validation_intent.{field} required")
    artifacts = data.get("test_artifacts", [])
    if require_tests and not artifacts:
        errors.append("candidate-specific test artifact required")
    for index, artifact in enumerate(artifacts):
        path = Path(str(artifact.get("path", "")))
        if path.is_absolute() or ".." in path.parts or not str(path).startswith("tests/"):
            errors.append(f"test artifact {index} must stay under tests/")
        if path.suffix not in (".py", ".ts", ".js"):
            errors.append(f"test artifact {index} must use .py, .ts, or .js")
        if not artifact.get("content") or not artifact.get("purpose"):
            errors.append(f"test artifact {index} needs content and purpose")

    if requires_d6:
        if not isinstance(intent, dict):
            errors.append("D6 validation_intent required")
            return errors
        toctou = data.get("toctou")
        if not isinstance(toctou, dict):
            errors.append("D6 requires a structured toctou section")
        else:
            pairs = toctou.get("check_use_pairs", [])
            if not pairs:
                errors.append("D6 requires at least one Check–Use pair")
            for index, pair in enumerate(pairs):
                for field in ("pair_id", "check", "checked_state", "use", "sensitive_effect"):
                    if not pair.get(field):
                        errors.append(f"D6 toctou.check_use_pairs[{index}].{field} required")
                for field in ("check_evidence", "use_evidence"):
                    errors.extend(check_evidence(pair.get(field), target, f"D6 pair {index} {field}"))
                if not pair.get("mutations"):
                    errors.append(f"D6 pair {index} needs mutations (or an explicit empty-state mutation hypothesis)")
                for mutation_index, mutation in enumerate(pair.get("mutations", [])):
                    for field in ("state", "operation", "reachable", "controllable"):
                        if field not in mutation:
                            errors.append(f"D6 pair {index} mutation {mutation_index}.{field} required")
                    errors.extend(check_evidence(mutation.get("evidence"), target,
                                                f"D6 pair {index} mutation {mutation_index}"))
                if not pair.get("protections"):
                    errors.append(f"D6 pair {index} must document protections or state none found")
            for field in ("normal_state", "mutation", "legitimate_exception", "timing_barrier"):
                if not intent.get(field):
                    errors.append(f"D6 validation_intent.{field} required")
    return errors


def validate_repaired_artifacts(artifacts):
    if not isinstance(artifacts, list) or not artifacts:
        return ["test_artifacts must be a non-empty array"]
    errors = []
    for index, artifact in enumerate(artifacts):
        if not isinstance(artifact, dict):
            errors.append(f"test_artifacts[{index}] must be an object")
            continue
        path = Path(str(artifact.get("path", "")))
        if path.is_absolute() or ".." in path.parts or not str(path).startswith("tests/"):
            errors.append(f"test_artifacts[{index}].path must stay under tests/")
        if path.suffix not in (".py", ".ts", ".js"):
            errors.append(f"test_artifacts[{index}].path must use .py, .ts, or .js")
        if not artifact.get("content") or not artifact.get("purpose"):
            errors.append(f"test_artifacts[{index}] needs content and purpose")
    return errors


def validate_review(review, target, *, dataset_mode=False):
    if not isinstance(review, dict):
        return ["review must be a JSON object"]
    required = ("candidate_id", "classification", "defect_status", "security_status",
                "effect_observed", "positive_control_passed", "negative_control_passed",
                "positive_effect_observed", "negative_effect_observed", "negative_effect_blocked",
                "authorization_semantics", "evidence", "dynamic_basis", "coverage_updates",
                "next_explorations")
    errors = [f"missing review field {field}" for field in required if field not in review]
    if review.get("classification") not in ("CONFIRMED", "REJECTED", "UNVERIFIED", "KNOWN"):
        errors.append("review.classification must be CONFIRMED, REJECTED, UNVERIFIED, or KNOWN")
    if review.get("defect_status") not in ("DEFECT", "NO_DEFECT", "UNVERIFIED"):
        errors.append("review.defect_status must be DEFECT, NO_DEFECT, or UNVERIFIED")
    if review.get("security_status") not in ("VULNERABILITY", "NON_SECURITY", "UNVERIFIED", "KNOWN"):
        errors.append("review.security_status must be VULNERABILITY, NON_SECURITY, UNVERIFIED, or KNOWN")
    if (not dataset_mode and review.get("classification") == "CONFIRMED"
            and review.get("security_status") != "VULNERABILITY"):
        errors.append("CONFIRMED requires security_status=VULNERABILITY")
    if review.get("security_status") in ("VULNERABILITY", "NON_SECURITY") and review.get("defect_status") != "DEFECT":
        errors.append("VULNERABILITY/NON_SECURITY requires defect_status=DEFECT")
    booleans = ("effect_observed", "positive_control_passed", "negative_control_passed",
                "positive_effect_observed", "negative_effect_observed", "negative_effect_blocked")
    for field in booleans:
        if field in review and not isinstance(review[field], bool):
            errors.append(f"review.{field} must be a boolean")
    for field in ("authorization_semantics", "dynamic_basis"):
        if field in review and not review[field]:
            errors.append(f"review.{field} must be non-empty")
    for field in ("coverage_updates", "alternative_explanations", "completion_blockers"):
        if field in review and not isinstance(review[field], list):
            errors.append(f"review.{field} must be an array")
    explorations = review.get("next_explorations")
    if not isinstance(explorations, list) or not explorations:
        errors.append("review.next_explorations must be a non-empty array")
    else:
        for index, item in enumerate(explorations):
            if not isinstance(item, dict) or not item.get("question") or not item.get("boundary"):
                errors.append(f"review.next_explorations[{index}] needs question and boundary")
    for index, item in enumerate(review.get("coverage_updates", [])):
        if not isinstance(item, dict) or not item.get("boundary") or not item.get("status"):
            errors.append(f"review.coverage_updates[{index}] needs boundary and status")
        elif str(item.get("status", "")).upper() not in (
                "COVERED", "RULED_OUT", "NOT_APPLICABLE", "PARTIAL"):
            errors.append(f"review.coverage_updates[{index}].status must be COVERED, RULED_OUT, NOT_APPLICABLE, or PARTIAL")
    errors.extend(check_evidence(review.get("evidence"), target, "review"))
    return errors
