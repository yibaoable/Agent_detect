#!/usr/bin/env python3
"""Build a compact cross-run index from current batch-review manifests."""
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
RUNS = ROOT / "security-research" / "runs"
OUT = ROOT / "security-research" / "reviews"


def artifact(run_root, value):
    """Return a normalized run-relative artifact reference and its availability."""
    if isinstance(value, dict):
        value = value.get("path")
    if not isinstance(value, str) or not value:
        return {"path": None, "exists": False}
    path = Path(value)
    if path.is_absolute():
        return {"path": value, "exists": path.is_file()}
    resolved = (run_root / path).resolve()
    try:
        relative = resolved.relative_to(run_root.resolve()).as_posix()
    except ValueError:
        return {"path": value, "exists": False}
    return {"path": relative, "exists": resolved.is_file()}


def build_records():
    records = []
    for manifest_path in sorted(RUNS.glob("*/batch-review/manifest.json")):
        manifest = json.loads(manifest_path.read_text())
        run_root = manifest_path.parents[1]
        search = manifest.get("disclosure_search", {})
        search_results = search.get("results", {}) if isinstance(search, dict) else {}
        for finding in manifest.get("findings", []):
            if finding.get("status") != "CONFIRMED":
                continue
            key = finding.get("batch_key")
            workflow = finding.get("submission_workflow", {})
            search_result = search_results.get(key, {})
            public = search_result.get("public_search", {})
            version = finding.get("version_verification", {})
            impact = version.get("version_impact", {})
            records.append({
                "project": manifest.get("project", "unknown"),
                "run_id": manifest.get("run_id", run_root.name),
                "batch_key": key,
                "candidate_id": finding.get("id"),
                "constraint": finding.get("constraint"),
                "local_status": finding.get("status"),
                "lifecycle_status": finding.get("lifecycle_status") or workflow.get("status", "NOT_RECORDED"),
                "workflow_stage": workflow.get("resume_stage") or workflow.get("blocked_stage"),
                "blockers": workflow.get("blockers", []),
                "internal_report": artifact(run_root, finding.get("internal_report")),
                "submission_report": artifact(run_root, finding.get("submission_report")),
                "poc": artifact(run_root, finding.get("poc")),
                "independent_reproduction": finding.get("e2e_verification", {}).get("status", "NOT_RECORDED"),
                "public_search": {
                    "status": manifest.get("stages", {}).get("disclosure_search", {}).get("status", "NOT_RECORDED"),
                    "complete": public.get("search_complete"),
                },
                "disclosure_equivalence": finding.get("disclosure_review", {}).get("decision", "NOT_RECORDED"),
                "version_impact": {
                    name: impact.get(name, {}).get("affected")
                    for name in ("pinned_version", "latest_supported_version", "development_branch")
                },
                "rework": finding.get("rework_request", {}).get("status", "NOT_REQUESTED"),
            })
    records.sort(key=lambda row: (row["project"].lower(), row["run_id"],
                                  row["constraint"] or "", row["candidate_id"] or ""))
    return records


def main():
    records = build_records()
    OUT.mkdir(parents=True, exist_ok=True)
    payload = {"count": len(records), "findings": records}
    (OUT / "confirmed-batch-review-index.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    ready = sum(item["lifecycle_status"] == "SUBMISSION_READY" for item in records)
    blocked = sum(item["lifecycle_status"] == "BLOCKED" for item in records)
    lines = ["# Confirmed candidate review index", "",
        f"Candidates: {len(records)} · Submission ready: {ready} · Blocked: {blocked}", "",
        "| Project | Run | Candidate | Lifecycle | Reproduction | Disclosure | Pinned / latest / development |",
        "|---|---|---|---|---|---|---|"]
    for item in records:
        impacts = item["version_impact"]
        version_status = " / ".join(str(impacts[name] if impacts[name] is not None else "?")
            for name in ("pinned_version", "latest_supported_version", "development_branch"))
        lines.append(f"| {item['project']} | `{item['run_id']}` | `{item['candidate_id']}` | "
            f"{item['lifecycle_status']} | {item['independent_reproduction']} | "
            f"{item['disclosure_equivalence']} | {version_status} |")
    (OUT / "confirmed-batch-review-index.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Indexed {len(records)} confirmed findings across current batch-review manifests")


if __name__ == "__main__":
    main()
