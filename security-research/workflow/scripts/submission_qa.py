"""Machine gates for portable, project-policy-aware vulnerability submissions."""
import re
import hashlib
from pathlib import Path
from urllib.parse import urlparse


LOCAL_PATH_PATTERNS = (
    re.compile(r"(?<![A-Za-z0-9])/(?:Users|home|root|workspace|workspaces|private|tmp|var|opt|mnt|Volumes|Applications|repo|app)/[^\s)`\]>]+"),
    re.compile(r"(?i)(?<![A-Za-z0-9])[A-Z]:\\(?:Users|home|work|workspace|repo)\\[^\s)`\]>]+"),
    re.compile(r"(?<![A-Za-z0-9])(?:security-research/runs|batch-review|scratch|evidence|reports/confirmed|logs)/[^\s)`\]>]+"),
    re.compile(r"(?<!\S)(?:\./|\.\./)[^\s)`\]>]+"),
    re.compile(r"file://[^\s)`\]>]+", re.I),
)
LINK = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
CODE_BLOCK = re.compile(r"```([A-Za-z0-9_+.-]*)\s*\n(.*?)\n```", re.S)
HTTP_URL = re.compile(r"https?://[^\s<>\])]+", re.I)


def _norm(value):
    return re.sub(r"[^a-z0-9]+", "", str(value).lower())


def validate_policy(policy):
    """Require a current official source, an open channel and verified requirements."""
    errors = []
    if not isinstance(policy, dict):
        return ["official disclosure policy is missing"]
    if policy.get("status") != "VERIFIED":
        errors.append("official disclosure policy is not verified")
    if not policy.get("checked_at"):
        errors.append("official disclosure policy has no checked_at timestamp")
    sources = policy.get("sources")
    if not isinstance(sources, list) or not sources:
        errors.append("official SECURITY.md or policy source URL is missing")
    else:
        for source in sources:
            parsed = urlparse(str(source))
            if parsed.scheme != "https" or not parsed.netloc:
                errors.append(f"invalid official policy source URL: {source}")
    channel = policy.get("reporting_channel", {})
    if channel.get("status") != "OPEN" or not channel.get("url"):
        errors.append("official vulnerability reporting channel is closed or unverified")
    if policy.get("template_status") not in {"VERIFIED_TEMPLATE", "NO_TEMPLATE_PUBLISHED"}:
        errors.append("official report template status is unverified")
    fields = policy.get("required_sections")
    if not isinstance(fields, list) or not fields:
        errors.append("official report requirements are missing")
    return errors


def validate_submission_package(report, poc, policy, evidence, *, attachments=None,
                                expected_commit=None):
    """Return machine-checkable blockers; no model-authored QA can waive these."""
    errors = validate_policy(policy)
    if not isinstance(report, str) or not report.strip():
        return errors + ["submission-report.md is missing or empty"]
    # Repository permalinks can contain path segments such as ``app/`` or
    # ``workspace/``. Scan prose and code for filesystem paths, but do not
    # mistake a public URL's repository path for a local file reference.
    report_path_text = HTTP_URL.sub("", report)
    for pattern in LOCAL_PATH_PATTERNS:
        if pattern.search(report_path_text):
            errors.append("submission report contains a local or workflow-internal path")
            break
    headings = {_norm(match) for match in re.findall(r"(?m)^#{1,6}\s+(.+?)\s*$", report)}
    for section in policy.get("required_sections", []) if isinstance(policy, dict) else []:
        if _norm(section) not in headings:
            errors.append(f"submission report is missing official required section: {section}")
    report_links = LINK.findall(report) + re.findall(r"https?://[^\s<>\])]+", report)
    for href in report_links:
        if href.strip().startswith("#"):
            continue
        parsed = urlparse(href.strip())
        if parsed.scheme not in {"https", "http"} or not parsed.netloc:
            errors.append(f"submission report contains a non-public or invalid link: {href}")
        if parsed.hostname in {"github.com", "www.github.com"} and "/blob/" in parsed.path:
            parts = parsed.path.split("/blob/", 1)[1].split("/", 1)
            revision = parts[0] if parts else ""
            if not re.fullmatch(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", revision):
                errors.append(f"submission source link is not pinned to a full commit SHA: {href}")
            elif expected_commit and revision.lower() != str(expected_commit).lower():
                errors.append(f"submission source link does not match the reviewed commit: {href}")
    if not isinstance(evidence, list) or len(evidence) < 2:
        errors.append("submission report has fewer than two independent source evidence items")
    else:
        for item in evidence:
            if not isinstance(item, dict) or not item.get("claim"):
                errors.append("source evidence item lacks a supported claim")
                continue
            permalink = item.get("permalink")
            parsed = urlparse(str(permalink or ""))
            if parsed.hostname not in {"github.com", "www.github.com"} or "/blob/" not in parsed.path:
                errors.append("source evidence must use a fixed-commit public GitHub permalink")
                continue
            revision = parsed.path.split("/blob/", 1)[1].split("/", 1)[0]
            if not re.fullmatch(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", revision):
                errors.append("source evidence permalink must contain a full commit SHA")
            elif expected_commit and revision.lower() != str(expected_commit).lower():
                errors.append("source evidence permalink must match the reviewed target commit")
            if permalink and permalink not in report:
                errors.append("source evidence permalink is missing from submission-report.md")
    code_blocks = CODE_BLOCK.findall(report)
    if not isinstance(poc, dict) or not str(poc.get("content", "")).strip():
        errors.append("standalone PoC source is missing")
    else:
        poc_content = str(poc["content"])
        if not any(poc_content.strip() in body for _, body in code_blocks):
            errors.append("complete PoC source is not included inline in submission-report.md")
        poc_path_text = HTTP_URL.sub("", poc_content)
        if any(pattern.search(poc_path_text) for pattern in LOCAL_PATH_PATTERNS):
            errors.append("standalone PoC contains a local or workflow-internal path")
        explanatory_text = CODE_BLOCK.sub("", report)
        for variable in ("AGENT_HUNT_TARGET_ROOT", "AGENT_HUNT_TEST_WORKSPACE"):
            if variable in poc_content and variable not in explanatory_text:
                errors.append(f"submission report must explain how to set {variable} for the PoC")
    required_poc_terms = ("environment", "setup", "run", "expected", "cleanup")
    for term in required_poc_terms:
        if not re.search(rf"(?im)^.*{term}.*$", report):
            errors.append(f"PoC instructions are missing {term} information")
    if attachments is None:
        attachments = []
    if not isinstance(attachments, list):
        errors.append("submission attachments must be an array")
    elif policy.get("attachments_supported") is True:
        for attachment in attachments:
            if not isinstance(attachment, dict) or not attachment.get("name") or not attachment.get("content"):
                errors.append("official channel supports attachments but a listed attachment is unavailable")
    return errors


def validate_qa_decision(decision):
    """Check independent QA result shape and make pass states explicit."""
    if not isinstance(decision, dict):
        return ["Report QA response must be an object"]
    errors = []
    for field in ("report_qa", "submission_qa"):
        stage = decision.get(field)
        if not isinstance(stage, dict) or stage.get("status") not in {"PASS", "REWORK_REQUIRED", "BLOCKED"}:
            errors.append(f"{field}.status must be PASS, REWORK_REQUIRED or BLOCKED")
        elif stage.get("status") != "PASS" and not stage.get("blockers"):
            errors.append(f"{field}.blockers must explain why the stage did not pass")
    rework_stage = decision.get("rework_stage")
    allowed_rework = {"NONE", "SOURCE_ANALYSIS", "E2E", "REPORT_GENERATION", "POLICY_RESEARCH"}
    if rework_stage not in allowed_rework:
        errors.append("rework_stage must be NONE, SOURCE_ANALYSIS, E2E, REPORT_GENERATION or POLICY_RESEARCH")
    elif rework_stage != "NONE":
        missing = decision.get("missing_evidence")
        if not isinstance(missing, list) or not missing or not all(isinstance(x, str) and x.strip() for x in missing):
            errors.append("missing_evidence must identify the evidence required for the selected rework stage")
    if not decision.get("reviewer_basis"):
        errors.append("independent Report QA must record reviewer_basis")
    return errors


def validate_e2e_result(spec, result, run_root):
    """Bind E2E claims to an executed artifact and the existing control markers."""
    errors = []
    for field in ("entrypoint", "principal", "authorization_boundary", "sink",
                  "environment", "setup", "run_command", "expected_observation", "cleanup"):
        if not spec.get(field):
            errors.append(f"E2E specification is missing {field}")
    chain = spec.get("execution_chain")
    if not isinstance(chain, list) or len(chain) < 3 or not all(str(x).strip() for x in chain):
        errors.append("E2E specification needs a three-step real execution chain")
    if spec.get("sink_is_local_fake") is not True:
        errors.append("E2E sink must be explicitly identified as an isolated local fake")
    if result.get("evidence_valid") is not True:
        errors.append("E2E runner evidence contract failed")
    if result.get("network_isolation", {}).get("status") != "ENFORCED":
        errors.append("E2E runner did not enforce loopback-only network isolation")
    rows = result.get("results")
    if not isinstance(rows, list) or not rows:
        errors.append("E2E runner produced no test result records")
        return errors
    for index, row in enumerate(rows):
        prefix = f"E2E result[{index}]"
        if row.get("exit_code") != 0 or not row.get("reported_test_count"):
            errors.append(f"{prefix} did not complete a passing test")
        if row.get("target_unchanged") is not True:
            errors.append(f"{prefix} changed the target checkout")
        if row.get("control_observations") != {"positive": True, "negative": True}:
            errors.append(f"{prefix} is missing a required positive or negative control")
        if row.get("control_effects", {}).get("positive") != "OBSERVED":
            errors.append(f"{prefix} did not observe the authorized positive sink effect")
        if row.get("control_effects", {}).get("negative") != "OBSERVED":
            errors.append(f"{prefix} did not observe the unauthorized negative sink effect")
        for field in ("test_file", "source_test_file", "stdout", "stderr"):
            path = Path(str(row.get(field, "")))
            if path.is_absolute() or ".." in path.parts or not (Path(run_root) / path).is_file():
                errors.append(f"{prefix} {field} artifact is missing or unsafe")
        snapshot = Path(run_root) / str(row.get("test_file", ""))
        if snapshot.is_file() and row.get("test_sha256") != hashlib.sha256(snapshot.read_bytes()).hexdigest():
            errors.append(f"{prefix} test source hash does not match the executed snapshot")
    return errors


def checkpoint_status(checkpoint):
    """Normalize interrupted stages to a resumable state without losing history."""
    if not isinstance(checkpoint, dict):
        return {"status": "E2E_PENDING", "attempts": [], "rework_used": 0,
                "max_rework_attempts": 2, "blockers": []}
    result = dict(checkpoint)
    result.setdefault("attempts", [])
    result.setdefault("rework_used", 0)
    result.setdefault("max_rework_attempts", 2)
    result.setdefault("blockers", [])
    if result.get("status") in {"RUNNING", "INTERRUPTED"}:
        result["status"] = result.get("resume_stage", "E2E_PENDING")
    return result
