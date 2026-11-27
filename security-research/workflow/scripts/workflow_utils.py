"""Shared workflow helpers for artifacts, prompts, Codex output, and target identity."""
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path


PROMPT_DIR = Path(__file__).resolve().parents[1] / "prompts"
TOKEN = re.compile(r"@@([A-Z][A-Z0-9_]*)@@")


def offline_codex_args(*, ignore_user_config=False):
    """Disable external research tools for source-only detection runs.

    Codex itself still needs its configured model endpoint. Model-generated shell
    commands run in the read-only OS sandbox, where outbound network access is denied.
    """
    # Current Codex CLI versions no longer expose --ask-for-approval. Source stages
    # select their sandbox explicitly with -s read-only; disable MCP integrations here.
    args = ["--config", "mcp_servers={}", "--config", "analytics.enabled=false",
            "--config", "check_for_update_on_startup=false", "--config",
            "sandbox_workspace_write.network_access=false"]
    if ignore_user_config:
        args.append("--ignore-user-config")
    for feature in ("apps", "browser_use", "browser_use_external", "computer_use",
                    "in_app_browser", "standalone_web_search", "web_search_request",
                    "skill_search", "skill_mcp_dependency_install", "plugins",
                    "remote_plugin", "recommended_plugins", "plugin_discovery_prefetch",
                    "api_key_model_discovery"):
        args.extend(("--disable", feature))
    return args


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n",
                         encoding="utf-8")
    temporary.replace(path)


def render_prompt(name, **values):
    path = PROMPT_DIR / f"{name}.md"
    prompt = path.read_text(encoding="utf-8")

    def replace(match):
        key = match.group(1)
        if key not in values:
            raise ValueError(f"Missing prompt value {key} for {path.name}")
        return str(values[key])

    return TOKEN.sub(replace, prompt).strip()


def parse_message(path):
    raw = Path(path).read_text().strip()
    try:
        obj = json.loads(raw)
    except json.JSONDecodeError as original_error:
        duplicate_artifact_close = re.search(r'"\}\s*"\}\]\}\s*$', raw)
        if duplicate_artifact_close:
            corrected = raw[:duplicate_artifact_close.start()] + '"}]}'
            try:
                candidate = json.loads(corrected)
            except json.JSONDecodeError:
                candidate = None
            if isinstance(candidate, dict) and isinstance(candidate.get("test_artifacts"), list):
                return candidate
        decoder = json.JSONDecoder()
        for match in re.finditer(r"(?m)^[ \t]*\{", raw):
            try:
                candidate, end = decoder.raw_decode(raw, match.start())
            except json.JSONDecodeError:
                continue
            if isinstance(candidate, dict) and not raw[end:].strip():
                return candidate
        obj, end = decoder.raw_decode(raw)
        tail = raw[end:].strip()
        if tail.startswith(","):
            continuation = json.loads("{" + tail[1:])
            if not isinstance(obj, dict) or not isinstance(continuation, dict):
                raise original_error
            duplicates = obj.keys() & continuation.keys()
            if duplicates:
                raise ValueError(f"Duplicate fields in recovered Codex JSON: {sorted(duplicates)}")
            obj.update(continuation)
        elif tail.startswith("],") and isinstance(obj, dict) and isinstance(obj.get("test_artifacts"), list):
            continuation = json.loads("{" + tail[2:])
            if not isinstance(continuation, dict):
                raise original_error
            duplicates = obj.keys() & continuation.keys()
            if duplicates:
                raise ValueError(f"Duplicate fields in recovered Codex JSON: {sorted(duplicates)}")
            obj.update(continuation)
        elif tail and not re.fullmatch(r'[\]\}"\s]+', tail):
            raise original_error
    if not isinstance(obj, dict):
        raise ValueError("Expected a JSON object")
    return obj


def target_snapshot(target):
    target = Path(target).resolve()
    root = subprocess.run(["git", "rev-parse", "--show-toplevel"], cwd=target,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    if root.returncode == 0 and Path(root.stdout.strip()).resolve() == target:
        diff = subprocess.run(["git", "diff", "HEAD", "--binary"], cwd=target,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True).stdout
        untracked = subprocess.run(["git", "ls-files", "--others", "--exclude-standard", "-z"],
                                   cwd=target, stdout=subprocess.PIPE, check=True).stdout
        entries = []
        for raw in untracked.split(b"\0"):
            if not raw:
                continue
            path = target / os.fsdecode(raw)
            if path.is_file():
                entries.append((raw, hashlib.sha256(path.read_bytes()).digest()))
        return hashlib.sha256(diff + untracked + b"".join(name + digest for name, digest in entries)).hexdigest()

    digest = hashlib.sha256()
    for path in sorted(target.rglob("*")):
        relative = path.relative_to(target)
        if ".git" in relative.parts or not (path.is_file() or path.is_symlink()):
            continue
        digest.update(relative.as_posix().encode("utf-8", errors="surrogateescape"))
        digest.update(b"\0")
        if path.is_symlink():
            digest.update(os.readlink(path).encode("utf-8", errors="surrogateescape"))
        else:
            digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def current_target_identity(state):
    target = Path(state["target"])
    root_result = subprocess.run(["git", "rev-parse", "--show-toplevel"], cwd=target, text=True,
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    commit_result = (subprocess.run(["git", "rev-parse", "HEAD"], cwd=target, text=True,
                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                     if root_result.returncode == 0 and
                     Path(root_result.stdout.strip()).resolve() == target.resolve() else None)
    if commit_result and commit_result.returncode == 0:
        commit = commit_result.stdout.strip()
    else:
        revision_file = target / ".dataset-source-revision"
        metadata = revision_file.read_text(errors="replace") if revision_file.is_file() else ""
        match = re.search(r"(?m)^resolved_commit=(.+)$", metadata)
        commit = match.group(1).strip() if match else "SOURCE_TREE"
    return {"target_commit": commit, "target_snapshot": target_snapshot(target)}
