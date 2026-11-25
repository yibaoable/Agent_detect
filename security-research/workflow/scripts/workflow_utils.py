"""Shared workflow helpers for artifacts, prompts, Codex output, and target identity."""
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path


PROMPT_DIR = Path(__file__).resolve().parents[1] / "prompts"
TOKEN = re.compile(r"@@([A-Z][A-Z0-9_]*)@@")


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
    target = Path(target)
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


def current_target_identity(state):
    target = Path(state["target"])
    commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=target, text=True,
                            stdout=subprocess.PIPE, check=True).stdout.strip()
    return {"target_commit": commit, "target_snapshot": target_snapshot(target)}
