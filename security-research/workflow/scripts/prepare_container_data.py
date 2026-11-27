#!/usr/bin/env python3
"""Prepare official project images and exact source revisions for the F1/F4 core set."""
import argparse
import json
import os
import signal
import shutil
import subprocess
import sys
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path


SCRIPT = Path(__file__).resolve()
REPO_ROOT = SCRIPT.parents[3]
PREP = REPO_ROOT / "security-research/dataset/f1_f4_core_45/container_prep"
IMAGE_PLAN = PREP / "official_image_plan.json"
SOURCE_MANIFEST = PREP / "source_mount_manifest.jsonl"


def run(args, *, cwd=None, check=True, capture=False, timeout=None):
    if timeout is not None:
        process = subprocess.Popen(
            args, cwd=cwd, text=True,
            stdout=subprocess.PIPE if capture else None,
            stderr=subprocess.STDOUT if capture else None,
            start_new_session=True)
        try:
            output, _ = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                process.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.communicate()
            raise
        result = subprocess.CompletedProcess(args, process.returncode, stdout=output)
        if check and process.returncode:
            raise subprocess.CalledProcessError(process.returncode, args, output=output)
        return result
    return subprocess.run(args, cwd=cwd, check=check, text=True, timeout=timeout,
                          stdout=subprocess.PIPE if capture else None,
                          stderr=subprocess.STDOUT if capture else None)


def safe_slug(repository):
    return repository.replace("/", "__")


def load_source_rows():
    return [json.loads(line) for line in SOURCE_MANIFEST.read_text(encoding="utf-8").splitlines()
            if line.strip()]


def save_source_rows(rows):
    SOURCE_MANIFEST.write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows),
                               encoding="utf-8")


def validate_relpath(value):
    path = Path(value)
    if path.is_absolute() or ".." in path.parts:
        raise ValueError(f"unsafe source path in manifest: {value}")
    return path


def prepare_sources(*, skip_unavailable_repositories=False, continue_on_source_errors=False,
                    revisions=None, fetch_timeout=240):
    if fetch_timeout <= 0:
        raise ValueError("fetch timeout must be a positive number of seconds")
    source_root = PREP / "sources"
    cache_root = REPO_ROOT / "security-research/workflow/.cache/f1-f4-core-45-git"
    source_root.mkdir(parents=True, exist_ok=True)
    cache_root.mkdir(parents=True, exist_ok=True)
    rows = load_source_rows()
    selected = set(revisions or [])
    target_rows = ([row for row in rows
                    if f"{row['repository']}@{row['revision']}" in selected]
                   if selected else rows)
    matched = {f"{row['repository']}@{row['revision']}" for row in target_rows}
    missing_selectors = sorted(selected - matched)
    if missing_selectors:
        raise ValueError(f"revisions not found in source manifest: {', '.join(missing_selectors)}")
    repos = sorted({row["repository"] for row in target_rows})
    caches = {}
    unavailable = {}

    for repository in repos:
        cache = cache_root / safe_slug(repository)
        if not (cache / ".git").is_dir():
            if cache.exists():
                shutil.rmtree(cache)
            cloned = run(["git", "clone", "--filter=blob:none", "--no-checkout",
                          f"https://github.com/{repository}.git", str(cache)],
                         check=False, capture=True)
            if cloned.returncode:
                error = (cloned.stdout or "git clone failed").strip()
                if not skip_unavailable_repositories:
                    raise RuntimeError(f"failed to clone {repository}:\n{error}")
                unavailable[repository] = error
                print(f"source skipped: {repository}: {error}", flush=True)
                continue
        caches[repository] = cache

    for row in target_rows:
        repository, revision = row["repository"], row["revision"]
        if repository in unavailable:
            row["source_status"] = "repository_unavailable"
            row["source_error"] = unavailable[repository]
            continue
        destination = source_root / safe_slug(repository) / revision
        marker = destination / ".dataset-source-revision"
        marker_lines = marker.read_text(encoding="utf-8").splitlines() if marker.is_file() else []
        if marker_lines and marker_lines[0] == revision:
            absent = [p for p in row["source_files"] if not (destination / validate_relpath(p)).is_file()]
            if not absent:
                row["source_status"] = "exported_verified"
                row["resolved_commit"] = marker_lines[1].removeprefix("resolved_commit=") if len(marker_lines) > 1 else None
                save_source_rows(rows)
                print(f"source ready: {repository}@{revision}")
                continue
            if row.get("source_status") == "exported_with_missing_manifest_files":
                row["source_error"] = f"{repository}@{revision} lacks manifest source_files: {absent}"
                save_source_rows(rows)
                print(f"source remains exported with manifest warnings: {repository}@{revision}", flush=True)
                continue

        cache = caches[repository]
        # Clones are blob-filtered to save time, but source export needs every
        # file blob. Disable the filter so git archive never triggers lazy
        # network fetches. If this commit is already present from an earlier
        # partial fetch, --refetch is needed to retrieve its missing blobs.
        refetch = False
        known_commit = run(["git", "-C", str(cache), "rev-parse", "--verify",
                            f"{revision}^{{commit}}"], check=False, capture=True)
        if known_commit.returncode == 0:
            object_check = run(["git", "-C", str(cache), "rev-list", "--objects",
                                "--missing=print", known_commit.stdout.strip()],
                               check=False, capture=True)
            refetch = object_check.returncode != 0 or any(
                line.startswith("?") for line in (object_check.stdout or "").splitlines())
        fetch_options = ["--refetch"] if refetch else []
        try:
            fetched = run(["git", "-C", str(cache), "fetch", *fetch_options, "--no-filter",
                           "--depth=1", "origin", revision],
                         check=False, capture=True, timeout=fetch_timeout)
        except subprocess.TimeoutExpired as exc:
            output = exc.stdout or exc.stderr or ""
            if isinstance(output, bytes):
                output = output.decode(errors="replace")
            fetched = subprocess.CompletedProcess(
                [], 124, stdout=f"fetch exceeded {fetch_timeout} seconds\n{output}")
        if fetched.returncode:
            message = f"failed to fetch {repository}@{revision}:\n{fetched.stdout}"
            if not continue_on_source_errors:
                raise RuntimeError(message)
            row["source_status"] = "revision_not_fetchable"
            row["source_error"] = message
            save_source_rows(rows)
            print(f"source skipped: {message}", flush=True)
            continue
        resolved_result = run(["git", "-C", str(cache), "rev-parse", "FETCH_HEAD^{commit}"],
                              check=False, capture=True)
        if resolved_result.returncode:
            message = f"failed to resolve {repository}@{revision}:\n{resolved_result.stdout}"
            if not continue_on_source_errors:
                raise RuntimeError(message)
            row["source_status"] = "revision_not_fetchable"
            row["source_error"] = message
            save_source_rows(rows)
            print(f"source skipped: {message}", flush=True)
            continue
        resolved = resolved_result.stdout.strip()
        destination.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="dataset-export-", dir=destination.parent) as temp_name:
            temp = Path(temp_name)
            archive = temp / "source.tar"
            try:
                with archive.open("wb") as archive_out:
                    packed = subprocess.run(
                        ["git", "-C", str(cache), "archive", "--format=tar", resolved],
                        check=False, stdout=archive_out, stderr=subprocess.PIPE, timeout=300)
                archive_error = packed.stderr.decode(errors="replace").strip()
                archive_failed = packed.returncode != 0
            except subprocess.TimeoutExpired:
                archive_error = "git archive exceeded 300 seconds"
                archive_failed = True
            if archive_failed:
                message = archive_error or "git archive failed"
                message = f"failed to archive {repository}@{revision}: {message}"
                if not continue_on_source_errors:
                    raise RuntimeError(message)
                row["source_status"] = "source_archive_failed"
                row["source_error"] = message
                save_source_rows(rows)
                print(f"source skipped: {message}", flush=True)
                continue
            extracted = temp / "tree"
            extracted.mkdir()
            with tarfile.open(archive, "r:") as tf:
                tf.extractall(extracted, filter="data")
            (extracted / ".dataset-source-revision").write_text(
                f"{revision}\nresolved_commit={resolved}\n", encoding="utf-8")
            missing = [p for p in row["source_files"] if not (extracted / validate_relpath(p)).is_file()]
            source_status = "exported_verified"
            if missing:
                message = f"{repository}@{revision} lacks manifest source_files: {missing}"
                if not continue_on_source_errors:
                    raise RuntimeError(message)
                source_status = "exported_with_missing_manifest_files"
                row["source_error"] = message
            if destination.exists():
                shutil.rmtree(destination)
            extracted.rename(destination)
        row["source_status"] = source_status
        row["resolved_commit"] = resolved
        save_source_rows(rows)
        if source_status == "exported_verified":
            print(f"source exported: {repository}@{revision} ({len(row['source_files'])} required files)")
        else:
            print(f"source exported with manifest file warnings: {repository}@{revision} ({row['source_error']})")

    save_source_rows(rows)
    ready_statuses = {"exported_verified", "exported_with_missing_manifest_files"}
    error_statuses = {"repository_unavailable", "revision_not_fetchable", "source_archive_failed"}
    ready = sum(row.get("source_status") in ready_statuses for row in rows)
    verified = sum(row.get("source_status") == "exported_verified" for row in rows)
    warnings = sum(row.get("source_status") == "exported_with_missing_manifest_files" for row in rows)
    failed = sum(row.get("source_status") in error_statuses for row in rows)
    pending = sum(row.get("source_status") == "pending_exact_revision_export" for row in rows)
    unavailable_repositories = len({row["repository"] for row in rows
                                    if row.get("source_status") == "repository_unavailable"})
    print(f"source preparation summary: {ready}/{len(rows)} revisions available "
          f"({verified} verified, {warnings} with manifest warnings); {failed} unavailable, "
          f"{pending} pending across {unavailable_repositories} unavailable repositories", flush=True)


def pull_images():
    plan = json.loads(IMAGE_PLAN.read_text(encoding="utf-8"))
    for item in plan["images"]:
        image = item.get("image")
        if not image:
            continue
        print(f"pulling {image}", flush=True)
        command = ["docker", "pull"]
        if item.get("platform"):
            command.extend(["--platform", item["platform"]])
        command.append(image)
        run(command)
        item["pull_status"] = "pulled_locally"
        item["pulled_at"] = datetime.now(timezone.utc).isoformat()
        IMAGE_PLAN.write_text(json.dumps(plan, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--all", action="store_true", help="pull images and export exact source revisions")
    mode.add_argument("--sources-only", action="store_true", help="export exact source revisions")
    mode.add_argument("--images-only", action="store_true", help="pull official images in the plan")
    parser.add_argument("--skip-unavailable-repositories", action="store_true",
                        help="keep exporting other projects when one GitHub repository cannot be cloned")
    parser.add_argument("--continue-on-source-errors", action="store_true",
                        help="record revision/file errors and continue exporting other revisions")
    parser.add_argument("--revision", action="append", dest="revisions",
                        help="limit source preparation to one repository@revision; repeat to select several")
    parser.add_argument("--fetch-timeout", type=int, default=240,
                        help="maximum Git fetch duration for each revision (default: 240 seconds)")
    args = parser.parse_args()

    if args.all or args.sources_only:
        if not shutil.which("git"):
            raise SystemExit("git is required to export exact source revisions")
        prepare_sources(skip_unavailable_repositories=args.skip_unavailable_repositories,
                        continue_on_source_errors=args.continue_on_source_errors,
                        revisions=args.revisions, fetch_timeout=args.fetch_timeout)
    if args.all or args.images_only:
        if not shutil.which("docker"):
            raise SystemExit("docker CLI is required to pull the planned images")
        # Check daemon first so failure is immediate and the reason is clear.
        result = run(["docker", "info"], check=False, capture=True)
        if result.returncode:
            raise SystemExit("Docker daemon is unavailable; start Docker Desktop and retry.\n" + result.stdout)
        pull_images()


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as exc:
        print(f"preparation failed: {exc}", file=sys.stderr)
        raise SystemExit(1)
