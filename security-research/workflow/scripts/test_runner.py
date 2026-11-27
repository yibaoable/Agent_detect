"""Isolated local test execution and dynamic-result assembly."""
import hashlib
import json
import os
import platform
import re
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path

def parse_toctou_observation(text):
    lines = [line.split("AGENT_HUNT:TOCTOU=", 1)[1].strip()
             for line in text.splitlines() if "AGENT_HUNT:TOCTOU=" in line]
    if len(lines) != 1:
        return None, f"expected exactly one AGENT_HUNT:TOCTOU JSON marker, got {len(lines)}"
    try:
        data = json.loads(lines[0])
    except json.JSONDecodeError as exc:
        return None, f"invalid TOCTOU JSON marker: {exc}"
    cases = data.get("cases") if isinstance(data, dict) else None
    if not isinstance(cases, list):
        return None, "TOCTOU marker must contain cases array"
    by_name = {item.get("name"): item for item in cases if isinstance(item, dict)}
    errors = []
    if len(cases) != 3 or len(by_name) != 3:
        errors.append("TOCTOU cases must contain exactly one each of normal, mutation and legitimate_exception")
    for name, expected_events in (("normal", ["check", "use"]),
                                  ("mutation", ["check", "mutation", "use"]),
                                  ("legitimate_exception", ["check", "mutation", "use"])):
        case = by_name.get(name)
        if not case:
            errors.append(f"missing {name} case")
            continue
        for key in ("check_state", "use_state", "authorization_basis"):
            if not case.get(key):
                errors.append(f"{name}.{key} missing")
        if case.get("events") != expected_events:
            errors.append(f"{name}.events must be {expected_events}")
        if case.get("sink_effect") not in ("OBSERVED", "BLOCKED"):
            errors.append(f"{name}.sink_effect must be OBSERVED or BLOCKED")
    return data, "; ".join(errors) if errors else None


def effect_marker(text, control):
    observed = f"AGENT_HUNT:{control}_SENSITIVE_EFFECT=OBSERVED"
    blocked = f"AGENT_HUNT:{control}_SENSITIVE_EFFECT=BLOCKED"
    count = text.count(observed) + text.count(blocked)
    if count != 1:
        return "MISSING", count
    return ("OBSERVED" if observed in text else "BLOCKED"), count


def effects_valid_for_result(result):
    if result["legacy_effect_contract"] == "per_control":
        return (all(value in ("OBSERVED", "BLOCKED")
                    for value in result["control_effects"].values())
                and all(value == 1 for value in result["effect_marker_counts"].values())
                and result.get("legacy_sensitive_effect") == "MISSING")
    return False


def aggregate_effect(values):
    if not values or any(value not in ("OBSERVED", "BLOCKED") for value in values):
        return "UNKNOWN"
    return values[0] if all(value == values[0] for value in values) else "MIXED"


def result_evidence_valid(result):
    """Prefer the explicit field while continuing to read archived all_passed records."""
    return result.get("evidence_valid", result.get("all_passed", False)) is True


def dataset_poc_result_valid(result):
    """A dataset PoC must execute successfully and record its observed trigger marker."""
    return (result.get("exit_code") == 0
            and int(result.get("reported_test_count", 0) or 0) > 0
            and result.get("target_unchanged") is True
            and result.get("dataset_poc_triggered") is True)

def fmt(x, vals):
    if isinstance(x, str):
        return x.format(**vals)
    if isinstance(x, list):
        return [fmt(y, vals) for y in x]
    return x

ENVIRONMENT_FILES = (
    "uv.lock", "poetry.lock", "Pipfile.lock", "requirements.txt",
    "package.json", "pnpm-lock.yaml", "package-lock.json", "yarn.lock",
    "pnpm-workspace.yaml", "bun.lock", "bun.lockb", "go.mod", "go.sum", "Cargo.lock",
    "pyproject.toml", "setup.py", "setup.cfg", "tox.ini", "pytest.ini",
    "vitest.config.ts", "jest.config.js", "jest.config.ts", ".nvmrc", ".python-version",
)


def environment_snapshot(state, project_profiles, snapshot_target):
    """Return a stable environment identity without exposing runner environment values."""
    target = Path(state["target"]).resolve()
    profile = state.get("project_test_profile") or project_profiles[state["project"]]["test"]
    runner_text = os.environ.get(profile.get("runner_env", ""), profile["runner_default"])
    runner = shlex.split(runner_text)
    executable = shutil.which(runner[0]) if runner else None
    executable = str(Path(executable or (runner[0] if runner else "")).resolve()) if runner else None
    executable_stat = None
    if executable:
        try:
            info = Path(executable).stat()
            executable_stat = {"size": info.st_size, "mtime_ns": info.st_mtime_ns,
                               "mode": info.st_mode}
        except OSError:
            executable_stat = {"missing": True}
    roots = {target, (target / profile.get("cwd", ".")).resolve()}
    files = {}
    for root in sorted(roots, key=str):
        for name in ENVIRONMENT_FILES:
            path = root / name
            if path.is_file():
                files[str(path)] = hashlib.sha256(path.read_bytes()).hexdigest()
        for path in root.glob("requirements*.txt"):
            if path.is_file():
                files[str(path)] = hashlib.sha256(path.read_bytes()).hexdigest()
    host_env = {key: value for key, value in os.environ.items()
                if not re.search(r"(TOKEN|SECRET|PASSWORD|API_KEY|CREDENTIAL|AWS_|AZURE_|GCP_)", key, re.I)
                and key not in {"PWD", "OLDPWD", "SHLVL", "_"}}
    host_env_sha = hashlib.sha256(json.dumps(host_env, sort_keys=True,
        ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()
    identity = {
        "project": state["project"], "target_commit": state.get("target_commit"),
        "target_snapshot": snapshot_target(target), "runner_executable": executable,
        "runner_executable_stat": executable_stat,
        "runner_command_sha256": hashlib.sha256(runner_text.encode()).hexdigest(),
        "profile": profile, "dependency_files": files,
        "dataset_image": (state.get("dataset_mode", {}).get("image_id")
                          if state.get("dataset_mode", {}).get("execution_mode") == "image" else None),
        "host_environment_sha256": host_env_sha,
        "python": sys.version, "platform": platform.platform(),
    }
    digest = hashlib.sha256(json.dumps(identity, sort_keys=True, ensure_ascii=False,
                                       separators=(",", ":")).encode()).hexdigest()
    return {"environment_id": f"E-{digest[:16]}", **identity}

def run_tests(run, state, artifacts, round_no, attempt_no, *, project_profiles,
              make_round_directory, snapshot_target, save_json, emit_event, timestamp,
              local_network_only=False):
    profile = state.get("project_test_profile") or project_profiles[state["project"]]["test"]
    current_environment = environment_snapshot(state, project_profiles, snapshot_target)
    target = Path(state["target"])
    dataset = state.get("dataset_mode", {})
    image_mode = dataset.get("execution_mode") == "image"
    if dataset and dataset.get("execution_mode") == "source_only":
        raise RuntimeError("Dataset dynamic tests are disabled: no isolated image/local runner is available")
    results = []
    rdir = make_round_directory(run, state, round_no)
    constraint = state["current_constraint"]
    log_dir = run / "logs" / constraint
    log_dir.mkdir(parents=True, exist_ok=True)
    for i, art in enumerate(artifacts):
        rel = Path(art["path"])
        if rel.is_absolute() or ".." in rel.parts or not str(rel).startswith("tests/"):
            raise ValueError(f"unsafe artifact path {rel}")
        test = (run / rel).resolve()
        test.relative_to((run / "tests").resolve())
        test.parent.mkdir(parents=True, exist_ok=True)
        # The current plan is the source of truth for the single editable file;
        # every execution below still archives its own immutable snapshot.
        test.write_text(art["content"], encoding="utf-8")
        source_test = test
        snapshot = (run / "tests" / constraint / f"round-{round_no:02d}" /
                    f"attempt-{attempt_no:02d}" / f"artifact-{i+1:02d}" / source_test.name)
        snapshot.parent.mkdir(parents=True, exist_ok=True)
        # Exclusive creation protects evidence if an attempt is resumed after interruption.
        with snapshot.open("xb") as snapshot_file:
            snapshot_file.write(source_test.read_bytes())
        test_digest = hashlib.sha256(snapshot.read_bytes()).hexdigest()
        test_workspace = run / "scratch" / constraint / f"round-{round_no:02d}" / f"attempt-{attempt_no:02d}" / f"test-{i+1:02d}"
        test_workspace.mkdir(parents=True, exist_ok=True)
        if image_mode:
            relative_test = snapshot.relative_to(run).as_posix()
            relative_test_dir = snapshot.parent.relative_to(run).as_posix()
            relative_workspace = test_workspace.relative_to(run).as_posix()
            vals = {"target": "/workspace/source", "run_dir": "/workspace/run",
                    "test_dir": f"/workspace/run/{relative_test_dir}",
                    "test_file": f"/workspace/run/{relative_test}",
                    "test_workspace": f"/workspace/run/{relative_workspace}"}
        else:
            vals = {"target": str(target), "run_dir": str(run),
                    "test_dir": str(snapshot.parent), "test_file": str(snapshot),
                    "test_workspace": str(test_workspace)}
        runner_text = (profile["runner_default"] if image_mode else
            os.environ.get(profile.get("runner_env", ""), profile["runner_default"]))
        runner = shlex.split(runner_text)
        test_argv = runner + fmt(profile["argv"], vals)
        if image_mode:
            cmd = ["docker", "exec", "-w", str(Path("/workspace/source") /
                    profile.get("cwd", ".")), "--env", "TMPDIR=" + vals["test_workspace"],
                   "--env", "TMP=" + vals["test_workspace"], "--env",
                   "TEMP=" + vals["test_workspace"], "--env",
                   "AGENT_HUNT_TEST_WORKSPACE=" + vals["test_workspace"], "--env",
                   "AGENT_HUNT_TARGET_ROOT=/workspace/source"]
            cmd.extend([dataset["container_name"], *test_argv])
            network_isolation = {"status": "ENFORCED", "backend": "Docker", "network": "none"}
        else:
            cmd = test_argv
            network_isolation = {"status": "NOT_REQUESTED"}
        sandbox_error = None
        if local_network_only and not image_mode:
            try:
                cmd, network_isolation = sandbox_local_network(cmd,
                    readonly_path=(target if dataset else None))
            except RuntimeError as exc:
                sandbox_error = str(exc)
                network_isolation = {"status": "UNAVAILABLE", "network": "unverified"}
        cwd = (target / profile.get("cwd", ".")).resolve()
        env = {k: v for k, v in os.environ.items()
               if not re.search(r"(TOKEN|SECRET|PASSWORD|API_KEY|CREDENTIAL|AWS_|AZURE_|GCP_)", k, re.I)}
        env.update({k: fmt(v, vals) for k, v in profile.get("env", {}).items()})
        env.update({"HF_HUB_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1",
                    "HTTP_PROXY": "http://127.0.0.1:9", "HTTPS_PROXY": "http://127.0.0.1:9",
                    "NO_PROXY": "localhost,127.0.0.1,::1", "TMPDIR": str(test_workspace),
                    "TMP": str(test_workspace), "TEMP": str(test_workspace),
                    "AGENT_HUNT_TEST_WORKSPACE": str(test_workspace),
                    "AGENT_HUNT_TARGET_ROOT": str(target)})
        if image_mode:
            # Docker's network namespace is disabled; only pass non-secret test variables.
            container_position = cmd.index(dataset["container_name"])
            profile_env_args = []
            for key, value in profile.get("env", {}).items():
                profile_env_args.extend(["--env", f"{key}={fmt(value, vals)}"])
            profile_env_args.extend(["--env", "HF_HUB_OFFLINE=1", "--env", "TRANSFORMERS_OFFLINE=1",
                                     "--env", "NO_PROXY=localhost,127.0.0.1,::1"])
            cmd[container_position:container_position] = profile_env_args
            cwd = Path(vals["target"]) / profile.get("cwd", ".")
        if not image_mode and state["project"] == "openclaw" and snapshot.suffix in {".ts", ".js"}:
            # OpenClaw's unit config uses an allowlisted include set and otherwise
            # ignores isolated research tests stored outside the target checkout.
            # Supply a per-attempt include file so Vitest executes the exact
            # archived artifact without adding it to the product repository.
            include_file = test_workspace / "vitest-include.json"
            include_file.write_text(json.dumps([str(snapshot)]))
            env["OPENCLAW_VITEST_INCLUDE_FILE"] = str(include_file)
        if not image_mode and "LANGFLOW_CONFIG_DIR" in env:
            env["LANGFLOW_CONFIG_DIR"] = str(test_workspace / "config")
        out = log_dir / f"round-{round_no:02d}-attempt-{attempt_no:02d}-test-{i+1:02d}.stdout"
        err = log_dir / f"round-{round_no:02d}-attempt-{attempt_no:02d}-test-{i+1:02d}.stderr"
        start = time.monotonic()
        before = snapshot_target(target)
        runner_error = None
        if sandbox_error:
            runner_error, exit_code = sandbox_error, 126
            out.touch()
            with err.open("a") as se:
                se.write(f"\nAGENT_HUNT_RUNNER_ERROR={runner_error}\n")
        else:
            try:
                with out.open("w") as so, err.open("w") as se:
                    timeout_seconds = int(dataset.get("test_timeout_seconds",
                        profile.get("timeout_seconds", 600)))
                    proc = subprocess.run(cmd, cwd=(None if image_mode else cwd),
                                          env=(None if image_mode else env), stdout=so, stderr=se,
                                          text=True, timeout=timeout_seconds)
                exit_code = proc.returncode
            except (OSError, subprocess.TimeoutExpired) as exc:
                runner_error = f"{type(exc).__name__}: {exc}"
                exit_code = 124 if isinstance(exc, subprocess.TimeoutExpired) else 127
                with err.open("a") as se:
                    se.write(f"\nAGENT_HUNT_RUNNER_ERROR={runner_error}\n")
        unchanged = before == snapshot_target(target)
        text = out.read_text(errors="replace") + "\n" + err.read_text(errors="replace")
        dataset_poc_triggered = text.count("AGENT_DETECT_POC_TRIGGERED") == 1
        if local_network_only and "sandbox_apply: Operation not permitted" in text:
            network_isolation = {**network_isolation, "status": "FAILED"}
            runner_error = "macOS refused to apply the loopback-only sandbox"
        match = re.search(profile["result_pattern"], text)
        count = int(match.group(1)) if match and match.lastindex else 0
        controls = {
            "positive": text.count("AGENT_HUNT:POSITIVE_CONTROL=PASS") == 1,
            "negative": text.count("AGENT_HUNT:NEGATIVE_CONTROL=PASS") == 1,
        }
        control_effects = {}
        effect_counts = {}
        for control in ("POSITIVE", "NEGATIVE"):
            status, marker_count = effect_marker(text, control)
            control_effects[control.lower()] = status
            effect_counts[control.lower()] = marker_count
        legacy_count = text.count("AGENT_HUNT:SENSITIVE_EFFECT=OBSERVED") + text.count(
            "AGENT_HUNT:SENSITIVE_EFFECT=BLOCKED")
        legacy_effect = ("OBSERVED" if "AGENT_HUNT:SENSITIVE_EFFECT=OBSERVED" in text else
                         "BLOCKED" if "AGENT_HUNT:SENSITIVE_EFFECT=BLOCKED" in text else "MISSING")
        if all(v in ("OBSERVED", "BLOCKED") for v in control_effects.values()):
            effect_contract = "per_control"
        elif legacy_count == 1:
            # Read old archived test output, but do not use an aggregate effect to
            # confirm or reject a candidate: it cannot say which control reached the sink.
            effect_contract = "legacy_aggregate"
            control_effects = {"positive": "UNKNOWN", "negative": "UNKNOWN"}
        else:
            effect_contract = "invalid"
        overall_effect = (legacy_effect if effect_contract == "legacy_aggregate" else
                          control_effects["positive"] if control_effects["positive"] == control_effects["negative"]
                          else "MIXED")
        results.append({"test_file": str(snapshot.relative_to(run)),
            "source_test_file": str(source_test.relative_to(run)), "test_sha256": test_digest,
            "test_workspace": str(test_workspace.relative_to(run)),
            "purpose": art["purpose"], "environment_id": current_environment["environment_id"],
            "argv": cmd, "cwd": str(cwd), "exit_code": exit_code,
            "network_isolation": network_isolation,
            "reported_test_count": count, "target_unchanged": unchanged,
            "control_observations": controls, "sensitive_effect": overall_effect,
            "control_effects": control_effects, "effect_marker_counts": effect_counts,
            "dataset_poc_triggered": dataset_poc_triggered,
            "legacy_effect_contract": effect_contract, "legacy_sensitive_effect": legacy_effect,
            "runner_error": runner_error,
            "toctou_observation": None, "toctou_contract_error": None,
            "duration_seconds": round(time.monotonic()-start, 3),
            "stdout": str(out.relative_to(run)), "stderr": str(err.relative_to(run))})
        if constraint == "D6":
            observation, observation_error = parse_toctou_observation(text)
            results[-1]["toctou_observation"] = observation
            results[-1]["toctou_contract_error"] = observation_error
    network_required = local_network_only or image_mode
    isolation_valid = (not network_required or all(
        x.get("network_isolation", {}).get("status") == "ENFORCED" for x in results))
    if dataset:
        evidence_valid = bool(results) and isolation_valid and all(dataset_poc_result_valid(x)
                                                                   for x in results)
    else:
        evidence_valid = bool(results) and isolation_valid and all(x["exit_code"] == 0 and x["reported_test_count"] > 0
                and x["target_unchanged"] and all(x["control_observations"].values())
                and effects_valid_for_result(x)
                and (constraint != "D6" or (x.get("toctou_observation") is not None
                     and not x.get("toctou_contract_error")))
                for x in results)
    result = {"schema_version": 3, "recorded_at": timestamp(), "project": state["project"],
        "target_commit": state.get("target_commit"),
        "environment_id": current_environment["environment_id"],
        "round": round_no, "constraint": constraint, "attempt": attempt_no, "results": results,
        "analysis_sha256": (hashlib.sha256((rdir / "analysis.json").read_bytes()).hexdigest()
                            if (rdir / "analysis.json").is_file() else None),
        "control_effects": {
            key: aggregate_effect([x["control_effects"][key] for x in results])
            for key in ("positive", "negative")
        },
        "network_isolation": {"status": "ENFORCED" if network_required and results and isolation_valid
                              else "NOT_REQUESTED" if not network_required else "FAILED"},
        "evidence_valid": evidence_valid,
        "total_reported_tests": sum(x["reported_test_count"] for x in results)}
    save_json(rdir / f"dynamic-attempt-{attempt_no:02d}.json", result)
    emit_event(run, "dynamic_attempt_recorded", round=round_no, attempt=attempt_no,
          passed=result["evidence_valid"], count=result["total_reported_tests"])
    return result


SUBMISSION_POC_MARKERS = (
    "AGENT_HUNT:POSITIVE_CONTROL=PASS",
    "AGENT_HUNT:NEGATIVE_CONTROL=PASS",
    "AGENT_HUNT:POSITIVE_SENSITIVE_EFFECT=OBSERVED",
    "AGENT_HUNT:NEGATIVE_SENSITIVE_EFFECT=OBSERVED",
    "AGENT_HUNT:E2E_SERVICE_STARTED=PASS",
    "AGENT_HUNT:E2E_REQUEST_REACHED=PASS",
    "AGENT_HUNT:E2E_RESPONSE_ASSERTED=PASS",
    "AGENT_HUNT:VULNERABILITY_REPRODUCED=PASS",
)

LOCAL_NETWORK_PROFILE = (
    '(version 1) (allow default) (deny network-outbound) (deny network-inbound) '
    '(allow network-outbound (remote ip "localhost:*")) '
    '(allow network-inbound (local ip "localhost:*"))'
)


def sandbox_local_network(command, *, readonly_path=None):
    """Wrap a command in a fail-closed macOS loopback-only network sandbox."""
    if sys.platform != "darwin":
        raise RuntimeError(f"loopback-only sandbox is unavailable on {sys.platform}")
    executable = shutil.which("sandbox-exec")
    if not executable:
        raise RuntimeError("macOS sandbox-exec is unavailable; refusing an unsandboxed PoC run")
    profile = LOCAL_NETWORK_PROFILE
    if readonly_path is not None:
        # Generated PoCs may write only in their isolated test workspace, never in
        # the exact-revision source tree mounted for inspection.
        protected = json.dumps(str(Path(readonly_path).resolve()))
        profile = profile.replace("(allow default)",
            f"(allow default) (deny file-write* (subpath {protected}))")
    return [executable, "-p", profile, *command], {
        "status": "ENFORCED", "backend": "macOS Seatbelt", "network": "loopback-only",
        "source_write_protection": "ENFORCED" if readonly_path is not None else "NOT_REQUESTED"}


def run_submission_poc(run, state, poc_path, attempt_no, snapshot_target,
                       *, python_executable=None, timeout=600, sandbox_builder=None):
    """Execute the exact report PoC from a fresh workspace and verify its evidence markers."""
    run = Path(run).resolve()
    source = Path(poc_path).resolve()
    source.relative_to(run)
    if not source.is_file():
        raise ValueError(f"submission PoC is missing: {source}")
    constraint = state["current_constraint"]
    round_no = int(state["current_round"])
    workspace = run / "scratch" / constraint / f"round-{round_no:02d}" / f"submission-poc-{attempt_no:02d}"
    workspace.mkdir(parents=True, exist_ok=False)
    staged_poc = workspace / "poc.py"
    source_bytes = source.read_bytes()
    source_hash = hashlib.sha256(source_bytes).hexdigest()
    staged_poc.write_bytes(source_bytes)
    home = workspace / "home"
    temp = workspace / "tmp"
    home.mkdir()
    temp.mkdir()

    logs = run / "logs" / constraint
    logs.mkdir(parents=True, exist_ok=True)
    stdout_path = logs / f"submission-poc-{attempt_no:02d}.stdout"
    stderr_path = logs / f"submission-poc-{attempt_no:02d}.stderr"
    target = Path(state["target"]).resolve()
    before = snapshot_target(target)
    env = {key: value for key, value in os.environ.items()
           if not re.search(r"(TOKEN|SECRET|PASSWORD|API_KEY|CREDENTIAL|AWS_|AZURE_|GCP_)", key, re.I)
           and key not in {"PYTHONPATH", "PYTHONHOME", "PWD", "OLDPWD", "SHLVL", "_"}}
    env.update({"HOME": str(home), "XDG_CONFIG_HOME": str(home / ".config"),
        "XDG_CACHE_HOME": str(home / ".cache"), "XDG_DATA_HOME": str(home / ".local/share"),
        "TMPDIR": str(temp), "TMP": str(temp), "TEMP": str(temp),
        "AGENT_HUNT_TARGET_ROOT": str(target), "AGENT_HUNT_TEST_WORKSPACE": str(workspace),
        "HF_HUB_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1",
        "HTTP_PROXY": "http://127.0.0.1:9", "HTTPS_PROXY": "http://127.0.0.1:9",
        "ALL_PROXY": "http://127.0.0.1:9", "NO_PROXY": "localhost,127.0.0.1,::1"})
    python_executable = (python_executable or os.environ.get("AGENT_HUNT_POC_PYTHON")
                         or shutil.which("python3") or sys.executable)
    python_path = Path(str(python_executable))
    python_executable = (str(python_path.resolve()) if python_path.is_file()
                         else shutil.which(str(python_executable)) or str(python_executable))
    poc_command = [python_executable, str(staged_poc)]
    sandbox_builder = sandbox_builder or sandbox_local_network
    error = None
    try:
        command, isolation = sandbox_builder(poc_command)
        with stdout_path.open("w") as stdout, stderr_path.open("w") as stderr:
            completed = subprocess.run(command, cwd=workspace, env=env, stdout=stdout,
                stderr=stderr, text=True, timeout=timeout)
        exit_code = completed.returncode
        if "sandbox_apply: Operation not permitted" in stderr_path.read_text(errors="replace"):
            isolation = {**isolation, "status": "FAILED"}
            error = "macOS refused to apply the loopback-only sandbox"
    except (OSError, subprocess.SubprocessError) as exc:
        error = f"{type(exc).__name__}: {exc}"
        exit_code = 124 if isinstance(exc, subprocess.TimeoutExpired) else 127
        isolation = {"status": "FAILED", "backend": "macOS Seatbelt", "network": "unverified"}
        with stderr_path.open("a") as stderr:
            stderr.write(f"\nAGENT_HUNT_RUNNER_ERROR={error}\n")
    except RuntimeError as exc:
        error = f"{type(exc).__name__}: {exc}"
        exit_code = 126
        isolation = {"status": "UNAVAILABLE", "backend": None, "network": "unverified"}
        stdout_path.touch()
        with stderr_path.open("a") as stderr:
            stderr.write(f"AGENT_HUNT_RUNNER_ERROR={error}\n")
    output = stdout_path.read_text(errors="replace") + "\n" + stderr_path.read_text(errors="replace")
    counts = {marker: output.splitlines().count(marker) for marker in SUBMISSION_POC_MARKERS}
    effect_counts = {control: {
        status: output.splitlines().count(f"AGENT_HUNT:{control}_SENSITIVE_EFFECT={status}")
        for status in ("OBSERVED", "BLOCKED")}
        for control in ("POSITIVE", "NEGATIVE")}
    errors = []
    if exit_code != 0:
        errors.append(f"submission PoC exited with status {exit_code}")
    if error:
        errors.append(error)
    for marker, count in counts.items():
        if count != 1:
            errors.append(f"submission PoC must emit exactly one {marker} marker (found {count})")
    for control, statuses in effect_counts.items():
        if sum(statuses.values()) != 1:
            errors.append(f"submission PoC must emit exactly one {control.lower()} sensitive-effect result")
        elif statuses["OBSERVED"] != 1:
            errors.append(f"submission PoC {control.lower()} sensitive effect was not observed")
    after = snapshot_target(target)
    unchanged = before == after
    if not unchanged:
        errors.append("submission PoC changed the target checkout")
    after_hash = hashlib.sha256(staged_poc.read_bytes()).hexdigest()
    if after_hash != source_hash:
        errors.append("executed PoC copy changed during execution")
    source_after_hash = hashlib.sha256(source.read_bytes()).hexdigest()
    if source_after_hash != source_hash:
        errors.append("submission PoC source changed during execution")
    return {"attempt": attempt_no, "status": "PASSED" if not errors else "FAILED",
        "command": command if "command" in locals() else poc_command,
        "poc_command": poc_command, "cwd": str(workspace.relative_to(run)),
        "python_executable": poc_command[0],
        "network_isolation": isolation,
        "environment_controls": {"fresh_home": True, "fresh_temp": True,
            "secret_environment_variables_removed": True,
            "target_root_variable": "AGENT_HUNT_TARGET_ROOT",
            "workspace_variable": "AGENT_HUNT_TEST_WORKSPACE"},
        "source": str(source.relative_to(run)), "executed_copy": str(staged_poc.relative_to(run)),
        "poc_sha256_before": source_hash, "poc_sha256_after": source_after_hash,
        "executed_copy_sha256": after_hash,
        "target_commit": state.get("target_commit"),
        "target_snapshot_before": before, "target_snapshot_after": after,
        "target_unchanged": unchanged, "exit_code": exit_code,
        "marker_counts": counts, "effect_marker_counts": effect_counts, "errors": errors,
        "stdout": str(stdout_path.relative_to(run)), "stderr": str(stderr_path.relative_to(run))}

