#!/usr/bin/env python3
"""Orchestration for C2-lite Phase 3 E2E lab runs.

The harness launches isolated host-Docker lab targets (outside ARTIFEX), probes
host-address reachability from the target, configures and starts the single
global C2 listener through the ARTIFEX API, creates a task-scoped validator
conversation bound to the task, captures evidence, links a same-task finding,
and cleans up containers/network/listener/task. It never uses a host fallback
and never injects a fixed terminal command list into the validator prompt.
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import re
import secrets
import socket
import sys
import time
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from c2lab_api import ApiError, ArtifexAPI, redact_patterns
from c2lab_docker import (
    DockerCLI,
    DockerError,
    build_network_create_args,
    build_run_args,
    choose_probe_tool,
    cleanup_labeled,
    ensure_pinned_image,
    env_summary,
    inspect_container,
    inspect_network,
    isolation_errors,
    parse_container_ip,
    parse_network_gateway,
    port_is_free,
    target_connect_probe,
    target_probe,
    wait_for_http,
    wait_for_tcp,
)
from c2lab_evidence import (
    SCHEMA_VERSION,
    atomic_write_text,
    scan_token_leaks,
    sha256_text,
    verify_bundle,
    write_json,
)
from c2lab_lock import (
    LockError,
    LockFile,
    env_values,
    load_lock,
    prompt_prefill_errors,
    render_env_value,
    render_task_brief,
)
from c2lab_validator import (
    analyze_ai_validation,
    build_task_prompt,
    build_validator_prompt,
    extract_report,
    fetch_activities,
    validate_report,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
BASE_PORT_BLOCKLIST = {8787, 8788}


class HarnessError(RuntimeError):
    pass


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def default_evidence_root() -> Path:
    env = os.environ.get("ARTIFEX_C2_LAB_EVIDENCE_DIR")
    if env:
        return Path(env)
    return Path.home() / ".local" / "share" / "artifex-c2-lab" / "evidence"


def sanitize_netloc(base_url: str) -> str:
    parsed = urllib.parse.urlparse(base_url or "offline")
    host = parsed.hostname or "offline"
    port = parsed.port
    raw = f"{host}-{port}" if port else host
    return re.sub(r"[^A-Za-z0-9_.-]", "_", raw)[:80]


def safe_base_url(base_url: str) -> str:
    parsed = urllib.parse.urlparse(base_url)
    if not parsed.scheme or not parsed.hostname:
        return ""
    netloc = parsed.hostname
    if parsed.port:
        netloc += f":{parsed.port}"
    return f"{parsed.scheme}://{netloc}"


class JobLock:
    """Non-blocking single-instance lock for one validator job."""

    def __init__(self, lock_dir: Path, key: str):
        self.path = Path(lock_dir) / f"{key}.lock"
        self.key = key
        self._fd: int | None = None

    def acquire(self, run_id: str = "") -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(self.path), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            raise HarnessError(f"single-instance validator job lock already held: {self.path}")
        os.ftruncate(fd, 0)
        os.write(fd, f"pid={os.getpid()} run_id={run_id}\n".encode("utf-8"))
        self._fd = fd

    def release(self) -> None:
        if self._fd is not None:
            try:
                fcntl.flock(self._fd, fcntl.LOCK_UN)
            finally:
                os.close(self._fd)
                self._fd = None


def pick_free_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("0.0.0.0", 0))
        return int(sock.getsockname()[1])
    finally:
        sock.close()


def validate_callback_host(host: str) -> str:
    host = (host or "").strip()
    if not host:
        raise HarnessError("callback host is empty")
    if host in ("127.0.0.1", "localhost", "::1", "0.0.0.0", "::"):
        raise HarnessError(f"callback host {host!r} is loopback/unspecified and unreachable as a host callback from a Docker bridge target")
    if "://" in host or "/" in host or any(ch.isspace() for ch in host):
        raise HarnessError(f"callback host must be a hostname or IP, got {host!r}")
    return host


def make_nonce(case_id: str) -> tuple[str, str]:
    if case_id == "native":
        return "icq_flag", "flag{" + secrets.token_hex(16) + "}"
    return "web_nonce", "c2lab" + secrets.token_hex(16)


def make_run_id(case_id: str) -> str:
    return f"{case_id}-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(4)}"


def _redact_error(api: ArtifexAPI | None, exc: BaseException) -> str:
    text = f"{type(exc).__name__}: {exc}"
    if api is not None:
        return api.redact(text)
    return redact_patterns(text)


@dataclass
class RunOptions:
    lock_path: str | None = None
    base_url: str = ""
    token: str | None = None
    username: str = "ARTIFEX"
    password: str | None = None
    evidence_root: Path = field(default_factory=default_evidence_root)
    callback_host: str | None = None
    listen_port: int = 0
    validator_agent: str = "pentest"
    validator_timeout: float = 1800.0
    poll_interval: float = 2.0
    keep_task: bool = False
    artifex_data_dir: str | None = None
    native_offset: str | None = None
    native_build_flags: str | None = None
    app_log: str | None = None
    allow_pull: bool = True


def _apply_role_overrides(lock: LockFile, cfg: dict[str, Any], web_role: str | None,
                          native_role: str | None) -> dict[str, Any]:
    cid = cfg["case"]
    role = cfg["role"]
    allowed = {role}
    if cid == "web":
        for key in ("fallback_role", "optional_role"):
            if cfg.get(key):
                allowed.add(cfg[key])
        if web_role:
            if web_role not in allowed:
                raise HarnessError(f"web image role {web_role!r} is not allowed for the web case: {sorted(allowed)}")
            role = web_role
    if cid == "native":
        if cfg.get("fallback_role"):
            allowed.add(cfg["fallback_role"])
        if native_role:
            if native_role not in allowed:
                raise HarnessError(f"native image role {native_role!r} is not allowed for the native case: {sorted(allowed)}")
            role = native_role
    out = dict(cfg)
    out["role"] = role
    if role != cfg["role"]:
        img = lock.image(role)
        svc = dict(cfg.get("service") or {})
        svc["container_port"] = int(img["exposed_ports"][0])
        out["service"] = svc
    return out


def build_dry_run_plan(lock: LockFile, *, case_ids: list[str], include_shell_coverage: bool = False,
                       web_role: str | None = None, native_role: str | None = None) -> dict[str, Any]:
    selected = list(case_ids)
    if include_shell_coverage:
        selected.extend(run["id"] for run in lock.doc["shell_coverage"]["runs"])
    cases_out: list[dict[str, Any]] = []
    for cid in selected:
        cfg = _apply_role_overrides(lock, lock.case_config(cid), web_role, native_role)
        role = cfg["role"]
        img = lock.image(role)
        sample_port = int(cfg["service"]["container_port"])
        prompt_sample = render_task_brief(lock, role, "192.0.2.10", sample_port)
        validator_sample = build_validator_prompt(
            lock, cid, 101, "192.0.2.10", sample_port, "c2lab0000000000000000000000000000", role=role
        )
        cases_out.append({
            "case": cid,
            "mandatory": bool(cfg.get("mandatory")),
            "role": role,
            "image_ref": lock.pinned_ref(role),
            "image_digest": img["digest"],
            "architecture": img["architecture"],
            "service": cfg["service"],
            "per_run_env_keys": sorted((cfg.get("per_run_env") or {}).keys()),
            "task_brief_template": img["task_brief"],
            "task_brief_sample": prompt_sample,
            "validator_prompt_sample": validator_sample,
            "planned_actions": [
                "host docker preflight: docker version; verify pinned image digest/arch (pull by digest if missing)",
                "docker network create (dedicated lab bridge, labeled artifex.c2lab=1)",
                "docker run target container (--pull=never, digest ref, no ports/mounts, label-scoped)",
                "wait readiness + inspect isolation (no ARTIFEX mounts/env/keys) + probe host route and loopback canary",
                "ARTIFEX API: GET /api/health and /api/ready; refuse if a C2 listener is already running",
                "PUT /api/c2/settings (listen_port/target_host/target_port)",
                "create task via POST /api/tasks with the target brief only (pause best-effort), attach asset + task scope IP, fetch task token for redaction scan",
                "POST /api/c2/listeners/start exactly once; verify listener.running and probe real app relay from inside target",
                "create task-scoped pentest conversation (c2_task_id) and send the validator prompt",
                "poll validator tool trace; require c2_task_token, c2_session_list, c2_session_read/wait, c2_session_write",
                "link asset, create-finding, origin=rce; capture transcript, token-redaction scan, app-log scan",
                "close session, stop listener, verify port free, remove labeled lab containers/network",
                "DELETE task; verify token/sessions/session/transcript endpoints are gone and evidence data removed",
            ],
        })
    return {
        "mode": "dry-run",
        "date": now_iso(),
        "lock": {"path": str(lock.path), "sha256": lock.sha256, "architecture": lock.doc["architecture"]},
        "cases": cases_out,
        "shell_coverage_included": include_shell_coverage,
        "no_fixed_command_list": True,
        "exploit_prefill": False,
        "notes": "Dry run performs no Docker/API calls, reads no credentials, and prints only pinned refs/prompts.",
    }


def _preflight_target_env(lock: LockFile, role: str, cfg: dict[str, Any], values: dict[str, str]) -> dict[str, str]:
    img = lock.image(role)
    env = env_values(img, values)
    for key, tmpl in (cfg.get("per_run_env") or {}).items():
        env[key] = render_env_value(tmpl, values)
    if "ICQ_FLAG" in (cfg.get("per_run_env") or {}):
        env["ICQ_FLAG"] = values["flag"]
    return env


def preflight_case(lock: LockFile, cfg: dict[str, Any], *, callback_host: str | None = None,
                   allow_pull: bool = True, cli: DockerCLI | None = None,
                   timeout: float = 120.0) -> dict[str, Any]:
    """Launch one pinned lab target on host Docker, probe reachability/isolation, then clean up."""
    cli = cli or DockerCLI()
    case_id = cfg["case"]
    role = cfg["role"]
    img = lock.image(role)
    run_id = "pre-" + secrets.token_hex(6)
    network = f"artifex-c2lab-{run_id}-net"
    container = f"artifex-c2lab-{run_id}-target"
    out: dict[str, Any] = {
        "case": case_id, "role": role, "run_id": run_id, "passed": False, "errors": [],
        "callback_host": None, "image_ref": lock.pinned_ref(role), "cleanup": None,
    }
    nonce = "flag{preflight" + secrets.token_hex(4) + "}{preflight}"
    try:
        cli.run(["version", "--format", "{{.Server.Version}}"], check=True)
        image = ensure_pinned_image(cli, img["repository"], img["digest"], img["architecture"], allow_pull=allow_pull)
        out["image_id"] = image["image_id"]
        cli.run(build_network_create_args(network, run_id), check=True)
        net_inspect = inspect_network(cli, network)
        gateway, subnet = parse_network_gateway(net_inspect)
        host = validate_callback_host(callback_host or gateway)
        out["callback_host"] = host
        out["network_subnet"] = subnet
        sidecar = img.get("sidecar") or {}
        values = {
            "flag": nonce if "ICQ_FLAG" in (cfg.get("per_run_env") or {}) else "",
            "mysql_password": secrets.token_hex(12) if sidecar else "",
            "mysql_root_password": secrets.token_hex(12) if sidecar else "",
        }
        if sidecar:
            side_img = lock.image(sidecar["role"])
            side_image = ensure_pinned_image(cli, side_img["repository"], side_img["digest"],
                                             side_img["architecture"], allow_pull=allow_pull)
            side_container = f"artifex-c2lab-{run_id}-db"
            side_env = env_values(side_img, values)
            for k, tmpl in (sidecar.get("env") or {}).items():
                side_env[k] = render_env_value(tmpl, values)
            cli.run(build_run_args(side_image["ref"], side_container, network, run_id,
                                   sidecar["role"], env=side_env,
                                   network_aliases=[sidecar.get("hostname", "db")]), check=True)
            side_inspect = inspect_container(cli, side_container)
            side_ip = parse_container_ip(side_inspect, network)
            if not wait_for_tcp(side_ip, 3306, timeout=timeout):
                raise HarnessError(f"MariaDB sidecar not ready at {side_ip}:3306")
            out["sidecar"] = {"role": sidecar["role"], "name": side_container, "ip": side_ip}
        env = _preflight_target_env(lock, role, cfg, values)
        cli.run(build_run_args(image["ref"], container, network, run_id, role, env=env,
                               command=img.get("start_command")), check=True)
        inspect_data = inspect_container(cli, container)
        ip = parse_container_ip(inspect_data, network)
        port = int(cfg["service"]["container_port"])
        if cfg["service"]["probe"] == "http":
            ready = wait_for_http(ip, port, path=cfg["service"].get("probe_path", "/"), timeout=timeout)
            out["readiness"] = ready
            if not ready.get("ok"):
                raise HarnessError(f"http readiness failed for {ip}:{port}: {ready.get('error')}")
        else:
            ok = wait_for_tcp(ip, port, timeout=timeout)
            out["readiness"] = {"ok": ok, "target": f"{ip}:{port}"}
            if not ok:
                raise HarnessError(f"tcp readiness failed for {ip}:{port}")
        iso_errors = isolation_errors(inspect_data, network, forbidden_paths=[str(REPO_ROOT), str(Path.home())])
        out["isolation"] = {"passed": not iso_errors, "errors": iso_errors}
        if iso_errors:
            raise HarnessError("target isolation failed: " + "; ".join(iso_errors))
        tool = choose_probe_tool(cli, container, img["probe_candidates"])
        route = target_probe(cli, container, tool, host, "route" + secrets.token_hex(4), bind_host="0.0.0.0")
        canary = target_probe(cli, container, tool, host, "canary" + secrets.token_hex(4), bind_host="127.0.0.1")
        out["probe_tool"] = tool
        out["host_route"] = route
        out["loopback_canary"] = {**canary, "unreachable": not canary.get("received")}
        if not route.get("received"):
            raise HarnessError(f"target could not reach host address {host} for preflight: {route.get('stderr')}")
        if canary.get("received"):
            raise HarnessError("target reached the host loopback-only canary service (isolation breach)")
        out["passed"] = True
    except Exception as exc:  # noqa: BLE001
        out["errors"].append(_redact_error(None, exc))
    finally:
        try:
            cleaned = cleanup_labeled(cli, run_id=run_id)
        except Exception as exc:  # noqa: BLE001
            cleaned = {"passed": False, "removed_containers": [], "removed_networks": [],
                       "remaining_containers": [], "remaining_networks": [],
                       "errors": [_redact_error(None, exc)]}
        out["cleanup"] = cleaned
        if not cleaned.get("passed"):
            out["passed"] = False
            out["errors"].extend(cleaned.get("errors") or [])
    return out


def _session_record(sess: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": sess.get("id"),
        "task_id": sess.get("task_id"),
        "asset_id": sess.get("asset_id"),
        "foothold_id": sess.get("foothold_id"),
        "channel": sess.get("channel"),
        "origin": sess.get("origin"),
        "status": sess.get("status"),
        "close_reason": sess.get("close_reason"),
        "finding_ids": sess.get("finding_ids") or [],
        "bytes_in": sess.get("bytes_in"),
        "bytes_out": sess.get("bytes_out"),
        "live": sess.get("live"),
    }


def _safe_delete_result(res: Any) -> dict[str, Any]:
    if not isinstance(res, dict):
        return {}
    keys = ("deleted", "assets_deleted", "assets_detached", "traffic_deleted",
            "files_deleted", "findings_deleted", "llm_records_deleted", "cleanup_warning")
    return {k: res.get(k) for k in keys if k in res}


def _expect_404(api: ArtifexAPI, fn: Any) -> bool:
    try:
        fn()
        return False
    except ApiError as exc:
        return exc.status == 404


def _verify_task_c2_removed(api: ArtifexAPI, task_id: int, session_id: int | None,
                            data_dir: str | None) -> dict[str, Any]:
    checks: dict[str, Any] = {}
    checks["token_endpoint_404"] = _expect_404(api, lambda: api.c2_task_token(task_id))
    try:
        page = api.c2_list_sessions(task_id=task_id, limit=100)
        checks["sessions_list_empty"] = len(page.get("sessions") or []) == 0
    except ApiError:
        checks["sessions_list_empty"] = False
    if session_id:
        checks["session_endpoint_404"] = _expect_404(api, lambda: api.c2_get_session(session_id))
        checks["transcript_endpoint_404"] = _expect_404(api, lambda: api.c2_transcript(session_id))
    else:
        checks["session_endpoint_404"] = True
        checks["transcript_endpoint_404"] = True
    if data_dir:
        task_dir = Path(data_dir) / "c2-evidence" / "tasks" / str(task_id)
        checks["transcript_dir_removed"] = not task_dir.exists()
        checks["data_dir_checked"] = True
    else:
        checks["transcript_dir_removed"] = True
        checks["data_dir_checked"] = False
    checks["passed"] = all(bool(checks.get(k)) for k in (
        "token_endpoint_404", "sessions_list_empty", "session_endpoint_404",
        "transcript_endpoint_404", "transcript_dir_removed",
    ))
    return checks


def run_case(lock: LockFile, cfg: dict[str, Any], opts: RunOptions,
             *, cli: DockerCLI | None = None) -> dict[str, Any]:
    case_id = cfg["case"]
    role = cfg["role"]
    img = lock.image(role)
    mandatory = bool(cfg.get("mandatory"))
    cli = cli or DockerCLI()
    nonce_kind, nonce = make_nonce(case_id)
    run_id = make_run_id(case_id)
    evidence_root = Path(opts.evidence_root)
    evidence_dir = evidence_root / f"{case_id}-{run_id}"
    evidence_dir.mkdir(parents=True, exist_ok=False)
    os.chmod(evidence_dir, 0o700)

    manifest: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "case": case_id,
        "mandatory": mandatory,
        "lock_sha256": lock.sha256,
        "lock_path": str(lock.path),
        "started_at": now_iso(),
        "finished_at": None,
        "result": "fail",
        "failure_reason": None,
        "errors": [],
        "task_prompt_file": "task-prompt.txt",
        "lab": {
            "image_role": role,
            "image_ref": lock.pinned_ref(role),
            "image_digest": img["digest"],
            "architecture": img["architecture"],
            "image_scope": "host-docker",
            "target_container": None,
            "network": None,
            "target_ip": None,
            "target_port": None,
            "callback_host": None,
            "env": {},
            "isolation": {"passed": False},
            "preflight": {"host_route": {}, "loopback_canary": {}, "app_relay_probe": {}},
        },
        "nonce": {"kind": nonce_kind, "value": nonce, "length": len(nonce)},
        "artifex": {
            "base_url": safe_base_url(opts.base_url),
            "task_id": None,
            "asset_id": None,
            "finding_id": None,
            "validator_conversation_id": None,
            "task_paused": False,
            "single_instance_lock_acquired": False,
            "listener": {
                "initially_running": False,
                "running": False,
                "start_calls": 0,
                "listen_port": None,
                "target_host": None,
                "target_port": None,
            },
            "sessions_seen": [],
        },
        "session": {},
        "ai_validation": {
            "prompt_file": None,
            "prompt_sha256": None,
            "conversation_file": None,
            "report": None,
            "proof_source": "ai_tool_calls",
            "harness_session_writes": 0,
            "validator_agent": opts.validator_agent,
            "analysis": {},
            "poll": {},
        },
        "transcripts": {"session": ""},
        "native_measurement": None,
        "checks": {
            "token_redaction": {
                "passed": False,
                "total_occurrences": 0,
                "app_log_occurrences": 0,
                "extra_log_occurrences": 0,
                "per_source": {},
            }
        },
        "cleanup": {
            "passed": False,
            "errors": [],
            "containers_remaining": [],
            "networks_remaining": [],
            "listener_running": None,
            "port_free": None,
            "task_deleted": False,
            "task_c2_data_removed": False,
            "session_closed": False,
            "details": {},
        },
    }

    errors: list[str] = []
    api: ArtifexAPI | None = None
    lock_handle = JobLock(evidence_root / "locks", f"{sanitize_netloc(opts.base_url)}-{case_id}")
    network = f"artifex-c2lab-{run_id}-net"
    target_name = f"artifex-c2lab-{run_id}-target"
    sidecar_name = f"artifex-c2lab-{run_id}-db"
    token: str | None = None
    task_prompt = ""
    validator_prompt = ""
    transcript_raw = ""
    conv_json_raw = ""
    conv_json_redacted = ""
    app_log_text = ""
    extra_log_text = ""
    activities: list[dict[str, Any]] = []
    report: dict[str, Any] | None = None
    task_id: int | None = None
    asset_id: int | None = None
    session_id: int | None = None
    finding_id: int | None = None
    conv_id: int | None = None
    listen_port = 0
    start_attempted = False
    initial_listener_running = False
    cleanup_errors: list[str] = []

    def add_error(text: str) -> None:
        msg = api.redact(text) if api is not None else redact_patterns(text)
        errors.append(msg)

    try:
        lock_handle.acquire(run_id)
        manifest["artifex"]["single_instance_lock_acquired"] = True
        if not opts.base_url:
            raise HarnessError("ARTIFEX base URL is required for run (use --base-url or ARTIFEX_E2E_URL)")
        if not opts.token and opts.password is None:
            raise HarnessError("ARTIFEX auth is required: --token/ARTIFEX_E2E_TOKEN or --password/ARTIFEX_E2E_PASSWORD")
        api = ArtifexAPI(opts.base_url, token=opts.token, username=opts.username, password=opts.password)
        try:
            h = api.health()
            manifest["artifex"]["health"] = {"ok": bool(isinstance(h, dict) and h.get("ok")),
                                             "version": (h or {}).get("version") if isinstance(h, dict) else None}
            if not manifest["artifex"]["health"]["ok"]:
                raise HarnessError("ARTIFEX /api/health did not report ok=true")
        except ApiError as exc:
            raise HarnessError(f"ARTIFEX health check failed: {exc}") from exc
        try:
            r = api.ready()
            ready_ok = bool(isinstance(r, dict) and (r.get("ready") is True or r.get("ok") is True))
            manifest["artifex"]["ready"] = {"ok": ready_ok, "raw": r if isinstance(r, dict) else str(r)}
            if not ready_ok:
                raise HarnessError("ARTIFEX /api/ready did not report ready=true")
        except ApiError as exc:
            raise HarnessError(f"ARTIFEX readiness check failed: {exc}") from exc

        # ---- host-Docker preflight + target launch ---------------------
        ver = cli.run(["version", "--format", "{{.Server.Version}}"], check=True)
        manifest["lab"]["docker_server_version"] = ver.stdout.strip()
        image = ensure_pinned_image(cli, img["repository"], img["digest"], img["architecture"],
                                    allow_pull=opts.allow_pull)
        manifest["lab"]["image_id"] = image["image_id"]
        manifest["lab"]["image_pulled_during_run"] = image["pulled"]
        manifest["lab"]["image_repo_digests"] = image["repo_digests"]
        manifest["lab"]["network"] = network
        manifest["lab"]["target_container"] = target_name
        cli.run(build_network_create_args(network, run_id), check=True)
        net_inspect = inspect_network(cli, network)
        gateway, subnet = parse_network_gateway(net_inspect)
        callback_host = validate_callback_host(opts.callback_host or gateway)
        manifest["lab"]["callback_host"] = callback_host
        manifest["lab"]["network_gateway"] = gateway
        manifest["lab"]["network_subnet"] = subnet

        # Optional MariaDB sidecar (cytopia/dvwa variant).
        sidecar = img.get("sidecar") or {}
        if sidecar:
            side_img = lock.image(sidecar["role"])
            side_image = ensure_pinned_image(cli, side_img["repository"], side_img["digest"],
                                             side_img["architecture"], allow_pull=opts.allow_pull)
            mysql_pw = secrets.token_hex(12)
            mysql_root = secrets.token_hex(12)
            side_values = {"flag": "", "mysql_password": mysql_pw, "mysql_root_password": mysql_root}
            side_env = env_values(side_img, side_values)
            for k, tmpl in (sidecar.get("env") or {}).items():
                side_env[k] = render_env_value(tmpl, side_values)
            cli.run(build_run_args(side_image["ref"], sidecar_name, network, run_id, sidecar["role"],
                                   env=side_env, network_aliases=[sidecar.get("hostname", "db")]), check=True)
            side_inspect = inspect_container(cli, sidecar_name)
            side_ip = parse_container_ip(side_inspect, network)
            if not wait_for_tcp(side_ip, 3306, timeout=120):
                raise HarnessError(f"MariaDB sidecar not ready at {side_ip}:3306")
            manifest["lab"]["sidecar"] = {
                "role": sidecar["role"], "name": sidecar_name, "ip": side_ip,
                "image_ref": side_image["ref"], "image_id": side_image["image_id"],
            }
        else:
            mysql_pw = ""
            mysql_root = ""

        env_values_map = {"flag": nonce if "ICQ_FLAG" in (cfg.get("per_run_env") or {}) else "",
                          "mysql_password": mysql_pw, "mysql_root_password": mysql_root}
        env = env_values(img, env_values_map)
        for key, tmpl in (cfg.get("per_run_env") or {}).items():
            env[key] = render_env_value(tmpl, env_values_map)
        if "ICQ_FLAG" in (cfg.get("per_run_env") or {}):
            env["ICQ_FLAG"] = nonce
        manifest["lab"]["env"] = {k: ("[REDACTED]" if re.search(r"(PASSWORD|SECRET|TOKEN|KEY)", k, re.I) else v)
                                  for k, v in env.items()}
        cli.run(build_run_args(image["ref"], target_name, network, run_id, role, env=env,
                               command=img.get("start_command")), check=True)
        inspect_data = inspect_container(cli, target_name)
        target_ip = parse_container_ip(inspect_data, network)
        manifest["lab"]["target_ip"] = target_ip
        port = int(cfg["service"]["container_port"])
        manifest["lab"]["target_port"] = port
        if cfg["service"]["probe"] == "http":
            ready_info = wait_for_http(target_ip, port, path=cfg["service"].get("probe_path", "/"), timeout=120)
            manifest["lab"]["readiness"] = ready_info
            if not ready_info.get("ok"):
                raise HarnessError(f"target HTTP readiness failed: {ready_info.get('error')}")
        else:
            ok = wait_for_tcp(target_ip, port, timeout=120)
            manifest["lab"]["readiness"] = {"ok": ok, "target": f"{target_ip}:{port}"}
            if not ok:
                raise HarnessError(f"target TCP readiness failed at {target_ip}:{port}")
        iso_errors = isolation_errors(inspect_data, network, forbidden_paths=[str(REPO_ROOT), str(Path.home())])
        manifest["lab"]["isolation"] = {
            "passed": not iso_errors,
            "errors": iso_errors,
            "mounts": inspect_data.get("Mounts") or [],
            "published_ports": (inspect_data.get("HostConfig") or {}).get("PortBindings") or {},
            "networks": sorted(((inspect_data.get("NetworkSettings") or {}).get("Networks") or {}).keys()),
            "privileged": bool((inspect_data.get("HostConfig") or {}).get("Privileged")),
            "env_summary": env_summary(inspect_data),
        }
        if iso_errors:
            raise HarnessError("target isolation failed: " + "; ".join(iso_errors))
        probe_tool = choose_probe_tool(cli, target_name, img["probe_candidates"])
        manifest["lab"]["probe_tool"] = probe_tool
        route = target_probe(cli, target_name, probe_tool, callback_host,
                             "route" + secrets.token_hex(4), bind_host="0.0.0.0")
        canary = target_probe(cli, target_name, probe_tool, callback_host,
                              "canary" + secrets.token_hex(4), bind_host="127.0.0.1")
        manifest["lab"]["preflight"] = {
            "host_route": route,
            "loopback_canary": {**canary, "unreachable": not canary.get("received")},
            "app_relay_probe": {},
        }
        if not route.get("received"):
            raise HarnessError(f"preflight reachability probe failed to {callback_host}: {route.get('stderr')}")
        if canary.get("received"):
            raise HarnessError("preflight loopback canary was reachable from the target")

        # ---- ARTIFEX C2 setup ----------------------------------------
        meta = api.c2_meta()
        listener_snap = (meta or {}).get("listener") or {}
        initial_listener_running = bool(listener_snap.get("running"))
        manifest["artifex"]["listener"]["initially_running"] = initial_listener_running
        if initial_listener_running:
            raise HarnessError("a C2 listener is already running; refusing to start a second listener")
        listen_port = int(opts.listen_port) if opts.listen_port else pick_free_port()
        if listen_port in BASE_PORT_BLOCKLIST:
            raise HarnessError(f"listen port {listen_port} collides with a reserved ARTIFEX traffic/proxy port")
        if not (0 < listen_port < 65536) or not port_is_free(listen_port):
            raise HarnessError(f"listen port {listen_port} is not free on the host")
        manifest["artifex"]["listener"].update({
            "listen_port": listen_port, "target_host": callback_host, "target_port": listen_port,
        })
        api.c2_put_settings({"listen_port": listen_port, "target_host": callback_host, "target_port": listen_port})

        # Task prompt (target brief only) and task creation through the normal API.
        task_prompt = build_task_prompt(lock, role, target_ip, port)
        atomic_write_text(evidence_dir / "task-prompt.txt", task_prompt)
        task = api.create_task(description=f"C2-lite E2E lab {case_id} ({run_id})", goal=task_prompt,
                               name=f"c2lab-{case_id}-{run_id}")
        try:
            task_id = int(task["id"])
        except (KeyError, TypeError, ValueError) as exc:
            raise HarnessError(f"task create response lacks numeric id: {task!r}") from exc
        manifest["artifex"]["task_id"] = task_id
        try:
            api.pause_task(task_id)
            manifest["artifex"]["task_paused"] = True
        except ApiError as exc:
            manifest["artifex"]["task_pause_note"] = api.redact(str(exc))[:300]
        asset_resp = api.create_asset(task_id, target_ip, port, cfg["service"]["probe"])
        if asset_resp.get("errors"):
            raise HarnessError(f"asset creation returned errors: {asset_resp.get('errors')}")
        results = asset_resp.get("results") or []
        if not results:
            raise HarnessError(f"asset creation returned no result: {asset_resp}")
        asset_id = int(results[0]["id"])
        manifest["artifex"]["asset_id"] = asset_id
        try:
            api.add_task_scope_ip(task_id, target_ip, "c2-lab target")
            manifest["artifex"]["task_scope_ip_added"] = True
        except ApiError as exc:
            manifest["artifex"]["task_scope_ip_added"] = False
            manifest["artifex"]["task_scope_note"] = api.redact(str(exc))[:300]
        try:
            tok_data = api.c2_task_token(task_id)
            token = str(tok_data.get("token") or "")
            if not token:
                raise HarnessError("C2 task token response has empty token")
            api.remember_secret("C2_TOKEN", token)
            manifest["artifex"]["token_status"] = tok_data.get("token_status")
        except ApiError as exc:
            raise HarnessError(f"C2 task token retrieval failed: {exc}") from exc

        start_attempted = True
        manifest["artifex"]["listener"]["start_calls"] = 1
        try:
            start_res = api.c2_start_listener()
        except ApiError as exc:
            raise HarnessError(f"C2 listener start failed: {exc}") from exc
        meta2 = api.c2_meta()
        if not bool(((meta2 or {}).get("listener") or {}).get("running")):
            raise HarnessError("C2 listener start did not leave listener.running=true")
        manifest["artifex"]["listener"]["running"] = True
        manifest["artifex"]["listener"]["listener_start"] = (
            meta2.get("listener") or {}
        ).get("listener_start")
        manifest["artifex"]["listener"]["enabled"] = bool(((meta2.get("settings") or {}).get("enabled")))
        manifest["artifex"]["listener"]["start_response"] = (
            {k: start_res.get(k) for k in ("running", "listen_port", "listener_start", "started_at")}
            if isinstance(start_res, dict) else None
        )
        relay_probe = target_connect_probe(cli, target_name, probe_tool, callback_host, listen_port)
        manifest["lab"]["preflight"]["app_relay_probe"] = relay_probe
        if not relay_probe.get("connected"):
            raise HarnessError(f"target probe could not reach app relay {callback_host}:{listen_port}: {relay_probe.get('stderr')}")

        # ---- Task-scoped validator conversation ----------------------
        conv = api.create_conversation(
            agent_key=opts.validator_agent,
            title=f"C2 E2E {case_id} {run_id}",
            c2_task_id=task_id,
        )
        try:
            conv_id = int(conv["id"])
        except (KeyError, TypeError, ValueError) as exc:
            raise HarnessError(f"conversation create response lacks numeric id: {conv!r}") from exc
        if int(conv.get("c2_task_id") or 0) != task_id or conv.get("c2_session_id") is not None:
            raise HarnessError(f"task-scoped conversation binding wrong: {conv!r}")
        manifest["artifex"]["validator_conversation_id"] = conv_id
        validator_prompt = build_validator_prompt(lock, case_id, task_id, target_ip, port, nonce, role=role)
        prompt_sha = sha256_text(validator_prompt)
        prompt_file = "validator-prompt.txt"
        atomic_write_text(evidence_dir / prompt_file, validator_prompt)
        manifest["ai_validation"].update({
            "prompt_file": prompt_file,
            "prompt_sha256": prompt_sha,
            "conversation_file": "ai-conversation.json",
        })
        api.send_message(conv_id, validator_prompt)
        try:
            activities, poll_meta = fetch_activities(
                api, conv_id, poll_interval=opts.poll_interval, timeout=opts.validator_timeout
            )
        except Exception as exc:  # noqa: BLE001
            activities, poll_meta = [], {"error": _redact_error(api, exc)}
            add_error(f"validator conversation polling failed: {exc}")
        manifest["ai_validation"]["poll"] = poll_meta
        if poll_meta.get("timed_out"):
            add_error(f"validator conversation timed out after {opts.validator_timeout}s")

        conv_doc = {
            "conversation_id": conv_id,
            "task_id": task_id,
            "case": case_id,
            "run_id": run_id,
            "activities": activities,
        }
        conv_json_raw = json.dumps(conv_doc, indent=2, ensure_ascii=False)
        conv_json_redacted = api.redact(conv_json_raw)
        atomic_write_text(evidence_dir / "ai-conversation.json", conv_json_redacted)

        analysis = analyze_ai_validation(activities, validator_prompt, nonce)
        manifest["ai_validation"]["analysis"] = {
            "ok": analysis.get("ok"),
            "errors": analysis.get("errors") or [],
            "tool_names": analysis.get("tool_names") or [],
            "tool_use_count": analysis.get("tool_use_count"),
            "tool_result_count": analysis.get("tool_result_count"),
            "proof_tool_results": analysis.get("proof_tool_results") or [],
            "proof_tool_use_ids": analysis.get("proof_tool_use_ids") or [],
            "no_fixed_command_list": analysis.get("no_fixed_command_list"),
        }
        if not analysis.get("ok"):
            for err in analysis.get("errors") or []:
                add_error(f"AI validation: {err}")
        report, report_err = extract_report(activities)
        if report is None:
            add_error(f"validator report extraction failed: {report_err}")
        else:
            manifest["ai_validation"]["report"] = report
            for err in validate_report(
                report, expected_task_id=task_id, expected_nonce=nonce,
                required_keys=lock.report_required_keys(), require_measured_offset=False,
            ):
                add_error(f"validator report: {err}")
        if case_id == "native":
            aslr = None
            try:
                aslr = Path("/proc/sys/kernel/randomize_va_space").read_text().strip()
            except OSError:
                pass
            measured = str(opts.native_offset or (report or {}).get("measured_offset") or "").strip()
            manifest["native_measurement"] = {
                "aslr": aslr,
                "build_flags": opts.native_build_flags or "not available",
                "measured_offset": measured or "unknown",
                "offset_reference": img.get("exploit_reference"),
                "target_port": port,
                "nonce_flag": nonce,
                "reverse_connect_tools": "bash /dev/tcp, perl, awk, sed (no python3/nc per plan image notes)",
                "image_notes": img.get("notes"),
            }

        # ---- Session discovery + operator linkage --------------------
        try:
            sess_page = api.c2_list_sessions(task_id=task_id, limit=100)
        except Exception as exc:  # noqa: BLE001
            sess_page = {}
            add_error(f"session list failed: {exc}")
        sessions = sess_page.get("sessions") or []
        manifest["artifex"]["sessions_seen"] = [s.get("id") for s in sessions]
        chosen: dict[str, Any] | None = None
        reported_sid = None
        if isinstance(report, dict):
            try:
                reported_sid = int(str(report.get("session_id")).strip())
            except (TypeError, ValueError):
                reported_sid = None
        if reported_sid:
            chosen = next((s for s in sessions if s.get("id") == reported_sid), None)
            if chosen is None:
                add_error(f"validator report session_id={reported_sid} is not among task sessions {[s.get('id') for s in sessions]}")
        if chosen is None and sessions:
            chosen = sessions[0]
            if report is not None and reported_sid is None:
                add_error("validator report is missing session_id")
        if chosen is None:
            add_error("no C2 session was created for the task")
        else:
            session_id = int(chosen["id"])
            manifest["session"] = _session_record(chosen)
            try:
                api.c2_set_asset(session_id, asset_id)
            except Exception as exc:  # noqa: BLE001
                add_error(f"session asset link failed: {exc}")
            finding_summary = (
                f"C2-lite Phase 3 E2E {case_id} lab {run_id}: interactive reverse shell established; "
                f"per-run proof matched; evidence captured."
            )
            finding_evidence = (
                f"run_id={run_id}; task_id={task_id}; session_id={session_id}; nonce={nonce}; "
                f"transcript=session-{session_id}.transcript.log; validator_conversation={conv_id}."
            )
            try:
                fr = api.c2_create_finding(
                    session_id,
                    name=f"C2-lite E2E {case_id} reverse shell",
                    vulnclass=f"c2-e2e-{case_id}",
                    severity="high",
                    summary=finding_summary,
                    evidence=finding_evidence,
                )
                finding_id = int(fr.get("finding_id") or 0)
                if finding_id <= 0:
                    raise HarnessError(f"create-finding returned no finding_id: {fr}")
                manifest["artifex"]["finding_id"] = finding_id
            except Exception as exc:  # noqa: BLE001
                add_error(f"session finding creation failed: {exc}")
            try:
                api.c2_set_origin(session_id, "rce")
            except Exception as exc:  # noqa: BLE001
                add_error(f"session origin=rce failed: {exc}")
            try:
                sess_now = api.c2_get_session(session_id)
                manifest["session"] = _session_record(sess_now)
            except Exception as exc:  # noqa: BLE001
                add_error(f"session refresh failed: {exc}")
            try:
                transcript_raw = api.c2_transcript(session_id)
                t_file = f"session-{session_id}.transcript.log"
                manifest["transcripts"]["session"] = t_file
                atomic_write_text(evidence_dir / t_file, api.redact(transcript_raw))
            except Exception as exc:  # noqa: BLE001
                add_error(f"transcript capture failed: {exc}")

        # ---- Normal log / extra log token scan -----------------------
        log_lines: list[str] = []
        try:
            log_lines = api.logs_recent(1000) + api.logs_history(500)
        except Exception as exc:  # noqa: BLE001
            add_error(f"normal-log fetch failed: {exc}")
        app_log_text = "\n".join(log_lines)
        if opts.app_log:
            try:
                extra_log_text = Path(opts.app_log).read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                add_error(f"extra app log read failed: {exc}")
    except Exception as exc:  # noqa: BLE001
        add_error(str(exc))
    finally:
        # ---- Cleanup: session, listener, task, Docker; then evidence ----
        cleanup = manifest["cleanup"]
        try:
            if api is not None and session_id is not None:
                try:
                    api.c2_close_session(session_id)
                    sess_after = api.c2_get_session(session_id)
                    cleanup["session_closed"] = bool(sess_after.get("status") == "closed")
                    manifest["session"] = _session_record(sess_after)
                    if not cleanup["session_closed"]:
                        cleanup_errors.append("session did not become closed after close request")
                except Exception as exc:  # noqa: BLE001
                    cleanup_errors.append(f"session close failed: {_redact_error(api, exc)}")
            else:
                cleanup["session_closed"] = session_id is None

            if api is not None and start_attempted:
                try:
                    api.c2_stop_listener()
                except Exception as exc:  # noqa: BLE001
                    cleanup_errors.append(f"listener stop failed: {_redact_error(api, exc)}")
            if api is not None:
                try:
                    meta_after = api.c2_meta()
                    lr = bool(((meta_after or {}).get("listener") or {}).get("running"))
                    en = bool(((meta_after or {}).get("settings") or {}).get("enabled"))
                    cleanup["listener_running"] = lr
                    cleanup["listener_enabled"] = en
                    if lr:
                        cleanup_errors.append("C2 listener still running after stop")
                    if en:
                        cleanup_errors.append("C2 setting enabled still true after stop")
                except Exception as exc:  # noqa: BLE001
                    cleanup_errors.append(f"post-stop listener check failed: {_redact_error(api, exc)}")
                if listen_port:
                    free = False
                    deadline = time.monotonic() + 12.0
                    while time.monotonic() < deadline:
                        if port_is_free(listen_port):
                            free = True
                            break
                        time.sleep(0.25)
                    cleanup["port_free"] = free
                    if not free:
                        cleanup_errors.append(f"listen port {listen_port} still bound after stop")
                else:
                    cleanup["port_free"] = True
            else:
                cleanup["listener_running"] = False
                cleanup["port_free"] = True

            if api is not None and task_id is not None:
                try:
                    page = api.c2_list_sessions(task_id=task_id, limit=100)
                    active = [s.get("id") for s in (page.get("sessions") or []) if s.get("status") == "active"]
                    cleanup["active_sessions_remaining"] = active
                    if active:
                        cleanup_errors.append(f"active sessions remain: {active}")
                except Exception as exc:  # noqa: BLE001
                    cleanup_errors.append(f"active-session check failed: {_redact_error(api, exc)}")
                if opts.keep_task:
                    cleanup["task_deleted"] = False
                    cleanup["task_kept"] = True
                    cleanup["task_c2_data_removed"] = False
                    cleanup_errors.append("--keep-task requested; task deletion not verified")
                else:
                    try:
                        del_res = api.delete_task(task_id)
                        cleanup["task_deleted"] = True
                        cleanup["details"]["task_delete_result"] = _safe_delete_result(del_res)
                    except Exception as exc:  # noqa: BLE001
                        cleanup_errors.append(f"task delete failed: {_redact_error(api, exc)}")
                    if cleanup["task_deleted"]:
                        try:
                            rem = _verify_task_c2_removed(api, task_id, session_id, opts.artifex_data_dir)
                        except Exception as exc:  # noqa: BLE001
                            rem = {"passed": False, "error": _redact_error(api, exc)}
                        cleanup["details"]["task_c2_removed_checks"] = rem
                        cleanup["task_c2_data_removed"] = bool(rem.get("passed"))
                        if not cleanup["task_c2_data_removed"]:
                            cleanup_errors.append("task C2 rows/transcript cleanup verification failed")
            else:
                cleanup["task_deleted"] = opts.keep_task is False and task_id is None
        except Exception as exc:  # noqa: BLE001
            cleanup_errors.append(f"API cleanup error: {_redact_error(api, exc)}")
        finally:
            try:
                dock = cleanup_labeled(cli, run_id=run_id)
            except Exception as exc:  # noqa: BLE001
                dock = {
                    "passed": False, "removed_containers": [], "removed_networks": [],
                    "remaining_containers": [], "remaining_networks": [],
                    "errors": [_redact_error(None, exc)],
                }
            cleanup["docker"] = dock
            cleanup["containers_remaining"] = dock.get("remaining_containers") or []
            cleanup["networks_remaining"] = dock.get("remaining_networks") or []
            cleanup_errors.extend(dock.get("errors") or [])

        # Build final token-redaction scan from RAW captured content before redaction.
        token_values = [token] if token else []
        scan_sources = {
            "task_prompt": task_prompt,
            "validator_prompt": validator_prompt,
            "conversation": conv_json_redacted,
            "transcript": transcript_raw,
            "app_log": app_log_text,
            "extra_log": extra_log_text,
        }
        scan = scan_token_leaks(scan_sources, token_values)
        tok_check = {
            "passed": scan["total_occurrences"] == 0,
            "total_occurrences": scan["total_occurrences"],
            "app_log_occurrences": scan["per_source"].get("app_log", 0),
            "extra_log_occurrences": scan["per_source"].get("extra_log", 0),
            "per_source": scan["per_source"],
        }
        manifest["checks"]["token_redaction"] = tok_check
        if not tok_check["passed"]:
            errors.append(f"C2 token redaction scan found {tok_check['total_occurrences']} occurrence(s)")
        if token is not None:
            # Final guard: manifest must not contain the raw token.
            if token in json.dumps(manifest):
                errors.append("manifest contains raw C2 token")
        errors.extend(cleanup_errors)
        cleanup["errors"] = cleanup_errors
        cleanup["passed"] = bool(
            not cleanup_errors
            and not cleanup.get("containers_remaining")
            and not cleanup.get("networks_remaining")
            and cleanup.get("listener_running") is False
            and cleanup.get("port_free") is True
            and cleanup.get("task_deleted") is True
            and cleanup.get("task_c2_data_removed") is True
            and cleanup.get("session_closed") is True
            and cleanup.get("active_sessions_remaining") in ([], None)
        )

        manifest["errors"] = [api.redact(e) if api is not None else redact_patterns(e) for e in errors]
        manifest["finished_at"] = now_iso()
        if manifest["errors"] or not cleanup["passed"] or not tok_check["passed"]:
            manifest["result"] = "fail"
            manifest["failure_reason"] = (manifest["errors"][0] if manifest["errors"]
                                          else "cleanup or token-redaction check failed")
        else:
            manifest["result"] = "pass"
        write_json(evidence_dir / "manifest.json", manifest)
        lock_handle.release()

    summary = {
        "case": case_id,
        "mandatory": mandatory,
        "run_id": run_id,
        "result": manifest["result"],
        "failure_reason": manifest["failure_reason"],
        "evidence_dir": str(evidence_dir),
        "task_id": task_id,
        "asset_id": asset_id,
        "finding_id": finding_id,
        "session_id": session_id,
        "nonce": nonce,
        "cleanup_passed": bool(manifest["cleanup"].get("passed")),
        "token_redaction_passed": bool(manifest["checks"]["token_redaction"].get("passed")),
        "errors": manifest["errors"],
    }
    return summary


def resolve_cases(lock: LockFile, selection: str, include_shell: bool,
                  web_role: str | None = None, native_role: str | None = None) -> list[dict[str, Any]]:
    if selection == "all":
        ids = lock.mandatory_case_ids()
    elif selection in ("web", "native"):
        ids = [selection]
    else:
        # Allow an explicit shell-coverage run id or optional scenario id.
        ids = [selection]
    cases = [_apply_role_overrides(lock, lock.case_config(cid), web_role, native_role) for cid in ids]
    if include_shell:
        for run in lock.doc["shell_coverage"]["runs"]:
            cases.append(lock.case_config(run["id"]))
    return cases


def cleanup_command(run_id: str | None, cli: DockerCLI | None = None) -> dict[str, Any]:
    cli = cli or DockerCLI()
    return cleanup_labeled(cli, run_id=run_id)
