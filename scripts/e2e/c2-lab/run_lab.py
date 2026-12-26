#!/usr/bin/env python3
"""C2-lite Phase 3 E2E lab harness CLI.

Commands:
  check-lock        Validate scripts/e2e/c2-lab/images.lock
  dry-run           Offline plan (no Docker, no API, no credentials)
  preflight         Host-Docker preflight: pinned images, lab target, reachability,
                    isolation, cleanup (no ARTIFEX API)
  run               Full task-scoped AI-validated lab case(s) with evidence + cleanup
  verify-evidence   Offline evidence bundle verification
  cleanup           Remove labeled c2lab containers/networks (--all or --run-id)
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from c2lab_api import ApiError
from c2lab_docker import DockerCLI, DockerError
from c2lab_evidence import verify_bundle
from c2lab_lock import LockError, describe_lock, load_lock
from c2lab_runner import (
    HarnessError,
    RunOptions,
    build_dry_run_plan,
    cleanup_command,
    default_evidence_root,
    preflight_case,
    resolve_cases,
    run_case,
)

AGENT_CHOICES = ("pentest", "pentester", "mainagent")
WEB_ROLES = ("web_primary", "web_fallback", "web_modern_optional")
NATIVE_ROLES = ("native_primary", "native_alternate")
CASE_CHOICES = ("all", "web", "native")


def _add_lock_flag(p: argparse.ArgumentParser) -> None:
    p.add_argument("--lock", default=None, help="path to images.lock (default: scripts/e2e/c2-lab/images.lock)")


def _add_case_flags(p: argparse.ArgumentParser) -> None:
    p.add_argument("--case", choices=CASE_CHOICES, default="all", help="mandatory lab case selection (default: all)")
    p.add_argument("--include-shell-coverage", action="store_true",
                   help="also run the optional stock Debian/Python and Alpine/BusyBox shell-coverage cases")
    p.add_argument("--web-role", choices=WEB_ROLES, default=None,
                   help="override the web case image role (fallback/optional verification)")
    p.add_argument("--native-role", choices=NATIVE_ROLES, default=None,
                   help="override the native case image role (alternate verification)")


def _print_json(obj: Any) -> None:
    print(json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False))


def _cmd_check_lock(args: argparse.Namespace) -> int:
    lock = load_lock(args.lock)
    _print_json({"ok": True, "lock": describe_lock(lock)})
    return 0


def _cmd_dry_run(args: argparse.Namespace) -> int:
    lock = load_lock(args.lock)
    plan = build_dry_run_plan(
        lock, case_ids=lock.mandatory_case_ids() if args.case == "all" else [args.case],
        include_shell_coverage=args.include_shell_coverage,
        web_role=args.web_role, native_role=args.native_role,
    )
    _print_json(plan)
    return 0


def _cmd_preflight(args: argparse.Namespace) -> int:
    lock = load_lock(args.lock)
    if args.dry_run:
        plan = build_dry_run_plan(
            lock, case_ids=lock.mandatory_case_ids() if args.case == "all" else [args.case],
            include_shell_coverage=args.include_shell_coverage,
            web_role=args.web_role, native_role=args.native_role,
        )
        plan["mode"] = "preflight-dry-run"
        _print_json(plan)
        return 0
    cases = resolve_cases(
        lock, args.case, args.include_shell_coverage,
        web_role=args.web_role, native_role=args.native_role,
    )
    cli = DockerCLI()
    results = []
    for cfg in cases:
        results.append(preflight_case(lock, cfg, callback_host=args.callback_host,
                                      allow_pull=not args.no_pull, cli=cli, timeout=args.timeout))
    mandatory_ok = all(r["passed"] for r in results if r["case"] in ("web", "native"))
    optional_failures = [r["case"] for r in results if r["case"] not in ("web", "native") and not r["passed"]]
    out = {
        "mode": "preflight",
        "mandatory_ok": mandatory_ok,
        "optional_failures": optional_failures,
        "cases": results,
    }
    _print_json(out)
    return 0 if mandatory_ok else 1


def _resolve_auth(args: argparse.Namespace) -> tuple[str, str | None, str, str | None]:
    base_url = (args.base_url or os.environ.get("ARTIFEX_E2E_URL") or os.environ.get("ARTIFEX_BASE_URL") or "").strip()
    token = (args.token or os.environ.get("ARTIFEX_E2E_TOKEN") or os.environ.get("ARTIFEX_TOKEN") or "").strip() or None
    username = (args.username or os.environ.get("ARTIFEX_E2E_USERNAME") or "ARTIFEX").strip()
    password = args.password if args.password is not None else os.environ.get("ARTIFEX_E2E_PASSWORD")
    return base_url, token, username, password


def _cmd_run(args: argparse.Namespace) -> int:
    lock = load_lock(args.lock)
    if args.dry_run:
        plan = build_dry_run_plan(
            lock, case_ids=lock.mandatory_case_ids() if args.case == "all" else [args.case],
            include_shell_coverage=args.include_shell_coverage,
            web_role=args.web_role, native_role=args.native_role,
        )
        plan["mode"] = "run-dry-run"
        _print_json(plan)
        return 0
    base_url, token, username, password = _resolve_auth(args)
    if not base_url:
        print("error: ARTIFEX base URL required (--base-url or ARTIFEX_E2E_URL)", file=sys.stderr)
        return 2
    if not token and password is None:
        print("error: ARTIFEX auth required (--token/ARTIFEX_E2E_TOKEN or --password/ARTIFEX_E2E_PASSWORD)", file=sys.stderr)
        return 2
    evidence_root = Path(args.evidence_dir) if args.evidence_dir else default_evidence_root()
    opts = RunOptions(
        lock_path=args.lock,
        base_url=base_url,
        token=token,
        username=username,
        password=password,
        evidence_root=evidence_root,
        callback_host=args.callback_host,
        listen_port=args.listen_port,
        validator_agent=args.validator_agent,
        validator_timeout=args.validator_timeout,
        poll_interval=args.poll_interval,
        keep_task=args.keep_task,
        artifex_data_dir=args.artifex_data_dir,
        native_offset=args.native_offset,
        native_build_flags=args.native_build_flags,
        app_log=args.app_log,
        allow_pull=not args.no_pull,
    )
    cases = resolve_cases(
        lock, args.case, args.include_shell_coverage,
        web_role=args.web_role, native_role=args.native_role,
    )
    cli = DockerCLI()
    results: list[dict[str, Any]] = []
    for cfg in cases:
        try:
            summary = run_case(lock, cfg, opts, cli=cli)
        except Exception as exc:  # noqa: BLE001 - surface per-case failure summary
            summary = {
                "case": cfg.get("case"), "mandatory": bool(cfg.get("mandatory")),
                "result": "fail", "failure_reason": f"{type(exc).__name__}: {exc}",
                "errors": [f"{type(exc).__name__}: {exc}"],
                "evidence_dir": None,
                "cleanup_passed": False, "token_redaction_passed": False,
            }
        results.append(summary)
    mandatory = [r for r in results if r.get("mandatory")]
    optional = [r for r in results if not r.get("mandatory")]
    if mandatory:
        mandatory_ok = all(r.get("result") == "pass" for r in mandatory)
    else:
        mandatory_ok = all(r.get("result") == "pass" for r in results)
    out = {
        "mode": "run",
        "mandatory_ok": mandatory_ok,
        "optional_failures": [r.get("case") for r in optional if r.get("result") != "pass"],
        "evidence_root": str(evidence_root),
        "cases": results,
    }
    _print_json(out)
    return 0 if mandatory_ok else 1


def _cmd_verify_evidence(args: argparse.Namespace) -> int:
    lock = load_lock(args.lock)
    out = verify_bundle(args.evidence_dir, lock)
    _print_json(out)
    return 0 if out.get("ok") else 1


def _cmd_cleanup(args: argparse.Namespace) -> int:
    if not args.all and not args.run_id:
        print("error: cleanup requires --all or --run-id", file=sys.stderr)
        return 2
    if args.all and args.run_id:
        print("error: choose either --all or --run-id", file=sys.stderr)
        return 2
    res = cleanup_command(args.run_id, cli=DockerCLI())
    _print_json(res)
    return 0 if res.get("passed") else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="run_lab.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command", required=True)

    q = sub.add_parser("check-lock", help="validate images.lock and print pinned refs")
    _add_lock_flag(q)
    q.set_defaults(func=_cmd_check_lock)

    q = sub.add_parser("dry-run", help="offline plan (no Docker/API/credentials)")
    _add_lock_flag(q)
    _add_case_flags(q)
    q.set_defaults(func=_cmd_dry_run)

    q = sub.add_parser("preflight", help="host-Docker image/target/reachability/isolation preflight")
    _add_lock_flag(q)
    _add_case_flags(q)
    q.add_argument("--callback-host", default=None)
    q.add_argument("--timeout", type=float, default=120.0)
    q.add_argument("--no-pull", action="store_true")
    q.add_argument("--dry-run", action="store_true")
    q.set_defaults(func=_cmd_preflight)

    q = sub.add_parser("run", help="full AI-validated lab run with evidence and cleanup")
    _add_lock_flag(q)
    _add_case_flags(q)
    q.add_argument("--base-url", default=None, help="ARTIFEX base URL (or ARTIFEX_E2E_URL)")
    q.add_argument("--token", default=None, help="ARTIFEX bearer token (or ARTIFEX_E2E_TOKEN; never printed)")
    q.add_argument("--username", default=None, help="ARTIFEX username for password login (default ARTIFEX)")
    q.add_argument("--password", default=None, help="ARTIFEX password (prefer ARTIFEX_E2E_PASSWORD)")
    q.add_argument("--callback-host", default=None,
                   help="host address reachable from the lab bridge (default: dedicated bridge gateway)")
    q.add_argument("--listen-port", type=int, default=0,
                   help="C2 listen port (default: pick a free host port; 8787/8788 are reserved)")
    q.add_argument("--evidence-dir", default=None,
                   help="evidence root (default: $ARTIFEX_C2_LAB_EVIDENCE_DIR or ~/.local/share/artifex-c2-lab/evidence)")
    q.add_argument("--validator-agent", choices=AGENT_CHOICES, default="pentest")
    q.add_argument("--validator-timeout", type=float, default=1800.0)
    q.add_argument("--poll-interval", type=float, default=2.0)
    q.add_argument("--keep-task", action="store_true", help="debug only: skip task deletion cleanup verification")
    q.add_argument("--artifex-data-dir", default=None,
                   help="optional backend data dir to verify c2-evidence/tasks/<id> removal after task delete")
    q.add_argument("--native-offset", default=None, help="measured native offset to record in evidence")
    q.add_argument("--native-build-flags", default=None, help="binary build flags (where available) to record")
    q.add_argument("--app-log", default=None, help="optional extra application log file to scan for token leaks")
    q.add_argument("--no-pull", action="store_true", help="do not pull missing pinned images")
    q.add_argument("--dry-run", action="store_true")
    q.set_defaults(func=_cmd_run)

    q = sub.add_parser("verify-evidence", help="offline evidence bundle verification")
    q.add_argument("evidence_dir")
    _add_lock_flag(q)
    q.set_defaults(func=_cmd_verify_evidence)

    q = sub.add_parser("cleanup", help="remove labeled c2lab containers/networks")
    q.add_argument("--all", action="store_true")
    q.add_argument("--run-id", default=None)
    q.set_defaults(func=_cmd_cleanup)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except LockError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except HarnessError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except DockerError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except ApiError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
