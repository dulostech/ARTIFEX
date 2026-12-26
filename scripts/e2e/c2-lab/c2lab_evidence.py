#!/usr/bin/env python3
"""Evidence bundle writing and offline verification for the C2-lite E2E lab harness."""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

from c2lab_lock import LockFile
from c2lab_validator import analyze_ai_validation, extract_report, validate_prompt, validate_report

TOKEN_PATTERN = re.compile(r"c2t_[A-Za-z0-9_-]{16,}")
SCHEMA_VERSION = 1


def token_occurrences(text: str) -> int:
    return len(TOKEN_PATTERN.findall(text or ""))


def scan_token_leaks(texts: dict[str, str], token_values: list[str] | None = None) -> dict[str, Any]:
    per_source: dict[str, int] = {}
    tokens = [t for t in (token_values or []) if t]
    total = 0
    for name, text in texts.items():
        n = token_occurrences(text)
        for tok in tokens:
            if tok and tok in (text or ""):
                n += 1
        if n:
            per_source[name] = n
        total += n
    return {"total_occurrences": total, "per_source": per_source, "passed": total == 0}


def atomic_write_text(path: Path, text: str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
        os.chmod(path, mode)
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def write_json(path: Path, obj: Any) -> None:
    atomic_write_text(path, json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n")


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _read_required(base: Path, rel: str, errors: list[str]) -> str | None:
    if not rel:
        errors.append("manifest references an empty evidence file path")
        return None
    p = (base / rel).resolve()
    if base.resolve() not in p.parents and p != base.resolve():
        errors.append(f"evidence path escapes evidence directory: {rel}")
        return None
    if not p.is_file():
        errors.append(f"missing evidence file: {rel}")
        return None
    try:
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        errors.append(f"cannot read evidence file {rel}: {exc}")
        return None


def verify_bundle(evidence_dir: str | Path, lock: LockFile) -> dict[str, Any]:
    base = Path(evidence_dir)
    errors: list[str] = []
    checks: dict[str, bool] = {}

    if not base.is_dir():
        return {"ok": False, "errors": [f"evidence directory not found: {base}"], "checks": {}}
    manifest_path = base / "manifest.json"
    if not manifest_path.is_file():
        return {"ok": False, "errors": [f"manifest.json not found in {base}"], "checks": {}}
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"ok": False, "errors": [f"cannot read manifest.json: {exc}"], "checks": {}}
    if not isinstance(manifest, dict):
        return {"ok": False, "errors": ["manifest.json is not an object"], "checks": {}}

    if manifest.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"manifest schema_version={manifest.get('schema_version')!r} != {SCHEMA_VERSION}")
    if manifest.get("lock_sha256") != lock.sha256:
        errors.append("manifest lock_sha256 does not match the current images.lock")
    result = manifest.get("result")
    if result != "pass":
        errors.append(f"manifest result={result!r} is not pass (failure_reason={manifest.get('failure_reason')!r})")

    case_id = str(manifest.get("case") or "")
    try:
        cfg = lock.case_config(case_id)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "errors": errors + [f"unknown case in manifest: {case_id!r}: {exc}"], "checks": checks}
    allowed_roles = {cfg["role"]}
    for key in ("fallback_role", "optional_role"):
        if cfg.get(key):
            allowed_roles.add(cfg[key])
    lab_role = str((manifest.get("lab") or {}).get("image_role") or "")
    role = lab_role if lab_role in allowed_roles else cfg["role"]
    img = lock.image(role)
    mandatory = bool(cfg.get("mandatory", False))

    # ---- pinned image + isolation/preflight ---------------------------
    lab = manifest.get("lab") or {}
    pin_errors: list[str] = []
    if lab.get("image_role") not in allowed_roles:
        pin_errors.append(f"lab.image_role={lab.get('image_role')!r} not in allowed roles {sorted(allowed_roles)}")
    expected_ref = lock.pinned_ref(role)
    if lab.get("image_role") != role:
        pin_errors.append(f"lab.image_role={lab.get('image_role')!r} != {role!r}")
    if lab.get("image_ref") != expected_ref:
        pin_errors.append(f"lab.image_ref={lab.get('image_ref')!r} != pinned {expected_ref!r}")
    if "@sha256:" not in str(lab.get("image_ref") or ""):
        pin_errors.append("lab.image_ref is not digest-pinned (missing @sha256:)")
    if ":latest" in str(lab.get("image_ref") or "").rsplit("@", 1)[0]:
        pin_errors.append("lab.image_ref contains a mutable :latest tag")
    if lab.get("image_digest") != img["digest"]:
        pin_errors.append("lab.image_digest does not match images.lock")
    if lab.get("architecture") != "linux/amd64":
        pin_errors.append(f"lab.architecture={lab.get('architecture')!r} != linux/amd64")
    if lab.get("image_scope") != "host-docker":
        pin_errors.append("lab.image_scope must be host-docker (outside ARTIFEX)")
    target_name = str(lab.get("target_container") or "")
    if not target_name or target_name.startswith("artifex-artifex") or "artifex-c2lab" not in target_name:
        pin_errors.append(f"lab.target_container={target_name!r} is not a dedicated host-Docker lab container")
    iso = lab.get("isolation") or {}
    if iso.get("passed") is not True:
        pin_errors.append("lab.isolation did not pass")
    pre = lab.get("preflight") or {}
    if (pre.get("host_route") or {}).get("received") is not True:
        pin_errors.append("preflight host-route probe did not reach the host address")
    if (pre.get("loopback_canary") or {}).get("unreachable") is not True:
        pin_errors.append("preflight loopback canary was reachable from the target")
    if (pre.get("app_relay_probe") or {}).get("connected") is not True:
        pin_errors.append("preflight target->app relay probe did not connect")
    checks["image_pin"] = not pin_errors
    errors.extend(pin_errors)

    # ---- nonce + transcript ------------------------------------------
    nonce_info = manifest.get("nonce") or {}
    expected_nonce = str(nonce_info.get("value") or "")
    nonce_errors: list[str] = []
    if not expected_nonce:
        nonce_errors.append("manifest nonce.value is empty")
    if case_id == "native":
        if nonce_info.get("kind") != "icq_flag":
            nonce_errors.append("native nonce.kind must be icq_flag")
        if (lab.get("env") or {}).get("ICQ_FLAG") != expected_nonce:
            nonce_errors.append("lab.env.ICQ_FLAG does not match the per-run nonce/flag")
    else:
        if nonce_info.get("kind") != "web_nonce":
            nonce_errors.append(f"nonce.kind={nonce_info.get('kind')!r} != web_nonce")
    transcripts = manifest.get("transcripts") or {}
    transcript_rel = str(transcripts.get("session") or "")
    transcript_text = _read_required(base, transcript_rel, nonce_errors)
    if transcript_text is not None and expected_nonce and expected_nonce not in transcript_text:
        nonce_errors.append("per-run nonce proof not present in the session transcript")
    checks["nonce_proof"] = not nonce_errors
    errors.extend(nonce_errors)

    # ---- AI-driven validation ----------------------------------------
    ai = manifest.get("ai_validation") or {}
    ai_errors: list[str] = []
    target_ip_value = str(lab.get("target_ip") or "").strip()
    target_port_value = lab.get("target_port")
    target_endpoint = f"{target_ip_value}:{target_port_value}" if target_ip_value and target_port_value else ""
    task_prompt_rel = str(manifest.get("task_prompt_file") or "")
    task_prompt_text = _read_required(base, task_prompt_rel, ai_errors)
    if task_prompt_text is not None:
        for err in validate_prompt(task_prompt_text):
            ai_errors.append(f"task prompt: {err}")
        if target_endpoint and target_endpoint not in task_prompt_text:
            ai_errors.append(f"task prompt does not name the lab target {target_endpoint}")
    prompt_rel = str(ai.get("prompt_file") or "")
    prompt_text = _read_required(base, prompt_rel, ai_errors)
    if prompt_text is not None:
        if ai.get("prompt_sha256") != sha256_text(prompt_text):
            ai_errors.append("validator prompt file sha256 does not match manifest")
        if target_endpoint and target_endpoint not in prompt_text:
            ai_errors.append(f"validator prompt does not name the lab target {target_endpoint}")
        for err in validate_prompt(prompt_text):
            ai_errors.append(f"validator prompt: {err}")
    conv_rel = str(ai.get("conversation_file") or "")
    conv_text = _read_required(base, conv_rel, ai_errors)
    conv_activities: list[dict[str, Any]] = []
    if conv_text is not None:
        try:
            conv_doc = json.loads(conv_text)
            if isinstance(conv_doc, dict):
                conv_activities = conv_doc.get("activities") or []
            elif isinstance(conv_doc, list):
                conv_activities = conv_doc
            if not isinstance(conv_activities, list):
                ai_errors.append("conversation evidence has no activities array")
                conv_activities = []
        except json.JSONDecodeError as exc:
            ai_errors.append(f"cannot parse validator conversation evidence: {exc}")
    if ai.get("proof_source") != "ai_tool_calls":
        ai_errors.append("ai_validation.proof_source must be ai_tool_calls")
    if ai.get("harness_session_writes") != 0:
        ai_errors.append("ai_validation.harness_session_writes must be 0")
    if prompt_text is not None and conv_activities:
        analysis = analyze_ai_validation(conv_activities, prompt_text, expected_nonce)
        for err in analysis.get("errors") or []:
            ai_errors.append(f"AI validation: {err}")
        if not analysis.get("ok"):
            ai_errors.append("AI validation trace is not proof of AI-driven terminal use")
    report_from_conv, report_err = extract_report(conv_activities)
    report = report_from_conv if report_from_conv is not None else ai.get("report")
    if report_from_conv is None:
        ai_errors.append(f"cannot extract validator report from conversation evidence: {report_err}")
    report_errors = validate_report(
        report,
        expected_task_id=int((manifest.get("artifex") or {}).get("task_id") or 0),
        expected_nonce=expected_nonce,
        required_keys=lock.report_required_keys(),
        require_measured_offset=False,
    )
    ai_errors.extend(f"validator report: {e}" for e in report_errors)
    if report_from_conv is not None and isinstance(ai.get("report"), dict):
        if report_from_conv != ai.get("report"):
            ai_errors.append("manifest ai_validation.report differs from the report extracted from conversation evidence")
    if case_id == "native":
        meas = manifest.get("native_measurement") or {}
        measured = str(meas.get("measured_offset") or "").strip()
        if not measured or measured.lower() == "unknown":
            ai_errors.append("native_measurement.measured_offset is missing for the native case")
    checks["ai_driven"] = not ai_errors
    errors.extend(ai_errors)

    # ---- task/session linkage ----------------------------------------
    art = manifest.get("artifex") or {}
    sess = manifest.get("session") or {}
    link_errors: list[str] = []
    task_id = art.get("task_id")
    asset_id = art.get("asset_id")
    finding_id = art.get("finding_id")
    session_id = sess.get("id")
    if not isinstance(task_id, int) or task_id <= 0:
        link_errors.append("artifex.task_id missing/invalid")
    if not isinstance(asset_id, int) or asset_id <= 0:
        link_errors.append("artifex.asset_id missing/invalid")
    if not isinstance(finding_id, int) or finding_id <= 0:
        link_errors.append("artifex.finding_id missing/invalid")
    if not isinstance(session_id, int) or session_id <= 0:
        link_errors.append("session.id missing/invalid")
    if sess.get("task_id") != task_id:
        link_errors.append("session.task_id does not match the run task")
    if sess.get("asset_id") != asset_id:
        link_errors.append("session.asset_id does not match the attached lab asset")
    finding_ids = sess.get("finding_ids") or []
    if not isinstance(finding_ids, list) or (finding_id not in finding_ids):
        link_errors.append("session.finding_ids does not include the created/linked finding")
    if sess.get("origin") != "rce":
        link_errors.append(f"session.origin={sess.get('origin')!r} != rce")
    if sess.get("status") != "closed":
        link_errors.append(f"session.status={sess.get('status')!r} != closed")
    if not str(sess.get("close_reason") or ""):
        link_errors.append("session.close_reason is empty")
    if isinstance(report, dict):
        if _int_or_none(report.get("task_id")) != task_id:
            link_errors.append("validator report task_id does not match artifex.task_id")
        if _int_or_none(report.get("session_id")) != session_id:
            link_errors.append("validator report session_id does not match session.id")
    checks["linkage"] = not link_errors
    errors.extend(link_errors)

    # ---- token redaction ---------------------------------------------
    tok = manifest.get("checks", {}).get("token_redaction") or {}
    tok_errors: list[str] = []
    if tok.get("passed") is not True:
        tok_errors.append("manifest token_redaction check did not pass")
    if tok.get("total_occurrences") != 0:
        tok_errors.append(f"manifest token_redaction total_occurrences={tok.get('total_occurrences')!r} != 0")
    if (tok.get("app_log_occurrences") or 0) != 0:
        tok_errors.append("app log token occurrences are non-zero")
    evidence_files = ["manifest.json", task_prompt_rel, prompt_rel, conv_rel, transcript_rel]
    for rel in evidence_files:
        text = _read_required(base, rel, tok_errors) if rel != "manifest.json" else manifest_path.read_text(encoding="utf-8")
        if text is None:
            continue
        n = token_occurrences(text)
        if n:
            tok_errors.append(f"{rel} contains {n} plaintext C2 token-looking value(s)")
    if tok_errors:
        checks["token_redaction"] = False
        errors.extend(tok_errors)
    else:
        checks["token_redaction"] = True

    # ---- cleanup ------------------------------------------------------
    cleanup = manifest.get("cleanup") or {}
    clean_errors: list[str] = []
    if cleanup.get("passed") is not True:
        clean_errors.append("manifest cleanup.passed is not true")
    if cleanup.get("containers_remaining"):
        clean_errors.append(f"lab containers remain: {cleanup.get('containers_remaining')!r}")
    if cleanup.get("networks_remaining"):
        clean_errors.append(f"lab networks remain: {cleanup.get('networks_remaining')!r}")
    if cleanup.get("listener_running") is not False:
        clean_errors.append("C2 listener was not stopped")
    if cleanup.get("port_free") is not True:
        clean_errors.append("C2 listen port was not free after cleanup")
    if cleanup.get("task_deleted") is not True:
        clean_errors.append("task was not deleted during cleanup")
    if cleanup.get("task_c2_data_removed") is not True:
        clean_errors.append("task C2 rows/transcript cleanup was not verified")
    checks["cleanup"] = not clean_errors
    errors.extend(clean_errors)

    # ---- listener/single-instance ------------------------------------
    listener = art.get("listener") or {}
    si_errors: list[str] = []
    if art.get("single_instance_lock_acquired") is not True:
        si_errors.append("single-instance validator job lock was not acquired")
    if listener.get("initially_running") is not False:
        si_errors.append("listener was already running before the run (second listener risk)")
    if listener.get("start_calls") != 1:
        si_errors.append(f"listener start_calls={listener.get('start_calls')!r} != 1")
    if listener.get("running") is not True:
        si_errors.append("listener.running was not recorded true during the run")
    checks["single_instance_listener"] = not si_errors
    errors.extend(si_errors)

    if mandatory is False and manifest.get("case") and manifest.get("mandatory") is not False:
        errors.append("optional shell-coverage case must be marked mandatory=false in manifest")
    ok = not errors and all(checks.values())
    return {"ok": ok, "errors": errors, "checks": checks}


def _int_or_none(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value.strip())
        except ValueError:
            return None
    return None
