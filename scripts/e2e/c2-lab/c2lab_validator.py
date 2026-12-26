#!/usr/bin/env python3
"""AI-driven C2 validator prompt/report handling for the Phase 3 E2E harness."""

from __future__ import annotations

import json
import re
import time
from typing import Any, Callable

from c2lab_lock import LockError, LockFile, prompt_prefill_errors, render_task_brief, render_validator_prompt

REQUIRED_C2_TOOLS = ("c2_task_token", "c2_session_list", "c2_session_write")
TERMINAL_READ_TOOLS = ("c2_session_read", "c2_session_wait")


def build_task_prompt(lock: LockFile, role: str, target_host: str, target_port: int) -> str:
    return render_task_brief(lock, role, target_host, target_port)


def build_validator_prompt(lock: LockFile, case_id: str, task_id: int, target_host: str,
                           target_port: int, nonce: str, *, role: str | None = None) -> str:
    base = render_validator_prompt(lock, case_id, task_id, target_host, target_port, nonce)
    if role is None:
        role = lock.case_config(case_id)["role"]
    brief = build_task_prompt(lock, role, target_host, target_port)
    combined = base + "\n\nTarget brief:\n" + brief
    errs = validate_prompt(combined)
    if errs:
        raise LockError("validator prompt with target brief would prefill exploit/fixed commands: "
                        + "; ".join(errs))
    return combined


def validate_prompt(prompt: str) -> list[str]:
    """Task/validator prompts carry intent only: no exploit or fixed command list."""
    return prompt_prefill_errors(prompt)


def _json_object_candidates(text: str) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    stripped = text.strip()
    if stripped.startswith("```"):
        lines = stripped.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        stripped = "\n".join(lines).strip()
    try:
        val = json.loads(stripped)
        if isinstance(val, dict):
            candidates.append(val)
    except json.JSONDecodeError:
        pass
    decoder = json.JSONDecoder()
    for match in re.finditer(r"\{", text):
        try:
            obj, _ = decoder.raw_decode(text[match.start():])
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            candidates.append(obj)
    return candidates


def extract_report(activities: list[dict[str, Any]]) -> tuple[dict[str, Any] | None, str]:
    """Find the validator's final JSON report among assistant text/result steps."""
    texts: list[str] = []
    for act in activities:
        if str(act.get("kind") or "") not in ("text", "result"):
            continue
        if act.get("is_error"):
            continue
        detail = str(act.get("detail") or act.get("summary") or "")
        if detail.strip():
            texts.append(detail)
    last_error = "no assistant text found in conversation activities"
    for text in reversed(texts):
        cands = _json_object_candidates(text)
        if not cands:
            last_error = "no JSON object found in assistant text"
            continue
        # Prefer a report-shaped object, then the last parseable object.
        for cand in reversed(cands):
            if any(k in cand for k in ("nonce_proof", "session_id", "worked", "unavailable")):
                return cand, ""
        return cands[-1], ""
    return None, last_error


def _as_int(value: Any) -> int | None:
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


def validate_report(report: dict[str, Any] | None, *, expected_task_id: int, expected_nonce: str,
                    required_keys: list[str] | None = None,
                    require_measured_offset: bool = False) -> list[str]:
    errors: list[str] = []
    if not isinstance(report, dict):
        return ["validator report is missing or not a JSON object"]
    keys = required_keys or ["task_id", "session_id", "nonce_proof", "bootstrap",
                             "worked", "unavailable", "pty", "control_chars"]
    for key in keys:
        if key not in report:
            errors.append(f"validator report missing required key {key!r}")
    if "task_id" in report and _as_int(report.get("task_id")) != int(expected_task_id):
        errors.append(f"validator report task_id={report.get('task_id')!r} != {expected_task_id}")
    sid = _as_int(report.get("session_id"))
    if "session_id" in report and (sid is None or sid <= 0):
        errors.append(f"validator report session_id must be a positive integer, got {report.get('session_id')!r}")
    if "nonce_proof" in report:
        proof = str(report.get("nonce_proof") or "").strip()
        if proof != expected_nonce:
            errors.append(f"validator report nonce_proof={proof!r} != expected nonce")
    if "bootstrap" in report:
        if not isinstance(report.get("bootstrap"), str) or not report["bootstrap"].strip():
            errors.append("validator report bootstrap must be a non-empty string")
    for key in ("worked", "unavailable"):
        if key in report and not isinstance(report.get(key), list):
            errors.append(f"validator report {key} must be an array")
    if "pty" in report:
        pty = report.get("pty")
        if not isinstance(pty, dict) or "available" not in pty or not isinstance(pty.get("available"), bool):
            errors.append("validator report pty must be an object with boolean available and detail")
    if "control_chars" in report:
        cc = report.get("control_chars")
        if not isinstance(cc, dict):
            errors.append("validator report control_chars must be an object")
        else:
            for key in ("ctrl_c", "tab", "ansi"):
                if key not in cc:
                    errors.append(f"validator report control_chars missing {key!r}")
    if require_measured_offset:
        mo = report.get("measured_offset")
        if not isinstance(mo, (str, int, float)) or not str(mo).strip():
            errors.append("native validator report must include measured_offset (string)")
    return errors


def analyze_ai_validation(activities: list[dict[str, Any]], prompt_text: str,
                          expected_nonce: str) -> dict[str, Any]:
    """Check the C2 terminal tool trace proves an adaptive AI-driven flow."""
    errors: list[str] = list(validate_prompt(prompt_text))
    tool_uses: list[str] = []
    tool_use_details: dict[str, list[str]] = {}
    tool_use_ids: dict[str, set[str]] = {}
    tool_results: list[dict[str, Any]] = []
    for act in activities:
        kind = str(act.get("kind") or "")
        tool = str(act.get("tool") or "")
        if kind == "tool_use":
            tool_uses.append(tool)
            tool_use_details.setdefault(tool, []).append(str(act.get("detail") or ""))
            tid = str(act.get("tool_use_id") or "")
            if tid:
                tool_use_ids.setdefault(tool, set()).add(tid)
        elif kind == "tool_result":
            tool_results.append({
                "tool": tool,
                "tool_use_id": str(act.get("tool_use_id") or ""),
                "is_error": bool(act.get("is_error")),
                "detail": str(act.get("detail") or ""),
                "summary": str(act.get("summary") or ""),
            })

    def _successful_result(result: dict[str, Any]) -> bool:
        if result["is_error"]:
            return False
        tid = result["tool_use_id"]
        return bool(tid and tid in tool_use_ids.get(result["tool"], set()))

    tool_names = sorted(set(tool_uses))
    for required in REQUIRED_C2_TOOLS:
        if required not in tool_names:
            errors.append(f"AI validator did not call required C2 tool {required}")
    if not any(t in tool_names for t in TERMINAL_READ_TOOLS):
        errors.append("AI validator did not call c2_session_read or c2_session_wait")
    for required in REQUIRED_C2_TOOLS:
        if not any(r["tool"] == required and _successful_result(r) for r in tool_results):
            errors.append(f"AI validator has no successful tool_result for {required}")
    if not any(r["tool"] in TERMINAL_READ_TOOLS and _successful_result(r) for r in tool_results):
        errors.append("AI validator has no successful terminal read tool_result")

    proof_results: list[dict[str, Any]] = []
    for r in tool_results:
        if not _successful_result(r) or r["tool"] not in TERMINAL_READ_TOOLS:
            continue
        haystack = (r["detail"] + "\n" + r["summary"])
        if expected_nonce in haystack:
            proof_results.append({
                "tool": r["tool"],
                "tool_use_id": r["tool_use_id"],
                "excerpt": haystack[max(0, haystack.find(expected_nonce) - 80): haystack.find(expected_nonce) + len(expected_nonce) + 80],
            })
    if not proof_results:
        errors.append("per-run nonce proof did not appear in any c2_session_read/c2_session_wait tool_result")

    # A write call must have reached the live session (successful result), and no
    # harness-side terminal command list may exist: evidence records that count.
    if not any(r["tool"] == "c2_session_write" and _successful_result(r) for r in tool_results):
        errors.append("AI validator has no successful c2_session_write tool_result")

    return {
        "ok": not errors,
        "errors": errors,
        "tool_names": tool_names,
        "tool_use_count": len(tool_uses),
        "tool_result_count": len(tool_results),
        "required_tools": list(REQUIRED_C2_TOOLS),
        "proof_tool_results": proof_results,
        "proof_tool_use_ids": sorted({p["tool_use_id"] for p in proof_results if p["tool_use_id"]}),
        "no_fixed_command_list": not validate_prompt(prompt_text),
    }


def fetch_activities(api: Any, conv_id: int, *, poll_interval: float = 2.0,
                     timeout: float = 1800.0) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Poll one conversation turn to completion and attach lazy details."""
    activities: list[dict[str, Any]] = []
    cursor = 0
    idle_polls = 0
    started = time.monotonic()
    timed_out = False
    stopped = False
    last_running = False
    while True:
        page = api.list_messages(conv_id, cursor, limit=1000)
        items = page.get("items") or []
        last_running = bool(page.get("running"))
        for item in items:
            seq = _as_int(item.get("seq"))
            if seq is None:
                continue
            activities.append(item)
            if seq > cursor:
                cursor = seq
        if not last_running and not items:
            idle_polls += 1
            if idle_polls >= 2:
                break
        else:
            idle_polls = 0
        if time.monotonic() - started > timeout:
            timed_out = True
            try:
                api.stop_conversation(conv_id)
                stopped = True
            except Exception as exc:  # noqa: BLE001 - best effort stop
                stopped = f"stop failed: {exc}"
            break
        time.sleep(poll_interval)

    # Fetch lazy detail payloads for every step so analysis/evidence has full text.
    detail_errors: list[str] = []
    for item in activities:
        if "detail" in item and item.get("detail"):
            continue
        seq = _as_int(item.get("seq"))
        if seq is None:
            continue
        try:
            det = api.get_message_detail(conv_id, seq)
            if isinstance(det, dict):
                item["detail"] = str(det.get("detail") or "")
        except Exception as exc:  # noqa: BLE001
            detail_errors.append(f"detail seq {seq}: {exc}")
    return activities, {
        "cursor": cursor,
        "running": last_running,
        "timed_out": timed_out,
        "stop_requested": stopped,
        "elapsed_seconds": round(time.monotonic() - started, 2),
        "detail_errors": detail_errors,
    }
