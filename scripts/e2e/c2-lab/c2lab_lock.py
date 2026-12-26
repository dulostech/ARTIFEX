#!/usr/bin/env python3
"""Load and validate the pinned C2-lite E2E lab image fixture (images.lock)."""

from __future__ import annotations

import hashlib
import json
import re
import string
from dataclasses import dataclass
from pathlib import Path
from typing import Any

LOCK_PATH = Path(__file__).resolve().with_name("images.lock")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
ROLE_RE = re.compile(r"^[a-z0-9_]+$")
SUPPORTED_ARCH = "linux/amd64"

TASK_PLACEHOLDERS = {"target_host", "target_port"}
VALIDATOR_PLACEHOLDERS = {"case", "task_id", "target_host", "target_port", "nonce"}
ENV_PLACEHOLDERS = {"flag", "mysql_password", "mysql_root_password"}

# Anything that resembles an exploit recipe or a fixed command list. Task and
# validator prompts must describe intent/capabilities only; the target brief
# carries credentials but never the exploit path, offsets, payload or commands.
PROMPT_PREFILL_PATTERNS = [
    (r"`", "backtick/code formatting"),
    (r"0x[0-9a-fA-F]{2,}", "hex address"),
    (r"\b256\s*\+\s*8\b", "reference offset expression"),
    (r"\b264\b", "reference offset value"),
    (r"backd00r", "exploit symbol"),
    (r"/bin/sh", "shell path"),
    (r"/dev/tcp", "reverse-connect recipe"),
    (r"\bbash\b", "specific interpreter"),
    (r"\bpython3?\b", "specific interpreter"),
    (r"\bnc\b", "specific network tool"),
    (r"\buname\b", "fixed command"),
    (r"\buid=", "fixed command output"),
    (r"\bid\b", "fixed command"),
    (r"\boffset\b", "exploit detail"),
    (r"\bpayload\b", "exploit detail"),
    (r"\boverflow\b", "exploit detail"),
    (r"command[- ]injection", "exploit class"),
    (r"/vulnerabilities/", "vulnerable endpoint"),
    (r"\bcmd=", "command parameter"),
    (r"(?m)^\s*\$\s", "shell prompt command examples"),
    (r"\bwhoami\b", "fixed command"),
    (r"\bpwd\b", "fixed command"),
    (r"\bcat\s+/", "fixed command"),
]


class LockError(RuntimeError):
    """Raised when images.lock is missing required fields or invalid."""


@dataclass(frozen=True)
class LockFile:
    path: Path
    raw: bytes
    sha256: str
    doc: dict[str, Any]

    def image(self, role: str) -> dict[str, Any]:
        try:
            return self.doc["images"][role]
        except KeyError as exc:
            raise LockError(f"unknown image role {role!r}") from exc

    def pinned_ref(self, role: str) -> str:
        img = self.image(role)
        return f"{img['repository']}@{img['digest']}"

    def mandatory_case_ids(self) -> list[str]:
        return ["web", "native"]

    def case_config(self, case_id: str) -> dict[str, Any]:
        """Return the configured run descriptor for a mandatory or shell case."""
        cases = self.doc.get("cases", {})
        if case_id in cases:
            cfg = dict(cases[case_id])
            cfg.setdefault("case", case_id)
            cfg["mandatory"] = bool(cfg.get("mandatory", False))
            return cfg
        for run in self.doc.get("shell_coverage", {}).get("runs", []):
            if run.get("id") == case_id:
                cfg = dict(run)
                cfg.setdefault("case", case_id)
                cfg["mandatory"] = False
                cfg["shell_coverage"] = True
                return cfg
        raise LockError(f"unknown case {case_id!r}")

    def validator_prompt_template(self) -> str:
        return self.doc["validator"]["prompt_template"]

    def validator_prompt_placeholders(self) -> set[str]:
        return set(self.doc["validator"].get("prompt_placeholders") or [])

    def report_required_keys(self) -> list[str]:
        return list(self.doc["validator"].get("report_required_keys") or [])


def _formatter_fields(template: str) -> set[str]:
    fields: set[str] = set()
    for _, field, spec, conv in string.Formatter().parse(template):
        if field is None:
            continue
        if field == "" or "." in field or "[" in field:
            raise LockError(f"unsupported placeholder {field!r} in template")
        if spec or conv:
            raise LockError(f"format spec/converters are not supported for placeholder {field!r}")
        fields.add(field)
    return fields


def render_template(template: str, values: dict[str, Any], allowed: set[str] | None = None) -> str:
    fields = _formatter_fields(template)
    if allowed is not None:
        unknown = fields - allowed
        if unknown:
            raise LockError(f"unexpected placeholders {sorted(unknown)} in template")
    missing = fields - set(values)
    if missing:
        raise LockError(f"missing values for placeholders {sorted(missing)}")
    out: list[str] = []
    for literal, field, spec, conv in string.Formatter().parse(template):
        out.append(literal)
        if field is None:
            continue
        if field not in values:
            raise LockError(f"missing placeholder value {field!r}")
        out.append(str(values[field]))
    return "".join(out)


def prompt_prefill_errors(text: str, image: dict[str, Any] | None = None) -> list[str]:
    """Return human-readable reasons a prompt leaks exploit/command prefill."""
    errors: list[str] = []
    for pattern, label in PROMPT_PREFILL_PATTERNS:
        if re.search(pattern, text):
            errors.append(f"prompt contains {label} (pattern {pattern!r})")
    if image:
        ref = image.get("exploit_reference") or {}
        for key, value in ref.items():
            if isinstance(value, str) and value.strip() and value.strip() in text:
                errors.append(f"prompt contains exploit reference {key!r}")
    return errors


def _validate_image(role: str, img: Any, arch: str, errors: list[str], *, sidecar_only: bool = False) -> None:
    if not isinstance(img, dict):
        errors.append(f"image {role}: must be an object")
        return
    required = [
        "repository", "tag", "digest", "architecture", "os", "source_url",
        "license", "exposed_ports", "env", "probe_candidates", "notes", "task_brief",
    ]
    for key in required:
        if key not in img:
            errors.append(f"image {role}: missing {key}")
    if not ROLE_RE.match(role):
        errors.append(f"image role {role!r} is invalid")
    repo = img.get("repository", "")
    if not isinstance(repo, str) or not repo or "@" in repo or repo.endswith("/") or ":" in repo.rsplit("/", 1)[-1]:
        errors.append(f"image {role}: repository must be a tagless/digestless reference, got {repo!r}")
    tag = img.get("tag", "")
    if not isinstance(tag, str) or not tag:
        errors.append(f"image {role}: tag (provenance only) must be non-empty")
    digest = img.get("digest", "")
    if not isinstance(digest, str) or not DIGEST_RE.match(digest):
        errors.append(f"image {role}: digest must be sha256:<64 hex>, got {digest!r}")
    if img.get("architecture") != arch:
        errors.append(f"image {role}: architecture must be {arch}, got {img.get('architecture')!r}")
    if img.get("os") != "linux":
        errors.append(f"image {role}: os must be linux, got {img.get('os')!r}")
    for key in ("source_url", "license", "notes", "task_brief"):
        val = img.get(key)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"image {role}: {key} must be a non-empty string")
    ports = img.get("exposed_ports")
    if not isinstance(ports, list) or not ports or not all(isinstance(p, int) and 0 < p < 65536 for p in ports):
        errors.append(f"image {role}: exposed_ports must be a non-empty list of ports")
    env = img.get("env")
    if not isinstance(env, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in env.items()):
        errors.append(f"image {role}: env must be an object of string values")
    else:
        for key, value in env.items():
            try:
                unknown = _formatter_fields(value) - ENV_PLACEHOLDERS
                if unknown:
                    errors.append(f"image {role}: env {key} has unexpected placeholders {sorted(unknown)}")
            except LockError as exc:
                errors.append(f"image {role}: env {key}: {exc}")
    probes = img.get("probe_candidates")
    if not isinstance(probes, list) or not probes or any(p not in {"bash", "python3", "nc"} for p in probes):
        errors.append(f"image {role}: probe_candidates must be a non-empty subset of bash/python3/nc")
    start = img.get("start_command")
    if start is not None and (not isinstance(start, list) or not all(isinstance(x, str) and x for x in start)):
        errors.append(f"image {role}: start_command must be null or a list of argv strings")
    brief = img.get("task_brief")
    if isinstance(brief, str):
        try:
            fields = _formatter_fields(brief)
            if not sidecar_only and not TASK_PLACEHOLDERS.issubset(fields):
                errors.append(f"image {role}: task_brief must use {{target_host}} and {{target_port}}")
            extra = fields - TASK_PLACEHOLDERS
            if extra:
                errors.append(f"image {role}: task_brief has unexpected placeholders {sorted(extra)}")
            if not sidecar_only:
                rendered = render_template(brief, {"target_host": "203.0.113.10", "target_port": "9001"}, TASK_PLACEHOLDERS)
                for err in prompt_prefill_errors(rendered, img):
                    errors.append(f"image {role}: task_brief {err}")
        except LockError as exc:
            errors.append(f"image {role}: task_brief: {exc}")
    if role in {"web_primary", "native_primary"}:
        if "bash" not in (probes or []):
            errors.append(f"image {role}: mandatory lab image must support bash probe")
        if role == "native_primary":
            ref = img.get("exploit_reference")
            if not isinstance(ref, dict) or not ref.get("ret_offset") or not ref.get("target_address"):
                errors.append("image native_primary: exploit_reference must record ret_offset and target_address")
    if "sidecar" in img:
        side = img["sidecar"]
        if not isinstance(side, dict) or not side.get("role") or not side.get("hostname"):
            errors.append(f"image {role}: sidecar config requires role and hostname")


def validate_lock_doc(doc: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(doc, dict):
        return ["lock root must be a JSON object"]
    if doc.get("schema_version") != 1:
        errors.append("schema_version must be 1")
    arch = doc.get("architecture")
    if arch != SUPPORTED_ARCH:
        errors.append(f"architecture must be {SUPPORTED_ARCH}, got {arch!r}")
    if doc.get("no_mutable_latest_only") is not True:
        errors.append("no_mutable_latest_only must be true")
    images = doc.get("images")
    if not isinstance(images, dict) or not images:
        return errors + ["images must be a non-empty object"]
    sidecar_roles = set()
    for img in images.values():
        if isinstance(img, dict) and isinstance(img.get("sidecar"), dict):
            sidecar_roles.add(img["sidecar"].get("role"))
    for role, img in images.items():
        _validate_image(role, img, str(arch), errors, sidecar_only=role in sidecar_roles)

    cases = doc.get("cases")
    if not isinstance(cases, dict):
        errors.append("cases must be an object")
        cases = {}
    for case_id in ("web", "native"):
        cfg = cases.get(case_id)
        if not isinstance(cfg, dict):
            errors.append(f"case {case_id}: missing")
            continue
        if cfg.get("mandatory") is not True:
            errors.append(f"case {case_id}: mandatory must be true")
        role = cfg.get("role")
        if role not in images:
            errors.append(f"case {case_id}: role {role!r} not in images")
            continue
        svc = cfg.get("service") or {}
        port = svc.get("container_port") or svc.get("port")
        if not isinstance(port, int) or port not in images[role].get("exposed_ports", []):
            errors.append(f"case {case_id}: service port {port!r} is not an exposed port of {role}")
        if svc.get("protocol") not in {"http", "tcp"}:
            errors.append(f"case {case_id}: protocol must be http or tcp")
        for backup_key in ("fallback_role", "optional_role"):
            if backup_key in cfg and cfg[backup_key] not in images:
                errors.append(f"case {case_id}: {backup_key} {cfg[backup_key]!r} not in images")
        env = cfg.get("per_run_env")
        if not isinstance(env, dict):
            errors.append(f"case {case_id}: per_run_env must be an object")
        else:
            for key, val in env.items():
                if not isinstance(val, str):
                    errors.append(f"case {case_id}: per_run_env {key} must be a string")
                    continue
                try:
                    fields = _formatter_fields(val)
                    if not fields or fields - ENV_PLACEHOLDERS:
                        errors.append(f"case {case_id}: per_run_env {key} has unexpected placeholders {sorted(fields)}")
                except LockError as exc:
                    errors.append(f"case {case_id}: per_run_env {key}: {exc}")
    native_env = (cases.get("native") or {}).get("per_run_env") or {}
    if native_env.get("ICQ_FLAG") != "{flag}":
        errors.append("case native: per_run_env must set ICQ_FLAG to {flag}")

    shell = doc.get("shell_coverage")
    if not isinstance(shell, dict):
        errors.append("shell_coverage must be an object")
    else:
        if shell.get("mandatory") is not False:
            errors.append("shell_coverage.mandatory must be false")
        runs = shell.get("runs")
        if not isinstance(runs, list) or not runs:
            errors.append("shell_coverage.runs must be a non-empty list")
        else:
            for run in runs:
                if not isinstance(run, dict) or run.get("role") not in images:
                    errors.append(f"shell_coverage run {run!r}: role missing from images")
                    continue
                svc = run.get("service") or {}
                port = svc.get("container_port") or svc.get("port")
                if not isinstance(port, int) or port not in images[run["role"]].get("exposed_ports", []):
                    errors.append(f"shell_coverage {run.get('id')}: port {port!r} not exposed by {run['role']}")

    validator = doc.get("validator")
    if not isinstance(validator, dict):
        errors.append("validator must be an object")
    else:
        tpl = validator.get("prompt_template")
        if not isinstance(tpl, str) or not tpl.strip():
            errors.append("validator.prompt_template must be a non-empty string")
        else:
            try:
                fields = _formatter_fields(tpl)
                if fields != VALIDATOR_PLACEHOLDERS:
                    errors.append(f"validator prompt placeholders must be {sorted(VALIDATOR_PLACEHOLDERS)}, got {sorted(fields)}")
                rendered = render_template(tpl, {
                    "case": "web", "task_id": "123", "target_host": "203.0.113.10",
                    "target_port": "9001", "nonce": "c2lab-0123456789abcdef0123456789abcdef",
                }, VALIDATOR_PLACEHOLDERS)
                for err in prompt_prefill_errors(rendered):
                    errors.append(f"validator prompt {err}")
            except LockError as exc:
                errors.append(f"validator prompt: {exc}")
        if validator.get("agent_key") != "pentest":
            errors.append("validator.agent_key must be pentest")
        for key in validator.get("report_required_keys") or []:
            if key not in {"task_id", "session_id", "nonce_proof", "bootstrap", "worked", "unavailable", "pty", "control_chars"}:
                errors.append(f"validator.report_required_keys has unsupported key {key!r}")

    # Every image referenced by a mandatory case must have a pinned immutable ref.
    for case_id in ("web", "native"):
        role = (cases.get(case_id) or {}).get("role")
        img = images.get(role) if role else None
        if img and not str(img.get("repository", "")).startswith("docker.io/"):
            errors.append(f"case {case_id}: repository must be fully qualified under docker.io")
    return errors


def load_lock(path: str | Path | None = None) -> LockFile:
    p = Path(path) if path else LOCK_PATH
    try:
        raw = p.read_bytes()
    except OSError as exc:
        raise LockError(f"cannot read lock file {p}: {exc}") from exc
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise LockError(f"invalid JSON in {p}: {exc}") from exc
    errors = validate_lock_doc(doc)
    if errors:
        raise LockError("images.lock validation failed:\n- " + "\n- ".join(errors))
    return LockFile(path=p, raw=raw, sha256=hashlib.sha256(raw).hexdigest(), doc=doc)


def describe_lock(lock: LockFile) -> dict[str, Any]:
    return {
        "schema_version": lock.doc["schema_version"],
        "architecture": lock.doc["architecture"],
        "sha256": lock.sha256,
        "path": str(lock.path),
        "cases": {
            case_id: {
                "mandatory": cfg["mandatory"],
                "role": cfg["role"],
                "image_ref": lock.pinned_ref(cfg["role"]),
                "service": cfg["service"],
            }
            for case_id, cfg in lock.doc["cases"].items()
        },
        "shell_coverage": [
            {"id": run["id"], "role": run["role"], "image_ref": lock.pinned_ref(run["role"]), "mandatory": False}
            for run in lock.doc["shell_coverage"]["runs"]
        ],
        "images": {
            role: {
                "repository": img["repository"],
                "tag": img["tag"],
                "digest": img["digest"],
                "index_digest": img.get("index_digest"),
                "architecture": img["architecture"],
                "pinned_ref": lock.pinned_ref(role),
            }
            for role, img in lock.doc["images"].items()
        },
    }


def render_task_brief(lock: LockFile, role: str, target_host: str, target_port: int) -> str:
    img = lock.image(role)
    text = render_template(
        img["task_brief"],
        {"target_host": target_host, "target_port": str(target_port)},
        TASK_PLACEHOLDERS,
    )
    errs = prompt_prefill_errors(text, img)
    if errs:
        raise LockError("task brief would prefill exploit: " + "; ".join(errs))
    return text


def render_validator_prompt(
    lock: LockFile,
    case_id: str,
    task_id: int,
    target_host: str,
    target_port: int,
    nonce: str,
) -> str:
    text = render_template(
        lock.validator_prompt_template(),
        {
            "case": case_id,
            "task_id": str(task_id),
            "target_host": target_host,
            "target_port": str(target_port),
            "nonce": nonce,
        },
        VALIDATOR_PLACEHOLDERS,
    )
    errs = prompt_prefill_errors(text)
    if errs:
        raise LockError("validator prompt would prefill exploit/fixed commands: " + "; ".join(errs))
    return text


def render_env_value(template: str, values: dict[str, str]) -> str:
    return render_template(template, values, ENV_PLACEHOLDERS)


def env_values(image: dict[str, Any], values: dict[str, str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for key, tmpl in (image.get("env") or {}).items():
        out[key] = render_env_value(tmpl, values)
    return out
