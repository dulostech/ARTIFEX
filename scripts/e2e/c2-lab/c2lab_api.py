#!/usr/bin/env python3
"""Minimal standard-library ARTIFEX HTTP API client for the C2-lite lab harness.

Uses Bearer auth (the JWT from /api/auth/login or a supplied token) and never
writes a token or password into evidence/log output.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


class ApiError(RuntimeError):
    def __init__(self, method: str, path: str, status: int, body: str, detail: str = ""):
        self.method = method
        self.path = path
        self.status = status
        self.body = body
        self.detail = detail
        msg = f"{method} {path} -> HTTP {status}"
        if body:
            msg += f": {body[:800]}"
        if detail:
            msg += f" ({detail})"
        super().__init__(msg)


def redact_patterns(text: str) -> str:
    """Mask C2 token-looking values; used for evidence safety checks."""
    import re
    return re.sub(r"c2t_[A-Za-z0-9_-]{8,}", "[REDACTED_C2_TOKEN]", text or "")


def count_token_pattern(text: str) -> int:
    import re
    return len(re.findall(r"c2t_[A-Za-z0-9_-]{8,}", text or ""))


class ArtifexAPI:
    def __init__(self, base_url: str, token: str | None = None, *, username: str = "ARTIFEX",
                 password: str | None = None, timeout: int = 60):
        self.base_url = (base_url or "").rstrip("/")
        if not self.base_url.startswith(("http://", "https://")):
            raise ValueError(f"base_url must be http(s)://..., got {base_url!r}")
        parsed = urllib.parse.urlparse(self.base_url)
        if not parsed.netloc:
            raise ValueError(f"base_url has no host: {base_url!r}")
        self._timeout = timeout
        self._secrets: list[tuple[str, str]] = []
        self._token = (token or "").strip()
        if self._token:
            self._secrets.append(("AUTH_TOKEN", self._token))
        elif password is not None:
            self._secrets.append(("PASSWORD", password))
            self.login(username, password)

    # ---- redaction -----------------------------------------------------
    def remember_secret(self, label: str, value: str) -> None:
        if value:
            self._secrets.append((label, value))

    def redact(self, text: str) -> str:
        out = redact_patterns(text or "")
        for label, value in sorted(self._secrets, key=lambda kv: -len(kv[1])):
            if label == "C2_TOKEN":
                out = out.replace(value, "[REDACTED_C2_TOKEN]")
            elif label == "AUTH_TOKEN":
                out = out.replace(value, "[REDACTED_AUTH_TOKEN]")
            elif label == "PASSWORD":
                out = out.replace(value, "[REDACTED_PASSWORD]")
            else:
                out = out.replace(value, f"[REDACTED_{label}]")
        return out

    @property
    def token(self) -> str:
        return self._token

    # ---- transport -----------------------------------------------------
    def _request(self, method: str, path: str, body: Any = None, *, auth: bool = True,
                 timeout: int | None = None, raw: bool = False) -> Any:
        url = self.base_url + path
        headers = {"Accept": "application/json"}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if auth:
            if not self._token:
                raise ApiError(method, path, 0, "", "missing bearer token")
            headers["Authorization"] = f"Bearer {self._token}"
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout or self._timeout) as resp:
                payload = resp.read()
                if raw:
                    return payload
                if not payload:
                    return None
                return json.loads(payload.decode("utf-8"))
        except urllib.error.HTTPError as exc:
            try:
                err_body = exc.read().decode("utf-8", "replace")
            except Exception:  # noqa: BLE001
                err_body = ""
            raise ApiError(method, path, exc.code, self.redact(err_body)) from None
        except urllib.error.URLError as exc:
            raise ApiError(method, path, 0, "", self.redact(str(exc.reason))) from None
        except TimeoutError:
            raise ApiError(method, path, 0, "", "request timed out") from None

    def _get(self, path: str, **kw: Any) -> Any:
        return self._request("GET", path, **kw)

    def _post(self, path: str, body: Any = None, **kw: Any) -> Any:
        return self._request("POST", path, body, **kw)

    def _put(self, path: str, body: Any = None, **kw: Any) -> Any:
        return self._request("PUT", path, body, **kw)

    def _delete(self, path: str, **kw: Any) -> Any:
        return self._request("DELETE", path, **kw)

    # ---- health/auth ---------------------------------------------------
    def health(self) -> Any:
        return self._get("/api/health", auth=False)

    def ready(self) -> Any:
        return self._get("/api/ready", auth=False)

    def login(self, username: str, password: str) -> str:
        data = self._post("/api/auth/login", {"username": username, "password": password}, auth=False)
        token = (data or {}).get("token") if isinstance(data, dict) else None
        if not token:
            raise ApiError("POST", "/api/auth/login", 200, "login response lacks token")
        self._token = token
        self._secrets.append(("AUTH_TOKEN", token))
        return token

    # ---- C2 global/listener -------------------------------------------
    def c2_meta(self, task_id: int | None = None) -> dict[str, Any]:
        path = "/api/c2/meta"
        if task_id is not None:
            path += "?" + urllib.parse.urlencode({"task_id": int(task_id)})
        return self._get(path)

    def c2_put_settings(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._put("/api/c2/settings", payload)

    def c2_start_listener(self) -> dict[str, Any]:
        return self._post("/api/c2/listeners/start", {})

    def c2_stop_listener(self) -> dict[str, Any]:
        return self._post("/api/c2/listeners/stop", {})

    def c2_task_token(self, task_id: int) -> dict[str, Any]:
        data = self._get(f"/api/c2/tasks/{int(task_id)}/token")
        if isinstance(data, dict) and isinstance(data.get("token"), str):
            self.remember_secret("C2_TOKEN", data["token"])
        return data

    # ---- C2 sessions ---------------------------------------------------
    def c2_list_sessions(self, task_id: int | None = None, limit: int = 200) -> dict[str, Any]:
        params: dict[str, Any] = {"limit": int(limit)}
        if task_id is not None:
            params["task_id"] = int(task_id)
        return self._get("/api/c2/sessions?" + urllib.parse.urlencode(params))

    def c2_get_session(self, session_id: int) -> dict[str, Any]:
        return self._get(f"/api/c2/sessions/{int(session_id)}")

    def c2_set_asset(self, session_id: int, asset_id: int) -> dict[str, Any]:
        return self._post(f"/api/c2/sessions/{int(session_id)}/asset", {"asset_id": int(asset_id)})

    def c2_create_finding(self, session_id: int, *, name: str, vulnclass: str,
                          severity: str, summary: str, evidence: str) -> dict[str, Any]:
        return self._post(f"/api/c2/sessions/{int(session_id)}/create-finding", {
            "name": name, "vulnclass": vulnclass, "severity": severity,
            "summary": summary, "evidence": evidence,
        })

    def c2_set_origin(self, session_id: int, origin: str) -> dict[str, Any]:
        return self._post(f"/api/c2/sessions/{int(session_id)}/origin", {"origin": origin})

    def c2_close_session(self, session_id: int) -> dict[str, Any]:
        return self._post(f"/api/c2/sessions/{int(session_id)}/close", {})

    def c2_transcript(self, session_id: int) -> str:
        raw = self._request("GET", f"/api/c2/sessions/{int(session_id)}/transcript", raw=True)
        if isinstance(raw, (bytes, bytearray)):
            return raw.decode("utf-8", "replace")
        return str(raw or "")

    # ---- tasks/assets/scope -------------------------------------------
    def create_task(self, *, description: str, goal: str, name: str | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {"description": description, "goal": goal}
        if name:
            body["name"] = name
        return self._post("/api/tasks", body)

    def pause_task(self, task_id: int) -> Any:
        return self._post(f"/api/tasks/{int(task_id)}/control", {"action": "pause"})

    def delete_task(self, task_id: int) -> Any:
        return self._delete(f"/api/tasks/{int(task_id)}")

    def create_asset(self, task_id: int, ip: str, port: int, service: str) -> dict[str, Any]:
        return self._post("/api/assets", {
            "task_id": int(task_id),
            "assets": [{
                "type": "ip",
                "ip": ip,
                "open_ports": [{"port": int(port), "service": service}],
            }],
        })

    def add_task_scope_ip(self, task_id: int, ip: str, reason: str) -> Any:
        return self._post(f"/api/tasks/{int(task_id)}/scope", {
            "kind": "ip", "value": ip, "reason": reason,
        })

    # ---- conversations / AI validator ---------------------------------
    def create_conversation(self, *, agent_key: str, title: str, c2_task_id: int | None = None,
                            c2_session_id: int | None = None, llm_profile_id: int | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {"agent_key": agent_key, "title": title}
        if c2_task_id is not None:
            body["c2_task_id"] = int(c2_task_id)
        if c2_session_id is not None:
            body["c2_session_id"] = int(c2_session_id)
        if llm_profile_id is not None:
            body["llm_profile_id"] = int(llm_profile_id)
        return self._post("/api/conversations", body)

    def send_message(self, conv_id: int, message: str) -> Any:
        return self._post(f"/api/conversations/{int(conv_id)}/messages", {"message": message})

    def list_messages(self, conv_id: int, since: int, limit: int = 1000) -> dict[str, Any]:
        q = urllib.parse.urlencode({"since": int(since), "limit": int(limit)})
        return self._get(f"/api/conversations/{int(conv_id)}/messages?{q}")

    def get_message_detail(self, conv_id: int, seq: int) -> Any:
        return self._get(f"/api/conversations/{int(conv_id)}/messages/{int(seq)}")

    def stop_conversation(self, conv_id: int) -> Any:
        return self._post(f"/api/conversations/{int(conv_id)}/stop", {})

    # ---- logs ----------------------------------------------------------
    def logs_recent(self, limit: int = 1000) -> list[str]:
        q = urllib.parse.urlencode({"since": 0, "limit": int(limit)})
        data = self._get(f"/api/logs?{q}")
        return _log_lines(data)

    def logs_history(self, limit: int = 500) -> list[str]:
        q = urllib.parse.urlencode({"limit": int(limit)})
        data = self._get(f"/api/logs/history?{q}")
        return _log_lines(data)


def _log_lines(data: Any) -> list[str]:
    lines: list[str] = []
    if isinstance(data, dict):
        for item in data.get("items") or []:
            if isinstance(item, dict):
                text = str(item.get("text") or item.get("msg") or "")
                tag = str(item.get("tag") or "")
                lines.append((tag + " " + text).strip() if tag else text)
            else:
                lines.append(str(item))
    return lines
