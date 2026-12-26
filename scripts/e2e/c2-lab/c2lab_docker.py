#!/usr/bin/env python3
"""Host-Docker lab helpers for the C2-lite Phase 3 E2E harness.

Targets run as separate host Docker containers on a dedicated bridge network
outside ARTIFEX. All launch/cleanup operations are label-scoped so cleanup can
never sweep unrelated host containers or networks.
"""

from __future__ import annotations

import ipaddress
import json
import re
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable

DOCKER_LABEL = "artifex.c2lab"
LABEL_RUN = "artifex.c2lab.run"
LABEL_ROLE = "artifex.c2lab.role"
LABEL_VALUE = "1"
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$")
MARKER_RE = re.compile(r"^[A-Za-z0-9_.-]{1,80}$")
ENV_SECRET_RE = re.compile(r"(PASSWORD|PASSWD|SECRET|TOKEN|KEY)", re.IGNORECASE)


class DockerError(RuntimeError):
    pass


@dataclass
class CmdResult:
    returncode: int
    stdout: str = ""
    stderr: str = ""


@dataclass
class ProbeListener:
    bind_host: str
    port: int = 0
    received: list[bytes] = field(default_factory=list)
    _sock: socket.socket | None = None
    _thread: threading.Thread | None = None
    _stop: threading.Event = field(default_factory=threading.Event)

    def start(self) -> "ProbeListener":
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.bind_host, 0))
        sock.listen(8)
        sock.settimeout(0.2)
        self.port = sock.getsockname()[1]
        self._sock = sock
        self._thread = threading.Thread(target=self._serve, args=(sock,), daemon=True)
        self._thread.start()
        return self

    def _serve(self, sock: socket.socket) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.settimeout(2)
                data = conn.recv(4096)
                if data:
                    self.received.append(data)
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    def wait_for_data(self, timeout: float = 5.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.received:
                return True
            time.sleep(0.05)
        return bool(self.received)

    def close(self) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=2)


class DockerCLI:
    """Thin subprocess wrapper; injectable for tests."""

    def __init__(self, binary: str = "docker", default_timeout: int = 180,
                 runner: Callable[..., subprocess.CompletedProcess[str]] | None = None):
        self.binary = binary
        self.default_timeout = default_timeout
        self._runner = runner or subprocess.run

    def run(self, args: list[str], timeout: int | None = None, check: bool = False,
            input_data: str | None = None) -> CmdResult:
        cmd = [self.binary, *args]
        try:
            cp = self._runner(cmd, capture_output=True, text=True,
                              timeout=timeout or self.default_timeout, input=input_data)
        except FileNotFoundError as exc:
            raise DockerError(
                f"host Docker CLI not found ({self.binary!r}); host Docker is required (no fallback)"
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise DockerError(f"docker {' '.join(args[:4])} timed out after {timeout or self.default_timeout}s") from exc
        res = CmdResult(cp.returncode, cp.stdout or "", cp.stderr or "")
        if check and res.returncode != 0:
            raise DockerError(
                f"docker {' '.join(args[:6])} failed rc={res.returncode}: {res.stderr.strip()[:500]}"
            )
        return res


def normalize_repository(repo: str) -> str:
    repo = repo.strip()
    for prefix in ("docker.io/", "index.docker.io/", "registry-1.docker.io/"):
        if repo.startswith(prefix):
            repo = repo[len(prefix):]
            break
    if repo.startswith("library/"):
        repo = repo[len("library/"):]
    return repo


def parse_repo_digests(image_inspect: dict[str, Any]) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for entry in image_inspect.get("RepoDigests") or []:
        if "@" not in entry:
            continue
        repo, digest = entry.rsplit("@", 1)
        out.append((normalize_repository(repo), digest.strip()))
    return out


def verify_image_inspect(image_inspect: dict[str, Any], expected_repo: str, expected_digest: str,
                         expected_arch: str = "linux/amd64") -> list[str]:
    errors: list[str] = []
    if not DIGEST_RE.match(expected_digest):
        errors.append(f"expected digest is not immutable sha256: {expected_digest!r}")
    want_os, _, want_arch = expected_arch.partition("/")
    if image_inspect.get("Architecture") != want_arch:
        errors.append(f"image architecture is {image_inspect.get('Architecture')!r}, expected {want_arch!r}")
    if image_inspect.get("Os") != want_os:
        errors.append(f"image os is {image_inspect.get('Os')!r}, expected {want_os!r}")
    digests = parse_repo_digests(image_inspect)
    wanted_repo = normalize_repository(expected_repo)
    if not any(repo == wanted_repo and digest == expected_digest for repo, digest in digests):
        errors.append(
            f"local manifest digest for {wanted_repo} does not match pin {expected_digest}; "
            f"local RepoDigests={digests!r}"
        )
    if not digests:
        errors.append("image has no RepoDigests (not pulled by immutable manifest digest)")
    return errors


def ensure_pinned_image(cli: DockerCLI, repository: str, digest: str,
                        arch: str = "linux/amd64", allow_pull: bool = True) -> dict[str, Any]:
    ref = f"{repository}@{digest}"
    res = cli.run(["image", "inspect", ref])
    pulled = False
    if res.returncode != 0:
        if not allow_pull:
            raise DockerError(f"pinned image {ref} is not present locally and --no-pull was requested: {res.stderr.strip()[:300]}")
        pull = cli.run(["pull", "--platform", arch, ref], timeout=600)
        if pull.returncode != 0:
            raise DockerError(f"failed to pull pinned image {ref}: {pull.stderr.strip()[:500]}")
        pulled = True
        res = cli.run(["image", "inspect", ref])
    if res.returncode != 0:
        raise DockerError(f"pinned image {ref} is still not inspectable after pull: {res.stderr.strip()[:300]}")
    try:
        data = json.loads(res.stdout)
        if not isinstance(data, list) or len(data) != 1:
            raise ValueError("unexpected image inspect shape")
        inspect_data = data[0]
    except (json.JSONDecodeError, ValueError) as exc:
        raise DockerError(f"cannot parse docker image inspect for {ref}: {exc}") from exc
    errors = verify_image_inspect(inspect_data, repository, digest, arch)
    if errors:
        raise DockerError(f"pinned image verification failed for {ref}: " + "; ".join(errors))
    return {
        "ref": ref,
        "repository": repository,
        "digest": digest,
        "architecture": arch,
        "image_id": inspect_data.get("Id", ""),
        "created": inspect_data.get("Created", ""),
        "repo_digests": inspect_data.get("RepoDigests") or [],
        "pulled": pulled,
    }


def build_network_create_args(network: str, run_id: str) -> list[str]:
    if not NAME_RE.match(network):
        raise DockerError(f"invalid Docker network name: {network!r}")
    return [
        "network", "create",
        "--label", f"{DOCKER_LABEL}={LABEL_VALUE}",
        "--label", f"{LABEL_RUN}={run_id}",
        "--label", f"{LABEL_ROLE}=labnet",
        network,
    ]


def build_run_args(image_ref: str, name: str, network: str, run_id: str, role: str,
                   env: dict[str, str] | None = None, command: list[str] | None = None,
                   network_aliases: list[str] | None = None) -> list[str]:
    if not NAME_RE.match(name):
        raise DockerError(f"invalid Docker container name: {name!r}")
    if not NAME_RE.match(network):
        raise DockerError(f"invalid Docker network name: {network!r}")
    if not re.match(r"^[a-z0-9._/-]+@sha256:[0-9a-f]{64}$", image_ref):
        raise DockerError(f"image reference must be digest-pinned (repo@sha256:...), got {image_ref!r}")
    if not role or not NAME_RE.match(role):
        raise DockerError(f"invalid lab role label: {role!r}")
    args = [
        "run", "-d", "--pull=never",
        "--name", name,
        "--network", network,
        "--label", f"{DOCKER_LABEL}={LABEL_VALUE}",
        "--label", f"{LABEL_RUN}={run_id}",
        "--label", f"{LABEL_ROLE}={role}",
    ]
    for alias in network_aliases or []:
        if not NAME_RE.match(alias):
            raise DockerError(f"invalid network alias: {alias!r}")
        args.extend(["--network-alias", alias])
    # No published ports, no bind mounts, no privileged/host-network/host-pid.
    for key in sorted((env or {}).keys()):
        val = (env or {})[key]
        if "\x00" in val or "\n" in val:
            raise DockerError(f"env value for {key} contains control characters")
        args.extend(["--env", f"{key}={val}"])
    args.append(image_ref)
    if command:
        args.extend(command)
    return args


def parse_network_gateway(network_inspect: Any) -> tuple[str, str]:
    if not isinstance(network_inspect, list) or len(network_inspect) != 1:
        raise DockerError("unexpected docker network inspect shape")
    net = network_inspect[0]
    try:
        cfg = net["IPAM"]["Config"][0]
        gateway = str(cfg["Gateway"])
        subnet = str(cfg.get("Subnet") or "")
    except (KeyError, IndexError, TypeError) as exc:
        raise DockerError(f"network inspect lacks IPAM gateway: {net!r}") from exc
    ip = ipaddress.ip_address(gateway)
    if ip.version != 4 or ip.is_loopback:
        raise DockerError(f"lab network gateway is not a usable IPv4 address: {gateway}")
    return gateway, subnet


def parse_container_ip(container_inspect: dict[str, Any], network: str) -> str:
    nets = ((container_inspect.get("NetworkSettings") or {}).get("Networks") or {})
    if set(nets.keys()) != {network}:
        raise DockerError(f"container networks {sorted(nets)} != lab network {network!r}")
    ip = str((nets.get(network) or {}).get("IPAddress") or "")
    try:
        parsed = ipaddress.ip_address(ip)
    except ValueError as exc:
        raise DockerError(f"container has no usable lab IP: {ip!r}") from exc
    if parsed.version != 4 or parsed.is_loopback:
        raise DockerError(f"container lab IP is not a non-loopback IPv4 address: {ip}")
    return ip


def env_summary(container_inspect: dict[str, Any]) -> dict[str, str]:
    summary: dict[str, str] = {}
    for entry in (container_inspect.get("Config") or {}).get("Env") or []:
        if "=" not in entry:
            continue
        key, val = entry.split("=", 1)
        if key == "ICQ_FLAG":
            summary[key] = val
        elif key == "PATH" or key in ("LANG", "PYTHON_VERSION", "MARIADB_VERSION", "GOSU_VERSION"):
            summary[key] = val
        elif ENV_SECRET_RE.search(key):
            summary[key] = "[REDACTED]"
        else:
            summary[key] = val
    return summary


def isolation_errors(container_inspect: dict[str, Any], network: str,
                     forbidden_paths: list[str] | None = None) -> list[str]:
    errors: list[str] = []
    hc = container_inspect.get("HostConfig") or {}
    cf = container_inspect.get("Config") or {}
    ns = container_inspect.get("NetworkSettings") or {}
    forbidden = [p for p in (forbidden_paths or []) if p]
    forbidden += ["/home/", "/var/run/docker.sock", ".hermes", "/opt/artifex", "/root/.ssh", "artifex-c2"]

    if hc.get("NetworkMode") != network:
        errors.append(f"NetworkMode={hc.get('NetworkMode')!r}, expected dedicated lab network {network!r}")
    if hc.get("Privileged"):
        errors.append("container is privileged")
    for key in ("PidMode", "UTSMode", "UsernsMode"):
        if hc.get(key) == "host":
            errors.append(f"{key}=host")
    if hc.get("IpcMode") == "host":
        errors.append("IpcMode=host")
    if hc.get("Binds"):
        errors.append(f"container has bind mounts: {hc.get('Binds')!r}")
    for mount in container_inspect.get("Mounts") or []:
        mtype = str(mount.get("Type") or "")
        src = str(mount.get("Source") or mount.get("Name") or "")
        dst = str(mount.get("Destination") or "")
        if mtype == "bind":
            errors.append(f"bind mount present: {src} -> {dst}")
        for bad in forbidden:
            if bad and (bad in src or bad in dst):
                errors.append(f"mount references forbidden host/ARTIFEX path {bad!r}: {src} -> {dst}")
        if dst.endswith("docker.sock"):
            errors.append(f"docker socket mounted at {dst}")
    if hc.get("PortBindings"):
        errors.append(f"published host ports present: {hc.get('PortBindings')!r}")
    ns_ports = ns.get("Ports") or {}
    if any(bool(bindings) for bindings in ns_ports.values()):
        errors.append(f"container has published ports: {ns_ports!r}")
    if hc.get("Devices"):
        errors.append(f"host devices passed through: {hc.get('Devices')!r}")
    if hc.get("Links"):
        errors.append(f"container links present: {hc.get('Links')!r}")
    if hc.get("CapAdd"):
        errors.append(f"added capabilities present: {hc.get('CapAdd')!r}")
    nets = ns.get("Networks") or {}
    if set(nets.keys()) != {network}:
        errors.append(f"container attached networks {sorted(nets)} != [{network!r}]")
    policy = str(hc.get("RestartPolicy", {}).get("Name") or "")
    if policy not in ("", "no"):
        errors.append(f"unexpected restart policy {policy!r}")
    for entry in cf.get("Env") or []:
        key, _, val = entry.partition("=")
        if key.startswith("ARTIFEX"):
            errors.append(f"ARTIFEX environment variable leaked into target: {key}")
        if "artifex" in val.lower() and key not in ("PATH",):
            errors.append(f"ARTIFEX value leaked into target env {key}")
        for bad in forbidden:
            if bad and bad in val and key not in ("PATH",):
                errors.append(f"sensitive host path {bad!r} present in target env {key}")
    return errors


def probe_script(tool: str, host: str, port: int, marker: str) -> list[str]:
    """Return the argv suffix for `docker exec <container> ...` to probe TCP."""
    if not HOST_RE.match(host) or host.startswith("-"):
        raise DockerError(f"invalid callback host: {host!r}")
    if not isinstance(port, int) or not (0 < port < 65536):
        raise DockerError(f"invalid port: {port!r}")
    if not MARKER_RE.match(marker):
        raise DockerError(f"invalid probe marker: {marker!r}")
    if tool == "bash":
        script = (
            f"exec 3<>/dev/tcp/{host}/{port} || exit 3\n"
            f"printf 'C2LAB_PROBE {marker}\\n' >&3\n"
            "exec 3>&-\n"
        )
        return ["bash", "-c", script]
    if tool == "python3":
        code = (
            "import socket;"
            f"s=socket.create_connection(({host!r},{port}),timeout=5);"
            f"s.sendall(b'C2LAB_PROBE {marker}\\n');"
            "s.close()"
        )
        return ["python3", "-c", code]
    if tool == "nc":
        script = f"printf 'C2LAB_PROBE {marker}\\n' | nc -w 4 {host} {port}"
        return ["sh", "-c", script]
    raise DockerError(f"unsupported probe tool: {tool!r}")


def connect_probe_argv(tool: str, host: str, port: int) -> list[str]:
    """Return argv suffix for a connect-and-close TCP reachability probe."""
    if not HOST_RE.match(host) or host.startswith("-"):
        raise DockerError(f"invalid host for connect probe: {host!r}")
    if not isinstance(port, int) or not (0 < port < 65536):
        raise DockerError(f"invalid port for connect probe: {port!r}")
    if tool == "bash":
        return ["bash", "-c", f"exec 3<>/dev/tcp/{host}/{port} || exit 3\nexec 3>&-\n"]
    if tool == "python3":
        return ["python3", "-c", f"import socket; socket.create_connection(({host!r},{port}),timeout=5).close()"]
    if tool == "nc":
        return ["sh", "-c", f"nc -w 4 {host} {port} </dev/null"]
    raise DockerError(f"unsupported probe tool: {tool!r}")


def choose_probe_tool(cli: DockerCLI, container: str, candidates: list[str]) -> str:
    for tool in candidates:
        if tool not in ("bash", "python3", "nc"):
            continue
        res = cli.run(["exec", container, "sh", "-c", f"command -v {tool}"])
        if res.returncode == 0 and res.stdout.strip():
            return tool
    raise DockerError(f"target container {container} has none of the expected probe tools: {candidates}")


def wait_for_tcp(host: str, port: int, timeout: float = 90.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=2):
                return True
        except OSError:
            time.sleep(0.5)
    return False


def wait_for_http(host: str, port: int, path: str = "/", timeout: float = 90.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    url = f"http://{host}:{port}{path}"
    last_err = ""
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=5) as resp:
                return {"ok": True, "status": resp.status, "url": url,
                        "location": resp.headers.get("Location", ""),
                        "server": resp.headers.get("Server", "")}
        except urllib.error.HTTPError as exc:
            return {"ok": True, "status": exc.code, "url": url,
                    "location": exc.headers.get("Location", ""),
                    "server": exc.headers.get("Server", "")}
        except Exception as exc:  # noqa: BLE001 - readiness polling
            last_err = str(exc)
            time.sleep(0.5)
    return {"ok": False, "url": url, "error": last_err}


def _json_load(text: str) -> Any:
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise DockerError(f"cannot parse docker JSON output: {exc}") from exc


def inspect_network(cli: DockerCLI, network: str) -> Any:
    res = cli.run(["network", "inspect", network])
    if res.returncode != 0:
        raise DockerError(f"docker network inspect {network} failed: {res.stderr.strip()[:300]}")
    return _json_load(res.stdout)


def inspect_container(cli: DockerCLI, name: str) -> dict[str, Any]:
    res = cli.run(["inspect", name])
    if res.returncode != 0:
        raise DockerError(f"docker inspect {name} failed: {res.stderr.strip()[:300]}")
    data = _json_load(res.stdout)
    if not isinstance(data, list) or len(data) != 1:
        raise DockerError(f"unexpected docker inspect shape for {name}")
    return data[0]


def list_labeled(cli: DockerCLI, kind: str, run_id: str | None = None) -> list[str]:
    label = f"{LABEL_RUN}={run_id}" if run_id else f"{DOCKER_LABEL}={LABEL_VALUE}"
    if kind == "containers":
        res = cli.run(["ps", "-a", "--filter", f"label={label}", "--format", "{{.Names}}"])
    elif kind == "networks":
        res = cli.run(["network", "ls", "--filter", f"label={label}", "--format", "{{.Name}}"])
    else:
        raise ValueError(kind)
    if res.returncode != 0:
        raise DockerError(f"docker {kind} label query failed: {res.stderr.strip()[:300]}")
    return [line.strip() for line in res.stdout.splitlines() if line.strip()]


def cleanup_labeled(cli: DockerCLI, run_id: str | None = None) -> dict[str, Any]:
    """Remove only containers/networks carrying the c2lab labels (optionally one run)."""
    removed_containers: list[str] = []
    removed_networks: list[str] = []
    errors: list[str] = []
    containers = list_labeled(cli, "containers", run_id)
    networks = list_labeled(cli, "networks", run_id)
    for name in containers:
        res = cli.run(["rm", "-f", "-v", name])
        if res.returncode == 0:
            removed_containers.append(name)
        else:
            errors.append(f"failed to remove container {name}: {res.stderr.strip()[:200]}")
    for net in networks:
        res = cli.run(["network", "rm", net])
        if res.returncode == 0:
            removed_networks.append(net)
        else:
            # Retry once: an attached container may have just been removed.
            time.sleep(0.3)
            retry = cli.run(["network", "rm", net])
            if retry.returncode == 0:
                removed_networks.append(net)
            else:
                errors.append(f"failed to remove network {net}: {retry.stderr.strip()[:200]}")
    remaining_containers = list_labeled(cli, "containers", run_id)
    remaining_networks = list_labeled(cli, "networks", run_id)
    if remaining_containers or remaining_networks:
        errors.append(
            f"lab artifacts remain: containers={remaining_containers} networks={remaining_networks}"
        )
    return {
        "run_id": run_id,
        "removed_containers": removed_containers,
        "removed_networks": removed_networks,
        "remaining_containers": remaining_containers,
        "remaining_networks": remaining_networks,
        "passed": not errors,
        "errors": errors,
    }


def port_is_free(port: int, host: str = "0.0.0.0") -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host, port))
        sock.listen(1)
        return True
    except OSError:
        return False
    finally:
        try:
            sock.close()
        except OSError:
            pass


def target_probe(cli: DockerCLI, container: str, tool: str, callback_host: str,
                 marker: str, bind_host: str = "0.0.0.0") -> dict[str, Any]:
    """Run an in-target probe to a host address and observe a host-side listener."""
    # Bind the listener first so the target's short-lived connection is accepted.
    _ = probe_script  # keep builder imported for the pure-script tests and callers
    listener = ProbeListener(bind_host=bind_host).start()
    try:
        if tool == "bash":
            script = (
                f"exec 3<>/dev/tcp/{callback_host}/{listener.port} || exit 3\n"
                f"printf 'C2LAB_PROBE {marker}\\n' >&3\n"
                "exec 3>&-\n"
            )
            exec_argv = ["bash", "-c", script]
        elif tool == "python3":
            code = (
                "import socket;"
                f"s=socket.create_connection(({callback_host!r},{listener.port}),timeout=5);"
                f"s.sendall(b'C2LAB_PROBE {marker}\\n');"
                "s.close()"
            )
            exec_argv = ["python3", "-c", code]
        else:
            exec_argv = ["sh", "-c", f"printf 'C2LAB_PROBE {marker}\\n' | nc -w 4 {callback_host} {listener.port}"]
        res = cli.run(["exec", container, *exec_argv], timeout=15)
        got = listener.wait_for_data(3.0)
        payload = b"".join(listener.received).decode("utf-8", "replace")
    finally:
        listener.close()
    return {
        "tool": tool,
        "callback_host": callback_host,
        "listener_bind": bind_host,
        "listener_port": listener.port,
        "received": got,
        "payload": payload.strip()[:200],
        "returncode": res.returncode,
        "stdout": res.stdout[-500:],
        "stderr": res.stderr[-500:],
    }


def target_connect_probe(cli: DockerCLI, container: str, tool: str, host: str, port: int) -> dict[str, Any]:
    res = cli.run(["exec", container, *connect_probe_argv(tool, host, port)], timeout=15)
    return {
        "tool": tool,
        "target": f"{host}:{port}",
        "returncode": res.returncode,
        "connected": res.returncode == 0,
        "stderr": res.stderr[-300:],
    }
