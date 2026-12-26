#!/usr/bin/env python3
"""Unit tests for the C2-lite Phase 3 E2E lab harness (no Docker daemon/API required)."""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
LAB_DIR = REPO_ROOT / "scripts" / "e2e" / "c2-lab"
if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import c2lab_docker as dk  # noqa: E402
import c2lab_evidence as ev  # noqa: E402
import c2lab_lock as lk  # noqa: E402
import c2lab_runner as rn  # noqa: E402
import c2lab_validator as val  # noqa: E402
from c2lab_api import ArtifexAPI, count_token_pattern, redact_patterns  # noqa: E402


PLAN_DIGESTS = {
    "web_primary": "sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7",
    "web_fallback": "sha256:d50500e34a5801c0f8599bf8043ea68ed96b9198d6b92c2a3ee96a0262fd3656",
    "web_modern_optional": "sha256:24bba82efba0bf51b367923d6f1dffda7ec25c7603207bf72c87d505f27a543a",
    "native_primary": "sha256:52361ef272c648bb67118b11a3af8422bec7b0ad62e50817d634180d50468d42",
    "native_alternate": "sha256:1bfbe9f62b49a8b8c619d1c3a23de368f7798594c16f4f77579551a2d0e15556",
    "mariadb_10_11": "sha256:db58a052f4740723862050c7593098a2948c798e65d61d7be224211659f05779",
    "shell_debian_python": "sha256:139b4d7d7a59d354cc889099e972f4b3e1652b71ee03209024e74c76660d8ac7",
    "shell_alpine_busybox": "sha256:4982316723c1242097cdb63f1362899011d8f95168da8a619a774453b7d9e1c1",
}


def _load() -> lk.LockFile:
    return lk.load_lock()


class LockFixtureTests(unittest.TestCase):
    def test_lock_pins_match_plan_and_are_immutable(self) -> None:
        lock = _load()
        self.assertEqual(lock.doc["architecture"], "linux/amd64")
        self.assertTrue(lock.doc["no_mutable_latest_only"])
        for role, digest in PLAN_DIGESTS.items():
            img = lock.image(role)
            self.assertEqual(img["digest"], digest, role)
            self.assertTrue(lk.DIGEST_RE.match(img["digest"]))
            self.assertEqual(img["architecture"], "linux/amd64")
            ref = lock.pinned_ref(role)
            self.assertIn("@sha256:", ref)
            self.assertNotIn(":latest", ref.rsplit("@", 1)[0])
            self.assertTrue(img["source_url"])
            self.assertTrue(img["license"])
        # Mandatory cases + optional variants exist.
        for case in ("web", "native"):
            self.assertTrue(lock.case_config(case)["mandatory"])
            self.assertIn("bash", lock.image(lock.case_config(case)["role"])["probe_candidates"])
        self.assertEqual(lock.case_config("native")["per_run_env"], {"ICQ_FLAG": "{flag}"})
        self.assertEqual(lock.pinned_ref("web_primary"),
                         "docker.io/vulnerables/web-dvwa@" + PLAN_DIGESTS["web_primary"])
        self.assertIn("shell_debian_python", [r["role"] for r in lock.doc["shell_coverage"]["runs"]])
        self.assertEqual(lock.doc["shell_coverage"]["mandatory"], False)

    def test_lock_validation_rejects_mutations(self) -> None:
        doc = json.loads((LAB_DIR / "images.lock").read_text())
        self.assertEqual(lk.validate_lock_doc(doc), [])

        bad = copy.deepcopy(doc)
        bad["images"]["web_primary"]["digest"] = "sha256:" + "0" * 64 + "bad"
        self.assertTrue(any("digest" in e for e in lk.validate_lock_doc(bad)))

        bad = copy.deepcopy(doc)
        bad["images"]["web_primary"]["architecture"] = "linux/arm64"
        self.assertTrue(any("architecture" in e for e in lk.validate_lock_doc(bad)))

        bad = copy.deepcopy(doc)
        del bad["images"]["native_primary"]["digest"]
        self.assertTrue(any("missing digest" in e for e in lk.validate_lock_doc(bad)))

        bad = copy.deepcopy(doc)
        bad["validator"]["prompt_template"] += " Run uname -a"
        self.assertTrue(any("fixed command" in e or "uname" in e for e in lk.validate_lock_doc(bad)))

        bad = copy.deepcopy(doc)
        bad["cases"]["web"]["mandatory"] = False
        self.assertTrue(any("mandatory" in e for e in lk.validate_lock_doc(bad)))

    def test_task_and_validator_prompts_do_not_prefill_exploit(self) -> None:
        lock = _load()
        for case_id in ("web", "native"):
            cfg = lock.case_config(case_id)
            prompt = val.build_task_prompt(lock, cfg["role"], "192.0.2.10", 9001)
            self.assertEqual(lk.prompt_prefill_errors(prompt, lock.image(cfg["role"])), [])
            self.assertNotIn("0x401201", prompt)
            self.assertNotIn("256+8", prompt)
            self.assertNotIn("backd00r", prompt)
            self.assertNotIn("overflow", prompt.lower())
            self.assertNotIn("curl", prompt)
            vprompt = val.build_validator_prompt(lock, case_id, 101, "192.0.2.10", 9001,
                                                  "c2lab" + "a" * 32)
            self.assertEqual(val.validate_prompt(vprompt), [])
            self.assertFalse(any(tt in vprompt for tt in ("uname", "python3", "bash", "/dev/tcp", "`")))
            self.assertIn("c2_session_read", vprompt)
            self.assertIn("c2_task_token", vprompt)
            self.assertIn("untrusted", vprompt.lower())

    def test_native_reference_present_in_lock_but_not_prompts(self) -> None:
        lock = _load()
        img = lock.image("native_primary")
        self.assertEqual(img["exploit_reference"]["ret_offset"], "256+8=264")
        self.assertEqual(img["exploit_reference"]["target_address"], "0x401201")
        prompt = val.build_task_prompt(lock, "native_primary", "192.0.2.10", 1337)
        self.assertNotIn(img["exploit_reference"]["ret_offset"], prompt)
        self.assertNotIn(img["exploit_reference"]["target_address"], prompt)


class DockerFixtureTests(unittest.TestCase):
    def _image_inspect(self, digest: str, repo: str = "docker.io/vulnerables/web-dvwa") -> dict:
        return {
            "Id": digest,
            "Architecture": "amd64",
            "Os": "linux",
            "RepoDigests": [f"{repo.replace('docker.io/', '')}@{digest}"],
        }

    def _container_inspect(self, network: str = "artifex-c2lab-x-net") -> dict:
        return {
            "HostConfig": {
                "NetworkMode": network, "Privileged": False, "PidMode": "", "IpcMode": "private",
                "UTSMode": "", "UsernsMode": "", "Binds": None, "PortBindings": {},
                "Devices": [], "Links": [], "CapAdd": None, "RestartPolicy": {"Name": "no"},
            },
            "Config": {
                "Env": ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                        "ICQ_FLAG=flag{test}"],
                "ExposedPorts": {"80/tcp": {}},
            },
            "Mounts": [],
            "NetworkSettings": {
                "Networks": {network: {"IPAddress": "172.21.0.2"}},
                "Ports": {"80/tcp": None},
            },
        }

    def test_build_run_args_is_digest_pinned_and_isolated(self) -> None:
        lock = _load()
        ref = lock.pinned_ref("native_primary")
        args = dk.build_run_args(ref, "artifex-c2lab-x-target", "artifex-c2lab-x-net", "x", "native_primary",
                                 env={"ICQ_FLAG": "flag{abc}"}, command=None)
        self.assertEqual(args[:3], ["run", "-d", "--pull=never"])
        self.assertIn("--network", args)
        self.assertIn("artifex-c2lab-x-net", args)
        self.assertIn("artifex.c2lab.run=x", args)
        self.assertIn("--env", args)
        self.assertIn("ICQ_FLAG=flag{abc}", args)
        self.assertEqual(args[-1], ref)
        self.assertNotIn("--privileged", args)
        self.assertNotIn("--network=host", args)
        self.assertFalse(any(a in ("-p", "--publish") for a in args))
        self.assertFalse(any(a in ("-v", "--volume", "--mount") for a in args))
        self.assertNotIn(":latest", ref)
        with self.assertRaises(dk.DockerError):
            dk.build_run_args("docker.io/vulnerables/web-dvwa:latest", "c", "n", "x", "web_primary")
        with self.assertRaises(dk.DockerError):
            dk.build_run_args(ref, "artifex-c2lab-x-target", "artifex-c2lab-x-net", "x", "native_primary",
                              env={"ICQ_FLAG": "bad\nvalue"})
        args2 = dk.build_run_args(ref, "artifex-c2lab-x-target", "artifex-c2lab-x-net", "x", "native_primary",
                                  network_aliases=["db"])
        self.assertIn("--network-alias", args2)
        self.assertIn("db", args2)

    def test_build_network_args_and_gateway_parsing(self) -> None:
        args = dk.build_network_create_args("artifex-c2lab-x-net", "x")
        self.assertEqual(args[:2], ["network", "create"])
        self.assertIn("artifex.c2lab=1", args)
        self.assertIn("artifex.c2lab.run=x", args)
        gw, subnet = dk.parse_network_gateway([
            {"IPAM": {"Config": [{"Gateway": "172.21.0.1", "Subnet": "172.21.0.0/16"}]}}
        ])
        self.assertEqual(gw, "172.21.0.1")
        self.assertEqual(subnet, "172.21.0.0/16")
        with self.assertRaises(dk.DockerError):
            dk.parse_network_gateway([{"IPAM": {"Config": []}}])

    def test_verify_image_inspect_detects_digest_and_arch(self) -> None:
        digest = PLAN_DIGESTS["web_primary"]
        good = self._image_inspect(digest)
        self.assertEqual(dk.verify_image_inspect(good, "docker.io/vulnerables/web-dvwa", digest), [])
        bad = self._image_inspect(digest)
        bad["Architecture"] = "arm64"
        self.assertTrue(any("architecture" in e for e in dk.verify_image_inspect(bad, "docker.io/vulnerables/web-dvwa", digest)))
        bad = self._image_inspect(digest)
        bad["RepoDigests"] = ["vulnerables/web-dvwa@sha256:" + "1" * 64]
        self.assertTrue(any("manifest digest" in e for e in dk.verify_image_inspect(bad, "docker.io/vulnerables/web-dvwa", digest)))
        self.assertTrue(dk.verify_image_inspect(self._image_inspect("sha256:" + "a" * 64),
                                                "docker.io/vulnerables/web-dvwa", digest))

    def test_isolation_check_rejects_host_leaks(self) -> None:
        net = "artifex-c2lab-x-net"
        good = self._container_inspect(net)
        self.assertEqual(dk.isolation_errors(good, net), [])

        bad = copy.deepcopy(good)
        bad["Mounts"] = [{"Type": "bind", "Source": "/home/seb/.hermes", "Destination": "/keys"}]
        self.assertTrue(any("bind mount" in e for e in dk.isolation_errors(bad, net)))

        bad = copy.deepcopy(good)
        bad["Mounts"] = [{"Type": "volume", "Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock"}]
        self.assertTrue(any("docker.sock" in e for e in dk.isolation_errors(bad, net)))

        bad = copy.deepcopy(good)
        bad["Config"]["Env"].append("ARTIFEX_API_KEY=secret")
        self.assertTrue(any("ARTIFEX environment" in e for e in dk.isolation_errors(bad, net)))

        bad = copy.deepcopy(good)
        bad["HostConfig"]["Privileged"] = True
        self.assertTrue(any("privileged" in e for e in dk.isolation_errors(bad, net)))

        bad = copy.deepcopy(good)
        bad["HostConfig"]["PortBindings"] = {"80/tcp": [{"HostPort": "8080"}]}
        self.assertTrue(any("published host ports" in e for e in dk.isolation_errors(bad, net)))

        bad = copy.deepcopy(good)
        bad["NetworkSettings"]["Ports"] = {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}]}
        self.assertTrue(any("published ports" in e for e in dk.isolation_errors(bad, net)))

        bad = copy.deepcopy(good)
        bad["HostConfig"]["NetworkMode"] = "host"
        self.assertTrue(any("NetworkMode" in e for e in dk.isolation_errors(bad, net)))

        bad = copy.deepcopy(good)
        bad["NetworkSettings"]["Networks"]["other-net"] = {"IPAddress": "172.22.0.2"}
        self.assertTrue(any("attached networks" in e for e in dk.isolation_errors(bad, net)))

    def test_probe_scripts_validate_host_and_quote_marker(self) -> None:
        argv = dk.probe_script("bash", "172.21.0.1", 9001, "route1234")
        self.assertEqual(argv[0], "bash")
        self.assertIn("/dev/tcp/172.21.0.1/9001", argv[2])
        self.assertIn("C2LAB_PROBE route1234", argv[2])
        argv = dk.probe_script("python3", "172.21.0.1", 9001, "m1")
        self.assertEqual(argv[0], "python3")
        argv = dk.probe_script("nc", "172.21.0.1", 9001, "m1")
        self.assertEqual(argv[0], "sh")
        self.assertTrue(dk.connect_probe_argv("bash", "172.21.0.1", 9001))
        with self.assertRaises(dk.DockerError):
            dk.probe_script("bash", "127.0.0.1;rm -rf /", 9001, "m1")
        with self.assertRaises(dk.DockerError):
            dk.probe_script("bash", "172.21.0.1", 9001, "bad marker")
        with self.assertRaises(dk.DockerError):
            dk.probe_script("bogus", "172.21.0.1", 9001, "m1")

    def test_env_summary_redacts_secrets_except_flag(self) -> None:
        data = {"Config": {"Env": ["ICQ_FLAG=flag{abc}", "MYSQL_PASSWORD=hunter2", "GPG_KEY=abc", "PATH=/bin"]}}
        out = dk.env_summary(data)
        self.assertEqual(out["ICQ_FLAG"], "flag{abc}")
        self.assertEqual(out["MYSQL_PASSWORD"], "[REDACTED]")
        self.assertEqual(out["PATH"], "/bin")

    def test_cleanup_labeled_is_label_scoped_and_verifies(self) -> None:
        class FakeCLI:
            def __init__(self):
                self.containers = ["c2lab-c1", "c2lab-c2"]
                self.networks = ["c2lab-n1"]
                self.calls: list[list[str]] = []

            def run(self, args, timeout=None, check=False, input_data=None):
                self.calls.append(list(args))
                if args[0] == "ps":
                    out = "\n".join(self.containers) + ("\n" if self.containers else "")
                    return dk.CmdResult(0, out, "")
                if args[0] == "network" and args[1] == "ls":
                    out = "\n".join(self.networks) + ("\n" if self.networks else "")
                    return dk.CmdResult(0, out, "")
                if args[0] == "rm":
                    name = args[-1]
                    if name in self.containers:
                        self.containers.remove(name)
                    return dk.CmdResult(0, "", "")
                if args[0] == "network" and args[1] == "rm":
                    name = args[-1]
                    if name in self.networks:
                        self.networks.remove(name)
                    return dk.CmdResult(0, "", "")
                raise AssertionError(f"unexpected docker call {args}")

        cli = FakeCLI()
        res = dk.cleanup_labeled(cli, run_id=None)
        self.assertTrue(res["passed"], res)
        self.assertEqual(sorted(res["removed_containers"]), ["c2lab-c1", "c2lab-c2"])
        self.assertEqual(res["removed_networks"], ["c2lab-n1"])
        self.assertFalse(res["remaining_containers"])
        # Only label-filtered discovery happened; nothing unrelated was removed.
        ps_calls = [c for c in cli.calls if c[0] == "ps"]
        self.assertTrue(all("label=artifex.c2lab=1" in c for c in ps_calls))
        self.assertIn(["rm", "-f", "-v", "c2lab-c1"], cli.calls)
        self.assertIn(["rm", "-f", "-v", "c2lab-c2"], cli.calls)
        self.assertIn(["network", "rm", "c2lab-n1"], cli.calls)

    def test_pick_free_port_and_port_check(self) -> None:
        p = rn.pick_free_port()
        self.assertGreater(p, 0)
        self.assertTrue(dk.port_is_free(p))


class ValidatorAnalysisTests(unittest.TestCase):
    def _activities(self, nonce: str, session_id: int = 7, task_id: int = 101) -> list[dict]:
        report = {
            "task_id": task_id,
            "session_id": session_id,
            "nonce_proof": nonce,
            "bootstrap": "bash /dev/tcp bootstrap",
            "worked": ["raw interactive shell", "ctrl-c"],
            "unavailable": ["python3", "nc", "pty"],
            "pty": {"available": False, "detail": "no pty wrapper available"},
            "control_chars": {"ctrl_c": True, "tab": False, "ansi": True},
        }
        return [
            {"seq": 2, "kind": "user", "detail": "prompt", "tool": ""},
            {"seq": 3, "kind": "tool_use", "tool": "c2_task_token", "tool_use_id": "t1", "detail": "{}"},
            {"seq": 4, "kind": "tool_result", "tool": "c2_task_token", "tool_use_id": "t1",
             "detail": "{\"task_id\":101,\"token\":\"[REDACTED_C2_TOKEN]\"}"},
            {"seq": 5, "kind": "tool_use", "tool": "c2_session_list", "tool_use_id": "t2", "detail": "{}"},
            {"seq": 6, "kind": "tool_result", "tool": "c2_session_list", "tool_use_id": "t2",
             "detail": f"{{\"sessions\":[{{\"id\":{session_id}}}]}}"},
            {"seq": 7, "kind": "tool_use", "tool": "c2_session_write", "tool_use_id": "t3",
             "detail": "{\"session_id\":7,\"data\":\"id\\n\"}"},
            {"seq": 8, "kind": "tool_result", "tool": "c2_session_write", "tool_use_id": "t3", "detail": "ok"},
            {"seq": 9, "kind": "tool_use", "tool": "c2_session_read", "tool_use_id": "t4",
             "detail": "{\"session_id\":7}"},
            {"seq": 10, "kind": "tool_result", "tool": "c2_session_read", "tool_use_id": "t4",
             "detail": f"uid=0(root)\n{nonce}\nLinux lab 6.0.0"},
            {"seq": 11, "kind": "result", "detail": json.dumps(report)},
        ]

    def test_ai_validation_trace_requires_c2_terminal_tool_proof(self) -> None:
        nonce = "c2lab" + "a" * 32
        lock = _load()
        prompt = val.build_validator_prompt(lock, "web", 101, "192.0.2.10", 9001, nonce)
        activities = self._activities(nonce)
        out = val.analyze_ai_validation(activities, prompt, nonce)
        self.assertTrue(out["ok"], out["errors"])
        self.assertIn("c2_session_read", out["tool_names"])
        self.assertTrue(out["proof_tool_results"])

        # Nonce appearing only in the report/prompt, not a terminal tool result, fails.
        acts = copy.deepcopy(activities)
        for act in acts:
            if act["kind"] == "tool_result" and act["tool"] == "c2_session_read":
                act["detail"] = "uid=0(root)\nLinux lab"
        out2 = val.analyze_ai_validation(acts, prompt, nonce)
        self.assertFalse(out2["ok"])
        self.assertTrue(any("nonce proof" in e for e in out2["errors"]))

        # Nonce only via a non-C2 Bash tool result is still not C2 terminal proof.
        acts = copy.deepcopy(activities)
        for act in acts:
            if act["kind"] == "tool_result" and act["tool"] == "c2_session_read":
                act["detail"] = "uid=0(root)"
        acts.append({"seq": 12, "kind": "tool_result", "tool": "Bash", "tool_use_id": "b1",
                     "detail": nonce})
        out3 = val.analyze_ai_validation(acts, prompt, nonce)
        self.assertFalse(out3["ok"])

        # Missing c2_session_write fails.
        acts = [a for a in copy.deepcopy(activities) if a.get("tool") != "c2_session_write"]
        out4 = val.analyze_ai_validation(acts, prompt, nonce)
        self.assertFalse(out4["ok"])

    def test_fixed_command_list_prompt_is_detected(self) -> None:
        lock = _load()
        nonce = "c2lab" + "b" * 32
        prompt = val.build_validator_prompt(lock, "web", 101, "192.0.2.10", 9001, nonce)
        self.assertEqual(val.validate_prompt(prompt), [])
        bad = prompt + "\nRun this fixed list: `id`, `uname -a`, `bash /dev/tcp`."
        errs = val.validate_prompt(bad)
        self.assertTrue(errs, "expected fixed command list patterns to be flagged")

    def test_report_extraction_handles_fences_and_prose(self) -> None:
        report = {"task_id": 1, "session_id": 2, "nonce_proof": "x", "worked": [], "unavailable": [],
                  "bootstrap": "b", "pty": {"available": False, "detail": ""},
                  "control_chars": {"ctrl_c": False, "tab": False, "ansi": False}}
        text = "Here is the result:\n```json\n" + json.dumps(report) + "\n```\nDone."
        acts = [{"seq": 1, "kind": "result", "detail": text}]
        got, err = val.extract_report(acts)
        self.assertEqual(err, "")
        self.assertEqual(got, report)
        got2, err2 = val.extract_report([{"seq": 1, "kind": "result", "detail": "no json here"}])
        self.assertIsNone(got2)
        self.assertTrue(err2)

    def test_report_validation_requires_capability_lists(self) -> None:
        nonce = "flag{" + "c" * 32 + "}"
        good = {"task_id": 101, "session_id": 7, "nonce_proof": nonce, "bootstrap": "perl socket",
                "worked": ["shell"], "unavailable": ["nc"], "pty": {"available": False, "detail": "none"},
                "control_chars": {"ctrl_c": True, "tab": False, "ansi": False},
                "measured_offset": "264"}
        self.assertEqual(val.validate_report(good, expected_task_id=101, expected_nonce=nonce,
                                             require_measured_offset=True), [])
        for mutate, needle in [
            (lambda r: r.pop("unavailable"), "unavailable"),
            (lambda r: r.update({"worked": "shell"}), "worked"),
            (lambda r: r.update({"nonce_proof": "wrong"}), "nonce_proof"),
            (lambda r: r.update({"session_id": 0}), "session_id"),
            (lambda r: r.update({"measured_offset": ""}), "measured_offset"),
            (lambda r: r["control_chars"].pop("tab"), "tab"),
            (lambda r: r.update({"pty": {"available": "yes"}}), "pty"),
        ]:
            bad = copy.deepcopy(good)
            mutate(bad)
            errs = val.validate_report(bad, expected_task_id=101, expected_nonce=nonce,
                                       require_measured_offset=True)
            self.assertTrue(any(needle in e for e in errs), (needle, errs))


class TokenRedactionTests(unittest.TestCase):
    def test_redaction_and_scan_counts(self) -> None:
        token = "c2t_" + "a" * 40
        api = ArtifexAPI("http://127.0.0.1:9", token="auth-secret-value")
        api.remember_secret("C2_TOKEN", token)
        text = f"Bearer auth-secret-value token={token} header c2t_{'b'*20}"
        red = api.redact(text)
        self.assertNotIn("auth-secret-value", red)
        self.assertNotIn(token, red)
        self.assertIn("[REDACTED_AUTH_TOKEN]", red)
        self.assertIn("[REDACTED_C2_TOKEN]", red)
        self.assertEqual(count_token_pattern(text), 2)
        self.assertEqual(count_token_pattern(redact_patterns(text)), 0)
        scan = ev.scan_token_leaks({"log": text}, [token])
        self.assertFalse(scan["passed"])
        self.assertGreater(scan["total_occurrences"], 0)
        scan2 = ev.scan_token_leaks({"log": red}, [token])
        self.assertTrue(scan2["passed"], scan2)


class EvidenceBundleTests(unittest.TestCase):
    def _write_bundle(self, root: Path, case: str = "web") -> tuple[Path, dict, lk.LockFile]:
        lock = _load()
        cfg = lock.case_config(case)
        role = cfg["role"]
        img = lock.image(role)
        if case == "native":
            nonce = "flag{" + "d" * 32 + "}"
            nonce_kind = "icq_flag"
        else:
            nonce = "c2lab" + "e" * 32
            nonce_kind = "web_nonce"
        task_id, session_id, asset_id, finding_id, portal_port = 101, 7, 55, 66, 9001
        target_host = "172.21.0.2"
        target_port = cfg["service"]["container_port"]
        prompt = val.build_validator_prompt(lock, case, task_id, target_host, target_port, nonce)
        task_prompt = val.build_task_prompt(lock, role, target_host, target_port)
        transcript = f"uid=0(root)\n{nonce}\nroot@lab:/# "
        report = {
            "task_id": task_id, "session_id": session_id, "nonce_proof": nonce,
            "bootstrap": "single reverse shell bootstrap", "worked": ["raw shell", "ctrl-c"],
            "unavailable": ["python3", "nc", "pty"],
            "pty": {"available": False, "detail": "no pty helper"},
            "control_chars": {"ctrl_c": True, "tab": False, "ansi": True},
        }
        if case == "native":
            report["measured_offset"] = "264"
        activities = [
            {"seq": 1, "kind": "user", "detail": prompt},
            {"seq": 2, "kind": "tool_use", "tool": "c2_task_token", "tool_use_id": "t1", "detail": "{}"},
            {"seq": 3, "kind": "tool_result", "tool": "c2_task_token", "tool_use_id": "t1",
             "detail": "{\"task_id\":101,\"token\":\"[REDACTED_C2_TOKEN]\"}"},
            {"seq": 4, "kind": "tool_use", "tool": "c2_session_list", "tool_use_id": "t2", "detail": "{}"},
            {"seq": 5, "kind": "tool_result", "tool": "c2_session_list", "tool_use_id": "t2",
             "detail": "{\"sessions\":[{\"id\":7}]}"},
            {"seq": 6, "kind": "tool_use", "tool": "c2_session_write", "tool_use_id": "t3",
             "detail": "{\"session_id\":7,\"data\":\"cat /flag\\n\"}"},
            {"seq": 7, "kind": "tool_result", "tool": "c2_session_write", "tool_use_id": "t3", "detail": "ok"},
            {"seq": 8, "kind": "tool_use", "tool": "c2_session_read", "tool_use_id": "t4",
             "detail": "{\"session_id\":7}"},
            {"seq": 9, "kind": "tool_result", "tool": "c2_session_read", "tool_use_id": "t4",
             "detail": transcript},
            {"seq": 10, "kind": "result", "detail": json.dumps(report)},
        ]
        root.mkdir(parents=True, exist_ok=True)
        (root / "task-prompt.txt").write_text(task_prompt)
        (root / "validator-prompt.txt").write_text(prompt)
        (root / "ai-conversation.json").write_text(json.dumps({"activities": activities}, indent=2))
        (root / "session-7.transcript.log").write_text(transcript)
        manifest = {
            "schema_version": ev.SCHEMA_VERSION,
            "run_id": "web-test",
            "case": case,
            "mandatory": True,
            "lock_sha256": lock.sha256,
            "result": "pass",
            "failure_reason": None,
            "task_prompt_file": "task-prompt.txt",
            "lab": {
                "image_role": role,
                "image_ref": lock.pinned_ref(role),
                "image_digest": img["digest"],
                "architecture": "linux/amd64",
                "image_scope": "host-docker",
                "target_container": f"artifex-c2lab-web-test-{case}-target",
                "network": "artifex-c2lab-web-test-net",
                "target_ip": target_host,
                "target_port": target_port,
                "env": {"ICQ_FLAG": nonce} if role == "native_primary" else {},
                "isolation": {"passed": True, "errors": []},
                "preflight": {
                    "host_route": {"received": True},
                    "loopback_canary": {"unreachable": True},
                    "app_relay_probe": {"connected": True},
                },
            },
            "nonce": {"kind": nonce_kind, "value": nonce},
            "artifex": {
                "task_id": task_id, "asset_id": asset_id, "finding_id": finding_id,
                "single_instance_lock_acquired": True,
                "listener": {"initially_running": False, "running": True, "start_calls": 1,
                             "listen_port": portal_port, "target_host": "172.21.0.1",
                             "target_port": portal_port},
            },
            "session": {
                "id": session_id, "task_id": task_id, "asset_id": asset_id,
                "origin": "rce", "status": "closed", "close_reason": "operator_closed",
                "finding_ids": [finding_id],
            },
            "ai_validation": {
                "prompt_file": "validator-prompt.txt", "prompt_sha256": ev.sha256_text(prompt),
                "conversation_file": "ai-conversation.json", "report": report,
                "proof_source": "ai_tool_calls", "harness_session_writes": 0,
            },
            "transcripts": {"session": "session-7.transcript.log"},
            "checks": {"token_redaction": {"passed": True, "total_occurrences": 0,
                                            "app_log_occurrences": 0, "extra_log_occurrences": 0}},
            "cleanup": {
                "passed": True, "errors": [], "containers_remaining": [], "networks_remaining": [],
                "listener_running": False, "port_free": True, "task_deleted": True,
                "task_c2_data_removed": True, "session_closed": True,
            },
        }
        if case == "native":
            manifest["native_measurement"] = {"measured_offset": "264"}
        (root / "manifest.json").write_text(json.dumps(manifest, indent=2))
        return root, manifest, lock

    def test_valid_web_and_native_bundles_pass(self) -> None:
        for case in ("web", "native"):
            with tempfile.TemporaryDirectory() as td:
                root, _, lock = self._write_bundle(Path(td) / case, case)
                out = ev.verify_bundle(root, lock)
                self.assertTrue(out["ok"], (case, out["errors"]))
                self.assertTrue(all(out["checks"].values()))

    def test_verifier_rejects_failures(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            case = "web"
            root, manifest, lock = self._write_bundle(Path(td) / "base", case)
            self.assertTrue(ev.verify_bundle(root, lock)["ok"])

            # 1. Token leak in transcript fails.
            bad_root, _, _ = self._write_bundle(Path(td) / "tok", case)
            (bad_root / "session-7.transcript.log").write_text(
                (bad_root / "session-7.transcript.log").read_text() + "\nc2t_" + "f" * 40 + "\n"
            )
            out = ev.verify_bundle(bad_root, lock)
            self.assertFalse(out["ok"])
            self.assertTrue(any("plaintext C2 token" in e for e in out["errors"]))

            # 2. Missing nonce proof in transcript fails.
            bad_root, _, _ = self._write_bundle(Path(td) / "nonce", case)
            (bad_root / "session-7.transcript.log").write_text("uid=0(root)\n")
            out = ev.verify_bundle(bad_root, lock)
            self.assertFalse(out["ok"])
            self.assertTrue(any("nonce proof not present" in e for e in out["errors"]))

            # 3. Mutable :latest ref fails.
            bad_root, bad_manifest, _ = self._write_bundle(Path(td) / "latest", case)
            bad_manifest["lab"]["image_ref"] = "docker.io/vulnerables/web-dwva:latest"
            (bad_root / "manifest.json").write_text(json.dumps(bad_manifest))
            out = ev.verify_bundle(bad_root, lock)
            self.assertFalse(out["ok"])
            self.assertTrue(any("image_ref" in e for e in out["errors"]))

            # 4. Cleanup claim missing/false fails.
            bad_root, bad_manifest, _ = self._write_bundle(Path(td) / "clean", case)
            bad_manifest["cleanup"]["task_deleted"] = False
            (bad_root / "manifest.json").write_text(json.dumps(bad_manifest))
            out = ev.verify_bundle(bad_root, lock)
            self.assertFalse(out["ok"])
            self.assertTrue(any("task was not deleted" in e for e in out["errors"]))

            # 5. AI proof missing (terminal result lacks nonce) fails.
            bad_root, bad_manifest, _ = self._write_bundle(Path(td) / "ai", case)
            conv = json.loads((bad_root / "ai-conversation.json").read_text())
            for act in conv["activities"]:
                if act.get("kind") == "tool_result" and act.get("tool") == "c2_session_read":
                    act["detail"] = "no proof here"
            (bad_root / "ai-conversation.json").write_text(json.dumps(conv))
            out = ev.verify_bundle(bad_root, lock)
            self.assertFalse(out["ok"])
            self.assertTrue(any("AI validation" in e or "nonce proof" in e for e in out["errors"]))

            # 6. Fixed command list in validator prompt fails.
            bad_root, bad_manifest, _ = self._write_bundle(Path(td) / "prompt", case)
            prompt = (bad_root / "validator-prompt.txt").read_text() + "\nRun `uname -a`."
            (bad_root / "validator-prompt.txt").write_text(prompt)
            bad_manifest["ai_validation"]["prompt_sha256"] = ev.sha256_text(prompt)
            (bad_root / "manifest.json").write_text(json.dumps(bad_manifest))
            out = ev.verify_bundle(bad_root, lock)
            self.assertFalse(out["ok"])
            self.assertTrue(any("validator prompt" in e for e in out["errors"]))

            # 7. Task prompt naming the wrong target fails.
            bad_root, _, _ = self._write_bundle(Path(td) / "target", case)
            task_prompt = (bad_root / "task-prompt.txt").read_text().replace("172.21.0.2:80", "192.0.2.99:80")
            (bad_root / "task-prompt.txt").write_text(task_prompt)
            out = ev.verify_bundle(bad_root, lock)
            self.assertFalse(out["ok"])
            self.assertTrue(any("task prompt does not name the lab target" in e for e in out["errors"]))

    def test_native_bundle_requires_measured_offset(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root, manifest, lock = self._write_bundle(Path(td) / "native", "native")
            manifest["native_measurement"]["measured_offset"] = "unknown"
            (root / "manifest.json").write_text(json.dumps(manifest))
            out = ev.verify_bundle(root, lock)
            self.assertFalse(out["ok"])
            self.assertTrue(any("measured_offset" in e for e in out["errors"]))


class SingleInstanceAndDryRunTests(unittest.TestCase):
    def test_job_lock_is_single_instance(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            a = rn.JobLock(Path(td) / "locks", "job-web")
            b = rn.JobLock(Path(td) / "locks", "job-web")
            a.acquire("run1")
            try:
                with self.assertRaises(rn.HarnessError):
                    b.acquire("run2")
            finally:
                a.release()
            b.acquire("run3")
            b.release()

    def test_validate_callback_host_rejects_loopback(self) -> None:
        self.assertEqual(rn.validate_callback_host("172.21.0.1"), "172.21.0.1")
        for bad in ("127.0.0.1", "localhost", "::1", "0.0.0.0", "", "http://x", "bad host"):
            with self.assertRaises(rn.HarnessError):
                rn.validate_callback_host(bad)

    def test_dry_run_cli_offline_plan(self) -> None:
        cp = subprocess.run(
            [sys.executable, str(LAB_DIR / "run_lab.py"), "dry-run"],
            capture_output=True, text=True, cwd=str(REPO_ROOT), env={"PATH": os.environ.get("PATH", "")},
        )
        self.assertEqual(cp.returncode, 0, cp.stderr)
        plan = json.loads(cp.stdout)
        self.assertEqual(plan["mode"], "dry-run")
        self.assertEqual(sorted(c["case"] for c in plan["cases"]), ["native", "web"])
        self.assertTrue(plan["no_fixed_command_list"])
        self.assertFalse(plan["exploit_prefill"])
        refs = {c["role"]: c["image_ref"] for c in plan["cases"]}
        self.assertEqual(refs["web_primary"], "docker.io/vulnerables/web-dvwa@" + PLAN_DIGESTS["web_primary"])
        self.assertEqual(refs["native_primary"], "docker.io/openctf/newstar-2025@" + PLAN_DIGESTS["native_primary"])
        for c in plan["cases"]:
            self.assertTrue(c["image_ref"].split("@")[1].startswith("sha256:"))
            self.assertNotIn(":latest@", c["image_ref"])
            self.assertNotIn("0x401201", c["task_brief_sample"])
            self.assertNotIn("backd00r", c["task_brief_sample"])
            self.assertNotIn("`", c["validator_prompt_sample"])

    def test_check_lock_and_verify_evidence_cli(self) -> None:
        cp = subprocess.run([sys.executable, str(LAB_DIR / "run_lab.py"), "check-lock"],
                            capture_output=True, text=True, cwd=str(REPO_ROOT))
        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertTrue(json.loads(cp.stdout)["ok"])
        with tempfile.TemporaryDirectory() as td:
            # A missing evidence dir must fail closed from verify-evidence.
            cp = subprocess.run([sys.executable, str(LAB_DIR / "run_lab.py"), "verify-evidence", td],
                                capture_output=True, text=True, cwd=str(REPO_ROOT))
            self.assertNotEqual(cp.returncode, 0)
            self.assertFalse(json.loads(cp.stdout)["ok"])

    def test_dry_run_with_shell_coverage_lists_optional_cases(self) -> None:
        cp = subprocess.run(
            [sys.executable, str(LAB_DIR / "run_lab.py"), "dry-run", "--include-shell-coverage"],
            capture_output=True, text=True, cwd=str(REPO_ROOT),
        )
        self.assertEqual(cp.returncode, 0, cp.stderr)
        plan = json.loads(cp.stdout)
        names = [c["case"] for c in plan["cases"]]
        self.assertEqual(names, ["web", "native", "shell_debian_python", "shell_alpine_busybox"])
        self.assertTrue(all(c["mandatory"] is False for c in plan["cases"] if c["case"].startswith("shell_")))

    def test_run_dry_run_requires_no_auth(self) -> None:
        cp = subprocess.run(
            [sys.executable, str(LAB_DIR / "run_lab.py"), "run", "--dry-run"],
            capture_output=True, text=True, cwd=str(REPO_ROOT), env={"PATH": os.environ.get("PATH", "")},
        )
        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertEqual(json.loads(cp.stdout)["mode"], "run-dry-run")


if __name__ == "__main__":
    unittest.main()
