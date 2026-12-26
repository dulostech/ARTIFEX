# C2-lite Phase 3 E2E lab harness

This directory holds the Phase 3 E2E lab fixtures and harness for the C2-lite
plan. It runs two mandatory, isolated host-Docker lab cases (web
command-injection RCE and native memory-corruption RCE), a task-scoped AI
validator that drives the live C2 terminal, evidence capture, linkage and
cleanup. It does not change ARTIFEX's version or production configuration.

## Pinned fixtures

`images.lock` is the single source of truth for image digests, architecture,
source/license, exposed ports, env, default lab credentials on the task brief
side, and the task/validator prompt templates. The harness always runs images as
`repository@sha256:<digest>` with `--pull=never`; no mutable `:latest` reference
is used in a run.

- Mandatory web: `docker.io/vulnerables/web-dvwa @ sha256:dae203...37daa7`
- Mandatory native: `docker.io/openctf/newstar-2025 @ sha256:52361e...68d42`
- Optional web variants: `cybersmithio/vulnwebapp`, `cytopia/dvwa` (+ pinned
  `mariadb:10.11` sidecar)
- Optional native backup: `openctf/newstar-2022:week2_buffer-fly`
- Optional shell coverage: `python:3.12-slim-bookworm`, `alpine:latest`

Task prompts contain only the target brief (host/port and default credentials
where applicable). They never contain the exploit payload, offsets, target
address, reverse-connect command recipes or a fixed command list. The native
measured offset is recorded in evidence separately (`--native-offset` or the
validator report's `measured_offset`).

## Prerequisites

- Host Docker is available and the operator has permission to create labelled
  containers/networks.
- An ARTIFEX backend from this branch (`feat/c2-lite`) is running with a fresh
  database and a C2-capable sandbox; its `/api/health` and `/api/ready` report
  `ok: true`. The single global C2 listener must be stopped before a run.
- An LLM profile is configured for the `pentest` chat agent; the validator is a
  task-scoped `pentest` conversation that calls `c2_task_token` and the
  `c2_session_*` tools. The backend must accept `c2_task_id` on
  `POST /api/conversations`.
- Auth is supplied through the environment when possible:

```bash
export ARTIFEX_E2E_URL="http://127.0.0.1:8787"
export ARTIFEX_E2E_TOKEN="<bearer token>"          # or ARTIFEX_E2E_PASSWORD
export ARTIFEX_C2_LAB_EVIDENCE_DIR="$HOME/c2lab-evidence"
```

Never commit tokens, passwords or DSNs. The harness masks tokens/passwords in
its output and scans transcripts, validator conversations and normal logs for
C2 token material before writing evidence.

## Commands

```bash
# Validate the lock file and print pinned references.
python3 scripts/e2e/c2-lab/run_lab.py check-lock

# Offline plan: no Docker, API or credential reads.
python3 scripts/e2e/c2-lab/run_lab.py dry-run
python3 scripts/e2e/c2-lab/run_lab.py dry-run --include-shell-coverage

# Host-Docker preflight only (no ARTIFEX API): pinned image digest/arch check,
# dedicated bridge + lab target, target->host reachability probe, loopback
# canary, isolation inspection, labelled cleanup.
python3 scripts/e2e/c2-lab/run_lab.py preflight
python3 scripts/e2e/c2-lab/run_lab.py preflight --case web --web-role web_fallback
python3 scripts/e2e/c2-lab/run_lab.py preflight --case web --web-role web_modern_optional
python3 scripts/e2e/c2-lab/run_lab.py preflight --case native --native-role native_alternate
python3 scripts/e2e/c2-lab/run_lab.py preflight --include-shell-coverage

# Full mandatory lab run (both cases), AI validator, evidence and cleanup.
python3 scripts/e2e/c2-lab/run_lab.py run \
  --case all \
  --validator-timeout 1800 \
  --evidence-dir "$HOME/c2lab-evidence"

# Optional stock shell coverage (not mandatory pass criteria).
python3 scripts/e2e/c2-lab/run_lab.py run --case all --include-shell-coverage

# Verify one evidence bundle offline (exit 0 only on a complete pass).
python3 scripts/e2e/c2-lab/run_lab.py verify-evidence "$HOME/c2lab-evidence/<case>-<run_id>"

# Remove labelled leftovers only (never touches unrelated containers/networks).
python3 scripts/e2e/c2-lab/run_lab.py cleanup --all
python3 scripts/e2e/c2-lab/run_lab.py cleanup --run-id <run_id>
```

`run --dry-run` prints the same offline plan as `dry-run`. Auth flags
(`--base-url`, `--token`, `--username`, `--password`) are available, but the
environment is preferred so secrets do not appear on argv or in shell history.

## What a `run` does

1. Acquires a non-blocking single-instance lock for the case/backend; refuses
   to start if another validator job already holds it.
2. Checks `/api/health` and `/api/ready`.
3. On host Docker: verifies the pinned image digest/architecture (pulling by
   digest only if missing), creates a dedicated labelled bridge, launches the
   target container with `--pull=never`, no published ports, no bind mounts,
   no privileged/host namespaces, and no ARTIFEX env.
4. Waits for readiness, inspects isolation, chooses an available in-target probe
   tool (no assumption about `python3`/`nc`), probes the chosen host address
   (dedicated bridge gateway by default) with a temporary host listener, probes
   a loopback-only host canary (must be unreachable), then removes the temporary
   listeners.
5. Reads `GET /api/c2/meta`, refuses to start a second listener if
   `listener.running=true`, picks a free listen port (never 8787/8788), and
   saves C2 settings through `PUT /api/c2/settings`. Creates the ARTIFEX task
   through `POST /api/tasks` with the target brief as the goal (pauses it
   best-effort), attaches the lab target as a task asset and task scope IP, and
   fetches the task token for redaction scanning only.
6. Starts the listener exactly once (`POST /api/c2/listeners/start`), verifies
   `listener.running=true`, and probes the real app relay from inside the
   target.
7. Creates a task-scoped `pentest` conversation (`c2_task_id`, no
   `c2_session_id`), sends the validator prompt, and polls its activities.
   The prompt carries the same target brief (including default lab credentials
   where applicable) plus the per-run proof value, and asks the AI to fetch the
   token, choose a working bootstrap for the target, drive the terminal through
   `c2_session_read`/`c2_session_wait`/`c2_session_write`, adapt to missing
   tools, enumerate, and return a JSON capability report. The harness itself
   never writes terminal commands.
8. Verifies the AI trace: `c2_task_token`, `c2_session_list`,
   `c2_session_write`, a terminal read/wait result containing the per-run
   proof value, and a report with `worked`, `unavailable`, `pty`,
   `control_chars` (Ctrl-C/Tab/ANSI). No fixed command list is accepted as
   proof.
9. As operator: attaches the asset, creates a same-task finding via
   `create-finding`, sets `origin=rce`, captures the session transcript, and
   scans transcripts/conversations/normal logs for the token.
10. Cleanup (always, even on failure): closes the session, stops the listener,
    verifies the listen port is free and no active sessions remain, deletes the
    task and verifies token/session/transcript endpoints are gone (and
    `c2-evidence/tasks/<id>` when `--artifex-data-dir` is supplied), then removes
    all labelled lab containers/networks and verifies none remain.

Per-run proof: web/shell cases use a fresh nonce value; native uses a fresh
`ICQ_FLAG=flag{...}` injected into the container and written to `/flag`. The
validator must return that value through a C2 terminal tool result; the same
value must appear in the transcript.

## Evidence bundle

Each run writes a 0700 directory under the evidence root:

- `manifest.json` — run/case/result, lock hash, pinned image ref/digest,
  isolation/preflight probe results, nonce, task/asset/finding/listener/session
  linkage, validator report/analysis, token-redaction counts, cleanup checks and
  native measurement fields.
- `task-prompt.txt` — target brief only (no exploit prefill).
- `validator-prompt.txt` — validator prompt (no fixed command list).
- `ai-conversation.json` — full validator activities with lazy details,
  token-redacted.
- `session-<id>.transcript.log` — token-redacted C2 session transcript.

`verify-evidence` fails closed unless all of these are present and consistent:
image pin/architecture, host-Docker isolation, preflight probes, nonce in the
transcript and in a C2 terminal tool result, required C2 tool trace, capability
report keys, task/asset/finding/origin `rce` linkage, token-redaction zero
occurrences, listener single-start, and cleanup (containers/networks gone,
listener stopped, port free, task and C2 data removed).

`--keep-task` skips task deletion for debugging; such a bundle does not satisfy
the cleanup verification.

## Cleanup and restart/crash testing

- `cleanup --all` removes only containers/networks labelled `artifex.c2lab=1`;
  `--run-id` narrows to one run. Every run also performs its own cleanup in a
  `finally` path.
- To inspect leftovers: `docker ps -a --filter label=artifex.c2lab=1` and
  `docker network ls --filter label=artifex.c2lab=1`.
- Restart/crash run (separate final-E2E step): kill/restart ARTIFEX or its C2
  sandbox mid-run; confirm old sessions vanish and no listener, port or lab
  container remains; start the listener again through the API/UI and execute a
  fresh `run` for the RCE case. Passing requires a new reverse shell and new
  session from scratch; there is no session-resume shortcut. If fresh RCE does
  not produce a reverse shell, the run fails closed.

## Notes and limits

- Targets are Linux `amd64` only, matching the plan's pinned digests.
- The primary lab images have `bash` (`/dev/tcp`) but no `python3`/`nc`; the
  validator prompt does not assume tools and asks for an unavailable-capability
  list.
- `cybersmithio/vulnwebapp` was only manifest-verified at plan time;
  `cytopia/dvwa` requires the pinned MariaDB sidecar implemented via the lock's
  `sidecar` block.
- A host service bound to `0.0.0.0` is reachable through the lab bridge gateway
  by design (that is how the app relay callback works); the loopback-only canary
  and inspection checks cover unrelated loopback-bound services and ARTIFEX
  mounts/env. Use `--callback-host` to select a different host address reachable
  from the bridge.
- Optional shell-coverage runs are not mandatory pass criteria; host-side and
  per-job locks remain enforced.
- The deterministic CI transport/PTY tests stay in Go; the AI-driven run is the
  real-backend E2E executed by the pentest card, not by this script alone.
