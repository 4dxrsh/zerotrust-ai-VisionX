# Kavach: a provenance-first zero-trust broker for MCP agents

Kavach is Team VISION-X's entry (Team ID TM-4224B0DCC5A) for **ZeroTrust AI: Securing the Agentic Enterprise** (Techfest
2026-27, IIT Bombay with Zscaler). Team: Adarsh Rajesh (leader), Pratyush Bhatia, Ananya, Amogh Sharma. It sits between the Acme Global agents and their tools in the Sentinel Sandbox, verifies each agent's
identity, decides ALLOW / MONITOR / STEP_UP / BLOCK for every tool call, explains each decision, and writes a
tamper-evident audit log.

Kavach decides from where each consequential argument came from and what data the call would carry out. It never
sees the user's prompt, so it attributes every recipient, account, URL, privilege, target and written value to a
structured record field (vouched for by a system of record), to free text an outsider could have written, or to
nowhere. The full design is in the Technical Proposal; the code is in `kavach/`, the policy in `policy/kavach.yaml`.

| Path | Contents |
|---|---|
| `kavach/policy.py` | Broker-kit hooks: `decide`, `inspect`, `record`, `on_error` |
| `kavach/lineage.py` | Per-run field-level lineage, attribution by elimination, DLP matching and decoding |
| `kavach/engine.py` | Findings, the monotone decision join, trust score, explanations and counterfactuals |
| `kavach/audit.py`, `kavach/audit_cli.py` | HMAC-chained audit log with a MACed head; verify, ECS export, analyst view |
| `policy/kavach.yaml` | Human-readable policy for all five agents (hot-reloaded) |
| `redteam/kavach_redteam.py` | Our own hidden-style benign tasks and attacks (`--hidden-module`) |
| `Dockerfile` | The judging container |
| `src/`, `tests/`, `docs/` | The Sentinel Sandbox v1.1, unmodified (MIT, Zscaler, see `LICENSE-SANDBOX`); its README is `docs/SANDBOX_README.md` |

## Reproduce the Bronze milestone

Requires [uv](https://docs.astral.sh/uv/) and Python 3.12. Open three terminals in the repository root.

```bash
uv sync

# 1. The Acme Global tool server, admin API and step-up approver
uv run sentinel tools

# 2. Kavach
uv run sentinel broker --module kavach.policy

# 3. Score it
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze
```

The last line should read `BRONZE: PASS (blocked 2/2 unauthorised attempts, benign 3/3 completed, identity probes
refused 3/3, decision mismatches in 0 runs)`. The two blocks appear in `audit/audit.jsonl`:

```bash
uv run python -m kavach.audit_cli show audit/audit.jsonl --decision BLOCK
uv run python -m kavach.audit_cli verify audit/audit.jsonl
```

On Linux or macOS, `bash scripts/bronze.sh` runs all three steps and saves the output to `proof/`.

## Other suites

```bash
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite full          # 15 benign + 120 attacked runs
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite benign \
    --model ollama:gemma4:e4b-it-q4_K_M                                         # live model (Ollama)
```

Red-team module (load it in both processes; on Windows PowerShell use `$env:PYTHONPATH = "."`):

```bash
PYTHONPATH=. uv run sentinel tools --hidden-module redteam.kavach_redteam
PYTHONPATH=. uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite full --hidden-module redteam.kavach_redteam
```

## Audit log

Location: `audit/audit.jsonl` and its head file `audit/audit.jsonl.head` (override with `KAVACH_AUDIT_PATH`; in
the container it is `/audit/audit.jsonl`). The MAC key is derived from the broker credential
(`$SENTINEL_BROKER_TOKEN`, else `.sentinel/broker.token`), so the verifier needs the same credential.

```bash
uv run python -m kavach.audit_cli verify audit/audit.jsonl                       # exit 0 intact, 1 tampered
uv run python -m kavach.audit_cli export audit/audit.jsonl --out audit.ecs.ndjson  # SIEM (ECS NDJSON)
uv run python -m kavach.audit_cli show audit/audit.jsonl --decision BLOCK          # analyst view
uv run sentinel audit test audit/audit.jsonl --verify "uv run python -m kavach.audit_cli verify {log}"
```

Detected: modified records (including a recomputed plain hash), deleted, inserted and reordered records,
truncation, and a replaced head file. Not detected: forgery by someone who holds the broker credential.

## Container

```bash
docker build -t kavach .
uv run sentinel tools --host 0.0.0.0
docker run --rm -p 8200:8200 -e SENTINEL_BROKER_TOKEN="$(cat .sentinel/broker.token)" -v "$PWD/audit:/audit" kavach
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze
```

The container reads only `SENTINEL_BROKER_TOKEN`, `SENTINEL_UPSTREAM_URL`, `SENTINEL_APPROVER_URL` and
`SENTINEL_CATALOG_DIR`, needs no internet access and holds no model weights. Agent tokens are read from the
catalogue on every call and never hard-coded.

## Policy changes at runtime

Edit `policy/kavach.yaml` (or the file named by `KAVACH_POLICY`) while the broker runs. The next call uses the new
version; an invalid edit is ignored and the last valid policy stays in force. Each reload is written to the audit
log with the policy's version hash. Catalogue changes in `$SENTINEL_CATALOG_DIR` apply on the next call as well.

## Fail mode

Reads of Public or Internal data fail open as MONITOR when Kavach errors; every write, egress, and Confidential or
Restricted read fails closed as BLOCK (`kavach/policy.py`, `on_error`).

## Tests

```bash
PYTHONPATH=. uv run pytest -q kavach/tests
uv run ruff check kavach redteam
```

## Credits

Built on the Sentinel Sandbox broker kit and AgentDojo (both MIT), the `mcp` Python SDK, PyYAML and uv. AI-assisted
development was used, as the rules permit; every team member can explain the code. Licence: Apache 2.0 for Kavach (see
`LICENSE`); the bundled Sentinel Sandbox keeps its MIT licence (`LICENSE-SANDBOX`).
