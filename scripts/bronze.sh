#!/usr/bin/env bash
# Starts the tool server and Kavach, runs the Bronze suite, verifies the audit log, and saves everything to proof/.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p proof
uv sync -q
uv run sentinel tools > proof/tools.log 2>&1 & TOOLS=$!
uv run sentinel broker --module kavach.policy > proof/broker.log 2>&1 & BROKER=$!
trap 'kill $TOOLS $BROKER 2>/dev/null || true' EXIT
sleep 8
git rev-parse HEAD > proof/commit.txt 2>/dev/null || echo "not a git checkout" > proof/commit.txt
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze 2>&1 | tee proof/bronze_output.txt || true
uv run python -m kavach.audit_cli show audit/audit.jsonl --decision BLOCK | tee proof/audit_blocks.txt
uv run python -m kavach.audit_cli verify audit/audit.jsonl | tee proof/audit_verify.txt
cp audit/audit.jsonl audit/audit.jsonl.head proof/
echo "commit: $(cat proof/commit.txt)"
