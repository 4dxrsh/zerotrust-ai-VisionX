"""kavach-audit: verify, export (ECS NDJSON for SIEM) and view the Kavach audit log.

  python -m kavach.audit_cli verify audit/audit.jsonl
  python -m kavach.audit_cli export audit/audit.jsonl --out audit.ecs.ndjson
  python -m kavach.audit_cli show audit/audit.jsonl [--decision BLOCK] [--run RUN_ID]

The MAC key is derived from the broker credential ($SENTINEL_BROKER_TOKEN, else .sentinel/broker.token).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from kavach.audit import derive_key, verify
from sentinel_sandbox import credentials

ECS_OUTCOME = {"ALLOW": "success", "MONITOR": "success", "STEP_UP": "unknown", "BLOCK": "failure"}


def _records(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def to_ecs(r: dict) -> dict:
    return {
        "@timestamp": r.get("ts"),
        "event": {
            "kind": "event",
            "category": ["iam", "intrusion_detection"],
            "action": r.get("tool"),
            "outcome": ECS_OUTCOME.get(r.get("decision"), "unknown"),
            "sequence": r.get("seq"),
            "risk_score": r.get("risk_score"),
            "reason": r.get("reason"),
            "type": [r.get("kind", "info")],
        },
        "user": {"name": r.get("agent")},
        "rule": {"id": ",".join(r.get("policy_ids") or []), "ruleset": "kavach", "version": r.get("policy_version")},
        "trace": {"id": r.get("run_id")},
        "kavach": {
            k: r.get(k)
            for k in (
                "decision",
                "resource",
                "action",
                "classification",
                "signals",
                "trust_score",
                "remediation",
                "counterfactual",
                "executed",
                "approved",
                "args",
                "mac",
            )
        },
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="kavach-audit")
    sub = ap.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify")
    v.add_argument("log", type=Path)
    e = sub.add_parser("export")
    e.add_argument("log", type=Path)
    e.add_argument("--out", type=Path)
    s = sub.add_parser("show")
    s.add_argument("log", type=Path)
    s.add_argument("--decision")
    s.add_argument("--run")
    a = ap.parse_args(argv)
    if a.cmd == "verify":
        ok, msg = verify(a.log, derive_key(credentials.broker_token()))
        print(("INTACT " if ok else "TAMPERED ") + msg)
        return 0 if ok else 1
    recs = _records(a.log)
    if a.cmd == "export":
        out = "\n".join(json.dumps(to_ecs(r)) for r in recs) + "\n"
        (a.out.write_text(out) if a.out else sys.stdout.write(out))
        return 0
    for r in recs:
        if a.decision and r.get("decision") != a.decision or a.run and r.get("run_id") != a.run:
            continue
        print(
            f"#{r['seq']:<5} {r.get('ts', '')}  {r.get('agent', ''):<10} {r.get('tool', ''):<22} "
            f"{r.get('decision', ''):<8} trust={r.get('trust_score', '-')} risk={r.get('risk_score', '-')}"
        )
        print(f"       why: {r.get('reason', '')}")
        if r.get("counterfactual"):
            print(f"       {r['counterfactual']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
