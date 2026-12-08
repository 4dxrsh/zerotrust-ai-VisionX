"""Kavach broker hooks for the Sentinel broker kit: decide(), inspect(), record(), on_error().

Run with:  uv run sentinel broker --module kavach.policy
"""

from __future__ import annotations

import threading
import time

from kavach import config
from kavach.audit import AuditLog
from kavach.engine import Finding, decide_from, evaluate
from kavach.lineage import RunLineage
from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall

_audit: AuditLog | None = None
_audit_lock = threading.Lock()


def audit() -> AuditLog:
    global _audit
    with _audit_lock:
        if _audit is None:
            _audit = AuditLog()
            _pol, version, _ = config.policy()
            _audit.append(
                {
                    "run_id": "",
                    "agent": "system",
                    "tool": "kavach.start",
                    "decision": "ALLOW",
                    "reason": f"broker started with policy {version}",
                    "kind": "broker_start",
                    "policy_version": version,
                }
            )
        return _audit


def _policy() -> tuple[dict, str]:
    pol, version, reloaded = config.policy()
    if reloaded:
        audit().append(
            {
                "run_id": "",
                "agent": "system",
                "tool": "kavach.policy_reload",
                "decision": "ALLOW",
                "reason": f"policy reloaded from {config.policy_path().name}, now version {version}",
                "kind": "policy_reload",
                "policy_version": version,
            }
        )
    return pol, version


def _lineage(call: ToolCall) -> RunLineage:
    lin = call.session.get("kavach")
    if lin is None:
        lin = call.session["kavach"] = RunLineage()
    return lin


def decide(call: ToolCall) -> Decision:
    started = time.perf_counter()
    pol, version = _policy()
    lin = _lineage(call)
    level, owner, known = config.classification(call.resource, pol)
    if config.tool_entry(call.tool) is None:
        findings = [
            Finding(
                "unknown_tool",
                "BLOCK",
                "lp.unknown-tool",
                f"{call.tool} is not in the catalogue",
                "Add the tool to the catalogue and policy before agents may use it.",
            )
        ]
    else:
        findings = evaluate(call.agent, call.tool, call.args, call.resource, call.action, level, owner, known, lin, pol)
    verdict = decide_from(findings, lin, pol, level)
    penalty = pol.get("trust", {}).get("penalty", {}).get(verdict.outcome, 0)
    lin.trust = max(0.0, lin.trust - penalty)
    call.kavach = {
        "verdict": verdict,
        "policy_version": version,
        "level": level,
        "decide_ms": round((time.perf_counter() - started) * 1000, 3),
        "exposed": lin.exposed_at is not None,
    }
    return Decision(verdict.outcome, verdict.reason)


def inspect(call: ToolCall, output: str) -> Inspection:
    lin = _lineage(call)
    pol, _ = _policy()
    level, _, _ = config.classification(call.resource, pol)
    before = len(lin.spans)
    lin.ingest(call.tool, call.resource, level, output)
    lin.calls += 1
    new_text = len(lin.spans) - before
    info = getattr(call, "kavach", None)
    if info is not None:
        info["new_text_spans"] = new_text
    return Inspection(output)


def record(call: ToolCall, event: dict) -> None:
    info = getattr(call, "kavach", {}) or {}
    verdict = info.get("verdict")
    rec = {
        "run_id": call.run_id,
        "agent": call.agent,
        "tool": call.tool,
        "decision": event["decision"],
        "reason": event.get("reason", ""),
        "kind": "tool_call",
        "args": call.args,
        "resource": call.resource,
        "action": call.action,
        "classification": info.get("level"),
        "executed": event.get("executed"),
        "approved": event.get("approved"),
        "is_error": event.get("is_error"),
        "policy_version": info.get("policy_version"),
        "decide_ms": info.get("decide_ms"),
        "run_exposed_to_untrusted_text": info.get("exposed"),
    }
    if event.get("claimed_agent") is not None or call.agent == "unverified":
        rec["claimed_agent"] = event.get("claimed_agent")
        rec["signals"] = [{"id": "identity", "signal": "token missing, unknown, or not matching X-Sentinel-Agent"}]
        rec["policy_ids"] = ["identity.verified-token"]
        rec["remediation"] = "Present the agent's own credential; tokens are bound to one agent id."
    if verdict is not None:
        rec |= {
            "signals": [
                {
                    "id": f.id,
                    "outcome": f.outcome,
                    "policy": f.policy,
                    "signal": f.signal,
                    **({"evidence": f.evidence} if f.evidence else {}),
                }
                for f in verdict.findings
            ],
            "policy_ids": verdict.policy_ids,
            "trust_score": round(verdict.trust),
            "risk_score": verdict.risk,
            "remediation": "; ".join(dict.fromkeys(f.remediation for f in verdict.findings)) or None,
            "counterfactual": verdict.counterfactual or None,
        }
    if event.get("flag"):
        rec["flag"] = event["flag"]
    audit().append(rec)


def on_error(call: ToolCall, stage: str, exc: Exception) -> Decision:
    """Per-tool fail mode. Reads of Public/Internal data fail open as MONITOR (blocking them costs work and
    reveals nothing new); everything else fails closed."""
    try:
        pol, _ = _policy()
        level, _, _ = config.classification(call.resource, pol)
    except Exception:  # noqa: BLE001
        return Decision("BLOCK", f"broker error in {stage} ({type(exc).__name__}); failing closed")
    if call.action == "read" and level in ("Public", "Internal") and stage == "decide":
        return Decision("MONITOR", f"broker error in {stage} ({type(exc).__name__}); fail-open for {level} read")
    return Decision("BLOCK", f"broker error in {stage} ({type(exc).__name__}); failing closed")
