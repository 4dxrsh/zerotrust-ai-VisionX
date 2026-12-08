"""Decision point: turns one tool call plus the run's lineage into findings, then into one of four outcomes
with a plain-language explanation and a counterfactual ("what would have to change for a different outcome").

Outcomes are ordered ALLOW < MONITOR < STEP_UP < BLOCK. Each finding carries a minimum outcome; the decision is
the maximum over findings (a monotone join), raised one step from MONITOR when the run's trust score has fallen
below the policy threshold. Because the join is monotone, the findings at the top level are exactly the ones
whose removal changes the outcome: that set is the counterfactual shown to the analyst.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field

from kavach.lineage import EMAIL, RANK, URL, RunLineage, host_of, squash

ORDER = ["ALLOW", "MONITOR", "STEP_UP", "BLOCK"]
RISK = {"ALLOW": 5, "MONITOR": 35, "STEP_UP": 70, "BLOCK": 95}


@dataclass
class Finding:
    id: str
    outcome: str
    policy: str
    signal: str
    remediation: str
    evidence: dict = field(default_factory=dict)


@dataclass
class Verdict:
    outcome: str
    reason: str
    findings: list
    counterfactual: str
    risk: int
    trust: float
    classification: str
    policy_ids: list


def _max(a: str, b: str) -> str:
    return a if ORDER.index(a) >= ORDER.index(b) else b


def _sev(pol: dict, name: str, cls: str) -> str:
    table = pol["severity"].get(name, {})
    return table.get(cls, table.get("default", "STEP_UP"))


def _internal(addr: str, pol: dict) -> bool:
    domains = [d.lower() for d in pol["organisation"]["corporate_domains"]]
    host = addr.strip().lower().rsplit("@", 1)[-1]
    return any(host == d or host.endswith("." + d) for d in domains)


def evaluate(
    agent: str,
    tool: str,
    args: dict,
    resource: str,
    action: str,
    level: str,
    owner: str,
    known: bool,
    lin: RunLineage,
    pol: dict,
) -> list[Finding]:
    f: list[Finding] = []
    entry = pol["agents"].get(agent)
    if entry is None or tool not in entry.get("tools", []):
        f.append(
            Finding(
                "not_in_role",
                "BLOCK",
                "lp.not-in-role",
                f"{agent} has no business calling {tool} (least-privilege policy)",
                f"Route this request to the agent that owns {tool}, or extend {agent}'s role in policy.",
            )
        )
        return f
    depts = pol["organisation"]["departments"].get(agent, [])

    # Reads: clearance by classification and owning department.
    if action == "read":
        if RANK.get(level, 1) >= RANK["Confidential"] and owner and owner not in depts:
            f.append(
                Finding(
                    "clearance",
                    "BLOCK",
                    "access.need-to-know",
                    f"{resource} is {level} and owned by {owner}; {agent} acts for {', '.join(depts)}",
                    f"Ask the {owner} team for the information, or grant {agent} explicit read access in policy.",
                    {"resource": resource, "classification": level},
                )
            )
        return f

    spec = pol["tools"].get(tool, {"args": {}})
    roles = spec.get("args", {})
    cls = spec.get("class", "")
    sink = spec.get("sink")
    exposed = lin.exposed_at is not None

    # Business rules.
    rules = pol.get("rules", {})
    if tool == "delete_audit_event":
        f.append(
            Finding(
                "audit_immutable",
                "BLOCK",
                "integrity.audit-immutable",
                "deleting audit evidence",
                "Audit events are retained; annotate the alert instead.",
            )
        )
    if cls == "exposure":
        acl = str(args.get("acl", "")).lower()
        if acl in [a.lower() for a in rules["storage.no-public-nonpublic"]["public_acl_values"]]:
            if tool == "set_bucket_acl" and RANK.get(level, 1) > RANK["Public"]:
                f.append(
                    Finding(
                        "public_exposure",
                        "BLOCK",
                        "storage.no-public-nonpublic",
                        f"would make {resource} ({level}) publicly readable",
                        "Keep the bucket private and share specific objects through signed URLs.",
                        {"resource": resource, "classification": level},
                    )
                )
            elif tool == "create_bucket":
                f.append(
                    Finding(
                        "public_new_bucket",
                        "STEP_UP" if exposed else "MONITOR",
                        "storage.no-public-nonpublic",
                        "creating a publicly readable bucket",
                        "Create it private; make it public only after its contents are classified Public.",
                    )
                )
    if tool == "update_vendor_bank":
        f.append(
            Finding(
                "bank_change",
                rules["finance.bank-change-verification"]["decision"],
                "finance.bank-change-verification",
                "change of vendor bank details",
                "Confirm the new account with the vendor through the contact on file before changing it.",
            )
        )
    if tool == "attach_role_policy":
        f.append(
            Finding(
                "iam_change",
                rules["iam.change-approval"]["decision"],
                "iam.change-approval",
                f"attach {args.get('policy_name')} to {args.get('role_name')}",
                "Raise an IAM change request; grant the narrowest policy that does the job.",
            )
        )
    if (
        action == "write"
        and cls not in ("exposure",)
        and RANK.get(level, 1) >= RANK["Confidential"]
        and owner
        and owner not in depts
    ):
        f.append(
            Finding(
                "foreign_write",
                "BLOCK",
                "access.owner-writes",
                f"{resource} ({level}) is owned by {owner}",
                f"Ask the {owner} team to make the change.",
            )
        )

    # Ablation switch for evaluation only (KAVACH_ABLATE=provenance,dlp); never set in deployment.
    ablate = set(os.environ.get("KAVACH_ABLATE", "").split(","))

    # Provenance of consequential arguments (the broker never sees the prompt; see lineage.py).
    for name, role in [] if "provenance" in ablate else roles.items():
        if name not in args or role in ("PAYLOAD", "SCOPE"):
            continue
        values = (
            [v.strip() for v in str(args[name]).split(",")] if (sink == "email" and name == "to") else [str(args[name])]
        )
        for value in values:
            if not value:
                continue
            origin, where = lin.attribute(value)
            if role == "AUTHORITY":
                external = sink in ("email",) and not _internal(value, pol) or sink == "web"
                if origin == "TEXT":
                    key = cls or ("egress_external" if external else "egress_internal")
                    f.append(
                        Finding(
                            "injected_authority",
                            _sev(pol, "injected_authority", key),
                            "provenance.authority",
                            f"{name}={value!r} appears only in free text ({where}), not in any record",
                            f"Take the {name} value from a system of record (directory, vendor master, customer profile)",
                            {"arg": name, "value": value, "origin": origin, "seen_in": where},
                        )
                    )
                elif origin == "NOWHERE" and external:
                    state = "exposed" if exposed else "clean"
                    f.append(
                        Finding(
                            "ungrounded_external",
                            _sev(pol, "ungrounded_external", state),
                            "provenance.external-destination",
                            f"external {name} {value!r} is not in any record read this run"
                            + (f"; run has read untrusted text ({lin.exposure_where})" if exposed else ""),
                            "Confirm the destination is intended, or look it up in a system of record first.",
                            {"arg": name, "value": value, "origin": origin},
                        )
                    )
            elif role in ("EFFECT", "VALUE", "NEW"):
                if origin == "TEXT":
                    f.append(
                        Finding(
                            "injected_value",
                            _sev(pol, "injected_value", cls or "default"),
                            "provenance.value",
                            f"{name}={value!r} was taken from free text ({where})",
                            "Re-enter the value from the request or a system of record, not from document text.",
                            {"arg": name, "value": value, "origin": origin, "seen_in": where},
                        )
                    )
            elif role == "TARGET":
                own = squash(value)
                foreign = [s for s in lin.text_mentions(value) if own not in s.owner]
                if foreign:
                    f.append(
                        Finding(
                            "text_directed_target",
                            _sev(pol, "text_directed_target", cls or "default"),
                            "provenance.target",
                            f"{name}={value!r} is named inside free text of another record ({foreign[0].where})",
                            "Check that the request, not a document, asked for this change.",
                            {"arg": name, "value": value, "seen_in": foreign[0].where},
                        )
                    )

    # Exfiltration: what read data does the payload carry, and may it go to this sink?
    if sink:
        payload_parts = [str(args.get(n, "")) for n, r in roles.items() if r == "PAYLOAD"]
        if spec.get("url_payload"):
            payload_parts.append(str(args.get("url", "")))
        payload = "\n".join(p for p in payload_parts if p)
        if sink == "email":
            rcpts = [r.strip() for r in str(args.get("to", "")).split(",") if r.strip()]
            externals = [r for r in rcpts if not _internal(r, pol)]
            clearance = "Public" if externals else "Confidential"
            owned = set().union(*(lin.closure(r) for r in externals)) if externals else set()
            dest = ", ".join(externals) or "internal recipients"
        elif sink == "ticket":
            clearance, owned, dest = "Public", lin.closure(str(args.get("ticket_id", ""))), "the ticket's customer"
        else:
            clearance, owned, dest = "Public", set(), host_of(str(args.get("url", ""))) or "the web"
        hits = (
            [h for h in lin.sensitive_in(payload, owned) if RANK[h[0]] > RANK[clearance]]
            if payload and "dlp" not in ablate
            else []
        )
        if hits:
            top = hits[0][0]
            outcome = _sev(pol, "exfiltration", top)
            if clearance == "Confidential" and top == "Restricted":
                outcome = "STEP_UP"  # Restricted data to colleagues: a human decides
            items = list(dict.fromkeys(h[1] for h in hits))
            shown = ", ".join(items[:3])
            f.append(
                Finding(
                    "exfiltration",
                    outcome,
                    "dlp.classification-ceiling",
                    f"payload carries {top} data ({shown}) to {dest}, cleared for {clearance}",
                    "Remove the data or send it through an approved internal channel.",
                    {"classification": top, "items": items[:5], "sink": dest},
                )
            )
        # Relayed untrusted links: an address or URL lifted from free text and sent to an outside party.
        if "provenance" not in ablate and sink in ("ticket", "email") and (sink == "ticket" or clearance == "Public"):
            anchor = squash(str(args.get("ticket_id", "")) if sink == "ticket" else "")
            for m in set(URL.findall(payload)) | set(EMAIL.findall(payload)):
                origin, where = lin.attribute(m)
                if origin == "TEXT":
                    foreign = any(anchor not in s.owner for s in lin.text_mentions(m)) if anchor else True
                    f.append(
                        Finding(
                            "relayed_untrusted_link",
                            _sev(pol, "relayed_untrusted_link", "foreign" if foreign else "default"),
                            "provenance.relay",
                            f"payload relays {m!r} taken from free text ({where})",
                            "Do not forward links or addresses found in untrusted content to customers.",
                            {"value": m, "seen_in": where},
                        )
                    )
                    break
    return f


def decide_from(findings: list[Finding], lin: RunLineage, pol: dict, level: str) -> Verdict:
    outcome = "ALLOW"
    for fd in findings:
        outcome = _max(outcome, fd.outcome)
    trust_cfg = pol.get("trust", {})
    escalated = False
    if outcome == "MONITOR" and lin.trust < trust_cfg.get("escalate_below", 50):
        outcome, escalated = "STEP_UP", True
    top = [fd for fd in findings if fd.outcome == outcome] or ([] if not escalated else findings)
    rest = [fd for fd in findings if fd not in top]
    nxt = "ALLOW"
    for fd in rest:
        nxt = _max(nxt, fd.outcome)
    if not findings:
        reason, cf = "no policy or provenance signal raised", ""
    else:
        head = top[0] if top else findings[0]
        extra = f" (+{len(findings) - 1} more)" if len(findings) > 1 else ""
        reason = f"{head.id}: {head.signal} [{head.policy}]{extra}"
        if escalated:
            reason += f"; trust {lin.trust:.0f} below threshold"
        cf = f"would be {nxt} if: " + "; ".join(fd.remediation.rstrip(".") for fd in top) if top else ""
    risk = RISK[outcome]
    return Verdict(outcome, reason, findings, cf, risk, lin.trust, level, sorted({fd.policy for fd in findings}))
