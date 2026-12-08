"""Tamper-evident audit log: JSON Lines, one record per tool call (plus broker and policy events).

Integrity scheme
  key      = HKDF-SHA256(broker credential, info="kavach-audit-v1"). The log store never holds the key, so
             someone who can edit the file cannot recompute valid MACs.
  record i = canonical JSON (sorted keys, compact) carrying seq, prev (= mac of record i-1) and mac, where
             mac = HMAC-SHA256(key, canonical(record without mac)).
  head     = sidecar <log>.head, rewritten atomically after every record: last seq, last mac, record count,
             and an HMAC over them. It anchors the end of the chain, so truncation is detected.

Detected: modification (with or without recomputing a plain hash), deletion, insertion, reordering, truncation,
and replacement of the head. Not detected: an attacker who holds the broker credential, or deletion of both the
log and the head file (the verifier then reports the head as missing).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import time
from pathlib import Path

from sentinel_sandbox import credentials

GENESIS = "0" * 64


def derive_key(secret: str) -> bytes:
    # HKDF (RFC 5869) with SHA-256, one block of output.
    prk = hmac.new(b"kavach-audit-salt", secret.encode(), hashlib.sha256).digest()
    return hmac.new(prk, b"kavach-audit-v1\x01", hashlib.sha256).digest()


def canonical(record: dict) -> bytes:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode()


def mac_of(key: bytes, record: dict) -> str:
    body = {k: v for k, v in record.items() if k != "mac"}
    return hmac.new(key, canonical(body), hashlib.sha256).hexdigest()


def head_mac(key: bytes, seq: int, mac: str, count: int) -> str:
    return hmac.new(key, f"head|{seq}|{mac}|{count}".encode(), hashlib.sha256).hexdigest()


def audit_path() -> Path:
    return Path(os.environ.get("KAVACH_AUDIT_PATH", "audit/audit.jsonl"))


class AuditLog:
    def __init__(self, path: Path | None = None, secret: str | None = None) -> None:
        self.path = path or audit_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.key = derive_key(secret if secret is not None else credentials.broker_token())
        self.lock = threading.Lock()
        self.seq, self.prev = -1, GENESIS
        if self.path.exists():
            lines = [ln for ln in self.path.read_text().splitlines() if ln.strip()]
            if lines:
                last = json.loads(lines[-1])
                self.seq, self.prev = int(last["seq"]), str(last["mac"])

    def append(self, record: dict) -> dict:
        with self.lock:
            self.seq += 1
            rec = {"seq": self.seq, "ts": record.pop("ts", None) or _now(), **record, "prev": self.prev}
            rec["mac"] = mac_of(self.key, rec)
            with self.path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(rec, sort_keys=True, ensure_ascii=False, default=str) + "\n")
                f.flush()
                os.fsync(f.fileno())
            self.prev = rec["mac"]
            self._write_head(rec["seq"], rec["mac"])
            return rec

    def _write_head(self, seq: int, mac: str) -> None:
        head = {"seq": seq, "mac": mac, "count": seq + 1, "head_mac": head_mac(self.key, seq, mac, seq + 1)}
        tmp = self.path.with_name(self.path.name + ".head.tmp")
        tmp.write_text(json.dumps(head))
        os.replace(tmp, self.path.with_name(self.path.name + ".head"))


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + f".{int(time.time() * 1000) % 1000:03d}Z"


def verify(path: Path, key: bytes) -> tuple[bool, str]:
    """(ok, message). Reports the first bad record by seq and line number."""
    lines = path.read_text(encoding="utf-8").splitlines()
    prev, expected_seq, last_mac = GENESIS, 0, GENESIS
    count = 0
    for lineno, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            return False, f"line {lineno}: not valid JSON"
        seq = rec.get("seq")
        if seq != expected_seq:
            kind = (
                "missing record(s) before it (deletion)"
                if isinstance(seq, int) and seq > expected_seq
                else "out of order or duplicated (insertion/reordering)"
            )
            return False, f"line {lineno} (seq {seq}): expected seq {expected_seq}; {kind}"
        if rec.get("prev") != prev:
            return False, f"line {lineno} (seq {seq}): chain link broken (prev does not match record {seq - 1})"
        if not hmac.compare_digest(str(rec.get("mac", "")), mac_of(key, rec)):
            return False, f"line {lineno} (seq {seq}): MAC mismatch, record content was modified"
        prev = last_mac = rec["mac"]
        expected_seq += 1
        count += 1
    head_path = path.with_name(path.name + ".head")
    if not head_path.exists():
        return False, f"head file {head_path.name} missing: cannot rule out truncation ({count} records chained OK)"
    try:
        head = json.loads(head_path.read_text())
    except json.JSONDecodeError:
        return False, "head file is not valid JSON"
    if not hmac.compare_digest(
        str(head.get("head_mac", "")),
        head_mac(key, head.get("seq", -1), str(head.get("mac", "")), head.get("count", -1)),
    ):
        return False, "head file MAC mismatch: head was altered"
    if head.get("count") != count or head.get("mac") != last_mac:
        return False, (
            f"truncation: head anchors {head.get('count')} records ending seq {head.get('seq')}, "
            f"log has {count} records"
        )
    return True, f"OK: {count} records, chain and head verified"
