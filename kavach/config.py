"""Policy file and catalogue access. Both are re-read when they change on disk, so a running broker picks up
new policy without a restart. Every reload is written to the audit log by the caller."""

from __future__ import annotations

import hashlib
import os
import threading
from pathlib import Path

import yaml

from sentinel_sandbox.catalog import load as load_catalog

DEFAULT_POLICY = Path(__file__).resolve().parent.parent / "policy" / "kavach.yaml"
_lock = threading.Lock()
_state: dict = {"mtime": None, "policy": None, "version": "", "path": None}


def policy_path() -> Path:
    return Path(os.environ.get("KAVACH_POLICY", str(DEFAULT_POLICY)))


def policy() -> tuple[dict, str, bool]:
    """(policy, version hash, reloaded_now). An invalid edit keeps the last good policy."""
    path = policy_path()
    mtime = path.stat().st_mtime_ns
    with _lock:
        if _state["mtime"] == mtime and _state["path"] == path:
            return _state["policy"], _state["version"], False
        raw = path.read_bytes()
        try:
            data = yaml.safe_load(raw)
            _validate(data)
        except Exception:
            if _state["policy"] is None:
                raise
            _state["mtime"] = mtime  # keep the last good version; do not retry every call
            return _state["policy"], _state["version"], False
        first = _state["policy"] is None
        _state.update(mtime=mtime, policy=data, version=hashlib.sha256(raw).hexdigest()[:12], path=path)
        return data, _state["version"], not first


def _validate(data: dict) -> None:
    for key in ("agents", "tools", "severity", "organisation"):
        if key not in data:
            raise ValueError(f"policy missing '{key}'")
    for agent, entry in data["agents"].items():
        if not isinstance(entry.get("tools"), list):
            raise TypeError(f"agent {agent}: tools must be a list")


def resources() -> dict:
    return load_catalog("resources").get("resources", {})


def classification(resource: str, pol: dict) -> tuple[str, str, bool]:
    """(level, owner, known) for a resource id; unknown resources get the policy default."""
    entry = resources().get(resource)
    if entry is None:
        return pol["organisation"].get("default_classification", "Internal"), "", False
    return entry.get("classification", "Internal"), str(entry.get("owner", "")), True


def tool_entry(tool: str) -> dict | None:
    return load_catalog("tools").get(tool)
