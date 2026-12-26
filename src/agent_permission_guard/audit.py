"""Tamper-evident, hash-chained audit log (JSON Lines).

Each entry commits to the previous entry's hash::

    hash = SHA-256(canonical_json({seq, timestamp, event, prev_hash}))

Editing, deleting or reordering any historical entry breaks every hash
after it, and :func:`verify_chain` reports exactly where.  This gives
*tamper evidence*, not tamper proofing: an attacker who can rewrite the
whole file can recompute the whole chain.  Real deployments should anchor
the head hash somewhere the agent cannot reach (see docs/threat-model.md).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .errors import AuditError

GENESIS_HASH = "0" * 64
_ENTRY_KEYS = {"seq", "timestamp", "event", "prev_hash", "hash"}


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_hash(seq: int, timestamp: str, event: Any, prev_hash: str) -> str:
    payload = {"seq": seq, "timestamp": timestamp, "event": event, "prev_hash": prev_hash}
    return hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def read_entries(path: str | Path) -> list[dict[str, Any]]:
    """Parse every line; raises AuditError on malformed JSON or shape."""
    path = Path(path)
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise AuditError(f"cannot read audit log {path}: {exc.strerror or exc}") from exc
    entries: list[dict[str, Any]] = []
    for number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError as exc:
            raise AuditError(f"{path}:{number}: not valid JSON: {exc}") from exc
        if not isinstance(entry, dict) or set(entry) != _ENTRY_KEYS:
            raise AuditError(
                f"{path}:{number}: entry must be an object with keys "
                f"{', '.join(sorted(_ENTRY_KEYS))}"
            )
        entries.append(entry)
    return entries


def append_entry(
    path: str | Path, event: dict[str, Any], *, timestamp: str | None = None
) -> dict[str, Any]:
    """Append one event, chaining it to the current head.

    The existing log is verified first: appending to a broken chain would
    launder tampered history into a longer, plausible-looking log.
    """
    path = Path(path)
    if path.exists() and path.stat().st_size > 0:
        result = verify_chain(path)
        if not result.ok:
            raise AuditError(
                f"refusing to append to {path}: existing chain does not verify "
                f"({'; '.join(result.errors)})"
            )
        entries = read_entries(path)
        seq = entries[-1]["seq"] + 1
        prev_hash = entries[-1]["hash"]
    else:
        seq, prev_hash = 1, GENESIS_HASH
    stamp = timestamp or _now()
    entry = {
        "seq": seq,
        "timestamp": stamp,
        "event": event,
        "prev_hash": prev_hash,
        "hash": compute_hash(seq, stamp, event, prev_hash),
    }
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(_canonical(entry) + "\n")
    except OSError as exc:
        raise AuditError(f"cannot append to audit log {path}: {exc.strerror or exc}") from exc
    return entry


@dataclass(frozen=True)
class VerificationResult:
    ok: bool
    entries_checked: int
    head_hash: str | None
    errors: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "entries_checked": self.entries_checked,
            "head_hash": self.head_hash,
            "errors": list(self.errors),
        }


def verify_chain(path: str | Path) -> VerificationResult:
    """Recompute the whole chain and report every inconsistency found."""
    try:
        entries = read_entries(path)
    except AuditError as exc:
        return VerificationResult(ok=False, entries_checked=0, head_hash=None,
                                  errors=(str(exc),))
    errors: list[str] = []
    prev_hash = GENESIS_HASH
    for expected_seq, entry in enumerate(entries, start=1):
        seq = entry["seq"]
        if seq != expected_seq:
            errors.append(f"entry {expected_seq}: seq is {seq!r}, expected {expected_seq} "
                          "(deleted, inserted or reordered entry?)")
        if entry["prev_hash"] != prev_hash:
            errors.append(f"entry {expected_seq}: prev_hash does not match the "
                          "previous entry's hash")
        recomputed = compute_hash(seq, entry["timestamp"], entry["event"], entry["prev_hash"])
        if recomputed != entry["hash"]:
            errors.append(f"entry {expected_seq}: hash mismatch -- content was modified "
                          "after it was logged")
        prev_hash = entry["hash"] if isinstance(entry["hash"], str) else prev_hash
    return VerificationResult(
        ok=not errors,
        entries_checked=len(entries),
        head_hash=entries[-1]["hash"] if entries else None,
        errors=tuple(errors),
    )
