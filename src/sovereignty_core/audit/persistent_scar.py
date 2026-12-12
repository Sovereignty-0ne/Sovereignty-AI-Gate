"""Durable, fail-closed JSONL persistence for the device-signed SCAR ledger.

The RootOfTrust is injected by the caller. This module never creates, exports,
or persists private key material. Durability does not imply hardware-backed
key custody; that property belongs to the configured TrustBackend.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import stat
from pathlib import Path
from typing import Any

from sia.utils.canonical import canonical_bytes
from sovereignty_core.audit.scar import (
    GENESIS_EVENT_HASH,
    SCARActor,
    SCAREvent,
    SCARLedger,
    SCARLedgerError,
)
from sovereignty_core.identity.root_of_trust import RootOfTrust


class PersistentSCARLedgerError(SCARLedgerError):
    """Raised when durable SCAR storage cannot be safely read or updated."""


class PersistentSCARLedger:
    """Append-only, fsync-backed SCAR JSONL ledger bound to an injected root.

    A stable RootOfTrust backend must be supplied by the device integration.
    Reopening the file with a different root correctly fails signature checks.
    A separate lock file serializes writers across processes. Each append is
    one canonical JSON line; a torn line is detected and causes fail-closed
    startup rather than silent truncation or repair.
    """

    MAX_LEDGER_BYTES = 64 * 1024 * 1024
    MAX_EVENT_BYTES = 1024 * 1024

    def __init__(
        self,
        *,
        identity_id: str,
        root_of_trust: RootOfTrust,
        storage_path: str | os.PathLike[str],
    ) -> None:
        if not isinstance(identity_id, str) or not identity_id:
            raise ValueError("Persistent SCAR requires a non-empty identity_id")
        if not isinstance(root_of_trust, RootOfTrust):
            raise TypeError("root_of_trust must be a RootOfTrust instance")
        if not hasattr(os, "O_NOFOLLOW"):
            raise PersistentSCARLedgerError("platform lacks O_NOFOLLOW; refusing unsafe SCAR file access")
        self._identity_id = identity_id
        self._root = root_of_trust
        self._path = Path(storage_path).expanduser()
        if not self._path.is_absolute():
            raise ValueError("storage_path must be absolute")
        parent = self._path.parent
        parent_info = parent.lstat()
        if not stat.S_ISDIR(parent_info.st_mode) or stat.S_ISLNK(parent_info.st_mode):
            raise PersistentSCARLedgerError("SCAR parent path must be a real directory")
        if self._path.exists() and self._path.is_symlink():
            raise PersistentSCARLedgerError("SCAR ledger path must not be a symlink")
        self._lock_path = self._path.with_name(self._path.name + ".lock")
        self._ledger = SCARLedger(identity_id=identity_id, root_of_trust=root_of_trust)
        self._reload_locked()

    @property
    def identity_id(self) -> str:
        return self._identity_id

    @property
    def device_id(self) -> str:
        return self._root.identity.identity_id

    @property
    def events(self) -> tuple[SCAREvent, ...]:
        return self._ledger.events

    def append_event(
        self,
        event_type: str,
        *,
        actor: SCARActor | str,
        capability_id: str | None = None,
        memory_hash: str | None = None,
        metadata: dict[str, Any] | None = None,
        timestamp: str | None = None,
    ) -> SCAREvent:
        with self._writer_lock():
            self._reload_locked()
            event = self._ledger.append_event(
                event_type,
                actor=actor,
                capability_id=capability_id,
                memory_hash=memory_hash,
                metadata=metadata,
                timestamp=timestamp,
            )
            line = canonical_bytes(event.to_dict()) + b"\n"
            if len(line) > self.MAX_EVENT_BYTES:
                raise PersistentSCARLedgerError("SCAR event exceeds maximum serialized size")
            fd = self._open_ledger_for_append()
            try:
                view = memoryview(line)
                while view:
                    written = os.write(fd, view)
                    if written <= 0:
                        raise OSError("short write while appending SCAR event")
                    view = view[written:]
                os.fsync(fd)
            except Exception as exc:
                # A partial append is intentionally not truncated: the next
                # read detects it and blocks. Recovery requires owner review.
                raise PersistentSCARLedgerError(
                    "SCAR append failed; inspect ledger tail before any retry"
                ) from exc
            finally:
                os.close(fd)
            return event

    def verify_integrity(self) -> bool:
        return self._ledger.verify_integrity()

    def verify_event(self, event: SCAREvent) -> bool:
        """Independently verify one event against this configured root."""
        if not isinstance(event, SCAREvent) or event.identity_id != self._identity_id:
            return False
        document = event.signing_document()
        if not self._root.verify_signature(canonical_bytes(document), event.signature):
            return False
        expected_hash = hashlib.sha3_512(
            canonical_bytes({**document, "signature": event.signature})
        ).hexdigest()
        return event.event_hash == expected_hash

    def export_audit_bundle(self) -> dict[str, Any]:
        return self._ledger.export_audit_bundle()

    def _writer_lock(self):
        class Lock:
            def __init__(self, path: Path):
                self.path = path
                self.fd: int | None = None

            def __enter__(self):
                flags = os.O_CREAT | os.O_RDWR
                flags |= os.O_NOFOLLOW
                self.fd = os.open(self.path, flags, 0o600)
                info = os.fstat(self.fd)
                if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) & 0o077:
                    os.close(self.fd)
                    self.fd = None
                    raise PersistentSCARLedgerError(
                        "SCAR lock must be a private regular file (mode 0600 or stricter)"
                    )
                fcntl.flock(self.fd, fcntl.LOCK_EX)
                return self

            def __exit__(self, exc_type, exc, tb):
                if self.fd is not None:
                    fcntl.flock(self.fd, fcntl.LOCK_UN)
                    os.close(self.fd)
                    self.fd = None
        return Lock(self._lock_path)

    def _open_ledger_for_append(self) -> int:
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT
        flags |= os.O_NOFOLLOW
        fd = os.open(self._path, flags, 0o600)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) & 0o077:
            os.close(fd)
            raise PersistentSCARLedgerError(
                "SCAR ledger must be a private regular file (mode 0600 or stricter)"
            )
        return fd

    def _reload_locked(self) -> None:
        try:
            flags = os.O_RDONLY | os.O_NOFOLLOW
            fd = os.open(self._path, flags)
        except FileNotFoundError:
            self._ledger = SCARLedger(identity_id=self._identity_id, root_of_trust=self._root)
            return
        except OSError as exc:
            if exc.errno in (getattr(os, "ELOOP", 40),):
                raise PersistentSCARLedgerError("SCAR ledger symlink rejected") from exc
            raise
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise PersistentSCARLedgerError("SCAR ledger must be a regular file")
            if stat.S_IMODE(info.st_mode) & 0o077:
                raise PersistentSCARLedgerError("SCAR ledger permissions must be 0600 or stricter")
            if info.st_size > self.MAX_LEDGER_BYTES:
                raise PersistentSCARLedgerError("SCAR ledger exceeds maximum size")
            chunks: list[bytes] = []
            remaining = self.MAX_LEDGER_BYTES + 1
            while remaining:
                chunk = os.read(fd, min(65536, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            raw = b"".join(chunks)
            if len(raw) > self.MAX_LEDGER_BYTES:
                raise PersistentSCARLedgerError("SCAR ledger exceeds maximum size")
        finally:
            os.close(fd)

        restored: list[SCAREvent] = []
        if raw:
            if not raw.endswith(b"\n"):
                raise PersistentSCARLedgerError("SCAR ledger has an incomplete trailing record")
            for number, line in enumerate(raw.splitlines(), start=1):
                if not line or len(line) > self.MAX_EVENT_BYTES:
                    raise PersistentSCARLedgerError(f"invalid SCAR record at line {number}")
                try:
                    item = json.loads(line)
                    expected = {
                        "sequence", "event_id", "event_type", "timestamp",
                        "identity_id", "actor", "capability_id", "memory_hash",
                        "previous_event_hash", "signature", "event_hash", "metadata",
                    }
                    if set(item) != expected:
                        raise ValueError("unexpected SCAR event fields")
                    event = SCAREvent(
                        sequence=item["sequence"],
                        event_id=item["event_id"],
                        event_type=item["event_type"],
                        timestamp=item["timestamp"],
                        identity_id=item["identity_id"],
                        actor=SCARActor(item["actor"]),
                        capability_id=item["capability_id"],
                        memory_hash=item["memory_hash"],
                        previous_event_hash=item["previous_event_hash"],
                        signature=item["signature"],
                        event_hash=item["event_hash"],
                        metadata=item["metadata"],
                    )
                except Exception as exc:
                    raise PersistentSCARLedgerError(
                        f"invalid SCAR record at line {number}"
                    ) from exc
                restored.append(event)

        ledger = SCARLedger(identity_id=self._identity_id, root_of_trust=self._root)
        ledger._events = restored
        if not ledger.verify_integrity():
            raise PersistentSCARLedgerError(
                "SCAR history failed sequence, hash-chain, identity, or signature verification"
            )
        self._ledger = ledger
