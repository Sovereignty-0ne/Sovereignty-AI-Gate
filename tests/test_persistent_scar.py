from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from sovereignty_core.audit.persistent_scar import (
    PersistentSCARLedger,
    PersistentSCARLedgerError,
)
from sovereignty_core.audit.scar import SCARActor
from sovereignty_core.identity.root_of_trust import RootOfTrust, SoftwareTrustBackend


class PersistentSCARLedgerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "scar.jsonl"
        self.root = RootOfTrust(SoftwareTrustBackend(root_secret=b"persistent-scar-test-root"))
        self.identity = "owner-test-identity"

    def ledger(self) -> PersistentSCARLedger:
        return PersistentSCARLedger(
            identity_id=self.identity,
            root_of_trust=self.root,
            storage_path=self.path,
        )

    def test_append_persists_and_reloads_with_same_root(self) -> None:
        ledger = self.ledger()
        event = ledger.append_event(
            "ULPA_PROVIDER_INVOCATION",
            actor=SCARActor.DEVICE,
            metadata={"input_tokens": 12, "output_tokens": 4},
        )
        self.assertTrue(ledger.verify_event(event))
        reopened = self.ledger()
        self.assertEqual(len(reopened.events), 1)
        self.assertEqual(reopened.events[0].event_hash, event.event_hash)
        self.assertTrue(reopened.verify_integrity())

    def test_append_chain_and_sequence_continue_after_reopen(self) -> None:
        first = self.ledger().append_event("FIRST", actor=SCARActor.DEVICE)
        second_ledger = self.ledger()
        second = second_ledger.append_event("SECOND", actor=SCARActor.DEVICE)
        self.assertEqual(second.sequence, 1)
        self.assertEqual(second.previous_event_hash, first.event_hash)
        self.assertTrue(self.ledger().verify_integrity())

    def test_wrong_root_fails_closed(self) -> None:
        self.ledger().append_event("FIRST", actor=SCARActor.DEVICE)
        other_root = RootOfTrust(SoftwareTrustBackend(root_secret=b"different-test-root"))
        with self.assertRaises(PersistentSCARLedgerError):
            PersistentSCARLedger(
                identity_id=self.identity,
                root_of_trust=other_root,
                storage_path=self.path,
            )

    def test_tampered_event_fails_closed(self) -> None:
        self.ledger().append_event("FIRST", actor=SCARActor.DEVICE)
        item = json.loads(self.path.read_text().strip())
        item["metadata"]["input_tokens"] = 999
        self.path.write_text(json.dumps(item, separators=(",", ":")) + "\n")
        with self.assertRaises(PersistentSCARLedgerError):
            self.ledger()

    def test_incomplete_tail_fails_closed(self) -> None:
        self.ledger().append_event("FIRST", actor=SCARActor.DEVICE)
        with self.path.open("ab") as stream:
            stream.write(b'{"partial":')
        with self.assertRaises(PersistentSCARLedgerError):
            self.ledger()

    def test_symlink_ledger_rejected(self) -> None:
        target = Path(self.temp.name) / "target.jsonl"
        target.write_text("")
        self.path.symlink_to(target)
        with self.assertRaises(PersistentSCARLedgerError):
            self.ledger()

    def test_provider_event_requires_capability(self) -> None:
        with self.assertRaises(Exception):
            self.ledger().append_event("PROVIDER", actor=SCARActor.PROVIDER)

    def test_signature_verifier_rejects_modified_event(self) -> None:
        ledger = self.ledger()
        event = ledger.append_event("FIRST", actor=SCARActor.DEVICE)
        self.assertTrue(ledger.verify_event(event))
        object.__setattr__(event, "signature", "00")
        self.assertFalse(ledger.verify_event(event))


if __name__ == "__main__":
    unittest.main()
