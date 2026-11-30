"""QARMR mixnet unit tests -- fixed-size packet invariants (Path A).

Exercises qarmr and qarmrlite.py (both 8192-byte fixed packets):
  pack -> process_hop -> verify_hybrid_signature round-trip,
  replay rejection, non-8192 rejection, non-zero trailing padding rejection,
  oversized payload rejection.

Run from the repo root:
  python3 -m unittest discover -s tests/unit -t . -v
"""
import importlib.util
import os
import sys
import unittest
from importlib.machinery import SourceFileLoader
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import qarmrlite


def _load_extensionless(name, path):
    loader = SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_file_location(name, str(path), loader=loader)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


qarmr = _load_extensionless("qarmr", REPO_ROOT / "qarmr")

MODULES = (("qarmr", qarmr), ("qarmrlite", qarmrlite))


class MixnetFixedSizeTests(unittest.TestCase):
    def test_packet_size_constant(self):
        for label, mod in MODULES:
            with self.subTest(module=label):
                self.assertEqual(mod.PACKET_SIZE_LIMIT, 8192)

    def test_round_trip_two_hops(self):
        for label, mod in MODULES:
            with self.subTest(module=label):
                pkt = mod.create_qarmr_onion_packet(
                    sender="alice",
                    payload=b"hello-qarmr",
                    hops=[b"node-a", b"node-b"],
                )
                self.assertEqual(len(pkt), 8192)
                node_a = mod.Node(b"node-a")
                nxt, pkt2, final = mod.process_hop(node_a, pkt)
                self.assertEqual(nxt, b"node-b")
                self.assertFalse(final)
                self.assertEqual(len(pkt2), 8192)
                node_b = mod.Node(b"node-b")
                nxt2, pkt3, final2 = mod.process_hop(node_b, pkt2)
                self.assertTrue(final2)
                sender, payload = mod.verify_hybrid_signature(pkt3)
                self.assertEqual(sender, "alice")
                self.assertEqual(payload, b"hello-qarmr")

    def test_non_8192_rejected(self):
        for label, mod in MODULES:
            with self.subTest(module=label):
                pkt = mod.create_qarmr_onion_packet(
                    sender="alice", payload=b"hi", hops=[b"node-a"],
                )
                short = pkt[:100]
                node_a = mod.Node(b"node-a")
                with self.assertRaises(ValueError):
                    mod.process_hop(node_a, short)
                with self.assertRaises(ValueError):
                    mod.verify_hybrid_signature(short)

    def test_nonzero_trailing_padding_rejected(self):
        for label, mod in MODULES:
            with self.subTest(module=label):
                pkt = mod.create_qarmr_onion_packet(
                    sender="alice", payload=b"hi", hops=[b"node-a"],
                )
                tampered = bytearray(pkt)
                tampered[8100] = 0x01
                with self.assertRaises(ValueError):
                    mod.verify_hybrid_signature(bytes(tampered))

    def test_replay_rejected(self):
        for label, mod in MODULES:
            with self.subTest(module=label):
                cache = mod.EpochReplayCache()
                mid = os.urandom(mod.MSG_ID_LEN)
                self.assertFalse(cache.is_replayed_and_add(mid))
                self.assertTrue(cache.is_replayed_and_add(mid))

    def test_oversized_payload_rejected(self):
        for label, mod in MODULES:
            with self.subTest(module=label):
                with self.assertRaises(ValueError):
                    mod.create_qarmr_onion_packet(
                        sender="alice",
                        payload=b"x" * (mod.MAX_PAYLOAD_SIZE + 1),
                        hops=[b"node-a"],
                    )


if __name__ == "__main__":
    unittest.main()
