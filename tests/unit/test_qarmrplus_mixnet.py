"""QARMR+ mixnet unit tests -- layered-encryption onion (Path A).

Exercises qarmrplus.py (32768-byte fixed packets, v1.0):
  layer encrypt/decrypt round-trip, onion build + full unwrap
  (peel A -> B -> TERMINAL, recover sender + payload), replay
  rejection, too-many-hops rejection, oversized payload rejection,
  randomized packet build.

The module needs the `cryptography` package (X25519, ChaCha20Poly1305,
HKDF). If it is missing the whole module SKIPS instead of failing --
the sweep then reports it as skipped, not broken. ML-KEM is optional
in qarmrplus itself (HAS_MLKEM flag, X25519-only fallback); the blob
length math below reads that flag so the tests run in both modes.

Run from the repo root:
  python3 -m unittest discover -s tests/unit -t . -v
"""
import importlib.util
import os
import struct
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

try:
    import qarmrplus
except ImportError as e:  # cryptography missing in this interpreter
    qarmrplus = None
    _import_error = e
else:
    _import_error = None


def _blob_len(n_layers):
    """Exact encrypted-blob length for n onion layers.

    Inner plaintext is INNER_PAD bytes; each layer adds one HOP_LEN
    next-hop prefix plus the per-layer overhead (32-byte ephemeral X
    pub + 2-byte KEM-ct length + KEM ct + 12-byte nonce + 16-byte
    AEAD tag). KEM ct is 1088 bytes when ML-KEM is active, 0 when
    the X25519-only fallback is in use.
    """
    kem_ct_len = 1088 if qarmrplus.HAS_MLKEM else 0
    overhead = 32 + 2 + kem_ct_len + 12 + 16
    return qarmrplus.INNER_PAD + n_layers * (overhead + qarmrplus.HOP_LEN)


def _make_bundles():
    keys_a, keys_b, keys_t = (
        qarmrplus.QARMRPlusKeys(),
        qarmrplus.QARMRPlusKeys(),
        qarmrplus.QARMRPlusKeys(),
    )
    bundles = {
        b"node-a": keys_a.pub_bundle,
        b"node-b": keys_b.pub_bundle,
        qarmrplus.TERMINAL_HOP: keys_t.pub_bundle,
    }
    return (keys_a, keys_b, keys_t), bundles


@unittest.skipIf(
    qarmrplus is None, "qarmrplus unavailable in this interpreter: %s" % _import_error
)
class QarmrPlusTests(unittest.TestCase):
    def test_packet_size_constant(self):
        self.assertEqual(qarmrplus.PACKET_SIZE_LIMIT, 32768)

    def test_layer_round_trip(self):
        keys = qarmrplus.QARMRPlusKeys()
        x_pub, kem_pub = keys.pub_bundle
        blob = qarmrplus.qarmr_plus_encrypt_layer(x_pub, kem_pub, b"hello-plus")
        self.assertEqual(
            qarmrplus.qarmr_plus_decrypt_layer(keys, blob), b"hello-plus"
        )

    def test_onion_packet_build(self):
        _, bundles = _make_bundles()
        pkt = qarmrplus.create_qarmr_plus_onion_packet(
            "alice", b"hello-plus", [b"node-a", b"node-b"], bundles
        )
        self.assertEqual(len(pkt), 32768)
        self.assertEqual(pkt[0], qarmrplus.QARMR_PLUS_WIRE_VERSION)

    def test_onion_unwrap(self):
        (keys_a, keys_b, keys_t), bundles = _make_bundles()
        pkt = qarmrplus.create_qarmr_plus_onion_packet(
            "alice", b"hello-plus", [b"node-a", b"node-b"], bundles
        )
        blob = pkt[1 + qarmrplus.MSG_ID_LEN : 1 + qarmrplus.MSG_ID_LEN + _blob_len(3)]
        keys = [keys_a, keys_b, keys_t]
        expected_next = [b"node-b", qarmrplus.TERMINAL_HOP, qarmrplus.TERMINAL_HOP]
        cur = blob
        for i, keys_i in enumerate(keys):
            pt = qarmrplus.qarmr_plus_decrypt_layer(keys_i, cur)
            nxt = pt[: qarmrplus.HOP_LEN].rstrip(b"\x00")
            self.assertEqual(nxt, expected_next[i])
            cur = pt[qarmrplus.HOP_LEN :]
        payload_len = struct.unpack("!I", cur[:4])[0]
        sender = cur[4 : 4 + qarmrplus.SENDER_MAX_LEN].rstrip(b"\x00").decode()
        payload = cur[
            4 + qarmrplus.SENDER_MAX_LEN : 4 + qarmrplus.SENDER_MAX_LEN + payload_len
        ]
        self.assertEqual(sender, "alice")
        self.assertEqual(payload, b"hello-plus")

    def test_randomized_packet_build(self):
        keys = {name: qarmrplus.QARMRPlusKeys() for name in (b"p1", b"p2", b"p3", b"p4")}
        bundles = {name: k.pub_bundle for name, k in keys.items()}
        bundles[qarmrplus.TERMINAL_HOP] = qarmrplus.QARMRPlusKeys().pub_bundle
        pkt = qarmrplus.create_randomized_qarmr_plus_packet(
            "alice", b"hello-plus", bundles, num_intermediate=3
        )
        self.assertEqual(len(pkt), 32768)
        self.assertEqual(pkt[0], qarmrplus.QARMR_PLUS_WIRE_VERSION)

    def test_replay_rejected(self):
        cache = qarmrplus.EpochReplayCache()
        digest = os.urandom(32)
        self.assertFalse(cache.is_replayed(digest))
        self.assertTrue(cache.is_replayed(digest))

    def test_too_many_hops_rejected(self):
        hops = [b"h%02d" % i for i in range(11)]
        with self.assertRaises(ValueError):
            qarmrplus.create_qarmr_plus_onion_packet("alice", b"hi", hops, {})

    def test_oversized_payload_rejected(self):
        _, bundles = _make_bundles()
        with self.assertRaises(ValueError):
            qarmrplus.create_qarmr_plus_onion_packet(
                "alice", b"x" * 40000, [b"node-a"], bundles
            )


if __name__ == "__main__":
    unittest.main()
