import struct
import unittest
from importlib.machinery import SourceFileLoader
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
qarke = SourceFileLoader("qarke_cli", str(REPO_ROOT / "qarke")).load_module()
MAX_CAP = 4 * 1024 * 1024  # 4,194,304 bytes (4 MiB)


class TestQarkeBoundaryCaps(unittest.TestCase):
    def test_exact_4mib_cap_allowed(self) -> None:
        self.assertEqual(qarke.QARKE_MAX_FRAME_BYTES, MAX_CAP)
        payload = b"\x5a" * MAX_CAP
        wire = qarke._enc(payload)
        self.assertEqual(len(wire), 4 + MAX_CAP)
        self.assertEqual(len(qarke._dec(wire)), MAX_CAP)

    def test_4mib_plus_one_rejected(self) -> None:
        with self.assertRaises(ValueError):
            qarke._enc(b"\x5a" * (MAX_CAP + 1))

        oversized_wire = struct.pack(">I", MAX_CAP + 1) + b"\x00"
        with self.assertRaises(ValueError):
            qarke._dec(oversized_wire)

    def test_uint32_max_allocation_bomb_rejected_immediately(self) -> None:
        header_only = struct.pack(">I", 0xFFFFFFFF)
        with self.assertRaises(ValueError):
            qarke._dec(header_only)

    def test_crypto_tag_invariant(self) -> None:
        self.assertEqual(qarke.QARKE_AEAD_TAG_BYTES, 16)
        self.assertEqual(qarke.QARKE_FRAME_HEADER_BYTES, 4)


if __name__ == "__main__":
    unittest.main()
