import os
import struct
import unittest
from importlib.machinery import SourceFileLoader
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
qarke = SourceFileLoader("qarke_cli", str(REPO_ROOT / "qarke")).load_module()


class TestQarkeNegativeWire(unittest.TestCase):
    def test_truncated_header_rejected(self) -> None:
        for raw in (b"", b"\x00", b"\x00\x00", b"\x00\x00\x00"):
            with self.assertRaises(ValueError):
                qarke._dec(raw)

    def test_truncated_payload_rejected(self) -> None:
        wire = struct.pack(">I", 32) + (b"\xaa" * 31)
        with self.assertRaises(ValueError):
            qarke._dec(wire)

    def test_trailing_padding_rejected(self) -> None:
        valid = qarke._enc(b"QARKE-NO-PAD")
        for pad_len in (1, 4, 16, 8192):
            with self.assertRaises(ValueError):
                qarke._dec(valid + (b"\x00" * pad_len))

    def test_random_corrupt_frames_never_crash(self) -> None:
        for i in range(500):
            blob = os.urandom(i % 96)
            try:
                out = qarke._dec(blob)
                self.assertEqual(len(blob), 4 + len(out))
            except ValueError:
                pass


if __name__ == "__main__":
    unittest.main()
