import struct
import unittest
from importlib.machinery import SourceFileLoader
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
qarke = SourceFileLoader("qarke_cli", str(REPO_ROOT / "qarke")).load_module()


class TestQarkeUnitFraming(unittest.TestCase):
    def test_zero_length_frame_roundtrip(self) -> None:
        wire = qarke._enc(b"")
        self.assertEqual(wire, b"\x00\x00\x00\x00")
        self.assertEqual(qarke._dec(wire), b"")

    def test_variable_unpadded_lengths(self) -> None:
        for size in (1, 16, 255, 1024, 8191, 8192, 8193, 65536):
            payload = bytes((i % 251 for i in range(size)))
            wire = qarke._enc(payload)
            self.assertEqual(len(wire), 4 + size)
            self.assertEqual(struct.unpack(">I", wire[:4])[0], size)
            self.assertEqual(qarke._dec(wire), payload)

    def test_sequential_stream_demux(self) -> None:
        msgs = [b"INIT", b"KEM-TRAIL-2160", b"EPOCH-1", b""]
        stream = b"".join(qarke._enc(m) for m in msgs)
        offset = 0
        decoded = []
        while offset < len(stream):
            (ln,) = struct.unpack(">I", stream[offset : offset + 4])
            frame = stream[offset : offset + 4 + ln]
            decoded.append(qarke._dec(frame))
            offset += 4 + ln
        self.assertEqual(decoded, msgs)


if __name__ == "__main__":
    unittest.main()
