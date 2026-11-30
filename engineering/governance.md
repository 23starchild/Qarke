# QARKE Engineering & Security Governance (QECM v1.0)

## Locked Protocol Invariants (QARKE v1.5)
- **Wire Framing:** Variable-length, 4-byte big-endian (`uint32 >I`) length prefix, **zero padding**.
- **Frame Sanity Cap:** `4,194,304` bytes (`4 MiB`) maximum payload per frame.
- **AEAD Cipher:** `ChaCha20-Poly1305` (12-byte nonce, 16-byte authentication tag).
- **Hybrid Key Exchange:** `X25519` + `ML-KEM-768` / `ML-KEM-1024`.
- **Hybrid Signatures:** `Ed25519` + `ML-DSA-65`.

## Execution & Safeguard Rules
- Default posture is strictly **read-only**; silent mutation of cryptographic parameters, protocol versions, or source code is forbidden.
- Hostile, fuzz, and resource-exhaustion harnesses require `--authorize-hostile` and bind strictly to `127.0.0.1`, `::1`, or `AF_UNIX`.
- All verification runs emit structured JSON and Markdown evidence under `artifacts/runs/<UTC_TIMESTAMP>/` and update `artifacts/latest`.
