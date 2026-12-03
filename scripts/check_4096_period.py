#!/usr/bin/env python3
"""Verify whether SandBox02.lb and demo.lb manifests/files exhibit the 4096-byte AES-CTR keystream period."""

from __future__ import annotations

import base64
import json
import zipfile
from pathlib import Path

SB_MANIFEST = Path(r"D:\Work\SandBox2\分析\40_中间产物\sandbox02_manifest.json")
DEMO_MANIFEST = Path(r"D:\Work\SandBox2\分析\40_中间产物\demo_manifest.json")
DEMO_LB = Path(r"D:\Work\SandBox2\分析\40_中间产物\apk_extracted\assets\flutter_assets\assets\demo.lb")
LOG_PATH = Path(r"D:\Work\SandBox2\分析\60_日志\07_period_4096_check.txt")


def test_period(label: str, raw: bytes, lines: list[str], periods=(4096, 2048, 8192)) -> None:
    lines.append(f"=== PERIOD CHECK: {label} (len={len(raw)} B) ===")
    for p in periods:
        if len(raw) <= p:
            lines.append(f"  period={p}: skipped (len <= {p})")
            continue
        n = len(raw) - p
        msb0 = 0
        zeros = 0
        printable_xor = 0
        for a, b in zip(raw[:n], raw[p:]):
            x = a ^ b
            if (x & 0x80) == 0:
                msb0 += 1
            if x == 0:
                zeros += 1
            if x < 0x40:
                printable_xor += 1
        lines.append(
            f"  period={p:5d} (pairs={n:6d}): "
            f"MSB0={msb0/n*100:6.2f}% (rand=50.00%)  "
            f"ZERO={zeros/n*100:6.2f}% (rand=0.39%)  "
            f"XOR<0x40={printable_xor/n*100:6.2f}% (rand=25.00%)"
        )
    # Also check prefix/shift: maybe raw has a 16-byte IV prepended? Wait: shifting by any offset doesn't change period=4096!
    # Check first 64 bytes of raw ^ raw[4096:4160]
    if len(raw) > 4096 + 64:
        x64 = bytes(a ^ b for a, b in zip(raw[:64], raw[4096:4160]))
        lines.append(f"  raw[0:32] ^ raw[4096:4128] hex: {x64[:32].hex()}")
        lines.append(f"  raw[32:64]^ raw[4128:4160] hex: {x64[32:64].hex()}")
        # Check if raw starts with 16B IV or 0B header: compare MSB0 of [0..16] vs [16..64]
        msb0_first16 = sum(1 for x in x64[:16] if (x & 0x80) == 0)
        msb0_next48 = sum(1 for x in x64[16:64] if (x & 0x80) == 0)
        lines.append(f"  [0..16] MSB0={msb0_first16}/16, [16..64] MSB0={msb0_next48}/48")


def main() -> None:
    lines: list[str] = []
    for label, path in (("SandBox02 manifest.files", SB_MANIFEST), ("demo.lb manifest.files", DEMO_MANIFEST)):
        meta = json.loads(path.read_text(encoding="utf-8"))
        raw = base64.b64decode(meta["files"])
        test_period(f"{label} (version={meta.get('version')})", raw, lines)
        lines.append("")

    # Also check demo.lb encrypted PDFs/JPGs to see how many bytes of PDF/JPG are encrypted
    lines.append("=== DEMO.LB PDF/JPG ENCRYPTED RANGE CHECK ===")
    with zipfile.ZipFile(DEMO_LB, "r") as zf:
        for info in zf.infolist():
            if info.filename.endswith((".pdf", ".jpg")) and not info.filename.startswith("cover-"):
                data = zf.read(info.filename)
                # Find where plaintext PDF/JPG resumes or check 4096 period on first 16 KB
                lines.append(f"  File: {info.filename} ({len(data)} B)")
                # Look for common PDF markers ('obj', 'endobj', 'stream', 'xref', '/Type')
                for marker in (b"%PDF", b"obj", b"endobj", b"stream", b"/Type", b"%%EOF"):
                    idx = data.find(marker)
                    if idx != -1:
                        lines.append(f"    first {marker!r} @ 0x{idx:x} ({idx})")
                if len(data) > 8192:
                    test_period(f"demo {info.filename} first 32KB", data[:32768], lines, periods=(4096,))

    out = "\n".join(lines) + "\n"
    LOG_PATH.write_text(out, encoding="utf-8")
    print(out)


if __name__ == "__main__":
    main()
