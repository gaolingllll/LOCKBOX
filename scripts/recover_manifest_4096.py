#!/usr/bin/env python3
"""Recover the 4096-byte repeating keystream and full plaintext of SandBox02.lb manifest.files."""

from __future__ import annotations

import base64
import json
from pathlib import Path

SB_MANIFEST = Path(r"D:\Work\SandBox2\分析\40_中间产物\sandbox02_manifest.json")
OUT_JSON = Path(r"D:\Work\SandBox2\分析\40_中间产物\sandbox02_files_recovered.json")
OUT_KS = Path(r"D:\Work\SandBox2\分析\40_中间产物\sandbox02_manifest_keystream_4096.bin")
LOG_PATH = Path(r"D:\Work\SandBox2\分析\60_日志\08_manifest_recovery.txt")

# Strict JSON body charset (for blocks 1..118, which are numeric arrays/objects)
NUMERIC_JSON = set(b"0123456789,[]{}:\"' \r\n\t.-+")
BROAD_JSON = set(range(0x20, 0x7F)) | {0x09, 0x0A, 0x0D}
# Character weights favoring digits/commas/brackets in a huge numeric segment table
WEIGHTS = {b: 1.0 for b in BROAD_JSON}
for b in b"0123456789":
    WEIGHTS[b] = 10.0
for b in b",:[]{} \"":
    WEIGHTS[b] = 8.0
for b in b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_-./":
    WEIGHTS[b] = 3.0


def main() -> None:
    meta = json.loads(SB_MANIFEST.read_text(encoding="utf-8"))
    raw = base64.b64decode(meta["files"])
    n = len(raw)
    period = 4096
    num_blocks = (n + period - 1) // period

    lines: list[str] = [
        f"=== MANIFEST.FILES RECOVERY (len={n}, period={period}, blocks={num_blocks}) ==="
    ]

    keystream = bytearray(period)
    ambiguous: list[tuple[int, list[tuple[int, float]]]] = []
    no_strict: list[int] = []

    for j in range(period):
        col_tail = [raw[j + b * period] for b in range(1, num_blocks) if j + b * period < n]
        col_all = [raw[j]] + col_tail

        # First try strict NUMERIC_JSON on col_tail
        cands = []
        for k in range(256):
            if all((c ^ k) in NUMERIC_JSON for c in col_tail):
                score = sum(WEIGHTS[c ^ k] for c in col_tail)
                cands.append((k, score))
        if not cands:
            no_strict.append(j)
            for k in range(256):
                if all((c ^ k) in BROAD_JSON for c in col_tail):
                    score = sum(WEIGHTS[c ^ k] for c in col_tail)
                    cands.append((k, score))
        if not cands:
            # Fallback: maximize BROAD_JSON count across col_all
            best = max(range(256), key=lambda k: sum(WEIGHTS.get(c ^ k, -20.0) for c in col_all))
            cands = [(best, 0.0)]

        cands.sort(key=lambda x: x[1], reverse=True)
        keystream[j] = cands[0][0]
        if len(cands) > 1:
            ambiguous.append((j, cands))

    lines.append(f"Columns without strict numeric-JSON match: {len(no_strict)} -> {no_strict[:20]}")
    lines.append(f"Columns with >1 candidate: {len(ambiguous)}")
    for j, cands in ambiguous[:30]:
        sample_opts = [(hex(k), chr(raw[j + period] ^ k), round(sc, 1)) for k, sc in cands[:4]]
        lines.append(f"  col {j}: {sample_opts}")

    pt = bytes(raw[i] ^ keystream[i % period] for i in range(n))
    OUT_KS.write_bytes(bytes(keystream))

    # Decode preview
    head_txt = pt[:1200].decode("utf-8", errors="replace")
    mid_txt = pt[4096:4600].decode("utf-8", errors="replace")
    tail_txt = pt[-800:].decode("utf-8", errors="replace")
    lines.append("")
    lines.append("--- RECOVERED HEAD (first 1200 bytes) ---")
    lines.append(head_txt)
    lines.append("")
    lines.append("--- RECOVERED BLOCK 1 START (offset 4096..4600) ---")
    lines.append(mid_txt)
    lines.append("")
    lines.append("--- RECOVERED TAIL (last 800 bytes) ---")
    lines.append(tail_txt)

    # Validate JSON
    lines.append("")
    try:
        pt_text = pt.decode("utf-8")
        parsed = json.loads(pt_text)
        OUT_JSON.write_text(pt_text, encoding="utf-8")
        lines.append(f"JSON VALIDATION: SUCCESS! type={type(parsed).__name__}, len={len(parsed)}")
        if isinstance(parsed, list) and parsed:
            entry = parsed[0]
            lines.append(f"Entry[0] keys: {list(entry.keys()) if isinstance(entry, dict) else type(entry)}")
            if isinstance(entry, dict):
                for k, v in entry.items():
                    if isinstance(v, list):
                        lines.append(f"  {k}: list(len={len(v)}), first 5={v[:5]}, last 3={v[-3:]}")
                    else:
                        lines.append(f"  {k}: {v!r}")
    except Exception as exc:
        lines.append(f"JSON VALIDATION FAILED: {type(exc).__name__}: {exc}")
        OUT_JSON.write_bytes(pt)

    out = "\n".join(lines) + "\n"
    LOG_PATH.write_text(out, encoding="utf-8")
    print(out)


if __name__ == "__main__":
    main()
