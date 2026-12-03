#!/usr/bin/env python3
"""Pinpoint MP4/PDF/JPG encryption boundaries in .lb files and scan strings in libblkj_core.so / libapp.so."""

from __future__ import annotations

import math
import re
import struct
import zipfile
from pathlib import Path

LB_PATH = Path(r"D:\Work\SandBox2\输入资料\SandBox02.lb")
DEMO_LB = Path(r"D:\Work\SandBox2\分析\40_中间产物\apk_extracted\assets\flutter_assets\assets\demo.lb")
APK_PATH = Path(r"D:\Work\SandBox2\输入资料\lb.apk")
CORE_SO = Path(r"D:\Work\SandBox2\分析\40_中间产物\apk_extracted\lib\arm64-v8a\libblkj_core.so")
LOG_PATH = Path(r"D:\Work\SandBox2\分析\60_日志\04_crypto_clues.txt")

CORE_EXPORTS = [
    "x08f13dba9e", "x0c61a05aaf", "x15b95f733f", "x18399981c6",
    "x29d0f56686", "x2fdd02bf59", "x45d7352f85", "x4b3d304c27",
    "x5a41c78d09", "x5dc1be0390", "x5fdf5a02f1", "x63fa19b204",
    "x70c960f1d0", "x7195e4c032", "x7ef5b35a50", "x8c4aebc501",
    "x97fa5c0997", "x9ac5329c0f", "xb76ae78e89", "xc11b47608b",
    "xe04ef4bd08", "xe1098615bf",
]


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return ent


def analyze_mp4_moov(path: Path, entry_name: str, lines: list[str]) -> None:
    lines.append(f"=== MOOV BOUNDARY ANALYSIS: {path.name} :: {entry_name} ===")
    with zipfile.ZipFile(path, "r") as zf:
        info = zf.getinfo(entry_name)
        with path.open("rb") as fh:
            fh.seek(info.header_offset)
            _, _, _, _, _, _, _, csize, _, nlen, elen = struct.unpack("<4sHHHHHIIIHH", fh.read(30))
            data_start = info.header_offset + 30 + nlen + elen
            # Find moov and mdat
            pos = data_start
            end = data_start + csize
            moov_data = b""
            mdat_start = 0
            mdat_len = 0
            while pos + 8 <= end:
                fh.seek(pos)
                bsize, btype = struct.unpack(">I4s", fh.read(8))
                hdr = 8
                if bsize == 1:
                    bsize = struct.unpack(">Q", fh.read(8))[0]
                    hdr = 16
                if btype == b"moov":
                    fh.seek(pos + hdr)
                    moov_data = fh.read(bsize - hdr)
                    lines.append(f"  moov payload len = {len(moov_data)} (0x{len(moov_data):x})")
                elif btype == b"mdat":
                    mdat_start = pos + hdr
                    mdat_len = bsize - hdr
                pos += bsize

            # Entropy profile of first 16 KB of moov in 256-byte chunks
            lines.append("  moov entropy by 256B blocks (first 32 blocks = 8192 B):")
            for blk in range(min(32, (len(moov_data) + 255) // 256)):
                chunk = moov_data[blk * 256 : (blk + 1) * 256]
                ent = shannon_entropy(chunk)
                zeros = chunk.count(0)
                lines.append(f"    [0x{blk*256:04x}..0x{blk*256+len(chunk):04x}] ent={ent:.2f} zeros={zeros:3d}")

            # Search MP4 FourCCs inside moov
            lines.append("  Standard MP4 sub-box FourCC occurrences in moov:")
            for tag in (b"mvhd", b"trak", b"tkhd", b"mdia", b"mdhd", b"hdlr", b"minf", b"stbl", b"stsd", b"avc1", b"mp4a", b"stts", b"stss", b"stsc", b"stsz", b"stco", b"co64", b"udta", b"meta"):
                hits = []
                s = 0
                while True:
                    i = moov_data.find(tag, s)
                    if i == -1:
                        break
                    # Check plausible 4-byte size preceding tag
                    prev_sz = struct.unpack_from(">I", moov_data, i - 4)[0] if i >= 4 else -1
                    hits.append(f"0x{i:x}(sz=0x{prev_sz:x})")
                    s = i + 4
                    if len(hits) >= 6:
                        break
                if hits:
                    lines.append(f"    {tag.decode()}: {', '.join(hits)}")

            # Also inspect mdat entropy in 4KB blocks at start, middle, end, and check for H.264/AAC patterns
            if mdat_len > 0:
                lines.append(f"  mdat payload len = {mdat_len} (0x{mdat_len:x})")
                lines.append("  mdat first 48 KB in 4KB blocks (entropy & zero count):")
                fh.seek(mdat_start)
                mdat_head = fh.read(min(49152, mdat_len))
                for blk in range(len(mdat_head) // 4096):
                    c = mdat_head[blk * 4096 : (blk + 1) * 4096]
                    # Check if first 4 bytes look like plausible AVCC NAL length (< 200000)
                    nal_len = struct.unpack_from(">I", c, 0)[0]
                    lines.append(f"    mdat+0x{blk*4096:05x}: ent={shannon_entropy(c):.3f} zeros={c.count(0):4d} u32be={nal_len} head={c[:8].hex()}")


def inspect_demo_other_files(lines: list[str]) -> None:
    lines.append("=== DEMO.LB NON-MP4 ENTRIES FIRST 48 BYTES ===")
    with zipfile.ZipFile(DEMO_LB, "r") as zf:
        for info in zf.infolist():
            if info.filename.endswith((".mp4", "manifest.json")):
                continue
            raw = zf.read(info.filename)
            lines.append(f"  {info.filename} ({len(raw)} B): head={raw[:24].hex()} ascii={raw[:24]!r}")
            lines.append(f"    tail16={raw[-16:].hex()} ent_head4k={shannon_entropy(raw[:4096]):.3f} ent_tail4k={shannon_entropy(raw[-4096:]):.3f}")


def scan_core_so_strings(lines: list[str]) -> None:
    data = CORE_SO.read_bytes()
    lines.append(f"=== LIBBLKJ_CORE.SO STRINGS SCAN ({len(data)} bytes) ===")
    raw_strs = [m.group(0).decode("ascii", errors="ignore") for m in re.finditer(rb"[\x20-\x7e]{5,}", data)]
    lines.append(f"Total ASCII strings (len>=5): {len(raw_strs)}")
    kw = re.compile(
        r"(aes|gcm|ctr|cbc|chacha|poly1305|sha256|sha512|hmac|hkdf|pbkdf|rsa|ed25519|x25519|ecdh|"
        r"openssl|boringssl|mbedtls|sodium|zlib|gzip|zstd|zip|moov|mdat|ftyp|manifest|lockbox|blkj|"
        r"encrypt|decrypt|cipher|nonce|salt|key|iv|token|license|secret|pass|seed|uuid|version|files|"
        r"\.lb|mp4|pdf|jpg|magic|header|chunk|block|range|offset|integrity|hook|frida|xposed|magisk|"
        r"error|fail|invalid|corrupt|expired|device|user|auth|sign|verify)",
        re.IGNORECASE,
    )
    matched = []
    seen = set()
    for s in raw_strs:
        if len(s) > 200 or s.startswith("_Z") or s.startswith("NSt"):
            continue
        if kw.search(s) and s not in seen:
            seen.add(s)
            matched.append(s)
    lines.append(f"Keyword-matched unique strings ({len(matched)}):")
    for s in matched[:250]:
        lines.append(f"  {s}")


def scan_libapp_refs(lines: list[str]) -> None:
    lines.append("=== LIBAPP.SO FFI & LOCKBOX STRING CONTEXT ===")
    with zipfile.ZipFile(APK_PATH, "r") as zf:
        app_bytes = zf.read("lib/arm64-v8a/libapp.so")
    lines.append(f"libapp.so size: {len(app_bytes)} bytes")

    for target in ["libblkj_core", "blkj_core", "blkj_state"] + CORE_EXPORTS:
        tb = target.encode("ascii")
        hits = []
        s = 0
        while True:
            idx = app_bytes.find(tb, s)
            if idx == -1:
                break
            win = app_bytes[max(0, idx - 120) : idx + 160]
            nearby = [m.group(0).decode("ascii", errors="ignore") for m in re.finditer(rb"[\x20-\x7e]{4,}", win)]
            hits.append((idx, nearby))
            s = idx + len(tb)
            if len(hits) >= 3:
                break
        if hits:
            lines.append(f"  MATCH {target!r} ({len(hits)} hits):")
            for idx, nearby in hits:
                lines.append(f"    @0x{idx:x}: {nearby}")
        else:
            lines.append(f"  NO MATCH {target!r}")

    # Also search for key lockbox Dart filenames / class names / routes
    lines.append("  --- Dart package/file URI strings mentioning lockbox / lb / crypto / decrypt / manifest ---")
    uris = sorted(
        set(
            m.group(0).decode("ascii", errors="ignore")
            for m in re.finditer(rb"package:[A-Za-z0-9_./-]{4,120}", app_bytes)
        )
    )
    app_uris = [u for u in uris if any(k in u.lower() for k in ("lockbox", "blkj", "crypto", "encrypt", "decrypt", "vault", "box", "manifest", "cipher", "key", "media", "video", "player"))]
    lines.append(f"  Total package: URIs = {len(uris)}, filtered = {len(app_uris)}")
    for u in app_uris[:150]:
        lines.append(f"    {u}")


def main() -> None:
    lines: list[str] = []
    analyze_mp4_moov(LB_PATH, "2026专升本-通版-英语-预科-第09章 动词-第06节 情态动词.mp4", lines)
    lines.append("")
    analyze_mp4_moov(DEMO_LB, "社交软件操作流程.mp4", lines)
    lines.append("")
    inspect_demo_other_files(lines)
    lines.append("")
    scan_core_so_strings(lines)
    lines.append("")
    scan_libapp_refs(lines)
    output = "\n".join(lines) + "\n"
    LOG_PATH.write_text(output, encoding="utf-8")
    print(output[:12000])
    if len(output) > 12000:
        print(f"\n... [truncated console output; full {len(output)} chars in {LOG_PATH}] ...")


if __name__ == "__main__":
    main()
