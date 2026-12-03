#!/usr/bin/env python3
"""Inspect com/movingshop classes in unpacked DEX and pinpoint exact moov/mdat encryption edges."""

from __future__ import annotations

import math
import struct
import zipfile
from pathlib import Path

DEX_PATH = Path(
    r"D:\Work\SandBox2\输入资料\com.movingshop.lockbox.lockbox\20261203_131359_p8633\dump_8557548_e0f1bbf4_a618771cdfd0ba3e.dex"
)
LB_PATH = Path(r"D:\Work\SandBox2\输入资料\SandBox02.lb")
DEMO_LB = Path(r"D:\Work\SandBox2\分析\40_中间产物\apk_extracted\assets\flutter_assets\assets\demo.lb")
LOG_PATH = Path(r"D:\Work\SandBox2\分析\60_日志\06_dex_classes_and_mp4_edge.txt")


def hexdump(data: bytes, base_offset: int = 0) -> list[str]:
    lines: list[str] = []
    for i in range(0, len(data), 16):
        chunk = data[i : i + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        asc_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"{base_offset + i:06x}: {hex_part:<47}  {asc_part}")
    return lines


def read_uleb128(buf: bytes, off: int) -> tuple[int, int]:
    result = 0
    shift = 0
    pos = off
    while True:
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            break
        shift += 7
    return result, pos - off


def inspect_dex(lines: list[str]) -> None:
    dex = DEX_PATH.read_bytes()
    str_ids_size, str_ids_off, type_ids_size, type_ids_off = struct.unpack_from("<IIII", dex, 56)
    lines.append(f"=== UNPACKED DEX CLASS & KEYWORD SCAN ({len(dex)} B, strings={str_ids_size}, types={type_ids_size}) ===")

    def get_string(idx: int) -> str:
        sdata_off = struct.unpack_from("<I", dex, str_ids_off + idx * 4)[0]
        _, n = read_uleb128(dex, sdata_off)
        start = sdata_off + n
        end = dex.find(b"\x00", start)
        return dex[start:end].decode("utf-8", errors="replace")

    app_types = []
    for i in range(type_ids_size):
        desc_idx = struct.unpack_from("<I", dex, type_ids_off + i * 4)[0]
        desc = get_string(desc_idx)
        if any(k in desc.lower() for k in ("movingshop", "lockbox", "blkj", "secshell")):
            app_types.append(desc)
    lines.append(f"App/LockBox/Blkj types ({len(app_types)}):")
    for t in sorted(set(app_types)):
        lines.append(f"  {t}")

    interesting_strs = []
    for i in range(str_ids_size):
        s = get_string(i)
        if any(k in s.lower() for k in ("blkj_core", "blkj_state", "lockbox", ".lb", "memory_integrity", "readstatenative", "auditruntime", "codedigest")):
            if len(s) <= 180 and not s.startswith("L"):
                interesting_strs.append(s)
    lines.append(f"Interesting app strings ({len(interesting_strs)}):")
    for s in sorted(set(interesting_strs))[:100]:
        lines.append(f"  {s}")


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def inspect_mp4_edge(path: Path, entry_name: str, lines: list[str]) -> None:
    lines.append(f"=== EXACT MOOV EDGE & MDAT SAMPLING: {path.name} :: {entry_name} ===")
    with zipfile.ZipFile(path, "r") as zf:
        info = zf.getinfo(entry_name)
    with path.open("rb") as fh:
        fh.seek(info.header_offset)
        _, _, _, _, _, _, _, csize, _, nlen, elen = struct.unpack("<4sHHHHHIIIHH", fh.read(30))
        data_start = info.header_offset + 30 + nlen + elen
        pos = data_start
        end = data_start + csize
        moov_start = 0
        moov_len = 0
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
                moov_start = pos + hdr
                moov_len = bsize - hdr
            elif btype == b"mdat":
                mdat_start = pos + hdr
                mdat_len = bsize - hdr
            pos += bsize

        # Dump moov payload bytes 0x360 .. 0x420 (file offset rel to mp4 start = +0x28)
        fh.seek(moov_start + 0x360)
        lines.append("  moov payload [0x360..0x420] (note: MP4 file offset = moov_rel + 0x28):")
        lines.extend("    " + l for l in hexdump(fh.read(0xC0), 0x360))

        # Check mdat for plausible AVCC NAL unit headers (4-byte length + NAL byte 0x65/0x41/0x67/0x68/0x06/0x21/0x25)
        # Also sample 1KB blocks across mdat
        lines.append(f"  mdat payload size={mdat_len} (0x{mdat_len:x}), sampling across file:")
        offsets = [0, 0x300, 0x400, 0x1000, 0x10000, 0x40000, 0x100000, mdat_len // 2, max(0, mdat_len - 0x4000), max(0, mdat_len - 0x400)]
        for off in offsets:
            if off + 64 <= mdat_len:
                fh.seek(mdat_start + off)
                blk = fh.read(min(4096, mdat_len - off))
                lines.append(f"    mdat+0x{off:08x}: ent={shannon_entropy(blk):.3f} zeros={blk.count(0):4d} head={blk[:16].hex()}")


def main() -> None:
    lines: list[str] = []
    inspect_dex(lines)
    lines.append("")
    inspect_mp4_edge(LB_PATH, "2026专升本-通版-英语-预科-第09章 动词-第06节 情态动词.mp4", lines)
    lines.append("")
    inspect_mp4_edge(DEMO_LB, "社交软件操作流程.mp4", lines)
    output = "\n".join(lines) + "\n"
    LOG_PATH.write_text(output, encoding="utf-8")
    print(output)


if __name__ == "__main__":
    main()
