#!/usr/bin/env python3
"""Read-only inspector for SandBox02.lb container structure and lb.apk inventory."""

from __future__ import annotations

import struct
import zipfile
from pathlib import Path

LB_PATH = Path(r"D:\Work\SandBox2\输入资料\SandBox02.lb")
APK_PATH = Path(r"D:\Work\SandBox2\输入资料\lb.apk")
LOG_PATH = Path(r"D:\Work\SandBox2\分析\60_日志\02_lb_and_apk_structure.txt")


def hexdump(data: bytes, base_offset: int = 0) -> list[str]:
    lines: list[str] = []
    for i in range(0, len(data), 16):
        chunk = data[i : i + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        asc_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"{base_offset + i:010x}: {hex_part:<47}  {asc_part}")
    return lines


def inspect_mp4_boxes(fh, start: int, length: int, lines: list[str]) -> None:
    lines.append(f"  [MP4 top-level boxes: range 0x{start:x} .. 0x{start + length:x}, len={length}]")
    pos = start
    end = start + length
    count = 0
    while pos + 8 <= end and count < 64:
        fh.seek(pos)
        head = fh.read(8)
        if len(head) < 8:
            break
        size32, box_type = struct.unpack(">I4s", head)
        header_len = 8
        if size32 == 1:
            ext = fh.read(8)
            if len(ext) < 8:
                lines.append(f"    @0x{pos:x} (rel 0x{pos - start:x}): truncated 64-bit size")
                break
            box_size = struct.unpack(">Q", ext)[0]
            header_len = 16
        elif size32 == 0:
            box_size = end - pos
        else:
            box_size = size32

        type_str = "".join(chr(b) if 32 <= b <= 126 else f"\\x{b:02x}" for b in box_type)
        lines.append(
            f"    box[{count}] @abs=0x{pos:x} rel=0x{pos - start:x} "
            f"type='{type_str}' size={box_size} (0x{box_size:x}) hdr={header_len}"
        )
        if box_size < header_len or pos + box_size > end:
            lines.append("    -> invalid/out-of-range box size; dumping first 64 bytes at box:")
            fh.seek(pos)
            lines.extend("    " + l for l in hexdump(fh.read(min(64, end - pos)), pos))
            break
        if box_type in (b"ftyp", b"moov", b"free", b"uuid"):
            fh.seek(pos)
            sample = fh.read(min(64, box_size))
            lines.extend("      " + l for l in hexdump(sample, pos))
        pos += box_size
        count += 1
    lines.append(f"  [MP4 walk ended at abs=0x{pos:x}, remaining={end - pos} bytes]")


def inspect_lb(path: Path, lines: list[str]) -> None:
    size = path.stat().st_size
    lines.append(f"=== SANDBOX02.LB STRUCTURE (size={size} / 0x{size:x}) ===")
    with path.open("rb") as fh:
        prefix = fh.read(16)
        lines.append("Prefix first 16 bytes:")
        lines.extend(hexdump(prefix, 0))

        # Walk ZIP local file headers starting at 0x0A
        pos = 0x0A
        idx = 0
        lines.append("")
        lines.append("--- Walking ZIP Local File Headers from 0x0A ---")
        while pos + 30 <= size:
            fh.seek(pos)
            hdr = fh.read(30)
            sig = hdr[:4]
            if sig != b"PK\x03\x04":
                lines.append(f"Stopped local walk at 0x{pos:x}: next 4 bytes = {sig.hex()} ({sig!r})")
                fh.seek(pos)
                lines.extend(hexdump(fh.read(min(128, size - pos)), pos))
                break
            sig, ver, flag, comp, mtime, mdate, crc, csize, usize, nlen, elen = struct.unpack(
                "<4sHHHHHIIIHH", hdr
            )
            name_raw = fh.read(nlen)
            extra = fh.read(elen)
            try:
                name = name_raw.decode("utf-8")
            except UnicodeDecodeError:
                name = name_raw.decode("gbk", errors="replace")
            data_start = pos + 30 + nlen + elen
            lines.append(
                f"Entry[{idx}] @0x{pos:x}: name={name!r} ver={ver} flag=0x{flag:04x} "
                f"comp={comp} crc=0x{crc:08x} csize={csize} usize={usize} "
                f"extra_len={elen} data_start=0x{data_start:x} data_end=0x{data_start + csize:x}"
            )
            if extra:
                lines.append(f"  extra hex: {extra.hex()}")
            if name.lower().endswith(".mp4") and comp == 0:
                inspect_mp4_boxes(fh, data_start, csize, lines)
            elif csize <= 4096:
                fh.seek(data_start)
                payload = fh.read(csize)
                lines.append(f"  small payload ({len(payload)} bytes):")
                lines.extend("  " + l for l in hexdump(payload[:256], data_start))
            else:
                fh.seek(data_start)
                sample = fh.read(128)
                lines.append("  payload first 128 bytes:")
                lines.extend("  " + l for l in hexdump(sample, data_start))

            if flag & 0x08:
                lines.append("  [WARNING] data descriptor flag (bit 3) set; csize in header may be 0")
                break
            pos = data_start + csize
            idx += 1

        # Inspect tail of file (last 1024 bytes) and search for PK signatures in last 1 MB
        lines.append("")
        lines.append("--- Tail Signatures (last 1 MB scan for PK\\x01\\x02 and PK\\x05\\x06) ---")
        tail_scan_len = min(1024 * 1024, size)
        tail_start = size - tail_scan_len
        fh.seek(tail_start)
        tail_buf = fh.read(tail_scan_len)
        for label, marker in (("CD PK\\x01\\x02", b"PK\x01\x02"), ("EOCD PK\\x05\\x06", b"PK\x05\x06"), ("LFH PK\\x03\\x04", b"PK\x03\x04")):
            hits: list[int] = []
            start_find = 0
            while True:
                found = tail_buf.find(marker, start_find)
                if found == -1:
                    break
                hits.append(tail_start + found)
                start_find = found + 4
                if len(hits) >= 20:
                    break
            lines.append(f"  {label}: {len(hits)} hits -> {[hex(h) for h in hits]}")

        lines.append("")
        lines.append("--- File Last 256 Bytes ---")
        last_start = max(0, size - 256)
        fh.seek(last_start)
        lines.extend(hexdump(fh.read(size - last_start), last_start))

    # Try Python zipfile directly
    lines.append("")
    lines.append("--- Python zipfile.ZipFile Direct Read ---")
    try:
        with zipfile.ZipFile(path, "r") as zf:
            lines.append(f"ZipFile opened OK! comment={zf.comment!r}, entries={len(zf.infolist())}")
            for info in zf.infolist():
                lines.append(
                    f"  CD entry: {info.filename!r} flag=0x{info.flag_bits:04x} "
                    f"comp={info.compress_type} csize={info.compress_size} usize={info.file_size} "
                    f"crc=0x{info.CRC:08x} hdr_off=0x{info.header_offset:x}"
                )
    except Exception as exc:
        lines.append(f"ZipFile failed: {type(exc).__name__}: {exc}")


def inspect_apk(apk_path: Path, lines: list[str]) -> None:
    lines.append("")
    lines.append(f"=== LB.APK INVENTORY ({apk_path.stat().st_size} bytes) ===")
    with zipfile.ZipFile(apk_path, "r") as zf:
        infos = zf.infolist()
        lines.append(f"Total entries: {len(infos)}")
        groups: dict[str, int] = {}
        interesting: list[zipfile.ZipInfo] = []
        for info in infos:
            top = info.filename.split("/", 1)[0] if "/" in info.filename else "<root>"
            groups[top] = groups.get(top, 0) + 1
            if top in ("<root>", "lib", "assets", "META-INF") or info.filename.endswith((".dex", ".so", ".json", ".bin", ".dat", ".key", ".pem")):
                interesting.append(info)
        lines.append("Top-level directory counts: " + ", ".join(f"{k}={v}" for k, v in sorted(groups.items())))
        lines.append("--- Interesting entries (root, lib, assets, META-INF, dex/so/data) ---")
        for info in interesting:
            if info.filename.startswith("META-INF/") and info.filename.endswith((".version", ".kotlin_module")):
                continue
            lines.append(f"  {info.file_size:10d}  (c={info.compress_size:10d})  {info.filename}")


def main() -> None:
    lines: list[str] = []
    inspect_lb(LB_PATH, lines)
    inspect_apk(APK_PATH, lines)
    output = "\n".join(lines) + "\n"
    LOG_PATH.write_text(output, encoding="utf-8")
    print(output)


if __name__ == "__main__":
    main()
