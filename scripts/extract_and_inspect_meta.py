#!/usr/bin/env python3
"""Extract key artifacts into intermediate_dir and inspect .lb metadata and ELF64 exports."""

from __future__ import annotations

import base64
import json
import struct
import zipfile
from pathlib import Path

LB_PATH = Path(r"D:\Work\SandBox2\输入资料\SandBox02.lb")
APK_PATH = Path(r"D:\Work\SandBox2\输入资料\lb.apk")
INTER_DIR = Path(r"D:\Work\SandBox2\分析\40_中间产物")
APK_OUT = INTER_DIR / "apk_extracted"
LOG_PATH = Path(r"D:\Work\SandBox2\分析\60_日志\03_meta_and_elf_exports.txt")


def hexdump(data: bytes, base_offset: int = 0) -> list[str]:
    lines: list[str] = []
    for i in range(0, len(data), 16):
        chunk = data[i : i + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        asc_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"{base_offset + i:010x}: {hex_part:<47}  {asc_part}")
    return lines


def summarize_json(obj: object, prefix: str = "", lines: list[str] | None = None, depth: int = 0) -> list[str]:
    if lines is None:
        lines = []
    indent = "  " * depth
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (dict, list)):
                kind = f"dict({len(v)} keys)" if isinstance(v, dict) else f"list({len(v)} items)"
                lines.append(f"{indent}{prefix}{k}: {kind}")
                if depth < 3:
                    if isinstance(v, dict):
                        summarize_json(v, "", lines, depth + 1)
                    elif len(v) > 0:
                        lines.append(f"{indent}  [0]:")
                        summarize_json(v[0], "", lines, depth + 2)
            elif isinstance(v, str) and len(v) > 120:
                extra = ""
                try:
                    dec = base64.b64decode(v, validate=True)
                    extra = f" [valid base64 -> {len(dec)} raw bytes, head={dec[:16].hex()}]"
                except Exception:
                    pass
                lines.append(f"{indent}{prefix}{k}: str(len={len(v)}) {v[:60]!r}...{v[-20:]!r}{extra}")
            else:
                lines.append(f"{indent}{prefix}{k}: {v!r}")
    elif isinstance(obj, list):
        lines.append(f"{indent}list({len(obj)} items)")
        if obj and depth < 3:
            summarize_json(obj[0], "", lines, depth + 1)
    else:
        lines.append(f"{indent}{obj!r}")
    return lines


def inspect_lb_detail(path: Path, label: str, out_manifest: Path, lines: list[str]) -> None:
    size = path.stat().st_size
    lines.append(f"=== LB DETAIL: {label} ({path.name}, {size} bytes) ===")
    with path.open("rb") as fh:
        head32 = fh.read(32)
        lines.append("First 32 bytes:")
        lines.extend(hexdump(head32, 0))
        pk_off = head32.find(b"PK\x03\x04")
        lines.append(f"First PK\\x03\\x04 offset: {pk_off} (prefix={head32[:pk_off]!r} / hex={head32[:pk_off].hex() if pk_off >= 0 else 'N/A'})")

    with zipfile.ZipFile(path, "r") as zf:
        for info in zf.infolist():
            lines.append(
                f"  ZIP entry: {info.filename!r} comp={info.compress_type} "
                f"size={info.file_size} crc=0x{info.CRC:08x} hdr_off=0x{info.header_offset:x}"
            )
            if info.filename.endswith("manifest.json"):
                raw = zf.read(info.filename)
                out_manifest.parent.mkdir(parents=True, exist_ok=True)
                out_manifest.write_bytes(raw)
                try:
                    parsed = json.loads(raw.decode("utf-8"))
                    lines.append(f"  [manifest.json parsed -> saved to {out_manifest}]")
                    summarize_json(parsed, "", lines, 2)
                except Exception as exc:
                    lines.append(f"  [manifest.json parse error: {exc}]")
                    lines.extend("    " + l for l in hexdump(raw[:128], 0))
            elif info.filename.lower().endswith(".mp4") and info.compress_type == 0:
                # Locate payload directly via local file header to inspect moov tail and mdat head
                with path.open("rb") as fh:
                    fh.seek(info.header_offset)
                    lhdr = fh.read(30)
                    _, _, _, _, _, _, _, csize, _, nlen, elen = struct.unpack("<4sHHHHHIIIHH", lhdr)
                    data_start = info.header_offset + 30 + nlen + elen
                    pos = data_start
                    end = data_start + csize
                    lines.append(f"  [MP4 box deep peek: data_start=0x{data_start:x}, size={csize}]")
                    while pos + 8 <= end:
                        fh.seek(pos)
                        bhead = fh.read(8)
                        bsize, btype = struct.unpack(">I4s", bhead)
                        hdr_len = 8
                        if bsize == 1:
                            bsize = struct.unpack(">Q", fh.read(8))[0]
                            hdr_len = 16
                        elif bsize == 0:
                            bsize = end - pos
                        tstr = "".join(chr(b) if 32 <= b <= 126 else f"\\x{b:02x}" for b in btype)
                        lines.append(f"    box {tstr!r} @rel=0x{pos - data_start:x} size={bsize} (payload={bsize - hdr_len})")
                        if btype in (b"moov", b"mdat"):
                            fh.seek(pos + hdr_len)
                            lines.append(f"      {tstr} payload first 64 bytes:")
                            lines.extend("      " + l for l in hexdump(fh.read(min(64, bsize - hdr_len)), 0))
                            if bsize - hdr_len > 64:
                                tail_off = pos + bsize - 64
                                fh.seek(tail_off)
                                lines.append(f"      {tstr} payload last 64 bytes (rel_payload=0x{bsize - hdr_len - 64:x}):")
                                lines.extend("      " + l for l in hexdump(fh.read(64), bsize - hdr_len - 64))
                        if bsize < hdr_len or pos + bsize > end:
                            break
                        pos += bsize


def parse_elf64_exports(elf_path: Path, lines: list[str]) -> None:
    data = elf_path.read_bytes()
    lines.append(f"=== ELF64 EXPORTS: {elf_path.name} ({len(data)} bytes) ===")
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        lines.append("  Not a 64-bit little-endian ELF")
        return
    e_machine = struct.unpack_from("<H", data, 18)[0]
    e_shoff, = struct.unpack_from("<Q", data, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    lines.append(f"  e_machine=0x{e_machine:x} (0xb7=AArch64), shoff=0x{e_shoff:x}, shnum={e_shnum}")

    sections = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh = struct.unpack_from("<IIQQQQIIQQ", data, off)
        sections.append(sh)  # name, type, flags, addr, offset, size, link, info, addralign, entsize

    shstr_off = sections[e_shstrndx][4]
    def read_cstr(base: int, rel: int) -> str:
        end = data.find(b"\x00", base + rel)
        if end == -1:
            return ""
        return data[base + rel : end].decode("utf-8", errors="replace")

    # Also inspect DT_NEEDED from SHT_DYNAMIC (type=6)
    for sh in sections:
        if sh[1] == 6:  # SHT_DYNAMIC
            dyn_off, dyn_size, dyn_link, dyn_entsize = sh[4], sh[5], sh[6], sh[9] or 16
            str_off = sections[dyn_link][4]
            needed = []
            for p in range(dyn_off, dyn_off + dyn_size, dyn_entsize):
                d_tag, d_val = struct.unpack_from("<qQ", data, p)
                if d_tag == 0:
                    break
                if d_tag == 1:  # DT_NEEDED
                    needed.append(read_cstr(str_off, d_val))
            lines.append(f"  DT_NEEDED: {needed}")

    for sh in sections:
        if sh[1] == 11:  # SHT_DYNSYM
            sym_off, sym_size, sym_link, sym_entsize = sh[4], sh[5], sh[6], sh[9] or 24
            str_off = sections[sym_link][4]
            exports = []
            for p in range(sym_off, sym_off + sym_size, sym_entsize):
                st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", data, p)
                bind = st_info >> 4
                stype = st_info & 0xF
                if st_shndx != 0 and bind in (1, 2):  # GLOBAL or WEAK defined
                    name = read_cstr(str_off, st_name)
                    if name:
                        exports.append((st_value, st_size, stype, name))
            lines.append(f"  Defined GLOBAL/WEAK dynsym count: {len(exports)}")
            # Prioritize non-C++/std exports first, show all if <= 150
            interesting = [e for e in exports if not e[3].startswith(("_Z", "__cxa", "__gxx", "_Unwind", "rust_"))]
            lines.append(f"  Non-mangled/C-style exports ({len(interesting)}):")
            for val, sz, stype, name in sorted(interesting, key=lambda x: x[3])[:120]:
                lines.append(f"    0x{val:08x} (sz={sz:5d}, t={stype}) {name}")
            if len(interesting) < 20 and exports:
                lines.append("  Sample mangled exports (first 40):")
                for val, sz, stype, name in sorted(exports, key=lambda x: x[3])[:40]:
                    lines.append(f"    0x{val:08x} (sz={sz:5d}, t={stype}) {name}")


def main() -> None:
    lines: list[str] = []
    APK_OUT.mkdir(parents=True, exist_ok=True)

    targets = [
        "assets/flutter_assets/assets/demo.lb",
        "assets/lb_memory_integrity.json",
        "lib/arm64-v8a/libblkj_core.so",
        "lib/arm64-v8a/libblkj_state.so",
    ]
    with zipfile.ZipFile(APK_PATH, "r") as zf:
        for rel in targets:
            dest = APK_OUT / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(zf.read(rel))
            lines.append(f"Extracted {rel} -> {dest} ({dest.stat().st_size} bytes)")

    lines.append("")
    inspect_lb_detail(LB_PATH, "SandBox02.lb", INTER_DIR / "sandbox02_manifest.json", lines)
    lines.append("")
    inspect_lb_detail(
        APK_OUT / "assets/flutter_assets/assets/demo.lb",
        "APK demo.lb",
        INTER_DIR / "demo_manifest.json",
        lines,
    )

    lines.append("")
    lines.append("=== assets/lb_memory_integrity.json ===")
    integrity_text = (APK_OUT / "assets/lb_memory_integrity.json").read_text(encoding="utf-8", errors="replace")
    lines.append(integrity_text)

    lines.append("")
    parse_elf64_exports(APK_OUT / "lib/arm64-v8a/libblkj_core.so", lines)
    lines.append("")
    parse_elf64_exports(APK_OUT / "lib/arm64-v8a/libblkj_state.so", lines)

    output = "\n".join(lines) + "\n"
    LOG_PATH.write_text(output, encoding="utf-8")
    print(output)


if __name__ == "__main__":
    main()
