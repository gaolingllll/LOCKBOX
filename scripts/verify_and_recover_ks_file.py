#!/usr/bin/env python3
"""Cross-check all 49,468 keyframes against moov stco, recover all 4096 bytes of KS_file, and validate decrypted moov."""

from __future__ import annotations

import base64
import json
import struct
import zipfile
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path

LB_PATH = Path(r"D:\Work\SandBox2\输入资料\SandBox02.lb")
SB_MANIFEST = Path(r"D:\Work\SandBox2\分析\40_中间产物\sandbox02_manifest.json")
RECOVERED_JSON = Path(r"D:\Work\SandBox2\分析\40_中间产物\sandbox02_files_recovered.json")
OUT_KS_FILE = Path(r"D:\Work\SandBox2\分析\40_中间产物\sandbox02_mp4_keystream_4096.bin")
OUT_MOOV_DEC = Path(r"D:\Work\SandBox2\分析\40_中间产物\sandbox02_moov_decrypted.bin")
LOG_PATH = Path(r"D:\Work\SandBox2\分析\60_日志\10_ks_file_recovery.txt")
MP4_NAME = "2026专升本-通版-英语-预科-第09章 动词-第06节 情态动词.mp4"


def parse_track_samples(moov: bytes, stsc_off: int, stsz_off: int, stco_off: int) -> tuple[list[tuple[int, int]], tuple[int, ...]]:
    stsc_cnt = struct.unpack_from(">I", moov, stsc_off + 12)[0]
    stsc_entries = [
        struct.unpack_from(">III", moov, stsc_off + 16 + i * 12) for i in range(stsc_cnt)
    ]
    uniform_sz, sample_cnt = struct.unpack_from(">II", moov, stsz_off + 12)
    if uniform_sz == 0:
        sizes = struct.unpack_from(f">{sample_cnt}I", moov, stsz_off + 20)
    else:
        sizes = (uniform_sz,) * sample_cnt
    chunk_cnt = struct.unpack_from(">I", moov, stco_off + 12)[0]
    chunk_offs = struct.unpack_from(f">{chunk_cnt}I", moov, stco_off + 16)

    samples: list[tuple[int, int]] = []
    s_idx = 0
    for c_idx in range(1, chunk_cnt + 1):
        spc = stsc_entries[0][1]
        for first_c, spc_val, _ in stsc_entries:
            if first_c <= c_idx:
                spc = spc_val
            else:
                break
        off = chunk_offs[c_idx - 1]
        for _ in range(spc):
            if s_idx >= sample_cnt:
                break
            sz = sizes[s_idx]
            samples.append((off, sz))
            off += sz
            s_idx += 1
    return samples, chunk_offs


def dump_mp4_tree(buf: bytes, start: int, end: int, lines: list[str], depth: int = 0) -> bool:
    containers = {b"moov", b"trak", b"edts", b"mdia", b"minf", b"dinf", b"stbl", b"udta"}
    pos = start
    ok = True
    while pos + 8 <= end:
        bsize, btype = struct.unpack_from(">I4s", buf, pos)
        if bsize < 8 or pos + bsize > end:
            lines.append(f"{'  '*depth}[ERROR] invalid box @0x{pos:x}: size={bsize} (0x{bsize:x}) type={btype!r}")
            return False
        tstr = "".join(chr(b) if 32 <= b <= 126 else f"\\x{b:02x}" for b in btype)
        extra = ""
        if btype == b"mvhd":
            ver = buf[pos + 8]
            if ver == 0:
                timescale, duration = struct.unpack_from(">II", buf, pos + 20)
            else:
                timescale, duration = struct.unpack_from(">IQ", buf, pos + 28)
            extra = f" ver={ver} timescale={timescale} duration={duration} ({duration/max(1,timescale):.2f}s)"
        elif btype == b"tkhd":
            ver = buf[pos + 8]
            tid = struct.unpack_from(">I", buf, pos + 20 if ver == 0 else pos + 28)[0]
            w_off = pos + 84 if ver == 0 else pos + 96
            w = struct.unpack_from(">I", buf, w_off)[0] / 65536.0
            h = struct.unpack_from(">I", buf, w_off + 4)[0] / 65536.0
            extra = f" track_id={tid} {w:.0f}x{h:.0f}"
        elif btype == b"hdlr":
            htype = buf[pos + 16 : pos + 20].decode("ascii", errors="replace")
            extra = f" handler={htype!r}"
        elif btype == b"stsd":
            cnt = struct.unpack_from(">I", buf, pos + 12)[0]
            fmt = buf[pos + 20 : pos + 24].decode("ascii", errors="replace")
            extra = f" entries={cnt} first_codec={fmt!r}"
        elif btype == b"stts":
            cnt = struct.unpack_from(">I", buf, pos + 12)[0]
            first = struct.unpack_from(">II", buf, pos + 16) if cnt > 0 else ()
            extra = f" entries={cnt} first={first}"
        elif btype == b"stss":
            cnt = struct.unpack_from(">I", buf, pos + 12)[0]
            first5 = struct.unpack_from(f">{min(5, cnt)}I", buf, pos + 16)
            extra = f" sync_samples={cnt} first5={first5}"
        elif btype == b"stsz":
            usz, cnt = struct.unpack_from(">II", buf, pos + 12)
            extra = f" uniform={usz} count={cnt}"
        elif btype == b"stco":
            cnt = struct.unpack_from(">I", buf, pos + 12)[0]
            extra = f" chunks={cnt}"
        lines.append(f"{'  '*depth}box {tstr!r} @rel=0x{pos:x} size={bsize} (end=0x{pos+bsize:x}){extra}")
        if btype in containers:
            child_ok = dump_mp4_tree(buf, pos + 8, pos + bsize, lines, depth + 1)
            ok = ok and child_ok
        pos += bsize
    if pos != end:
        lines.append(f"{'  '*depth}[ERROR] trailing {end - pos} bytes at end of container")
        return False
    return ok


def main() -> None:
    lines: list[str] = []
    manifest_list = json.loads(RECOVERED_JSON.read_text(encoding="utf-8"))
    entry = manifest_list[0]
    kfs: list[int] = entry["keyframes"]
    prefix_bytes: int = entry["framePrefixBytes"]

    with zipfile.ZipFile(LB_PATH, "r") as zf:
        info = zf.getinfo(MP4_NAME)
    with LB_PATH.open("rb") as fh:
        fh.seek(info.header_offset)
        _, _, _, _, _, _, _, csize, _, nlen, elen = struct.unpack("<4sHHHHHIIIHH", fh.read(30))
        mp4_start = info.header_offset + 30 + nlen + elen
        fh.seek(mp4_start + 0x20)
        moov_sz, moov_type = struct.unpack(">I4s", fh.read(8))
        assert moov_type == b"moov"
        moov = fh.read(moov_sz - 8)

        # Parse video & audio track stsc/stsz/stco
        v_stsc = moov.find(b"stsc") - 4
        v_stsz = moov.find(b"stsz") - 4
        v_stco = moov.find(b"stco") - 4
        vid_samples, vid_chunks = parse_track_samples(moov, v_stsc, v_stsz, v_stco)

        a_stsc = moov.find(b"stsc", v_stsc + 8) - 4
        a_stsz = moov.find(b"stsz", v_stsz + 8) - 4
        a_stco = moov.find(b"stco", v_stco + 8) - 4
        aud_samples, aud_chunks = parse_track_samples(moov, a_stsc, a_stsz, a_stco)

        # 1. Cross-check all 49,468 keyframes against chunk offsets
        all_chunks = {40} | set(vid_chunks) | set(aud_chunks)
        in_chunks = sum(1 for kf in kfs if kf in all_chunks)
        missing_kfs = [(i, kf) for i, kf in enumerate(kfs) if kf not in all_chunks]
        lines.append("=== 1. MANIFEST KEYFRAMES vs MOOV CHUNK OFFSETS ===")
        lines.append(f"Total keyframes: {len(kfs)}, exact match in {{40}} U vid_stco U aud_stco: {in_chunks} / {len(kfs)}")
        lines.append(f"Mismatched keyframes count: {len(missing_kfs)}")
        for i, kf in missing_kfs[:20]:
            # Find nearest chunk offset
            lines.append(f"  mismatch kf[{i}] = {kf}")

        # Check overlaps between consecutive [kf, kf + prefix_bytes)
        overlaps = [(i, kfs[i], kfs[i + 1], kfs[i + 1] - kfs[i]) for i in range(len(kfs) - 1) if kfs[i + 1] - kfs[i] < prefix_bytes]
        lines.append(f"Consecutive keyframes with gap < {prefix_bytes}: {len(overlaps)}")
        for item in overlaps[:10]:
            lines.append(f"  overlap: kf[{item[0]}]={item[1]} -> kf[{item[0]+1}]={item[2]} (gap={item[3]})")

        # Also check exact relationship between kfs and sorted(all_chunks)
        all_aud_plus_v0 = sorted({40, vid_chunks[0]} | set(aud_chunks))
        lines.append(f"len({{40, vid_chunks[0]}} U aud_chunks) = {len(all_aud_plus_v0)}, exact set equal to kfs? {set(kfs) == set(all_aud_plus_v0)}")
        if set(kfs) != set(all_aud_plus_v0):
            only_in_kf = sorted(set(kfs) - set(all_aud_plus_v0))
            only_in_chunks = sorted(set(all_aud_plus_v0) - set(kfs))
            lines.append(f"  only_in_kf ({len(only_in_kf)}): {only_in_kf[:10]}")
            lines.append(f"  only_in_aud_chunks ({len(only_in_chunks)}): {only_in_chunks[:10]}")

        # 2. Recover KS_file[0..4095] using strictly-encrypted non-overlapping video frames
        lines.append("")
        lines.append("=== 2. RECOVERING KS_FILE[0..4095] FROM ENCRYPTED VIDEO FRAME HEADERS ===")
        votes: dict[int, Counter[int]] = defaultdict(Counter)
        used_frames = 0
        outside_frames = 0
        outside_plain = 0
        overlap_skipped = 0

        for off, sz in vid_samples:
            if sz < 8:
                continue
            idx = bisect_right(kfs, off) - 1
            if idx < 0:
                continue
            kf = kfs[idx]
            # Check if inside [kf, kf + prefix_bytes)
            if off + 4 <= kf + prefix_bytes:
                # Check if also inside previous kf window (double-overlap)
                if idx > 0 and off < kfs[idx - 1] + prefix_bytes:
                    overlap_skipped += 1
                    continue
                fh.seek(mp4_start + off)
                ct4 = fh.read(4)
                pt4 = struct.pack(">I", sz - 4)
                for k in range(4):
                    votes[(off + k) % 4096][ct4[k] ^ pt4[k]] += 1
                used_frames += 1
            elif off >= kf + prefix_bytes:
                outside_frames += 1
                if outside_frames <= 2000:
                    fh.seek(mp4_start + off)
                    ct4 = fh.read(4)
                    if ct4 == struct.pack(">I", sz - 4):
                        outside_plain += 1

        lines.append(f"Video frames strictly inside single [kf, kf+{prefix_bytes}): {used_frames} (overlap_skipped={overlap_skipped})")
        lines.append(f"Video frames outside [kf, kf+{prefix_bytes}): {outside_frames} (first 2000 checked -> plaintext NALU header: {outside_plain})")

        ks_file = bytearray(4096)
        min_ratio = 1.0
        min_margin = 999999
        weak_positions = []
        tot_top = 0
        tot_all = 0
        for pos in range(4096):
            cnt = votes[pos]
            tot = sum(cnt.values())
            if tot == 0:
                weak_positions.append((pos, 0, 0, 0))
                continue
            top2 = cnt.most_common(2)
            best_b, best_c = top2[0]
            sec_c = top2[1][1] if len(top2) > 1 else 0
            ks_file[pos] = best_b
            tot_top += best_c
            tot_all += tot
            ratio = best_c / tot
            margin = best_c - sec_c
            if ratio < min_ratio:
                min_ratio = ratio
            if margin < min_margin:
                min_margin = margin
            if margin < 5 or ratio < 0.70:
                weak_positions.append((pos, tot, best_c, sec_c))

        lines.append(
            f"KS_file coverage: {sum(1 for p in range(4096) if votes[p])}/4096, "
            f"overall top1 agreement={tot_top}/{tot_all} ({tot_top/max(1,tot_all)*100:.2f}%)"
        )
        lines.append(f"Minimum top1 ratio across all 4096 bytes: {min_ratio*100:.2f}%, minimum vote margin (#1 - #2): {min_margin}")
        lines.append(f"Weak positions (margin < 5 or ratio < 70%): {len(weak_positions)} -> {weak_positions[:20]}")

        OUT_KS_FILE.write_bytes(bytes(ks_file))

        # 3. Validate KS_file on independent moov[0..932] (file offset 40..972)!
        lines.append("")
        lines.append("=== 3. INDEPENDENT VALIDATION: DECRYPTING MOOV[0..932] ===")
        dec_moov = bytearray(moov)
        for i in range(prefix_bytes):
            dec_moov[i] ^= ks_file[(40 + i) % 4096]
        OUT_MOOV_DEC.write_bytes(bytes(dec_moov))

        # Print first 96 bytes of decrypted moov
        lines.append("Decrypted moov payload first 96 bytes:")
        for i in range(0, 96, 16):
            ch = dec_moov[i : i + 16]
            lines.append(f"  {i:04x}: {' '.join(f'{b:02x}' for b in ch):<47}  {''.join(chr(b) if 32<=b<=126 else '.' for b in ch)}")

        lines.append("")
        lines.append("Full MP4 box tree parse of decrypted moov (1,396,009 bytes):")
        tree_ok = dump_mp4_tree(bytes(dec_moov), 0, len(dec_moov), lines)
        lines.append(f"MOOV FULL BOX TREE VALIDATION: {'SUCCESS (100% VALID ISO BMFF)' if tree_ok else 'FAILED'}")

        # 4. Also check if frames inside OVERLAPPING [kf, kf+932) windows were XORed ONCE or TWICE!
        if overlaps:
            lines.append("")
            lines.append("=== 4. CHECKING OVERLAPPING WINDOW BEHAVIOR (MERGED vs DOUBLE-XOR) ===")
            once_ok = 0
            twice_ok = 0
            checked_ov = 0
            for off, sz in vid_samples:
                if sz < 8:
                    continue
                idx = bisect_right(kfs, off) - 1
                if idx > 0 and off + 4 <= kfs[idx] + prefix_bytes and off + 4 <= kfs[idx - 1] + prefix_bytes:
                    fh.seek(mp4_start + off)
                    ct4 = fh.read(4)
                    pt4 = struct.pack(">I", sz - 4)
                    dec_once = bytes(ct4[k] ^ ks_file[(off + k) % 4096] for k in range(4))
                    if dec_once == pt4:
                        once_ok += 1
                    elif ct4 == pt4:
                        twice_ok += 1
                    checked_ov += 1
                    if checked_ov >= 200:
                        break
            lines.append(f"Checked {checked_ov} video frames inside overlapping windows: dec_once_ok={once_ok}, plain(double_xor)={twice_ok}")

    out = "\n".join(lines) + "\n"
    LOG_PATH.write_text(out, encoding="utf-8")
    print(out)


if __name__ == "__main__":
    main()
