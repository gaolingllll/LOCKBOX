#!/usr/bin/env python3
"""Diagnose kf[4955], verify outside-window frames, and validate AVCC multi-NALU chains across all 49,464 video frames."""

from __future__ import annotations

import base64
import json
import struct
import zipfile
from bisect import bisect_right
from pathlib import Path

LB_PATH = Path(r"D:\Work\SandBox2\输入资料\SandBox02.lb")
SB_MANIFEST = Path(r"D:\Work\SandBox2\分析\40_中间产物\sandbox02_manifest.json")
RECOVERED_JSON = Path(r"D:\Work\SandBox2\分析\40_中间产物\sandbox02_files_recovered.json")
KS_FILE_PATH = Path(r"D:\Work\SandBox2\分析\40_中间产物\sandbox02_mp4_keystream_4096.bin")
MOOV_DEC_PATH = Path(r"D:\Work\SandBox2\分析\40_中间产物\sandbox02_moov_decrypted.bin")
LOG_PATH = Path(r"D:\Work\SandBox2\分析\60_日志\11_frame_nalu_diagnosis.txt")
MP4_NAME = "2026专升本-通版-英语-预科-第09章 动词-第06节 情态动词.mp4"


def parse_track_samples(moov: bytes, stsc_off: int, stsz_off: int, stco_off: int) -> tuple[list[tuple[int, int]], tuple[int, ...]]:
    stsc_cnt = struct.unpack_from(">I", moov, stsc_off + 12)[0]
    stsc_entries = [
        struct.unpack_from(">III", moov, stsc_off + 16 + i * 12) for i in range(stsc_cnt)
    ]
    uniform_sz, sample_cnt = struct.unpack_from(">II", moov, stsz_off + 12)
    sizes = struct.unpack_from(f">{sample_cnt}I", moov, stsz_off + 20) if uniform_sz == 0 else (uniform_sz,) * sample_cnt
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


def check_avcc_frame(frame: bytes) -> tuple[bool, list[tuple[int, int]]]:
    """Validate that frame consists of valid AVCC [4B len + NALU] units summing exactly to len(frame)."""
    pos = 0
    n = len(frame)
    nalus: list[tuple[int, int]] = []
    while pos < n:
        if pos + 5 > n:
            return False, nalus
        nlen = struct.unpack_from(">I", frame, pos)[0]
        if nlen == 0 or pos + 4 + nlen > n:
            return False, nalus
        hdr = frame[pos + 4]
        if (hdr & 0x80) != 0:  # forbidden_zero_bit must be 0
            return False, nalus
        ntype = hdr & 0x1F
        if ntype == 0 or ntype > 23:
            return False, nalus
        nalus.append((nlen, ntype))
        pos += 4 + nlen
    return pos == n and len(nalus) > 0, nalus


def decrypt_range_in_frame(frame: bytes, file_off: int, kfs: list[int], prefix_bytes: int, ks_file: bytes) -> bytearray:
    out = bytearray(frame)
    end_off = file_off + len(frame)
    # Find first kf whose window [kf, kf + prefix_bytes) could intersect [file_off, end_off)
    idx = max(0, bisect_right(kfs, file_off) - 1)
    while idx < len(kfs):
        kf = kfs[idx]
        if kf >= end_off:
            break
        w_start = max(file_off, kf)
        w_end = min(end_off, kf + prefix_bytes)
        if w_start < w_end:
            for abs_p in range(w_start, w_end):
                out[abs_p - file_off] ^= ks_file[abs_p % 4096]
        idx += 1
    return out


def main() -> None:
    lines: list[str] = []
    ks_file = KS_FILE_PATH.read_bytes()
    moov = MOOV_DEC_PATH.read_bytes()
    manifest_text = RECOVERED_JSON.read_text(encoding="utf-8")
    manifest_list = json.loads(manifest_text)
    entry = manifest_list[0]
    kfs: list[int] = entry["keyframes"]
    prefix_bytes: int = entry["framePrefixBytes"]

    v_stsc = moov.find(b"stsc") - 4
    v_stsz = moov.find(b"stsz") - 4
    v_stco = moov.find(b"stco") - 4
    vid_samples, vid_chunks = parse_track_samples(moov, v_stsc, v_stsz, v_stco)

    a_stsc = moov.find(b"stsc", v_stsc + 8) - 4
    a_stsz = moov.find(b"stsz", v_stsz + 8) - 4
    a_stco = moov.find(b"stco", v_stco + 8) - 4
    aud_samples, aud_chunks = parse_track_samples(moov, a_stsc, a_stsz, a_stco)

    # 1. Diagnose kf[4955] = 53841178
    lines.append("=== 1. DIAGNOSE kf[4955] = 53841178 ===")
    needle = "53841178"
    pos_txt = manifest_text.find(needle)
    lines.append(f"Found {needle!r} in manifest text at offset {pos_txt} (mod 4096 = {pos_txt % 4096}..{(pos_txt+len(needle)-1)%4096})")
    lines.append(f"Context around kf[4955]: {manifest_text[pos_txt-40:pos_txt+50]!r}")
    all_chunks_sorted = sorted({40} | set(vid_chunks) | set(aud_chunks))
    ci = bisect_right(all_chunks_sorted, 53841178)
    lines.append(f"Nearest moov chunks around 53841178: {all_chunks_sorted[max(0, ci-3):ci+3]}")
    # Also check audio samples around 53841178
    aud_near = [(i, o, s) for i, (o, s) in enumerate(aud_samples) if 53839000 <= o <= 53844000]
    vid_near = [(i, o, s) for i, (o, s) in enumerate(vid_samples) if 53839000 <= o <= 53844000]
    lines.append(f"Nearby audio samples: {aud_near}")
    lines.append(f"Nearby video samples: {vid_near}")

    # Check if manifest keystream col at pos_txt..pos_txt+8 had any ambiguity (no comma in 118 rows)
    raw_mf = base64.b64decode(json.loads(SB_MANIFEST.read_text(encoding="utf-8"))["files"])
    for d_i, ch in enumerate(needle):
        col = (pos_txt + d_i) % 4096
        # Check characters across all 118 blocks in manifest_text at this col
        chars_at_col = set(manifest_text[p] for p in range(col, len(manifest_text), 4096))
        lines.append(f"  digit[{d_i}]={ch!r} @col={col:4d}: chars_in_col={''.join(sorted(chars_at_col))!r}")

    # 2. Check all 49,464 video frames!
    lines.append("")
    lines.append("=== 2. FULL AVCC MULTI-NALU VALIDATION ACROSS ALL 49,464 VIDEO FRAMES ===")
    with zipfile.ZipFile(LB_PATH, "r") as zf:
        info = zf.getinfo(MP4_NAME)
    with LB_PATH.open("rb") as fh:
        fh.seek(info.header_offset)
        _, _, _, _, _, _, _, csize, _, nlen, elen = struct.unpack("<4sHHHHHIIIHH", fh.read(30))
        mp4_start = info.header_offset + 30 + nlen + elen

        dec_ok = 0
        dec_fail = 0
        dec_fail_samples = []
        raw_ok = 0
        multi_nalu_count = 0
        outside_raw_ok = 0
        outside_dec_ok = 0
        outside_total = 0
        outside_examples = []
        nalu_pattern_counts: dict[tuple[int, ...], int] = {}

        for i, (off, sz) in enumerate(vid_samples):
            fh.seek(mp4_start + off)
            raw_frame = fh.read(sz)
            dec_frame = bytes(decrypt_range_in_frame(raw_frame, off, kfs, prefix_bytes, ks_file))

            ok_dec, nalus_dec = check_avcc_frame(dec_frame)
            idx = bisect_right(kfs, off) - 1
            is_outside = not (idx >= 0 and off < kfs[idx] + prefix_bytes)

            if is_outside:
                outside_total += 1
                ok_raw, nalus_raw = check_avcc_frame(raw_frame)
                if ok_raw:
                    outside_raw_ok += 1
                # Also check what happens if we DID xor this outside frame
                xor_frame = bytes(raw_frame[k] ^ ks_file[(off + k) % 4096] for k in range(min(len(raw_frame), prefix_bytes))) + raw_frame[prefix_bytes:]
                ok_xor, nalus_xor = check_avcc_frame(xor_frame)
                if ok_xor:
                    outside_dec_ok += 1
                if len(outside_examples) < 8:
                    kf_prev = kfs[idx] if idx >= 0 else -1
                    outside_examples.append(
                        f"  outside frame[{i}] off={off} sz={sz} prev_kf={kf_prev} (gap={off-kf_prev}) "
                        f"raw_ok={ok_raw} raw_nalus={nalus_raw[:4]} xor_ok={ok_xor} raw_head={raw_frame[:12].hex()}"
                    )

            if ok_dec:
                dec_ok += 1
                if len(nalus_dec) > 1:
                    multi_nalu_count += 1
                pat = tuple(t for _, t in nalus_dec)
                nalu_pattern_counts[pat] = nalu_pattern_counts.get(pat, 0) + 1
            else:
                dec_fail += 1
                if len(dec_fail_samples) < 20:
                    kf_prev = kfs[idx] if idx >= 0 else -1
                    dec_fail_samples.append(
                        f"  FAIL frame[{i}] off={off} (mod4096={off%4096}) sz={sz} prev_kf={kf_prev} (gap={off-kf_prev}) "
                        f"dec_head={dec_frame[:16].hex()} raw_head={raw_frame[:16].hex()}"
                    )

        lines.append(f"TOTAL VIDEO FRAMES: {len(vid_samples)}")
        lines.append(f"  AVCC valid after [kf, kf+932) decryption: {dec_ok} / {len(vid_samples)} ({dec_ok/len(vid_samples)*100:.4f}%)")
        lines.append(f"  AVCC FAILED: {dec_fail}")
        lines.append(f"  Multi-NALU valid frames: {multi_nalu_count}")
        lines.append(f"  Top NALU type patterns: {sorted(nalu_pattern_counts.items(), key=lambda x: -x[1])[:12]}")
        lines.append(f"Outside-[kf,kf+932) frames: total={outside_total}, already_valid_plaintext={outside_raw_ok}, valid_if_xored={outside_dec_ok}")
        lines.extend(outside_examples)
        if dec_fail_samples:
            lines.append("First failed frames (up to 20):")
            lines.extend(dec_fail_samples)

    out = "\n".join(lines) + "\n"
    LOG_PATH.write_text(out, encoding="utf-8")
    print(out)


if __name__ == "__main__":
    main()
