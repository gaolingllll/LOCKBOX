#!/usr/bin/env python3
"""Verify 4096-byte KS_file unanimity, stream-decrypt SandBox02.lb MP4 to 50_成品, and verify video+audio integrity."""

from __future__ import annotations

import hashlib
import json
import struct
import zipfile
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path

LB_PATH = Path(r"D:\Work\SandBox2\输入资料\SandBox02.lb")
SB_MANIFEST = Path(r"D:\Work\SandBox2\分析\40_中间产物\sandbox02_manifest.json")
RECOVERED_JSON = Path(r"D:\Work\SandBox2\分析\40_中间产物\sandbox02_files_recovered.json")
KS_FILE_PATH = Path(r"D:\Work\SandBox2\分析\40_中间产物\sandbox02_mp4_keystream_4096.bin")
OUT_DIR = Path(r"D:\Work\SandBox2\分析\50_成品")
LOG_PATH = Path(r"D:\Work\SandBox2\分析\60_日志\12_decrypt_and_verify.txt")

MP4_NAME = "2026专升本-通版-英语-预科-第09章 动词-第06节 情态动词.mp4"
COVER_NAME = "cover-1785060564637-a39f4674-de7e-46c5-8d68-6b102e7420dd.jpg"
KNOWN_AUD5 = b"\x00\x00\x00\x02\x09"


def parse_track_samples(moov: bytes, stsc_off: int, stsz_off: int, stco_off: int) -> list[tuple[int, int]]:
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
    return samples


def check_avcc_frame(frame: bytes) -> bool:
    pos = 0
    n = len(frame)
    count = 0
    while pos < n:
        if pos + 5 > n:
            return False
        nlen = struct.unpack_from(">I", frame, pos)[0]
        if nlen == 0 or pos + 4 + nlen > n:
            return False
        hdr = frame[pos + 4]
        if (hdr & 0x80) != 0:
            return False
        ntype = hdr & 0x1F
        if ntype == 0 or ntype > 23:
            return False
        pos += 4 + nlen
        count += 1
    return pos == n and count > 0


def verify_mp4_boxes(fh, total_size: int) -> tuple[bool, list[str], bytes]:
    pos = 0
    top_boxes = []
    moov_bytes = b""
    while pos + 8 <= total_size:
        fh.seek(pos)
        bsize, btype = struct.unpack(">I4s", fh.read(8))
        hdr = 8
        if bsize == 1:
            bsize = struct.unpack(">Q", fh.read(8))[0]
            hdr = 16
        if bsize < hdr or pos + bsize > total_size:
            return False, top_boxes, moov_bytes
        top_boxes.append(f"{btype.decode('ascii', errors='replace')}@0x{pos:x}({bsize})")
        if btype == b"moov":
            fh.seek(pos + hdr)
            moov_bytes = fh.read(bsize - hdr)
        pos += bsize
    return pos == total_size and bool(moov_bytes), top_boxes, moov_bytes


def main() -> None:
    lines: list[str] = []
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    ks_file = KS_FILE_PATH.read_bytes()
    assert len(ks_file) == 4096
    ks_ext = ks_file + ks_file

    manifest_list = json.loads(RECOVERED_JSON.read_text(encoding="utf-8"))
    entry = manifest_list[0]
    kfs: list[int] = entry["keyframes"]
    prefix_bytes: int = entry["framePrefixBytes"]
    expected_size: int = entry["fileSize"]

    with zipfile.ZipFile(LB_PATH, "r") as zf:
        mp4_info = zf.getinfo(MP4_NAME)
        cover_bytes = zf.read(COVER_NAME)

    # Save cover JPG & pretty manifest metadata to 50_成品
    out_cover = OUT_DIR / COVER_NAME
    out_cover.write_bytes(cover_bytes)
    out_manifest_summary = OUT_DIR / "sandbox02_manifest_decrypted_summary.json"
    sb_meta = json.loads(SB_MANIFEST.read_text(encoding="utf-8"))
    summary_obj = {
        "container_version": sb_meta["version"],
        "uuid": sb_meta["uuid"],
        "name": sb_meta["name"],
        "cover": sb_meta["cover"],
        "file_entry": {
            "fileName": entry["fileName"],
            "fileType": entry["fileType"],
            "fileSize": entry["fileSize"],
            "videoDuration": entry["videoDuration"],
            "width": entry["width"],
            "height": entry["height"],
            "framePrefixBytes": entry["framePrefixBytes"],
            "iv": entry["iv"],
            "keyframes_count": len(kfs),
            "keyframes_first_10": kfs[:10],
            "keyframes_last_5": kfs[-5:],
        },
    }
    out_manifest_summary.write_text(json.dumps(summary_obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    with LB_PATH.open("rb") as src:
        src.seek(mp4_info.header_offset)
        _, _, _, _, _, _, _, csize, _, nlen, elen = struct.unpack("<4sHHHHHIIIHH", src.read(30))
        assert csize == expected_size
        mp4_start = mp4_info.header_offset + 30 + nlen + elen

        # Step 1: 100% unanimity check of KS_file[0..4095] using 5-byte AUD header (00 00 00 02 09)
        src.seek(mp4_start + 0x20)
        moov_sz, _ = struct.unpack(">I4s", src.read(8))
        moov_enc = bytearray(src.read(moov_sz - 8))
        for i in range(prefix_bytes):
            moov_enc[i] ^= ks_file[(40 + i) % 4096]
        moov_dec = bytes(moov_enc)

        v_stsc = moov_dec.find(b"stsc") - 4
        v_stsz = moov_dec.find(b"stsz") - 4
        v_stco = moov_dec.find(b"stco") - 4
        vid_samples = parse_track_samples(moov_dec, v_stsc, v_stsz, v_stco)

        lines.append("=== 1. KS_FILE[0..4095] 5-BYTE KNOWN-PLAINTEXT (00 00 00 02 09) UNANIMITY AUDIT ===")
        aud_votes: dict[int, Counter[int]] = defaultdict(Counter)
        for off, sz in vid_samples:
            idx = bisect_right(kfs, off) - 1
            if idx >= 0 and off + 5 <= kfs[idx] + prefix_bytes:
                src.seek(mp4_start + off)
                ct5 = src.read(5)
                for k in range(5):
                    aud_votes[(off + k) % 4096][ct5[k] ^ KNOWN_AUD5[k]] += 1

        unanimous = 0
        min_votes = 999999
        mismatches = []
        for pos in range(4096):
            cnt = aud_votes[pos]
            tot = sum(cnt.values())
            best_b, best_c = cnt.most_common(1)[0]
            min_votes = min(min_votes, tot)
            if best_c == tot and best_b == ks_file[pos]:
                unanimous += 1
            else:
                mismatches.append((pos, ks_file[pos], cnt.most_common(3)))
        lines.append(f"Unanimous 100.00% agreement with KS_file across all 4096 bytes: {unanimous} / 4096 (min samples per byte = {min_votes})")
        if mismatches:
            lines.append(f"Mismatches ({len(mismatches)}): {mismatches[:20]}")

        # Step 2: Stream-decrypt full 525,728,468-byte MP4 to 50_成品
        lines.append("")
        lines.append("=== 2. STREAMING FULL MP4 DECRYPTION ===")
        out_mp4 = OUT_DIR / MP4_NAME
        chunk_size = 4 * 1024 * 1024  # 4 MB
        sha = hashlib.sha256()
        kf_idx = 0
        num_kfs = len(kfs)
        total_xored_bytes = 0

        src.seek(mp4_start)
        with out_mp4.open("wb") as dst:
            written = 0
            while written < expected_size:
                to_read = min(chunk_size, expected_size - written)
                buf = bytearray(src.read(to_read))
                assert len(buf) == to_read
                c_start = written
                c_end = written + to_read

                # Advance kf_idx past windows completely before c_start
                while kf_idx < num_kfs and kfs[kf_idx] + prefix_bytes <= c_start:
                    kf_idx += 1

                # Apply all windows intersecting [c_start, c_end)
                j = kf_idx
                while j < num_kfs and kfs[j] < c_end:
                    w_start = max(c_start, kfs[j])
                    w_end = min(c_end, kfs[j] + prefix_bytes)
                    if w_start < w_end:
                        s_rel = w_start - c_start
                        length = w_end - w_start
                        m = w_start % 4096
                        # Fast slice XOR using int.from_bytes (big-endian)
                        a_int = int.from_bytes(buf[s_rel : s_rel + length], "big")
                        b_int = int.from_bytes(ks_ext[m : m + length], "big")
                        buf[s_rel : s_rel + length] = (a_int ^ b_int).to_bytes(length, "big")
                        total_xored_bytes += length
                    j += 1

                dst.write(buf)
                sha.update(buf)
                written += to_read

        mp4_sha256 = sha.hexdigest().upper()
        lines.append(f"Output MP4: {out_mp4}")
        lines.append(f"Output size: {out_mp4.stat().st_size} bytes (expected {expected_size})")
        lines.append(f"Total XOR-decrypted bytes across {num_kfs} windows: {total_xored_bytes}")
        lines.append(f"Output MP4 SHA-256: {mp4_sha256}")

    # Step 3: Independent end-to-end verification on the written output MP4 file!
    lines.append("")
    lines.append("=== 3. END-TO-END OUTPUT MP4 VERIFICATION (VIDEO + AUDIO) ===")
    with out_mp4.open("rb") as vf:
        boxes_ok, top_boxes, moov_out = verify_mp4_boxes(vf, expected_size)
        lines.append(f"Top-level MP4 boxes OK: {boxes_ok} -> {top_boxes}")

        v_stsc = moov_out.find(b"stsc") - 4
        v_stsz = moov_out.find(b"stsz") - 4
        v_stco = moov_out.find(b"stco") - 4
        vid_s = parse_track_samples(moov_out, v_stsc, v_stsz, v_stco)

        a_stsc = moov_out.find(b"stsc", v_stsc + 8) - 4
        a_stsz = moov_out.find(b"stsz", v_stsz + 8) - 4
        a_stco = moov_out.find(b"stco", v_stco + 8) - 4
        aud_s = parse_track_samples(moov_out, a_stsc, a_stsz, a_stco)

        v_ok = 0
        for off, sz in vid_s:
            vf.seek(off)
            if check_avcc_frame(vf.read(sz)):
                v_ok += 1
        lines.append(f"Output video track AVCC NALU validation: {v_ok} / {len(vid_s)} ({v_ok/len(vid_s)*100:.4f}%)")

        # Verify audio track AAC id_syn_ele distribution (encrypted-window vs naturally-plain audio samples)
        aud_in_win: Counter[int] = Counter()
        aud_out_win: Counter[int] = Counter()
        for off, sz in aud_s:
            vf.seek(off)
            b0 = vf.read(1)[0]
            syn_ele = (b0 >> 5) & 0x07
            idx = bisect_right(kfs, off) - 1
            if idx >= 0 and off < kfs[idx] + prefix_bytes:
                aud_in_win[syn_ele] += 1
            else:
                aud_out_win[syn_ele] += 1
        tot_in = sum(aud_in_win.values())
        tot_out = sum(aud_out_win.values())
        lines.append(f"Output audio track AAC id_syn_ele (decrypted windows, n={tot_in}): {dict(aud_in_win.most_common())}")
        lines.append(f"Output audio track AAC id_syn_ele (unencrypted windows, n={tot_out}): {dict(aud_out_win.most_common())}")

    cover_sha256 = hashlib.sha256(out_cover.read_bytes()).hexdigest().upper()
    lines.append("")
    lines.append(f"Output Cover JPG: {out_cover} ({out_cover.stat().st_size} B, SHA-256={cover_sha256})")
    lines.append(f"Output Manifest Summary: {out_manifest_summary}")

    out_text = "\n".join(lines) + "\n"
    LOG_PATH.write_text(out_text, encoding="utf-8")
    print(out_text)


if __name__ == "__main__":
    main()
