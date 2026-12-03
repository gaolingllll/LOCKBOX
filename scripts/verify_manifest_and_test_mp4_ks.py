#!/usr/bin/env python3
"""Parse plaintext MP4 stsc/stsz/stco from SandBox02.lb, cross-check manifest keyframes, and probe MP4 encryption mode."""

from __future__ import annotations

import json
import re
import struct
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

LB_PATH = Path(r"D:\Work\SandBox2\输入资料\SandBox02.lb")
APK_PATH = Path(r"D:\Work\SandBox2\输入资料\lb.apk")
RECOVERED_JSON = Path(r"D:\Work\SandBox2\分析\40_中间产物\sandbox02_files_recovered.json")
LOG_PATH = Path(r"D:\Work\SandBox2\分析\60_日志\09_mp4_keystream_probe.txt")
MP4_NAME = "2026专升本-通版-英语-预科-第09章 动词-第06节 情态动词.mp4"


def parse_track_samples(moov: bytes, stsc_off: int, stsz_off: int, stco_off: int) -> list[tuple[int, int]]:
    # stsc: 4B size, 4B type, 4B v/f, 4B count, then count * (first_chunk, samples_per_chunk, sdi)
    stsc_cnt = struct.unpack_from(">I", moov, stsc_off + 12)[0]
    stsc_entries = [
        struct.unpack_from(">III", moov, stsc_off + 16 + i * 12) for i in range(stsc_cnt)
    ]
    # stsz: 4B size, 4B type, 4B v/f, 4B uniform_size, 4B count, then sizes
    uniform_sz, sample_cnt = struct.unpack_from(">II", moov, stsz_off + 12)
    if uniform_sz == 0:
        sizes = struct.unpack_from(f">{sample_cnt}I", moov, stsz_off + 20)
    else:
        sizes = (uniform_sz,) * sample_cnt
    # stco: 4B size, 4B type, 4B v/f, 4B chunk_count, then chunk offsets
    chunk_cnt = struct.unpack_from(">I", moov, stco_off + 12)[0]
    chunk_offs = struct.unpack_from(f">{chunk_cnt}I", moov, stco_off + 16)

    samples: list[tuple[int, int]] = []
    s_idx = 0
    for c_idx in range(1, chunk_cnt + 1):
        # Find active stsc entry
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
        # Read moov payload (starts at mp4_start + 0x28, size = 1396009)
        fh.seek(mp4_start + 0x20)
        moov_sz, moov_type = struct.unpack(">I4s", fh.read(8))
        assert moov_type == b"moov"
        moov = fh.read(moov_sz - 8)

        # In Step 14 we observed video track box FourCC positions inside moov payload:
        # stsc FourCC @ 0x44eb9 (box start = 0x44eb5)
        # stsz FourCC @ 0x44ed5 (box start = 0x44ed1)
        # stco FourCC @ 0x753c9 (box start = 0x753c5)
        stsc_box = moov.find(b"stsc") - 4
        stsz_box = moov.find(b"stsz") - 4
        stco_box = moov.find(b"stco") - 4
        lines.append(f"Video track boxes in moov payload: stsc=0x{stsc_box:x}, stsz=0x{stsz_box:x}, stco=0x{stco_box:x}")
        vid_samples = parse_track_samples(moov, stsc_box, stsz_box, stco_box)
        lines.append(f"Parsed video samples: {len(vid_samples)}, first 5={vid_samples[:5]}, last 3={vid_samples[-3:]}")

        # Compare vid_samples offsets against recovered manifest keyframes
        vid_off_set = {off for off, _ in vid_samples}
        kf_set = set(kfs)
        exact_overlap = len(vid_off_set & kf_set)
        monotonic_breaks = sum(1 for i in range(len(kfs) - 1) if kfs[i] >= kfs[i + 1])
        lines.append(f"Manifest keyframes count={len(kfs)}, monotonic_breaks={monotonic_breaks}")
        lines.append(f"Exact match between vid_samples offsets and recovered keyframes: {exact_overlap} / {len(vid_samples)}")
        if exact_overlap < len(vid_samples):
            diffs = []
            # Match kfs[1:] (skipping 40=moov) with vid_samples
            for i in range(min(20, len(vid_samples))):
                lines.append(f"  sample[{i}] stco_off={vid_samples[i][0]} sz={vid_samples[i][1]} | kf[{i+1}]={kfs[i+1]} (diff={kfs[i+1]-vid_samples[i][0]})")

        # Also check audio track samples
        stsc2 = moov.find(b"stsc", stsc_box + 8) - 4
        stsz2 = moov.find(b"stsz", stsz_box + 8) - 4
        stco2 = moov.find(b"stco", stco_box + 8) - 4
        aud_samples = parse_track_samples(moov, stsc2, stsz2, stco2)
        lines.append(f"Parsed audio samples: {len(aud_samples)}, first 5={aud_samples[:5]}, last 3={aud_samples[-3:]}")

        # NOW TEST MP4 ENCRYPTION HYPOTHESES ON ALL VIDEO SAMPLES!
        # Read first 8 bytes of each video sample from SandBox02.lb
        lines.append("")
        lines.append("=== PROBING MP4 ENCRYPTION MODE ON 49,464 VIDEO SAMPLES ===")
        hyp_b_counter: Counter[bytes] = Counter()  # offset=0 for every keyframe
        hyp_a_buckets: dict[int, Counter[bytes]] = defaultdict(Counter)  # offset=sample_off % 4096
        hyp_a_byte0: dict[int, Counter[int]] = defaultdict(Counter)
        hyp_c_nal_check = 0

        for idx, (off, sz) in enumerate(vid_samples):
            if sz < 8:
                continue
            fh.seek(mp4_start + off)
            ct = fh.read(8)
            pt_len = struct.pack(">I", sz - 4)
            ks4 = bytes(a ^ b for a, b in zip(ct[:4], pt_len))
            hyp_b_counter[ks4] += 1
            mod = off % 4096
            hyp_a_buckets[mod][ks4] += 1
            for k in range(4):
                hyp_a_byte0[(off + k) % 4096][ct[k] ^ pt_len[k]] += 1
            # Also check if already plaintext!
            if ct[:4] == pt_len:
                hyp_c_nal_check += 1

        lines.append(f"Already plaintext frames (ct[:4] == sz-4): {hyp_c_nal_check} / {len(vid_samples)}")
        lines.append(f"Hypothesis B (offset=0 every frame) top 5 ks4: {[(k.hex(), c) for k, c in hyp_b_counter.most_common(5)]}")

        # Hypothesis A stats: across all 4096 byte positions, how strong is the top consensus byte?
        strong_pos = 0
        total_votes = 0
        top_votes = 0
        sample_buckets = []
        for pos in range(4096):
            cnt = hyp_a_byte0[pos]
            tot = sum(cnt.values())
            if tot > 0:
                total_votes += tot
                best_b, best_c = cnt.most_common(1)[0]
                top_votes += best_c
                if best_c >= 5 and best_c / tot >= 0.6:
                    strong_pos += 1
                if pos < 16:
                    sample_buckets.append((pos, tot, [(hex(b), c) for b, c in cnt.most_common(3)]))
        lines.append(
            f"Hypothesis A (offset = file_off % 4096): covered_positions={len(hyp_a_byte0)}/4096, "
            f"strong_consensus_pos={strong_pos}/4096, overall_top1_agreement={top_votes}/{total_votes} ({top_votes/max(1,total_votes)*100:.2f}%)"
        )
        lines.append("Sample positions 0..15 votes (pos, total_samples, top3 (ks_byte, count)):")
        for item in sample_buckets:
            lines.append(f"  pos {item[0]:4d} (n={item[1]:3d}): {item[2]}")

        # Also test if the keystream resets per-frame modulo something else OR if only keyframes in `stss` (or manifest `keyframes`) are encrypted!
        # Check whether NON-keyframes (if any) are plaintext!
        in_kf_plain = 0
        not_in_kf_plain = 0
        not_in_kf_total = 0
        for off, sz in vid_samples[:2000]:
            fh.seek(mp4_start + off)
            ct = fh.read(8)
            is_plain = (ct[:4] == struct.pack(">I", sz - 4))
            if off in kf_set:
                if is_plain:
                    in_kf_plain += 1
            else:
                not_in_kf_total += 1
                if is_plain:
                    not_in_kf_plain += 1
        lines.append(f"First 2000 vid frames: in_kf_plain={in_kf_plain}, not_in_kf_total={not_in_kf_total}, not_in_kf_plain={not_in_kf_plain}")

        # Check bytes 932..940 of a large frame (> 2000 bytes) to confirm encryption length = 932
        large_frames = [(off, sz) for off, sz in vid_samples if sz > 5000][:5]
        lines.append("Sample large video frames (checking frame offsets & whether next frame starts encrypted):")
        for off, sz in large_frames:
            fh.seek(mp4_start + off)
            h16 = fh.read(16)
            lines.append(f"  off={off} (mod4096={off%4096}) sz={sz} head16={h16.hex()} expected_len={(sz-4):08x}")

    # Quick libapp.so string search for LockBox format keys / demo.lb
    lines.append("")
    lines.append("=== LIBAPP.SO STRING CONTEXT FOR .LB FORMAT ===")
    with zipfile.ZipFile(APK_PATH, "r") as zf:
        app = zf.read("lib/arm64-v8a/libapp.so")
    for kw in (b"framePrefixBytes", b"keyframes", b"demo.lb", b"LBLICE01", b"507572fd", b"manifest.json"):
        idx = app.find(kw)
        if idx != -1:
            win = app[max(0, idx - 120) : idx + 180]
            nearby = [m.group(0).decode("ascii", errors="ignore") for m in re.finditer(rb"[\x20-\x7e]{4,}", win)]
            lines.append(f"  {kw.decode()} @0x{idx:x}: {nearby}")
        else:
            lines.append(f"  {kw.decode()}: NOT FOUND")

    out = "\n".join(lines) + "\n"
    LOG_PATH.write_text(out, encoding="utf-8")
    print(out)


if __name__ == "__main__":
    main()
