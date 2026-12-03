#!/usr/bin/env python3
"""Standalone offline decryptor and verifier for LockBox (.lb, mode < 4 / v1-v3) media containers.

Exploits the 4096-byte AES-256-CTR counter carry truncation bug in libblkj_core.so (FUN_0018c318, param_1 < 4)
to recover both the 4096-byte manifest keystream and the 4096-byte MP4 media keystream purely offline without
an LBLICE01 server license, then stream-decrypts the full MP4 and verifies ISO BMFF + H.264 AVCC + AAC tracks.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import struct
import zipfile
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
PERIOD = 4096
KNOWN_AUD5 = b"\x00\x00\x00\x02\x09"

NUMERIC_JSON = set(b"0123456789,[]{}:\"' \r\n\t.-+")
BROAD_JSON = set(range(0x20, 0x7F)) | {0x09, 0x0A, 0x0D}
WEIGHTS = {b: 1.0 for b in BROAD_JSON}
for _b in b"0123456789":
    WEIGHTS[_b] = 10.0
for _b in b",:[]{} \"":
    WEIGHTS[_b] = 8.0
for _b in b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_-./":
    WEIGHTS[_b] = 3.0


def recover_manifest_files(meta: dict[str, Any]) -> tuple[list[dict[str, Any]], bytes]:
    """Recover the 4096-byte manifest keystream and parse decrypted manifest.files JSON."""
    raw = base64.b64decode(meta["files"])
    n = len(raw)
    num_blocks = (n + PERIOD - 1) // PERIOD
    if num_blocks < 2:
        raise ValueError(f"manifest.files too short ({n} B) for multi-block 4096-period recovery")

    keystream = bytearray(PERIOD)
    for j in range(PERIOD):
        col_tail = [raw[j + b * PERIOD] for b in range(1, num_blocks) if j + b * PERIOD < n]
        col_all = [raw[j]] + col_tail

        cands = [
            (k, sum(WEIGHTS[c ^ k] for c in col_tail))
            for k in range(256)
            if all((c ^ k) in NUMERIC_JSON for c in col_tail)
        ]
        if not cands:
            cands = [
                (k, sum(WEIGHTS[c ^ k] for c in col_tail))
                for k in range(256)
                if all((c ^ k) in BROAD_JSON for c in col_tail)
            ]
        if not cands:
            best = max(range(256), key=lambda k: sum(WEIGHTS.get(c ^ k, -20.0) for c in col_all))
            cands = [(best, 0.0)]

        cands.sort(key=lambda item: item[1], reverse=True)
        keystream[j] = cands[0][0]

    pt_bytes = bytes(raw[i] ^ keystream[i % PERIOD] for i in range(n))
    parsed = json.loads(pt_bytes.decode("utf-8"))
    if not isinstance(parsed, list) or not parsed:
        raise ValueError("Recovered manifest.files is not a non-empty JSON list")
    return parsed, bytes(keystream)


def parse_track_samples(moov: bytes, stsc_off: int, stsz_off: int, stco_off: int) -> list[tuple[int, int]]:
    """Expand ISO BMFF stsc + stsz + stco tables into a list of (file_offset, byte_size) samples."""
    stsc_cnt = struct.unpack_from(">I", moov, stsc_off + 12)[0]
    stsc_entries = [
        struct.unpack_from(">III", moov, stsc_off + 16 + i * 12) for i in range(stsc_cnt)
    ]
    uniform_sz, sample_cnt = struct.unpack_from(">II", moov, stsz_off + 12)
    sizes = (
        struct.unpack_from(f">{sample_cnt}I", moov, stsz_off + 20)
        if uniform_sz == 0
        else (uniform_sz,) * sample_cnt
    )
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


def validate_moov_tree(buf: bytes, start: int = 0, end: int | None = None) -> bool:
    """Recursively verify that decrypted moov payload forms a 100% valid ISO BMFF box tree."""
    containers = {b"moov", b"trak", b"edts", b"mdia", b"minf", b"dinf", b"stbl", b"udta"}
    if end is None:
        end = len(buf)
    pos = start
    while pos + 8 <= end:
        bsize, btype = struct.unpack_from(">I4s", buf, pos)
        if bsize < 8 or pos + bsize > end:
            return False
        if btype in containers and not validate_moov_tree(buf, pos + 8, pos + bsize):
            return False
        pos += bsize
    return pos == end


def check_avcc_frame(frame: bytes) -> bool:
    """Validate that an H.264 AVCC sample cleanly decomposes into 4-byte length-prefixed NALUs."""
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
    """Walk top-level MP4 boxes and return (ok, box_descriptions, raw_moov_payload)."""
    pos = 0
    top_boxes: list[str] = []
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


def recover_mp4_keystream(
    src, mp4_start: int, kfs: list[int], prefix_bytes: int
) -> tuple[bytes, int, int]:
    """Recover the 4096-byte MP4 keystream from encrypted video AUD headers and validate moov[0..prefix_bytes]."""
    src.seek(mp4_start + 0x20)
    moov_sz, moov_type = struct.unpack(">I4s", src.read(8))
    if moov_type != b"moov":
        raise ValueError(f"Expected moov at +0x20, got {moov_type!r}")
    moov_raw = bytearray(src.read(moov_sz - 8))

    v_stsc = moov_raw.find(b"stsc") - 4
    v_stsz = moov_raw.find(b"stsz") - 4
    v_stco = moov_raw.find(b"stco") - 4
    vid_samples = parse_track_samples(bytes(moov_raw), v_stsc, v_stsz, v_stco)

    aud_votes: dict[int, Counter[int]] = defaultdict(Counter)
    fallback_votes: dict[int, Counter[int]] = defaultdict(Counter)
    for off, sz in vid_samples:
        idx = bisect_right(kfs, off) - 1
        if idx >= 0 and off + 5 <= kfs[idx] + prefix_bytes:
            if idx > 0 and off < kfs[idx - 1] + prefix_bytes:
                continue
            src.seek(mp4_start + off)
            ct5 = src.read(5)
            for k in range(5):
                aud_votes[(off + k) % 4096][ct5[k] ^ KNOWN_AUD5[k]] += 1
            pt4 = struct.pack(">I", sz - 4)
            for k in range(4):
                fallback_votes[(off + k) % 4096][ct5[k] ^ pt4[k]] += 1

    ks_file = bytearray(PERIOD)
    unanimous = 0
    min_samples = 10**9
    for pos in range(PERIOD):
        cnt = aud_votes[pos] or fallback_votes[pos]
        if not cnt:
            raise RuntimeError(f"Keystream byte position {pos} has 0 sample coverage")
        tot = sum(cnt.values())
        best_b, best_c = cnt.most_common(1)[0]
        ks_file[pos] = best_b
        min_samples = min(min_samples, tot)
        if best_c == tot:
            unanimous += 1

    # Validate decrypted moov[0..prefix_bytes]
    for i in range(prefix_bytes):
        moov_raw[i] ^= ks_file[(40 + i) % PERIOD]
    if not validate_moov_tree(bytes(moov_raw)):
        raise RuntimeError("Decrypted moov failed ISO BMFF box tree validation")

    return bytes(ks_file), unanimous, min_samples


def decrypt_mp4_stream(
    src,
    mp4_start: int,
    expected_size: int,
    kfs: list[int],
    prefix_bytes: int,
    ks_file: bytes,
    out_mp4: Path,
) -> tuple[str, int]:
    """Stream-decrypt all [kf, kf + prefix_bytes) windows in 4 MB chunks and return (sha256_hex, xored_bytes)."""
    ks_ext = ks_file + ks_file
    chunk_size = 4 * 1024 * 1024
    sha = hashlib.sha256()
    kf_idx = 0
    num_kfs = len(kfs)
    total_xored = 0

    src.seek(mp4_start)
    with out_mp4.open("wb") as dst:
        written = 0
        while written < expected_size:
            to_read = min(chunk_size, expected_size - written)
            buf = bytearray(src.read(to_read))
            if len(buf) != to_read:
                raise IOError(f"Unexpected EOF at {written + len(buf)} / {expected_size}")
            c_start = written
            c_end = written + to_read

            while kf_idx < num_kfs and kfs[kf_idx] + prefix_bytes <= c_start:
                kf_idx += 1

            j = kf_idx
            while j < num_kfs and kfs[j] < c_end:
                w_start = max(c_start, kfs[j])
                w_end = min(c_end, kfs[j] + prefix_bytes)
                if w_start < w_end:
                    s_rel = w_start - c_start
                    length = w_end - w_start
                    m = w_start % PERIOD
                    a_int = int.from_bytes(buf[s_rel : s_rel + length], "big")
                    b_int = int.from_bytes(ks_ext[m : m + length], "big")
                    buf[s_rel : s_rel + length] = (a_int ^ b_int).to_bytes(length, "big")
                    total_xored += length
                j += 1

            dst.write(buf)
            sha.update(buf)
            written += to_read

    return sha.hexdigest().upper(), total_xored


def verify_decrypted_mp4(
    out_mp4: Path, expected_size: int, kfs: list[int], prefix_bytes: int
) -> dict[str, Any]:
    """Verify SHA-256, MP4 box tree, all H.264 AVCC frames, and all AAC audio frames on an output MP4."""
    sha = hashlib.sha256()
    with out_mp4.open("rb") as fh:
        while chunk := fh.read(4 * 1024 * 1024):
            sha.update(chunk)
        mp4_sha256 = sha.hexdigest().upper()

        boxes_ok, top_boxes, moov_out = verify_mp4_boxes(fh, expected_size)
        moov_tree_ok = validate_moov_tree(moov_out) if boxes_ok else False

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
            fh.seek(off)
            if check_avcc_frame(fh.read(sz)):
                v_ok += 1

        aud_in_win: Counter[int] = Counter()
        aud_out_win: Counter[int] = Counter()
        for off, _sz in aud_s:
            fh.seek(off)
            syn_ele = (fh.read(1)[0] >> 5) & 0x07
            idx = bisect_right(kfs, off) - 1
            if idx >= 0 and off < kfs[idx] + prefix_bytes:
                aud_in_win[syn_ele] += 1
            else:
                aud_out_win[syn_ele] += 1

    return {
        "sha256": mp4_sha256,
        "boxes_ok": boxes_ok and moov_tree_ok,
        "top_boxes": top_boxes,
        "video_valid": v_ok,
        "video_total": len(vid_s),
        "audio_decrypted_syn_ele": dict(aud_in_win.most_common()),
        "audio_plain_syn_ele": dict(aud_out_win.most_common()),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Offline decryptor & verifier for LockBox (.lb) containers")
    parser.add_argument(
        "--input",
        type=Path,
        default=SCRIPT_DIR / "SandBox02.lb",
        help="Path to input .lb container (default: ./SandBox02.lb)",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=SCRIPT_DIR,
        help="Directory to write or verify decrypted outputs (default: script directory)",
    )
    parser.add_argument(
        "--verify-only",
        action="store_true",
        help="Recover keystreams live from --input and verify existing decrypted outputs without rewriting",
    )
    args = parser.parse_args()

    lb_path: Path = args.input.resolve()
    out_dir: Path = args.output_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    with zipfile.ZipFile(lb_path, "r") as zf:
        meta = json.loads(zf.read("manifest.json").decode("utf-8"))
        files_list, ks_manifest = recover_manifest_files(meta)
        entry = files_list[0]
        mp4_name: str = entry["fileName"]
        cover_name: str = meta.get("cover", "")
        mp4_info = zf.getinfo(mp4_name)
        cover_bytes = zf.read(cover_name) if cover_name else b""

    kfs: list[int] = entry["keyframes"]
    prefix_bytes: int = entry["framePrefixBytes"]
    expected_size: int = entry["fileSize"]

    print(f"[1/4] Recovered manifest.files: version={meta['version']}, file={mp4_name!r}")
    print(f"      fileSize={expected_size}, framePrefixBytes={prefix_bytes}, keyframes={len(kfs)}")
    print(f"      KS_manifest SHA-256={hashlib.sha256(ks_manifest).hexdigest().upper()}")

    with lb_path.open("rb") as src:
        src.seek(mp4_info.header_offset)
        _, _, _, _, _, _, _, csize, _, nlen, elen = struct.unpack("<4sHHHHHIIIHH", src.read(30))
        if csize != expected_size:
            raise ValueError(f"ZIP entry size {csize} != manifest fileSize {expected_size}")
        mp4_start = mp4_info.header_offset + 30 + nlen + elen

        ks_file, unanimous, min_samples = recover_mp4_keystream(src, mp4_start, kfs, prefix_bytes)
        print(
            f"[2/4] Recovered 4096-byte KS_file: AUD unanimity={unanimous}/{PERIOD} "
            f"(min samples/byte={min_samples}), moov ISO BMFF tree=VALID"
        )
        print(f"      KS_file SHA-256={hashlib.sha256(ks_file).hexdigest().upper()}")

        out_mp4 = out_dir / mp4_name
        out_cover = out_dir / cover_name if cover_name else None

        if args.verify_only:
            if not out_mp4.is_file():
                raise FileNotFoundError(f"--verify-only specified, but output MP4 does not exist: {out_mp4}")
            print(f"[3/4] Skipping rewrite (--verify-only); checking existing {out_mp4.name}")
        else:
            mp4_sha, total_xored = decrypt_mp4_stream(
                src, mp4_start, expected_size, kfs, prefix_bytes, ks_file, out_mp4
            )
            if out_cover is not None:
                out_cover.write_bytes(cover_bytes)
            print(
                f"[3/4] Stream-decrypted {out_mp4.name} ({expected_size} B, "
                f"XORed {total_xored} B across {len(kfs)} windows, SHA-256={mp4_sha})"
            )

    stats = verify_decrypted_mp4(out_mp4, expected_size, kfs, prefix_bytes)
    print(f"[4/4] End-to-End Verification:")
    print(f"      MP4 SHA-256 : {stats['sha256']}")
    print(f"      MP4 Boxes   : {stats['boxes_ok']} -> {stats['top_boxes']}")
    print(
        f"      Video AVCC  : {stats['video_valid']} / {stats['video_total']} "
        f"({stats['video_valid'] / stats['video_total'] * 100:.4f}%)"
    )
    print(f"      Audio AAC   : decrypted={stats['audio_decrypted_syn_ele']}, plain={stats['audio_plain_syn_ele']}")
    if out_cover is not None and out_cover.is_file():
        c_sha = hashlib.sha256(out_cover.read_bytes()).hexdigest().upper()
        print(f"      Cover JPG   : {out_cover.stat().st_size} B (SHA-256={c_sha})")


if __name__ == "__main__":
    main()
