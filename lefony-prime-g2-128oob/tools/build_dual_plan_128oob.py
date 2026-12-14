#!/usr/bin/env python3
"""Offline 128-byte-OOB / 4-bit-ECC dual-boot migration planner and verifier.
Never touches USB or nand_raw.bin; writes only under build/dual-plan/."""
import hashlib
import json
import os
import shutil
import struct
import sys
import zlib
from pathlib import Path

BASE = Path(os.environ.get("LEFONY_WORK_DIR", Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(BASE / "src" / "lefony" / "vm"))
sys.path.insert(0, str(BASE / "src" / "lefony" / "scripts"))
sys.path.insert(0, str(BASE))

from analyze_nand_backup import WinNativeBCH
from prime_gpmi_bch import Layout
from prime_nand_image import decode_fcb, encode_fcb, checksum, fcb_layout
from prime_dual_boot_contract import (
    require, sha, capacity, load_layout, record as make_layout_record,
    select_record, verify_descriptor,
)

RAW_PAGE = 2176
RAW_BLOCK = 64 * RAW_PAGE
ERASED_PAGE = b"\xff" * RAW_PAGE
ERASED_BLOCK = b"\xff" * RAW_BLOCK
TAIL_FF = b"\xff" * 64

# 4-bit ECC 128B OOB geometry natively configured by U-Boot mxs_nand_scan_bbt() on S34ML04G2
ECC4 = Layout(0x030A1080, 0x08801080)
# HP stock ROM/YAFFS2 4-bit ECC 64B-used geometry (padded with 64x 0xFF to 2176B)
BOOT_ECC = Layout(0x03241080, 0x08401080, marker_metadata_index=34)

EXPECTED_BACKUP_SHA256 = "090f01273d1502bbf98dccf1ec020d4f549e88bdba0b64e95bb831b453af8d2b"


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def read_block(path: Path, block: int) -> bytes:
    with path.open("rb") as f:
        f.seek(block * RAW_BLOCK)
        data = f.read(RAW_BLOCK)
    require(len(data) == RAW_BLOCK, f"short read at block {block}")
    return data


def encode_ecc4_page(payload2048: bytes, native) -> bytes:
    require(len(payload2048) == 2048, "bad payload length")
    data, aux = ECC4.swap_marker(payload2048, b"\xff" * 10)
    raw = ECC4.encode(data, aux, native)
    require(len(raw) == RAW_PAGE, "bad ECC4 encoded length")
    return raw


def decode_ecc4_page(raw2176: bytes, native) -> bytes:
    if raw2176 == ERASED_PAGE:
        return b"\xff" * 2048
    dec = ECC4.decode(raw2176, decoder=native)
    require(not dec.failed, f"ECC4 decode failed: {dec.status}")
    return ECC4.swap_marker(dec.payload, dec.metadata)[0]


def encode_boot_page(payload2048: bytes, native) -> bytes:
    require(len(payload2048) == 2048, "bad payload length")
    data, aux = BOOT_ECC.swap_marker(payload2048, b"\xff" * 36)
    raw2112 = BOOT_ECC.encode(data, aux, native)
    require(len(raw2112) == 2112, "bad BOOT_ECC encoded length")
    return raw2112 + TAIL_FF


def decode_boot_page(raw2176: bytes, native) -> bytes:
    if raw2176 == ERASED_PAGE:
        return b"\xff" * 2048
    require(raw2176[2112:] == TAIL_FF, "non-FF tail in BOOT_ECC page")
    dec = BOOT_ECC.decode(raw2176[:2112], decoder=native)
    require(not dec.failed, f"BOOT_ECC decode failed: {dec.status}")
    return BOOT_ECC.swap_marker(dec.payload, dec.metadata)[0]


def encode_stream_blocks(stream: bytes, block_list: list[int], encode_fn, native) -> dict[int, bytes]:
    padded = stream.ljust(((len(stream) + 2047) // 2048) * 2048, b"\xff")
    out = {}
    off = 0
    for b in block_list:
        blk = bytearray(ERASED_BLOCK)
        for p in range(64):
            if off >= len(padded):
                break
            blk[p * RAW_PAGE : (p + 1) * RAW_PAGE] = encode_fn(padded[off : off + 2048], native)
            off += 2048
        out[b] = bytes(blk)
    require(off >= len(padded), "stream did not fit in allocated blocks")
    return out


def make_pref_page(generation: int, priority: int) -> bytes:
    page = bytearray(b"\xff" * 2048)
    rec = bytearray(64)
    struct.pack_into("<4s4I", rec, 0, b"LFBP", 1, 5, generation, priority)
    struct.pack_into("<I", rec, 60, zlib.crc32(rec[:60]) & 0xFFFFFFFF)
    page[:64] = rec
    return bytes(page)


def main():
    backup = BASE / "nand-backup" / "nand_raw.bin"
    port_out = BASE / "build" / "port" / "out"
    keys_dir = BASE / "build" / "keys"
    rec_dir = BASE / "build" / "hp-logical-recreated"
    arch_dir = BASE / "build" / "hp-logical-archive"
    plan_dir = BASE / "build" / "dual-plan"

    # Verify backup identity
    require(backup.stat().st_size == 4096 * RAW_BLOCK, "wrong backup size")
    backup_sha = file_sha256(backup)
    require(backup_sha == EXPECTED_BACKUP_SHA256, f"backup SHA mismatch: {backup_sha}")

    # Verify built port assets
    boot_imx = (port_out / "boot.imx").read_bytes()
    boot_bin = (port_out / "boot.bin").read_bytes()
    lefony_zimage = (port_out / "lefony.zImage").read_bytes()
    lefony_dtb = (port_out / "lefony.dtb").read_bytes()
    descriptor = (port_out / "descriptor.bin").read_bytes()
    hp_img = (BASE / "HPPrime.img").read_bytes()
    pub_key = keys_dir / "release-public.pem"

    images = {
        "hp_image": hp_img,
        "lefony_image": lefony_zimage,
        "lefony_dtb": lefony_dtb,
        "rescue": lefony_zimage,
    }
    checked = verify_descriptor(descriptor, pub_key, images)
    print("Descriptor verified:", checked["release"])

    ivt = struct.unpack_from("<8I", boot_imx)
    require((ivt[0], ivt[1], ivt[5]) == (0x402000D1, 0x87800000, 0x877FF400), "bad boot.imx IVT")
    at = ivt[1] - ivt[5]
    require(boot_imx[at : at + len(boot_bin)] == boot_bin, "boot.imx/boot.bin mismatch")

    # Verify recreated HP YAFFS2 matches our exact backup
    arch = json.loads((arch_dir / "archive.json").read_text())
    rec = json.loads((rec_dir / "recreated.json").read_text())
    require(arch["source_sha256"] == backup_sha, "archive source mismatch")
    require(rec["archive_sha256"] == arch["archive_sha256"], "recreated archive mismatch")

    # Check factory bad blocks == empty and staging 240..271 == erased
    bad = set()
    with backup.open("rb") as f:
        for b in range(4, 4096):
            f.seek(b * RAW_BLOCK)
            head = f.read(2 * RAW_PAGE)
            if head[2048] != 0xFF or head[RAW_PAGE + 2048] != 0xFF:
                bad.add(b)
    require(len(bad) == 0, f"unexpected bad blocks: {bad}")
    for b in range(240, 272):
        require(read_block(backup, b) == ERASED_BLOCK, f"staging block {b} not erased")

    _, regions = load_layout()

    # Build target block map per phase
    boot_stream = bytes(1024) + boot_imx
    boot_pages = (len(boot_stream) + 2047) // 2048
    boot_stream_padded = boot_stream.ljust(boot_pages * 2048, b"\xff")
    require(boot_stream_padded[1024:1028] == bytes.fromhex("d1002040"), "bad NAND boot IVT")

    planned_blocks: dict[int, tuple[str, bytes]] = {}
    phase_order: list[tuple[int, str, bytes]] = []

    with WinNativeBCH(BASE / "build" / "prime_g2_bch.dll") as native:
        # Phase 1: stage-recovery (boot_primary 240..247, boot_secondary 248..255)
        for name in ("boot_primary", "boot_secondary"):
            b_list = capacity(name, len(boot_stream_padded), bad)
            encoded = encode_stream_blocks(boot_stream_padded, b_list, encode_boot_page, native)
            for b in range(regions[name].first, regions[name].end):
                raw = encoded.get(b, ERASED_BLOCK)
                if raw != read_block(backup, b):
                    phase_order.append((b, "stage-recovery", raw))
                    planned_blocks[b] = ("stage-recovery", raw)

        # Phase 2: redirect-rom (blocks 3, 2, 1, 0 — lowest priority first!)
        for b in (3, 2, 1, 0):
            before = read_block(backup, b)
            require(before[RAW_PAGE:] == b"\xff" * (RAW_BLOCK - RAW_PAGE), f"extra pages in FCB block {b}")
            require(before[2112:2176] == TAIL_FF, f"non-FF upper OOB in FCB block {b}")
            orig_fcb, _ = decode_fcb(before[:2112])
            geom = fcb_layout(orig_fcb)
            require(
                geom.chunks == BOOT_ECC.chunks and geom.page_bytes == 2112 and geom.marker_metadata_index == 34,
                "stock FCB geometry mismatch",
            )
            upd = bytearray(orig_fcb)
            struct.pack_into("<4I", upd, 0x68, 240 * 64, 248 * 64, boot_pages, boot_pages)
            struct.pack_into("<I", upd, 0, checksum(upd))
            require(orig_fcb[4:0x68] == bytes(upd[4:0x68]) and orig_fcb[0x78:] == bytes(upd[0x78:]), "FCB field drift")
            raw_p0 = encode_fcb(bytes(upd), covered_metadata=before[:32]) + TAIL_FF
            require(len(raw_p0) == RAW_PAGE, "bad FCB page len")
            raw_blk = raw_p0 + b"\xff" * (63 * RAW_PAGE)
            phase_order.append((b, "redirect-rom", raw_blk))
            planned_blocks[b] = ("redirect-rom", raw_blk)

        # Phase 3: migrate-data (hp_filesystem 392..2047, upper_reserve 2296..3455, lefony_apps 3456..3967)
        fs_written = {}
        for k, expected_sha in rec["written_blocks"].items():
            blk_num = int(k)
            raw_blk = (rec_dir / f"{blk_num}.raw").read_bytes()
            require(len(raw_blk) == RAW_BLOCK and sha(raw_blk).hex() == expected_sha, f"bad recreated block {blk_num}")
            fs_written[blk_num] = raw_blk
        for b in range(392, 2048):
            target = fs_written.get(b, ERASED_BLOCK)
            if target != read_block(backup, b):
                phase_order.append((b, "migrate-data", target))
                planned_blocks[b] = ("migrate-data", target)
        for b in range(2296, 3968):
            if read_block(backup, b) != ERASED_BLOCK:
                phase_order.append((b, "migrate-data", ERASED_BLOCK))
                planned_blocks[b] = ("migrate-data", ERASED_BLOCK)

        # Phase 4: stage-images (hp_image, lefony_image, lefony_dtb, rescue, preference_primary/secondary)
        for name in ("hp_image", "lefony_image", "lefony_dtb", "rescue"):
            img_data = images[name]
            b_list = capacity(name, len(img_data), bad)
            encoded = encode_stream_blocks(img_data, b_list, encode_ecc4_page, native)
            for b in range(regions[name].first, regions[name].end):
                target = encoded.get(b, ERASED_BLOCK)
                if target != read_block(backup, b):
                    phase_order.append((b, "stage-images", target))
                    planned_blocks[b] = ("stage-images", target)

        pref_page = make_pref_page(generation=1, priority=0)  # 0 = LF_LEFONY (with 3s menu countdown)
        pref_raw_blk = encode_ecc4_page(pref_page, native) + b"\xff" * (63 * RAW_PAGE)
        for b in (260, 261):
            phase_order.append((b, "stage-images", pref_raw_blk))
            planned_blocks[b] = ("stage-images", pref_raw_blk)

        # Phase 5: commit-layout (layout_primary 256, layout_secondary 257)
        tx_id = sha(f"lefony-128oob-{backup_sha}-{checked['release']}".encode())
        layout_page = make_layout_record(1, "committed", tx_id, descriptor)
        layout_raw_blk = encode_ecc4_page(layout_page, native) + b"\xff" * (63 * RAW_PAGE)
        for b in (256, 257):
            phase_order.append((b, "commit-layout", layout_raw_blk))
            planned_blocks[b] = ("commit-layout", layout_raw_blk)

        # === INDEPENDENT VERIFICATION PASS ===
        print("\nRunning independent verification on planned dual-boot NAND state...")
        def get_target_block(b: int) -> bytes:
            return planned_blocks[b][1] if b in planned_blocks else read_block(backup, b)

        # 1. Verify untouched preserved regions
        preserved_ranges = [(4, 8), (8, 240), (262, 272), (272, 384), (384, 392), (3968, 4096)]
        for lo, hi in preserved_ranges:
            for b in range(lo, hi):
                require(b not in planned_blocks, f"preserved block {b} was modified!")

        # 2. Verify all 4 FCB blocks
        for b in range(4):
            orig = read_block(backup, b)
            new = get_target_block(b)
            require(new[2112:2176] == TAIL_FF and new[RAW_PAGE:] == b"\xff" * (63 * RAW_PAGE), f"FCB {b} bad padding")
            require(new[:32] == orig[:32], f"FCB {b} metadata changed")
            ofcb, _ = decode_fcb(orig[:2112])
            nfcb, corr = decode_fcb(new[:2112])
            require(corr == [0] * 8, f"FCB {b} non-zero decode corrections")
            require(ofcb[4:0x68] == nfcb[4:0x68] and ofcb[0x78:] == nfcb[0x78:], f"FCB {b} geometry changed")
            require(struct.unpack_from("<4I", nfcb, 0x68) == (240 * 64, 248 * 64, boot_pages, boot_pages), f"FCB {b} fw pointers wrong")

        # 3. Verify boot_primary & boot_secondary via BOOT_ECC
        for name in ("boot_primary", "boot_secondary"):
            b_list = capacity(name, len(boot_stream_padded), bad)
            dec_stream = bytearray()
            for b in b_list:
                blk = get_target_block(b)
                for p in range(64):
                    if len(dec_stream) >= len(boot_stream_padded):
                        break
                    dec_stream.extend(decode_boot_page(blk[p * RAW_PAGE : (p + 1) * RAW_PAGE], native))
            require(bytes(dec_stream) == boot_stream_padded, f"{name} decode mismatch")

        # 4. Verify layout records & RSA signature via ECC4
        lpages = [decode_ecc4_page(get_target_block(b)[:RAW_PAGE], native) for b in (256, 257)]
        require(lpages[0] == lpages[1], "layout copies disagree")
        sel = select_record(lpages)
        require(sel["state"] == "committed", "layout not committed")
        vdesc = verify_descriptor(sel["descriptor"], pub_key)

        # 5. Verify all 4 images via ECC4
        dec_images = {}
        for name, (length, expected_hex) in vdesc["images"].items():
            b_list = capacity(name, length, bad)
            buf = bytearray()
            for b in b_list:
                blk = get_target_block(b)
                for p in range(64):
                    if len(buf) >= length:
                        break
                    buf.extend(decode_ecc4_page(blk[p * RAW_PAGE : (p + 1) * RAW_PAGE], native))
            img = bytes(buf[:length])
            require(sha(img).hex() == expected_hex, f"decoded {name} SHA mismatch")
            dec_images[name] = img
        verify_descriptor(sel["descriptor"], pub_key, dec_images)

        # 6. Verify preferences via ECC4
        for b in (260, 261):
            pp = decode_ecc4_page(get_target_block(b)[:RAW_PAGE], native)
            require(pp[:4] == b"LFBP", f"pref {b} bad magic")
            require(struct.unpack_from("<4I", pp, 4) == (1, 5, 1, 0), f"pref {b} bad header")
            require(struct.unpack_from("<I", pp, 60)[0] == (zlib.crc32(pp[:60]) & 0xFFFFFFFF), f"pref {b} bad crc")
            require(pp[64:] == b"\xff" * (2048 - 64), f"pref {b} trailing garbage")

    print("ALL offline verification checks PASSED!")

    # Write plan artifact
    if plan_dir.exists():
        shutil.rmtree(plan_dir)
    blocks_dir = plan_dir / "blocks"
    blocks_dir.mkdir(parents=True)

    changes_meta = []
    write_count = erase_count = 0
    for b, phase, target in phase_order:
        before = read_block(backup, b)
        is_erase = (target == ERASED_BLOCK)
        if is_erase:
            erase_count += 1
        else:
            write_count += 1
            (blocks_dir / f"{b}.raw").write_bytes(target)
        changes_meta.append({
            "block": b,
            "phase": phase,
            "action": "erase" if is_erase else "write",
            "before_sha256": sha(before).hex(),
            "after_sha256": sha(target).hex(),
        })

    plan_json = {
        "schema": 1,
        "oob_bytes": 128,
        "raw_page_bytes": RAW_PAGE,
        "raw_block_bytes": RAW_BLOCK,
        "ecc_layout0": "0x030a1080",
        "ecc_layout1": "0x08801080",
        "backup_sha256": backup_sha,
        "release": checked["release"],
        "boot_pages": boot_pages,
        "total_changes": len(changes_meta),
        "write_blocks": write_count,
        "erase_blocks": erase_count,
        "changes": changes_meta,
    }
    (plan_dir / "plan.json").write_text(json.dumps(plan_json, indent=2) + "\n")
    print(f"Saved {plan_dir / 'plan.json'}: {write_count} write blocks, {erase_count} erase blocks ({len(changes_meta)} total)")


if __name__ == "__main__":
    main()
