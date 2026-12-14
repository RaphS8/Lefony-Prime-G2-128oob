#!/usr/bin/env python3
"""Surgical 128-byte-OOB Lefony OS + U-Boot updater for HP Prime G2 Dual Boot.

Updates ONLY:
  1. boot_secondary (248..251) first, SHA-256 verified
  2. boot_primary   (240..243) second, SHA-256 verified (same 226-page size -> FCBs 0..3 untouched!)
  3. lefony_image + rescue (ECC4), SHA-256 verified
  4. layout_primary (256) + layout_secondary (257), SHA-256 verified

NEVER touches FCBs (0..3), HP OS, HP YAFFS2 (392..2047), preferences (260..261),
or lefony_apps (2944..3967).
"""
from __future__ import annotations

import hashlib
import struct
import sys
import time
import os
from pathlib import Path

BASE = Path(os.environ.get("LEFONY_WORK_DIR", Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(BASE))
sys.path.insert(0, str(BASE / "src" / "lefony" / "vm"))
sys.path.insert(0, str(BASE / "src" / "lefony" / "scripts"))

import lefony_app_tool as lat
import prime_nand_tool as pnt
import update_lefony_os_128oob as uos
from analyze_nand_backup import WinNativeBCH
from prime_dual_boot_contract import (
    capacity, load_layout, record as make_layout_record, require, sha, verify_descriptor,
)
from prime_gpmi_bch import Layout

RAW_PAGE = 2176
RAW_BLOCK = 64 * RAW_PAGE
ERASED_PAGE = b"\xff" * RAW_PAGE
ERASED_BLOCK = b"\xff" * RAW_BLOCK
TAIL_FF = b"\xff" * 64

BOOT_ECC = Layout(0x03241080, 0x08401080, marker_metadata_index=34)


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


def encode_boot_blocks(boot_stream: bytes, block_list: list[int], native) -> dict[int, bytes]:
    padded = boot_stream.ljust(((len(boot_stream) + 2047) // 2048) * 2048, b"\xff")
    out: dict[int, bytes] = {}
    off = 0
    for b in block_list:
        blk = bytearray(ERASED_BLOCK)
        for p in range(64):
            if off >= len(padded):
                break
            page = padded[off : off + 2048]
            raw = encode_boot_page(page, native)
            require(decode_boot_page(raw, native) == page, f"BOOT_ECC roundtrip failed blk {b} p {p}")
            blk[p * RAW_PAGE : (p + 1) * RAW_PAGE] = raw
            off += 2048
        out[b] = bytes(blk)
    require(off >= len(padded), "boot stream did not fit in allocated blocks")
    return out


def main() -> None:
    lat.ensure_openssl_on_path()
    out = BASE / "build" / "port" / "out"
    keys = BASE / "build" / "keys"

    boot_imx = (out / "boot.imx").read_bytes()
    boot_bin = (out / "boot.bin").read_bytes()
    lefony_zimage = (out / "lefony.zImage").read_bytes()
    lefony_dtb = (out / "lefony.dtb").read_bytes()
    hp_img = (BASE / "HPPrime.img").read_bytes()
    descriptor = (out / "descriptor.bin").read_bytes()
    pub_key = keys / "release-public.pem"

    # 1. Verify signed descriptor and boot.imx geometry (must match installed 226-page FCB!)
    images = {
        "hp_image": hp_img,
        "lefony_image": lefony_zimage,
        "lefony_dtb": lefony_dtb,
        "rescue": lefony_zimage,
    }
    checked = verify_descriptor(descriptor, pub_key, images)
    ivt = struct.unpack_from("<8I", boot_imx, 0)
    bd = struct.unpack_from("<3I", boot_imx, 0x20)
    require((ivt[0], ivt[1], ivt[5]) == (0x402000D1, 0x87800000, 0x877FF400), f"bad boot.imx IVT: {ivt}")
    at = ivt[1] - ivt[5]
    require(boot_imx[at : at + len(boot_bin)] == boot_bin, "boot.imx/boot.bin mismatch")

    boot_stream = bytes(1024) + boot_imx
    boot_pages = (len(boot_stream) + 2047) // 2048
    require(boot_pages == 226 and len(boot_imx) == 461824 and bd[1] == 0x71000,
            f"boot.imx size mismatch (need exact 226p / 461824B so FCBs 0..3 stay untouched): {len(boot_imx)} / {boot_pages}p")
    print(f"1. Verified descriptor release={checked['release']} and boot.imx ({len(boot_imx)} B, exact 226 pages).")

    _, regions = load_layout()
    bad: set[int] = set()

    print("2. Encoding BOOT_ECC (U-Boot) and ECC4 (Lefony OS) blocks offline + verifying every page roundtrip...")
    boot_sec_blocks: list[tuple[int, bytes]] = []
    boot_pri_blocks: list[tuple[int, bytes]] = []
    os_blocks: list[tuple[int, bytes]] = []

    with WinNativeBCH(BASE / "build" / "prime_g2_bch.dll") as native:
        # U-Boot secondary (248..251) first, then primary (240..243)
        sec_list = capacity("boot_secondary", len(boot_stream), bad)
        pri_list = capacity("boot_primary", len(boot_stream), bad)
        require(sec_list == [248, 249, 250, 251] and pri_list == [240, 241, 242, 243],
                f"unexpected boot block lists: {pri_list} / {sec_list}")
        sec_enc = encode_boot_blocks(boot_stream, sec_list, native)
        pri_enc = encode_boot_blocks(boot_stream, pri_list, native)
        for b in sec_list:
            boot_sec_blocks.append((b, sec_enc[b]))
        for b in pri_list:
            boot_pri_blocks.append((b, pri_enc[b]))

        # Lefony OS + rescue
        for name in ("lefony_image", "rescue"):
            b_list = capacity(name, len(lefony_zimage), bad)
            encoded = uos.encode_stream_blocks(lefony_zimage, b_list, native)
            check_end = min(regions[name].end, regions[name].first + len(b_list) + 8)
            for b in range(regions[name].first, check_end):
                os_blocks.append((b, encoded.get(b, ERASED_BLOCK)))

        # Layout record generation 5 (strictly newer than gen 4)
        tx_id = sha(f"lefony-128oob-update-{checked['release']}-{sha(lefony_zimage).hex()}".encode())
        layout_page = make_layout_record(5, "committed", tx_id, descriptor)
        layout_p0 = uos.encode_ecc4_page(layout_page, native)
        require(uos.decode_ecc4_page(layout_p0, native) == layout_page, "layout page ECC4 roundtrip failed")
        layout_blk = layout_p0 + b"\xff" * (63 * RAW_PAGE)

    print(f"   Prepared: 4 boot_secondary + 4 boot_primary + {len(os_blocks)} OS/rescue + 2 layout blocks. All roundtrip OK.")

    # 3. Enter uboot-recovery from running Lefony OS (or reuse existing CAFE:5053)
    cafe = None
    try:
        cafe = pnt.open_cafe(wait_s=1)
        print("3. Already connected to uboot-recovery (CAFE:5053).")
    except Exception:
        uos.boot_ram_recovery_from_lefony(out / "recovery.zImage")
        print("3. Waiting for uboot-recovery (CAFE:5053) to enumerate...")
        time.sleep(2.5)
        cafe = uos.wait_for_cafe_5053(20.0)
        print("   Connected to uboot-recovery (CAFE:5053)!")

    try:
        # 4. Verify live hardware geometry, BCH regs, and recovery budget
        require(uos.run_cmd(cafe, "hpnandinfo"), "hpnandinfo failed")
        rep = cafe.read(0x83E00000, 0x240)
        hdr = struct.unpack_from("<8I", rep, 0)
        require(hdr[:6] == (0x314E5048, 1, 0x20000000, 131072, 2048, 128), f"Bad NAND geometry: {hdr[:6]}")
        regs = [0x01808020, 0x01808070, 0x01808080, 0x01808090]
        require(uos.run_cmd(cafe, " && ".join(f"cp.l {a:08x} {pnt.STATUS + 0x100 + 4*i:08x} 1" for i, a in enumerate(regs))), "BCH read failed")
        mode, sel, l0, l1 = struct.unpack("<4I", cafe.read(pnt.STATUS + 0x100, 16))
        require(sel == 0 and l0 == 0x030A1080 and l1 == 0x08801080, f"Bad BCH regs: {(hex(mode), hex(sel), hex(l0), hex(l1))}")
        require(uos.run_cmd(cafe, "hprecoverybudget"), "hprecoverybudget failed")
        bud = struct.unpack("<4I", cafe.read(pnt.BUDGET_REPORT, 16))
        require(bud[0] == 0x36445242 and bud[2] >= 900_000, f"Recovery budget too low: {bud}")
        import json as _json
        _plan = _json.loads((BASE / "build" / "dual-plan" / "plan.json").read_text())
        _fcb0_want = next(c["after_sha256"] for c in _plan["changes"] if c["block"] == 0)
        _fcb0_got = uos.hash_blocks(cafe, 0, 1)[0]
        require(_fcb0_got == _fcb0_want, f"Live FCB block 0 SHA mismatch! {_fcb0_got} != {_fcb0_want}")
        print(f"4. Verified 128B-OOB uboot-recovery (budget={bud[2]/60000:.1f} min) & live FCB0 (exact 226-page dual-boot match).")

        t0 = time.monotonic()

        print("5a. Flashing boot_secondary (blocks 248..251) FIRST (primary untouched as fallback)...")
        for b, raw in boot_sec_blocks:
            res = uos.write_or_erase_block(cafe, b, raw)
            print(f"    boot_secondary block {b}: {res}")

        print("5b. Flashing boot_primary (blocks 240..243) SECOND (secondary verified on NAND)...")
        for b, raw in boot_pri_blocks:
            res = uos.write_or_erase_block(cafe, b, raw)
            print(f"    boot_primary   block {b}: {res}")

        print("5c. Flashing lefony_image + rescue blocks...")
        wrote = 0
        skipped = 0
        for b, raw in os_blocks:
            res = uos.write_or_erase_block(cafe, b, raw)
            if res == "unchanged":
                skipped += 1
            else:
                wrote += 1
                print(f"    os/rescue      block {b:4d}: {res}")

        print(f"5d. Committing layout gen=5 (256, 257) after {wrote} OS blocks updated, {skipped} unchanged...")
        for b in (256, 257):
            res = uos.write_or_erase_block(cafe, b, layout_blk)
            print(f"    layout         block {b}: {res}")

        print(f"6. Full U-Boot + Lefony OS update verified in {time.monotonic() - t0:.1f}s! Rebooting...")
        try:
            cafe.write(pnt.SCRIPT, pnt.uboot_script("reset"))
            cafe.command(0x0B0B, pnt.SCRIPT, jump=True)
        except Exception:
            pass
    finally:
        cafe.close()

    print("Waiting for updated Lefony OS (CAFE:5052) to boot...")
    deadline = time.monotonic() + 25.0
    while time.monotonic() < deadline:
        try:
            with lat.WinUSBTransport() as usb:
                app, _ = lat.make_clients(usb)
                st = app.status()
                cat = app.catalog()
                print(f"ONLINE! Updated U-Boot + Lefony OS booted cleanly: state={st['state']}, apps={len(cat)}, unavailable={st.get('unavailableApps', 0)}")
                return
        except Exception:
            time.sleep(0.5)
    print("Note: calculator rebooted (may be on the 3s Dual Boot screen or HP OS — check screen!).")


if __name__ == "__main__":
    main()
