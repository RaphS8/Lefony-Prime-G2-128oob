#!/usr/bin/env python3
"""Surgical 128-byte-OOB Lefony OS updater for HP Prime G2 Dual Boot.

Updates ONLY lefony_image, rescue, and layout_primary/secondary (blocks 256, 257).
NEVER touches FCBs (0..3), boot.imx (240..255), HP OS, HP YAFFS2, or lefony_apps (3456..3967).
Boots ported uboot-recovery into RAM directly from running Lefony OS (no pinhole reset needed).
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
from analyze_nand_backup import WinNativeBCH
from prime_dual_boot_contract import (
    capacity, load_layout, record as make_layout_record, require, sha, verify_descriptor,
)
from prime_g2_uboot_recovery import ram_capsule
from prime_g2_usb_diag import ion_crc32
from prime_gpmi_bch import Layout

RAW_PAGE = 2176
RAW_BLOCK = 64 * RAW_PAGE
ERASE_SIZE = 0x20000
STAGE = 0x84000000
ERASED_PAGE = b"\xff" * RAW_PAGE
ERASED_BLOCK = b"\xff" * RAW_BLOCK
ERASED_SHA = hashlib.sha256(ERASED_BLOCK).hexdigest()
ECC4 = Layout(0x030A1080, 0x08801080)


def encode_ecc4_page(payload2048: bytes, native) -> bytes:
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


def encode_stream_blocks(stream: bytes, block_list: list[int], native) -> dict[int, bytes]:
    padded = stream.ljust(((len(stream) + 2047) // 2048) * 2048, b"\xff")
    out: dict[int, bytes] = {}
    off = 0
    for b in block_list:
        blk = bytearray(ERASED_BLOCK)
        for p in range(64):
            if off >= len(padded):
                break
            raw = encode_ecc4_page(padded[off : off + 2048], native)
            # Offline roundtrip check on every page
            require(decode_ecc4_page(raw, native) == padded[off : off + 2048], f"ECC4 roundtrip failed blk {b} p {p}")
            blk[p * RAW_PAGE : (p + 1) * RAW_PAGE] = raw
            off += 2048
        out[b] = bytes(blk)
    require(off >= len(padded), "stream did not fit in allocated blocks")
    return out


def boot_ram_recovery_from_lefony(recovery_zimage: Path) -> None:
    payload = recovery_zimage.read_bytes()
    require(len(payload) >= 0x1100 and payload == ram_capsule(payload[0x1000:]), "invalid recovery.zImage capsule")
    crc = ion_crc32(payload)
    print(f"Booting ported uboot-recovery in RAM from Lefony OS ({len(payload)} B, ion_crc32=0x{crc:08x})...")

    with lat.WinUSBTransport() as usb:
        # Allow recovery staging requests 0x43..0x47, 0x5D on this explicit updater handle
        usb.READ_REQUESTS = (*usb.READ_REQUESTS, 0x43)
        usb.WRITE_REQUESTS = (*usb.WRITE_REQUESTS, 0x44, 0x45, 0x46, 0x47, 0x5D)

        # Begin RAM staging (0x44)
        usb.write(0x44, b"", value=len(payload) & 0xFFFF, index=len(payload) >> 16)
        # Upload via 512-byte EP0 chunks (0x45) — ~457 KiB takes <1s
        for off in range(0, len(payload), 512):
            usb.write(0x45, payload[off : off + 512], value=off & 0xFFFF, index=off >> 16)
        # Finalize with Ion CRC32 (0x46)
        usb.write(0x46, b"", value=crc & 0xFFFF, index=crc >> 16)
        # Verify recovery status (0x43)
        st = struct.unpack("<8I", usb.read(0x43, length=32))
        require(st[0] == 0x4D475243 and st[2] == 2 and st[4] == len(payload) and st[5] == len(payload) and st[6] == crc, f"bad staging status: {st}")
        print("  RAM capsule verified on calculator; jumping into uboot-recovery (0x5D)...")
        usb.write(0x5D, b"", value=crc & 0xFFFF, index=crc >> 16)


def wait_for_cafe_5053(timeout: float = 20.0) -> pnt.CafeUsb:
    return pnt.open_cafe(wait_s=timeout)


def run_cmd(dev: pnt.CafeUsb, cmd: str) -> bool:
    dev.write(pnt.STATUS, bytes(4))
    body = f"if {cmd}; then mw.l {pnt.STATUS:x} {pnt.DONE:x}; else mw.l {pnt.STATUS:x} {pnt.FAIL:x}; fi"
    dev.write(pnt.SCRIPT, pnt.uboot_script(body))
    dev.command(0x0B0B, pnt.SCRIPT, jump=True)
    st = struct.unpack("<I", dev.read(pnt.STATUS, 4))[0]
    if st == pnt.DONE:
        return True
    if st == pnt.FAIL:
        return False
    raise RuntimeError(f"Command {cmd!r} did not complete (status 0x{st:08x})")


def hash_blocks(dev: pnt.CafeUsb, first: int, count: int) -> list[str]:
    require(run_cmd(dev, f"hpnandhash {first:x} {count:x}"), f"hpnandhash {first:x} {count:x} failed")
    st = struct.unpack("<3I", dev.read(0x83E01000, 12))
    require(st == (0x31484E48, first, count), f"unexpected hpnandhash status: {st}")
    raw = dev.read(0x83000000, count * 32)
    return [raw[i : i + 32].hex() for i in range(0, count * 32, 32)]


def stage_verify(dev: pnt.CafeUsb, data: bytes) -> None:
    dev.write(STAGE, data)
    require(run_cmd(dev, f"hpstagehash {len(data):x}"), "hpstagehash failed")
    rep = dev.read(0x83E02000, 40)
    magic, got_len = struct.unpack_from("<2I", rep, 0)
    got_sha = rep[8:40].hex()
    exp_sha = hashlib.sha256(data).hexdigest()
    require(magic == 0x3648534C and got_len == len(data) and got_sha == exp_sha, f"stage mismatch {got_sha} != {exp_sha}")


def non_erased_pages(blk: bytes) -> int:
    n = 64
    while n > 0 and blk[(n - 1) * RAW_PAGE : n * RAW_PAGE] == ERASED_PAGE:
        n -= 1
    return n


def write_or_erase_block(dev: pnt.CafeUsb, b: int, target: bytes) -> str:
    want_sha = hashlib.sha256(target).hexdigest()
    cur_sha = hash_blocks(dev, b, 1)[0]
    if cur_sha == want_sha:
        return "unchanged"
    pages = non_erased_pages(target)
    if pages > 0:
        stage_verify(dev, target[: pages * RAW_PAGE])
    require(run_cmd(dev, f"nand erase {b * ERASE_SIZE:x} {ERASE_SIZE:x}"), f"erase block {b} failed")
    require(hash_blocks(dev, b, 1)[0] == ERASED_SHA, f"block {b} not erased after erase")
    if pages > 0:
        require(
            run_cmd(dev, f"nand write.raw {STAGE:x} {b * ERASE_SIZE:x} {pages:x}"),
            f"write.raw block {b} failed",
        )
    after_sha = hash_blocks(dev, b, 1)[0]
    require(after_sha == want_sha, f"readback SHA mismatch on block {b}: {after_sha} != {want_sha}")
    return f"wrote {pages}p" if pages > 0 else "erased"


def main() -> None:
    lat.ensure_openssl_on_path()
    out = BASE / "build" / "port" / "out"
    keys = BASE / "build" / "keys"

    lefony_zimage = (out / "lefony.zImage").read_bytes()
    lefony_dtb = (out / "lefony.dtb").read_bytes()
    hp_img = (BASE / "HPPrime.img").read_bytes()
    descriptor = (out / "descriptor.bin").read_bytes()
    pub_key = keys / "release-public.pem"

    images = {
        "hp_image": hp_img,
        "lefony_image": lefony_zimage,
        "lefony_dtb": lefony_dtb,
        "rescue": lefony_zimage,
    }
    checked = verify_descriptor(descriptor, pub_key, images)
    print(f"1. Verified signed descriptor release={checked['release']} (lefony.zImage={len(lefony_zimage)} B)")

    _, regions = load_layout()
    print(
        f"   Regions: lefony_image={regions['lefony_image'].first}..{regions['lefony_image'].end - 1}, "
        f"rescue={regions['rescue'].first}..{regions['rescue'].end - 1}, "
        f"layout=256..257"
    )

    print("2. Encoding ECC4 NAND blocks offline and verifying every page roundtrip...")
    bad: set[int] = set()
    target_blocks: list[tuple[int, bytes]] = []
    with WinNativeBCH(BASE / "build" / "prime_g2_bch.dll") as native:
        for name in ("lefony_image", "rescue"):
            b_list = capacity(name, len(lefony_zimage), bad)
            encoded = encode_stream_blocks(lefony_zimage, b_list, native)
            # Include all blocks up to max(len(b_list)+4, region) that could previously have data
            check_end = min(regions[name].end, regions[name].first + len(b_list) + 8)
            for b in range(regions[name].first, check_end):
                target_blocks.append((b, encoded.get(b, ERASED_BLOCK)))

        # Build generation 7 committed layout record (strictly newer than generation 6)
        tx_id = sha(f"lefony-128oob-update-{checked['release']}-{sha(lefony_zimage).hex()}".encode())
        layout_page = make_layout_record(7, "committed", tx_id, descriptor)
        layout_p0 = encode_ecc4_page(layout_page, native)
        require(decode_ecc4_page(layout_p0, native) == layout_page, "layout page ECC4 roundtrip failed")
        layout_blk = layout_p0 + b"\xff" * (63 * RAW_PAGE)

    print(f"   Prepared {len(target_blocks)} image/rescue blocks + 2 layout blocks (256, 257). All roundtrip OK.")

    # Step 3: Enter uboot-recovery if currently in Lefony OS
    cafe = None
    try:
        cafe = pnt.open_cafe(wait_s=1)
        print("3. Already connected to uboot-recovery (CAFE:5053).")
    except Exception:
        boot_ram_recovery_from_lefony(out / "recovery.zImage")
        print("3. Waiting for uboot-recovery (CAFE:5053) to enumerate...")
        time.sleep(2.5)
        cafe = wait_for_cafe_5053(20.0)
        print("   Connected to uboot-recovery (CAFE:5053)!")

    try:
        # Verify ported 128B-OOB uboot-recovery geometry, BCH regs, and budget
        require(run_cmd(cafe, "hpnandinfo"), "hpnandinfo failed")
        rep = cafe.read(0x83E00000, 0x240)
        hdr = struct.unpack_from("<8I", rep, 0)
        require(hdr[:6] == (0x314E5048, 1, 0x20000000, 131072, 2048, 128), f"Bad NAND geometry: {hdr[:6]}")
        regs = [0x01808020, 0x01808070, 0x01808080, 0x01808090]
        require(run_cmd(cafe, " && ".join(f"cp.l {a:08x} {pnt.STATUS + 0x100 + 4*i:08x} 1" for i, a in enumerate(regs))), "BCH read failed")
        mode, sel, l0, l1 = struct.unpack("<4I", cafe.read(pnt.STATUS + 0x100, 16))
        require(sel == 0 and l0 == 0x030A1080 and l1 == 0x08801080, f"Bad BCH regs: {(hex(mode), hex(sel), hex(l0), hex(l1))}")
        require(run_cmd(cafe, "hprecoverybudget"), "hprecoverybudget failed")
        bud = struct.unpack("<4I", cafe.read(pnt.BUDGET_REPORT, 16))
        require(bud[0] == 0x36445242 and bud[2] >= 900_000, f"Recovery budget too low: {bud}")
        print(f"4. Verified 128B-OOB uboot-recovery (BCH=0x030a1080/0x08801080, budget={bud[2]/60000:.1f} min). Updating ONLY lefony_image & rescue...")

        t0 = time.monotonic()
        wrote = 0
        skipped = 0
        for b, raw in target_blocks:
            res = write_or_erase_block(cafe, b, raw)
            if res == "unchanged":
                skipped += 1
            else:
                wrote += 1
                print(f"   block {b:4d}: {res}")

        print(f"5. All lefony_image + rescue blocks verified on NAND ({wrote} updated, {skipped} unchanged). Committing layout gen=7...")
        for b in (256, 257):
            res = write_or_erase_block(cafe, b, layout_blk)
            print(f"   layout block {b}: {res}")

        print(f"6. Update complete in {time.monotonic() - t0:.1f}s! Rebooting calculator into updated Lefony OS...")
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
                app, keys_cli = lat.make_clients(usb)
                st = app.status()
                cat = app.catalog()
                print(f"ONLINE! Updated Lefony OS booted cleanly: state={st['state']}, installed_apps={len(cat)}")
                for e in cat:
                    print(f"  - {e['name']} ({e['id']} v{e['version']})")
                return
        except Exception:
            time.sleep(0.5)
    print("Note: calculator rebooted (may be on the 3s Dual Boot menu or still booting — check screen!).")


if __name__ == "__main__":
    main()
