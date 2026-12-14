#!/usr/bin/env python3
"""Full stock HP Prime G2 raw NAND restore tool (128B OOB / 2176 B/page).

Restores EVERY differing block on the calculator back to the exact SHA-256-verified
stock backup (nand-backup/nand_raw.bin).
Refuses to run without --confirm-restore-stock.
"""
import argparse
import hashlib
import struct
import sys
import time
import os
from pathlib import Path

BASE = Path(os.environ.get("LEFONY_WORK_DIR", Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(BASE))
import prime_nand_tool as pnt
from flash_dual_boot_128oob import (
    BACKUP, RAW_PAGE, RAW_BLOCK, ERASE_SIZE, STAGE,
    ERASED_PAGE, ERASED_BLOCK, ERASED_BLOCK_SHA256, EXPECTED_BACKUP_SHA256,
    file_sha256, run_cmd, check_budget, hash_blocks, stage_verify, non_erased_page_count,
)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--confirm-restore-stock", action="store_true", help="Required flag to overwrite NAND with stock backup")
    args = ap.parse_args()
    if not args.confirm_restore_stock:
        raise SystemExit("Refusing to restore NAND without --confirm-restore-stock")

    print("1. Verifying stock backup nand_raw.bin SHA-256...")
    assert BACKUP.stat().st_size == 4096 * RAW_BLOCK
    bsha = file_sha256(BACKUP)
    assert bsha == EXPECTED_BACKUP_SHA256, f"Backup SHA mismatch: {bsha}"
    print(f"   Backup verified: {bsha}")

    print("2. Computing expected per-block SHA-256 table from nand_raw.bin...")
    target_hashes = []
    with BACKUP.open("rb") as f:
        for _ in range(4096):
            target_hashes.append(hashlib.sha256(f.read(RAW_BLOCK)).hexdigest())

    print("3. Connecting to ported recovery.imx (CAFE:5053)...")
    dev = pnt.open_cafe(wait_s=10)
    try:
        rem = check_budget(dev)
        print(f"   Recovery budget: {rem/60000:.1f} min")
        assert run_cmd(dev, "hpnandinfo"), "hpnandinfo failed"
        hdr = struct.unpack("<8I", dev.read(0x83E00000, 32))
        assert hdr[:6] == (0x314E5048, 1, 0x20000000, 131072, 2048, 128)

        print("4. Scanning all 4096 physical blocks to find differences...")
        live_hashes = []
        for first in range(0, 4096, 64):
            live_hashes.extend(hash_blocks(dev, first, 64))

        diff_blocks = [b for b in range(4096) if live_hashes[b] != target_hashes[b]]
        # Restore non-FCB blocks (>= 4) first, then FCB blocks (3, 2, 1, 0) last!
        ordered = [b for b in diff_blocks if b >= 4] + [b for b in (3, 2, 1, 0) if b in diff_blocks]
        print(f"   {len(ordered)} blocks differ from stock backup.")
        if not ordered:
            print("   NAND is already 100% identical to stock backup!")
            return

        t0 = time.time()
        with BACKUP.open("rb") as f:
            for idx, b in enumerate(ordered):
                if idx % 32 == 0:
                    check_budget(dev)
                f.seek(b * RAW_BLOCK)
                raw_blk = f.read(RAW_BLOCK)
                exp_sha = target_hashes[b]
                erase_cmd = f"nand scrub -y {b * ERASE_SIZE:x} {ERASE_SIZE:x}" if b in (0, 1, 2, 3) else f"nand erase {b * ERASE_SIZE:x} {ERASE_SIZE:x}"

                if raw_blk == ERASED_BLOCK:
                    assert run_cmd(dev, erase_cmd), f"Erase failed at block {b}"
                    got = hash_blocks(dev, b, 1)[0]
                    assert got == ERASED_BLOCK_SHA256, f"Erase verify failed at block {b}"
                else:
                    pages = non_erased_page_count(raw_blk)
                    stage_verify(dev, raw_blk[: pages * RAW_PAGE])
                    assert run_cmd(dev, erase_cmd), f"Erase failed at block {b}"
                    assert hash_blocks(dev, b, 1)[0] == ERASED_BLOCK_SHA256, f"Erase verify failed at block {b}"
                    assert run_cmd(dev, f"nand write.raw {STAGE:x} {b * ERASE_SIZE:x} {pages:x}"), f"Write failed at block {b}"
                    got = hash_blocks(dev, b, 1)[0]
                    assert got == exp_sha, f"Readback mismatch at block {b}: {got} != {exp_sha}"

                if (idx + 1) % 25 == 0 or idx + 1 == len(ordered):
                    print(f"   restored {idx + 1}/{len(ordered)} blocks ({time.time()-t0:.1f}s)", flush=True)

        print("5. Final full 4096-block verification against stock backup...")
        final_hashes = []
        for first in range(0, 4096, 64):
            final_hashes.extend(hash_blocks(dev, first, 64))
        assert final_hashes == target_hashes, "Final stock restore verification mismatch!"
        print(f"STOCK NAND RESTORED 100% IDENTICALLY ({len(ordered)} blocks) in {time.time()-t0:.1f}s!")
    finally:
        dev.close()


if __name__ == "__main__":
    main()
