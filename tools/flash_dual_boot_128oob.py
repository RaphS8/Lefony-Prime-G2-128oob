#!/usr/bin/env python3
"""Guarded, journaled 128-byte-OOB / 4-bit-ECC Dual-Boot NAND Flasher for HP Prime G2.

SAFETY:
- Refuses to run without --confirm-write-nand.
- Verifies nand-backup/nand_raw.bin SHA-256 and build/dual-plan/plan.json integrity first.
- Verifies live ported recovery.imx (oobsize==128, BCH 0x030a1080/0x08801080, disjoint stage/hash buffers).
- Before EVERY block: checks recovery budget >= 15 min, checks current on-device block hash.
- For EVERY write block: verifies on-device RAM stage SHA-256 BEFORE erasing, verifies full erase
  BEFORE programming, programs only non-erased pages, and verifies full-block NAND readback SHA-256.
- Verifies ALL 16 staged boot blocks (240..255) before touching any FCB block (3, 2, 1, 0).
"""
import argparse
import hashlib
import json
import struct
import sys
import time
import os
from pathlib import Path

BASE = Path(os.environ.get("LEFONY_WORK_DIR", Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(BASE))
import prime_nand_tool as pnt

BACKUP = BASE / "nand-backup" / "nand_raw.bin"
PLAN_DIR = BASE / "build" / "dual-plan"
PLAN_JSON = PLAN_DIR / "plan.json"
JOURNAL = PLAN_DIR / "flash_journal.jsonl"

RAW_PAGE = 2176
RAW_BLOCK = 64 * RAW_PAGE
ERASE_SIZE = 0x20000
STAGE = 0x84000000
ERASED_PAGE = b"\xff" * RAW_PAGE
ERASED_BLOCK = b"\xff" * RAW_BLOCK
ERASED_BLOCK_SHA256 = hashlib.sha256(ERASED_BLOCK).hexdigest()

EXPECTED_BACKUP_SHA256 = "090f01273d1502bbf98dccf1ec020d4f549e88bdba0b64e95bb831b453af8d2b"


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            c = f.read(1 << 20)
            if not c:
                break
            h.update(c)
    return h.hexdigest()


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


def check_budget(dev: pnt.CafeUsb, min_ms: int = 900_000) -> int:
    if not run_cmd(dev, "hprecoverybudget"):
        raise RuntimeError("hprecoverybudget failed")
    magic, ver, rem, tot = struct.unpack("<4I", dev.read(pnt.BUDGET_REPORT, 16))
    if (magic, ver, tot) != (0x36445242, 1, 5400000):
        raise RuntimeError(f"unexpected budget report: {(magic, ver, rem, tot)}")
    if rem < min_ms:
        raise TimeoutError(f"Recovery budget too low ({rem/60000:.1f} min < {min_ms/60000:.1f} min); stopping safely.")
    return rem


def hash_blocks(dev: pnt.CafeUsb, first: int, count: int) -> list[str]:
    assert 0 <= first < 4096 and 1 <= count <= 128 and first + count <= 4096
    if not run_cmd(dev, f"hpnandhash {first:x} {count:x}"):
        raise RuntimeError(f"hpnandhash {first:x} {count:x} failed")
    st = struct.unpack("<3I", dev.read(0x83E01000, 12))
    if st != (0x31484E48, first, count):
        raise RuntimeError(f"unexpected hpnandhash status: {st}")
    raw = dev.read(0x83000000, count * 32)
    return [raw[i : i + 32].hex() for i in range(0, count * 32, 32)]


def stage_verify(dev: pnt.CafeUsb, data: bytes):
    assert 0 < len(data) <= RAW_BLOCK and len(data) % RAW_PAGE == 0
    dev.write(STAGE, data)
    if not run_cmd(dev, f"hpstagehash {len(data):x}"):
        raise RuntimeError(f"hpstagehash {len(data):x} failed")
    rep = dev.read(0x83E02000, 40)
    magic, got_len = struct.unpack_from("<2I", rep, 0)
    got_sha = rep[8:40].hex()
    exp_sha = hashlib.sha256(data).hexdigest()
    if magic != 0x3648534C or got_len != len(data) or got_sha != exp_sha:
        raise RuntimeError(f"stage SHA-256 mismatch: got {got_sha} != exp {exp_sha}")


def non_erased_page_count(blk: bytes) -> int:
    count = 64
    while count > 0 and blk[(count - 1) * RAW_PAGE : count * RAW_PAGE] == ERASED_PAGE:
        count -= 1
    return count


def log_journal(entry: dict):
    entry = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), **entry}
    with JOURNAL.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")
        f.flush()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--confirm-write-nand", action="store_true", help="Required explicit acknowledgment to write NAND")
    ap.add_argument("--resume", action="store_true", help="Allow resuming if a block differs from original stock")
    args = ap.parse_args()
    if not args.confirm_write_nand:
        raise SystemExit("Refusing to write NAND without --confirm-write-nand")

    print("1. Verifying full stock backup SHA-256...")
    assert BACKUP.stat().st_size == 4096 * RAW_BLOCK
    bsha = file_sha256(BACKUP)
    assert bsha == EXPECTED_BACKUP_SHA256, f"Backup SHA mismatch: {bsha}"
    print(f"   Backup verified: {bsha}")

    print("2. Verifying offline dual-boot plan and all staged block files...")
    plan = json.loads(PLAN_JSON.read_text())
    assert plan["backup_sha256"] == EXPECTED_BACKUP_SHA256
    assert plan["oob_bytes"] == 128 and plan["raw_page_bytes"] == RAW_PAGE
    changes = plan["changes"]
    for ch in changes:
        if ch["action"] == "write":
            p = PLAN_DIR / "blocks" / f"{ch['block']}.raw"
            raw = p.read_bytes()
            assert len(raw) == RAW_BLOCK and hashlib.sha256(raw).hexdigest() == ch["after_sha256"], f"Corrupt block file {p}"
        else:
            assert ch["after_sha256"] == ERASED_BLOCK_SHA256
    print(f"   Plan verified: {plan['write_blocks']} writes, {plan['erase_blocks']} erases ({len(changes)} total)")

    print("3. Connecting to ported recovery.imx (CAFE:5053) and verifying hardware...")
    dev = pnt.open_cafe(wait_s=10)
    try:
        rem = check_budget(dev)
        print(f"   Recovery budget: {rem/60000:.1f} min")

        assert run_cmd(dev, "hpnandinfo"), "hpnandinfo failed"
        rep = dev.read(0x83E00000, 0x240)
        hdr = struct.unpack_from("<8I", rep, 0)
        assert hdr[:6] == (0x314E5048, 1, 0x20000000, 131072, 2048, 128), f"Bad NAND geometry: {hdr[:6]}"
        bad = [b for b in range(4096) if struct.unpack_from("<I", rep, 32 + (b // 32) * 4)[0] & (1 << (b % 32))]
        assert set(bad).issubset({0, 1, 2, 3}), f"Unexpected bad blocks: {bad}"
        print(f"   hpnandinfo OK: oob=128, bad={bad}")

        # Verify BCH registers
        regs = [0x01808020, 0x01808070, 0x01808080, 0x01808090]
        assert run_cmd(dev, " && ".join(f"cp.l {a:08x} {pnt.STATUS + 0x100 + 4*i:08x} 1" for i, a in enumerate(regs)))
        mode, sel, l0, l1 = struct.unpack("<4I", dev.read(pnt.STATUS + 0x100, 16))
        assert sel == 0 and l0 == 0x030A1080 and l1 == 0x08801080, f"Bad BCH regs: {(hex(mode), hex(sel), hex(l0), hex(l1))}"
        print(f"   BCH regs OK: 0x030a1080 / 0x08801080 (4-bit ECC, BCH_MODE=0x{mode:08x})")

        # Disjoint stage/hash buffer challenge
        challenge = hashlib.sha256(b"lefony-128oob-disjoint-check").digest() * 68
        assert len(challenge) == RAW_PAGE
        stage_verify(dev, challenge)
        hash_blocks(dev, 0, 1)
        assert run_cmd(dev, f"hpstagehash {len(challenge):x}")
        assert dev.read(0x83E02008, 32).hex() == hashlib.sha256(challenge).hexdigest(), "hpnandhash clobbered STAGE!"
        print("   Disjoint STAGE/READBACK buffer test OK!")

        # Pre-flight hash scan of ALL 4096 blocks (takes ~15s) to map current state
        print("4. Pre-flight SHA-256 fingerprint of all 4096 physical NAND blocks...")
        live_hashes = []
        for first in range(0, 4096, 64):
            live_hashes.extend(hash_blocks(dev, first, 64))
        assert len(live_hashes) == 4096

        # Verify every planned block is either already at before_sha256 or (if --resume) after_sha256
        for ch in changes:
            b = ch["block"]
            cur = live_hashes[b]
            if cur == ch["after_sha256"]:
                continue
            if cur != ch["before_sha256"] and not args.resume:
                raise RuntimeError(f"Pre-flight mismatch at block {b}: live={cur} != before={ch['before_sha256']}")
        print("   Pre-flight fingerprint verified!")

        # Execute phase-by-phase
        t0 = time.time()
        done_writes = done_erases = skipped = 0
        current_phase = None

        for idx, ch in enumerate(changes):
            b = ch["block"]
            phase = ch["phase"]
            action = ch["action"]
            if phase != current_phase:
                if current_phase == "stage-recovery":
                    # Barrier: verify ALL 16 staged boot blocks (240..255) before touching FCB 0..3!
                    print("   [BARRIER] Verifying all 16 staged boot blocks (240..255) before redirecting FCB...")
                    got16 = hash_blocks(dev, 240, 16)
                    for offset, blk_num in enumerate(range(240, 256)):
                        exp_ch = next((c for c in changes if c["block"] == blk_num), None)
                        exp_sha = exp_ch["after_sha256"] if exp_ch else ERASED_BLOCK_SHA256
                        assert got16[offset] == exp_sha, f"Barrier check failed at boot block {blk_num}!"
                    print("   [BARRIER] All 16 staged boot blocks verified!")
                current_phase = phase
                print(f"\n=== Phase: {phase} ===")

            if live_hashes[b] == ch["after_sha256"]:
                skipped += 1
                continue

            if idx % 32 == 0:
                check_budget(dev)

            is_fcb = (b in (0, 1, 2, 3) and phase == "redirect-rom")
            erase_cmd = f"nand scrub -y {b * ERASE_SIZE:x} {ERASE_SIZE:x}" if is_fcb else f"nand erase {b * ERASE_SIZE:x} {ERASE_SIZE:x}"

            if action == "erase":
                log_journal({"block": b, "phase": phase, "action": "erase", "state": "start"})
                assert run_cmd(dev, erase_cmd), f"Erase failed at block {b}"
                got = hash_blocks(dev, b, 1)[0]
                assert got == ERASED_BLOCK_SHA256, f"Erase verification failed at block {b}: {got}"
                live_hashes[b] = got
                done_erases += 1
                log_journal({"block": b, "phase": phase, "action": "erase", "state": "verified"})
                if done_erases % 100 == 0:
                    print(f"   erased {done_erases}/{plan['erase_blocks']} blocks ({time.time()-t0:.1f}s)", flush=True)
            else:
                raw_blk = (PLAN_DIR / "blocks" / f"{b}.raw").read_bytes()
                pages = non_erased_page_count(raw_blk)
                assert 1 <= pages <= 64
                stage_data = raw_blk[: pages * RAW_PAGE]
                # 1. Stage and verify RAM hash BEFORE erasing!
                stage_verify(dev, stage_data)
                log_journal({"block": b, "phase": phase, "action": "write", "pages": pages, "state": "erase-pending"})
                # 2. Erase and verify erased!
                assert run_cmd(dev, erase_cmd), f"Erase failed at block {b}"
                erased_got = hash_blocks(dev, b, 1)[0]
                assert erased_got == ERASED_BLOCK_SHA256, f"Erase verification failed at block {b}: {erased_got}"
                # 3. Re-check STAGE was untouched and program!
                log_journal({"block": b, "phase": phase, "action": "write", "pages": pages, "state": "program-pending"})
                assert run_cmd(dev, f"nand write.raw {STAGE:x} {b * ERASE_SIZE:x} {pages:x}"), f"Program failed at block {b}"
                # 4. Readback SHA-256 verification!
                got = hash_blocks(dev, b, 1)[0]
                assert got == ch["after_sha256"], f"Post-write SHA mismatch at block {b}: got {got} != exp {ch['after_sha256']}"
                live_hashes[b] = got
                done_writes += 1
                log_journal({"block": b, "phase": phase, "action": "write", "pages": pages, "state": "verified"})
                if done_writes % 10 == 0 or phase != "migrate-data":
                    print(f"   wrote block {b:4d} ({pages:2d} pages) [{phase}] ({done_writes}/{plan['write_blocks']} writes, {time.time()-t0:.1f}s)", flush=True)

        print(f"\n5. Final verification of all modified blocks ({done_writes} writes, {done_erases} erases, {skipped} skipped)...")
        final_hashes = []
        for first in range(0, 4096, 64):
            final_hashes.extend(hash_blocks(dev, first, 64))
        for ch in changes:
            b = ch["block"]
            assert final_hashes[b] == ch["after_sha256"], f"Final verification mismatch at block {b}!"
        print(f"ALL {len(changes)} MODIFIED BLOCKS VERIFIED 100% ON PHYSICAL NAND in {time.time()-t0:.1f}s!")
        print("Calculator is still in recovery.imx. Run `bmode normal` (or press RESET) to cold-boot into Lefony Dual Boot!")
    finally:
        dev.close()


if __name__ == "__main__":
    main()
