# Lefony OS Dual Boot — HP Prime G2 (512 MiB / 128-byte OOB NAND) & Performance Patches

Hardware enablement, storage performance fixes, deep sleep (`i.MX6ULL STOP`), and expanded native-app support for running **Lefony OS Dual Boot** on **HP Prime G2** calculators equipped with the **Spansion `S34ML04G2` 512 MiB / 128-byte OOB (4-bit BCH ECC)** NAND variant.

> **Upstream credits:** All core firmware, dual-boot architecture, SDK, and U-Boot ports are originally by the **Lefony** project and **Upsilon / Epsilon**. This repository contains **only** the patches and standalone flashing/management tools developed on top of the official Lefony corresponding source archive.

---

## What This Fixes & Adds

### 1. Support for 128-byte OOB / 4-bit BCH NAND (`S34ML04G2`)
Stock Lefony assumes a 64-byte OOB NAND geometry (`2048 + 64 = 2112 B` raw pages). Newer/alternate HP Prime G2 units ship with a **Spansion `S34ML04G2`** (`2048 + 128 = 2176 B` raw pages, 4-bit BCH ECC, `LAYOUT0=0x030A1080`, `LAYOUT1=0x08801080`).
- `uboot-recovery.patch` & `uboot-menu.patch`: accept `oobsize == 128` alongside `64`, compute `raw_page = writesize + oobsize` dynamically.
- `upsilon.patch`: `NANDPhysical` auto-detects and supports 128 B OOB pages (`2176 B`) with 4-bit BCH ECC.
- `tools/`: offline ECC4 encoding/verification and safe USB flashing (`flash_dual_boot_128oob.py`, `update_lefony_os_128oob.py`, `update_os_and_uboot_128oob.py`, `restore_stock_nand_128oob.py`) that **never touch FCB/DBBT blocks (`0..3`)** or the stock HP Prime filesystem (`392..2047`).

### 2. ~100× Faster App Saves (Fixes 2–6 s In-Game & Quit Freezes)
In `ion/src/prime_g2/app_document_store.cpp`, every API 2 named-file write (`OPEN` + `CLOSE`) previously re-read and SHA-256 hashed the entire immutable 1–5 MiB app package **four times** (`CheckPackage` + `CheckPreviousPackage` × 2) plus **every existing unmodified file/ROM chunk** (`CheckReferences`).
- Replaced redundant full-content re-reads of already-verified immutable objects with `lfs_stat` existence + exact-size verification (`statObject` / `statReference`), while keeping **full read-back SHA-256 verification** on every newly written package, index, chunk, and staged archive restore.
- Eliminates multi-second mid-game autosave freezes and level-transition/exit stalls (~10–15 ms per save instead of 2–6 s).

### 3. True Hardware Deep Sleep (`i.MX6ULL STOP`) & Unified `Enter + On` Wake Menu
- **Lefony OS** (`ion/src/prime_g2/services.cpp`, `display.cpp`, `suspend_timer.cpp`): short-press `On` enters HP-identical `i.MX6ULL STOP` mode (`CCM_CLPCR = 0x0742 | (1<<19)`, DDR auto self-refresh, `VSTBY`/`SBYOS`, `USBPHY1` off, Goodix GT911 reset) with instant wake on `On`, Dual Boot menu on `Enter + On`, and clean reboot to Dual Boot menu on 1.5 s long-press `On`.
- **HP Prime OS** (`scripts/prime_hp_wake_menu.py`, `hp_wake_menu.h`): `WAKE` hook probes physical `Enter` (`GPIO2` col 0 / row 7) on resume — normal `On` resumes HP OS natively and instantaneously; `Enter + On` writes `LFM1` to `SNVS_LPGPR` and reboots into the Dual Boot menu.

### 4. Performance, Storage & Large Native App Support
- **CPU frequency:** 528 MHz (matching the chip's rated speed fuse) instead of 396 MHz.
- **Fast app launch/quit:** `sHeapPreparing` clears the 8 MiB foreground heap in 8 × 1 MiB passes instead of 128 event-loop scans (`native_app.cpp`), and launcher transitions drain `AppManagement` without artificial `msleep(1)` waits (`apps/native_apps/app.cpp`).
- **Expanded native app limits** (`lfapp.py`, `native_app.cpp`, `system.cpp`, `app_storage.h`):
  - `CODE`: up to **2 MiB** (`0x10000000..0x10200000`)
  - `DATA`: **952 KiB** RW (`0x10201000..0x102ef000`) + 64 KiB stack + 8 MiB foreground heap
  - `ASSETS` (`.rodata`): up to **6 MiB** RO+XN (`0x10400000..0x10a00000`)
  - App storage partition (`littlefs`): expanded from 64 MiB to **128 MiB**
- **Built-in NumPlay Launcher & Persistent Upsilon State:** groups installed games under a clean 3×2 icon grid app, and persists Upsilon calculations & preferences across OS switches.

---

## Repository Layout

```text
.
├── patches/
│   ├── lefony.patch           # Diff against upstream lefony/ (4 files)
│   ├── upsilon.patch          # Diff against upstream upsilon/ (52 files, no personal keys)
│   ├── uboot-menu.patch       # Diff against upstream uboot-menu/ (8 files, no personal keys)
│   └── uboot-recovery.patch   # Diff against upstream uboot-recovery/ (7 files)
├── tools/
│   ├── rebuild_lefony_os.sh          # Incremental rebuild + capsule wrap + descriptor signing
│   ├── prime_nand_tool.py            # Low-level WinUSB transport for uboot-recovery (CAFE:5053)
│   ├── build_dual_plan_128oob.py     # Offline ECC4 NAND layout planner
│   ├── flash_dual_boot_128oob.py     # Initial dual-boot flasher (128 B OOB)
│   ├── update_lefony_os_128oob.py    # Fast OS-only updater via RAM uboot-recovery
│   ├── update_os_and_uboot_128oob.py # OS + U-Boot updater (writes secondary before primary)
│   ├── restore_stock_nand_128oob.py  # Restores a user's own stock NAND backup
│   ├── lefony_app_tool.py            # Windows WinUSB app installer & catalog tool
│   ├── lefony_files_tool.py          # Windows WinUSB API 2/6 file push/pull/list tool
│   └── read_cpu_fuse.py              # Reads i.MX6ULL OCOTP speed grade fuse
├── ISSUE_DRAFT_LEFONY.md      # Concise upstream bug/enhancement summary
├── LICENSE.md
└── .gitignore
```

---

## How to Apply & Build

1. Obtain the official **Lefony corresponding source archive** (`lefony`, `upsilon`, `uboot-menu`, `uboot-recovery`) and your own stock `HPPrime.img` (never redistribute HP's firmware).
2. Apply the four patches with `git apply` (or `patch -p1`) inside each corresponding source tree:
   ```bash
   git -C src/lefony apply /path/to/patches/lefony.patch
   git -C build/port/upsilon apply /path/to/patches/upsilon.patch
   git -C build/port/uboot-menu apply /path/to/patches/uboot-menu.patch
   git -C build/port/uboot-recovery apply /path/to/patches/uboot-recovery.patch
   ```
3. Generate **your own** local RSA-2048 signing keys (never commit private `.pem` files!):
   - Release signing keypair → `build/keys/release-private.pem` & `release-public.pem` (generates `dual_layout.h` and `update_trust_root.h`).
   - Developer app signing keypair → `build/app-keys/dev-private.pem` & `dev-public.pem` (merged into `app_trust_roots.h` by `tools/rebuild_lefony_os.sh`).
4. Set `LEFONY_WORK_DIR` to your build root (or place `tools/` inside your work root) and run:
   ```bash
   export LEFONY_WORK_DIR=/path/to/your/lefony-dual-boot
   bash tools/rebuild_lefony_os.sh
   ```
5. **Always take a full raw NAND backup** (`nand-backup/nand_raw.bin`) before flashing!

> **Warning:** Flashing calculator NAND carries inherent risk. Never touch FCB/DBBT blocks (`0..3`), verify every read-back hash, and keep a verified raw backup of your own calculator before writing anything.

---

## Companion NumPlay Port

Looking for the **79 NumPlay games + Retro-Go / NumPico / NumView** port that runs on top of this firmware? See the companion GPL repository: [RaphS8/NumPlay-Lefony-Port](https://github.com/RaphS8/NumPlay-Lefony-Port) (`platform/lefony/` for [Mason363/NumPlay](https://github.com/Mason363/NumPlay)).

---

## Licenses

- **Core firmware patches** (`patches/upsilon.patch`, `patches/lefony.patch` core files): **CC BY-NC-SA 4.0** (matching upstream Lefony core license — non-commercial, attribution, share-alike).
- **U-Boot patches** (`patches/uboot-menu.patch`, `patches/uboot-recovery.patch`): **GPL-2.0-or-later** (matching U-Boot).
- **Standalone Python/shell tools** (`tools/*`): **GPL-3.0-or-later** (matching upstream Lefony standalone tools).
- No proprietary HP firmware (`HPPrime.img`), NAND dumps, commercial ROMs, or private keys are included.
