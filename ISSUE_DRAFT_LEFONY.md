# Draft Issue for Lefony Upstream

**Title:** HP Prime G2 512 MiB / 128-byte OOB NAND (`S34ML04G2`) support + 100× faster API 2 file saves (`AppDocumentStore`)

Hi! First of all, huge thanks for building Lefony OS — getting a native, sandboxed OS running smoothly alongside HP OS on the Prime G2 is an awesome piece of engineering.

I recently got Lefony Dual Boot running on an **HP Prime G2 (i.MX6ULL rev 1.1, 256 MiB DDR)** that ships with a **Spansion `S34ML04G2` 512 MiB NAND (2048 B page, 128 B OOB, 4-bit BCH ECC)**, and wanted to share a couple of hardware findings and a major storage performance bug we uncovered and fixed on real hardware:

### 1. 128-byte OOB NAND (`S34ML04G2`) hardware variant
- The official web installer and U-Boot recovery currently check `mtd->oobsize == 64` (2112 B raw pages).
- On the `S34ML04G2` variant, `oobsize == 128` (`2176 B` raw pages, 4-bit BCH ECC, `LAYOUT0=0x030A1080`, `LAYOUT1=0x08801080`).
- Updating `uboot-recovery` (`boot.c`, `hp_nand_info.c`), `uboot-menu` (`boot.c`, `dual_boot.c`), and `NANDPhysical` to accept `oobsize == 64 || oobsize == 128` and use `raw_page = writesize + oobsize` makes dual-boot installation and runtime NAND I/O work cleanly without touching FCB blocks `0..3` or stock `hp_filesystem`.

### 2. Major performance bug in `AppDocumentStore::Store` causing 2–6 s freezes on small API 2 saves
In `ion/src/prime_g2/app_document_store.cpp`:
- On every API 2 named-file write (`OPEN` → `m_documents->collect()` and `CLOSE` → `publishIndex()` → `m_documents->begin()`), `Store::step()` runs `CheckPackage`, `CheckPreviousPackage`, and `CheckReferences`.
- For a 1.5–2 MiB app saving a 200-byte file, this re-reads and SHA-256 hashes the entire immutable package **4 times** (6–8 MiB of NAND reads + SHA-256) **plus every unmodified file/chunk in the app's namespace**, causing **2–6 second freezes** during gameplay autosaves or on exit.
- **Fix:** Replace the full-content re-hash in `CheckPackage`, `CheckPreviousPackage`, and non-staged `CheckReferences` with `lfs_stat()` existence + exact-size checks (`statObject()` / `statReference()`), while keeping full SHA-256 checks on `CheckData`/`CheckPreviousData` (small index files needed for GC references), `CheckStaged*` (archive restore), and all newly written objects (`VerifyPackage`, `VerifyData`, `StreamVerify`).
- **Result on hardware:** Small API 2 file saves drop from **2–6 s** to **~10–15 ms**.

### 3. Additional improvements tested on physical hardware
- **Faster foreground app startup (`native_app.cpp`):** clearing `sHeap` (8 MiB) in 1 MiB chunks (`8` event-loop iterations instead of `128` × 64 KiB) cuts launch overhead while staying responsive to input/Home.
- **Deep sleep (`i.MX6ULL STOP`) & unified `Enter + On` wake-to-menu:** implemented `STOP` mode (`CCM_CLPCR = 0x0742 | (1<<19)`, DDR auto self-refresh, GT911 reset) in `services.cpp`, plus a non-intrusive `Enter` probe in `prime_hp_wake_menu.py` (`WAKE` hook) so stock HP OS sleeps/wakes natively on `On` and returns to the dual-boot menu on `Enter + On`.
- **Larger native apps:** optional 6 MiB RO+XN `.rodata` assets segment (`0x10400000..0x10a00000`), 2 MiB code segment, 128 MiB app partition, and 528 MHz clock (per chip speed fuse) enabled running **79 native NumPlay games + Retro-Go / NumPico / NumView** on HP Prime G2.

Full patches and tools are available here: https://github.com/RaphS8/Lefony-Prime-G2-128OOB
(And the companion 79-game NumPlay port running on top of it: https://github.com/RaphS8/NumPlay-Lefony-Port)

Happy to open focused PRs for any of these if useful!
