#!/usr/bin/env python3
"""Read live i.MX6ULL CPU clock, LDO voltages, silicon rev, and OCOTP speed-grade fuse over USB."""
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lefony_app_tool as lat

with lat.WinUSBTransport() as usb:
    usb.READ_REQUESTS = (*usb.READ_REQUESTS, 0x55)
    raw = usb.read(0x55, value=3, length=32)
    magic, pll_arm, cacrr, ccsr, reg_core, digprog, cfg3, cfg2 = struct.unpack("<8I", raw)
    assert magic == 0x31435043, f"unexpected magic 0x{magic:08x}"

    div_sel = pll_arm & 0x7F
    locked = bool(pll_arm & (1 << 31))
    bypass = bool(pll_arm & (1 << 16))
    arm_podf = (cacrr & 0x7) + 1
    sw_sel = (ccsr >> 2) & 1
    pll1_mhz = 24.0 if bypass else (24.0 * div_sel / 2.0)
    arm_mhz = (24.0 if sw_sel else pll1_mhz) / arm_podf

    arm_trg = reg_core & 0x1F
    soc_trg = (reg_core >> 18) & 0x1F
    arm_mv = 700 + arm_trg * 25 if 1 <= arm_trg <= 30 else (-1 if arm_trg == 0 else 0)
    soc_mv = 700 + soc_trg * 25 if 1 <= soc_trg <= 30 else (-1 if soc_trg == 0 else 0)

    chip_type = (digprog >> 16) & 0xFF
    rev_maj = ((digprog >> 8) & 0xFF) + 1
    rev_min = digprog & 0xFF
    chip_names = {0x64: "i.MX6UL", 0x65: "i.MX6ULL"}
    chip_name = chip_names.get(chip_type, f"0x{chip_type:02X}")

    speed_bits = (cfg3 >> 16) & 0x3
    speed_map_ull = {0: "reserved/unknown", 1: "528 MHz", 2: "792 MHz", 3: "900 MHz"}
    speed_map_ul = {0: "reserved/unknown", 1: "528 MHz", 2: "696 MHz", 3: "reserved"}
    speed_grade = (speed_map_ull if chip_type == 0x65 else speed_map_ul).get(speed_bits, str(speed_bits))

    print(f"Chip silicon     : {chip_name} rev {rev_maj}.{rev_min} (DIGPROG=0x{digprog:08x})")
    print(f"OCOTP_CFG3 fuse  : 0x{cfg3:08x} -> SPEED_GRADING={speed_bits} ({speed_grade})")
    print(f"OCOTP_CFG2 fuse  : 0x{cfg2:08x}")
    print(f"PLL1_ARM         : 0x{pll_arm:08x} (DIV_SELECT={div_sel}, locked={locked}, bypass={bypass}, PLL1={pll1_mhz:.1f} MHz)")
    print(f"CCM_CACRR / CCSR : 0x{cacrr:08x} (/{arm_podf}) / 0x{ccsr:08x} (sw_sel={sw_sel}) -> LIVE ARM CPU = {arm_mhz:.1f} MHz")
    print(f"ANATOP_REG_CORE  : 0x{reg_core:08x} -> VDD_ARM={arm_mv} mV (trg={arm_trg}), VDD_SOC={soc_mv} mV (trg={soc_trg})")
