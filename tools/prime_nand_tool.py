#!/usr/bin/env python3
"""HP Prime G2 raw NAND backup tool for Windows (READ-ONLY).

Stages:
  boot    Load the SHA-256-verified Lefony RAM recovery loader (recovery.imx) through the
          i.MX6ULL ROM serial downloader (USB 15A2:0080, Win32 HID). RAM only.
  info    Read NAND geometry, U-Boot's BCH layout and chip parameters from the running
          RAM loader (USB CAFE:5053, WinUSB). Writes nand-backup/info.json.
  backup  Resumable full raw NAND dump (4096 blocks, page data + OOB) to nand-backup/nand_raw.bin,
          each block checked against an on-device CRC32 computed by U-Boot.

Safety: this tool never erases or programs NAND. Every U-Boot script is checked against an
allowlist (nand read.raw, crc32, cp.l, hprecoverybudget) before it is sent.
"""

import argparse
import ctypes
import ctypes.wintypes as wt
import hashlib
import json
import os
import struct
import sys
import time
import uuid
import winreg
import zlib

ROOT = os.path.dirname(os.path.abspath(__file__))
RELEASE_DIR = os.path.join(ROOT, "release")
OUT_DIR = os.path.join(ROOT, "nand-backup")
LOG_PATH = os.path.join(OUT_DIR, "tool.log")

RECOVERY_IMX_SHA256 = "cfb8406c34ed23fb4afbca7159e1f893c3b119be75b39ed77711cee4bd5ddc07"
# Link-time address of nand_info[0] inside this exact recovery.imx (literal used by
# get_nand_dev_by_index at file offset 0x2190c). Relocation delta is measured at runtime.
NAND_INFO_LINK = 0x87864510
UBOOT_LINK_BASE = 0x87800000

STATUS = 0x83F00000
SCRIPT = 0x83800000
READBACK = 0x84200000
BUDGET_REPORT = 0x83E02040
DONE = 0x52454144
FAIL = 0x4641494C
HAB_OPEN = 0x56787856

BLOCKS = 4096
PAGES_PER_BLOCK = 64
ERASE_SIZE = 0x20000
BATCH_BLOCKS = 4

ALLOWED_PREFIXES = ("nand read.raw ", "crc32 ", "cp.l ", "hprecoverybudget")
FORBIDDEN_WORDS = ("erase", "write", "scrub", "markbad", "biterr", "torture", "nand dump", "kobs", "bootm", "bootz", "reset", "go ")


def log(msg):
    os.makedirs(OUT_DIR, exist_ok=True)
    line = time.strftime("%H:%M:%S ") + msg
    print(line, flush=True)
    with open(LOG_PATH, "a", encoding="utf-8") as f:
        f.write(line + "\n")


# ---------------------------------------------------------------- Win32 bindings
hid_dll = ctypes.windll.hid
setupapi = ctypes.windll.setupapi
kernel32 = ctypes.windll.kernel32
winusb = ctypes.windll.winusb

INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_SHARE_RW = 3
OPEN_EXISTING = 3
FILE_FLAG_OVERLAPPED = 0x40000000
ERROR_IO_PENDING = 997
ERROR_DEVICE_NOT_CONNECTED = 1167
ERROR_GEN_FAILURE = 31
WAIT_OBJECT_0 = 0
DIGCF_PRESENT = 0x02
DIGCF_DEVICEINTERFACE = 0x10
PIPE_TRANSFER_TIMEOUT = 0x03


class GUID(ctypes.Structure):
    _fields_ = [("Data1", wt.DWORD), ("Data2", wt.WORD), ("Data3", wt.WORD), ("Data4", ctypes.c_ubyte * 8)]


class SP_DEVICE_INTERFACE_DATA(ctypes.Structure):
    _fields_ = [("cbSize", wt.DWORD), ("InterfaceClassGuid", GUID), ("Flags", wt.DWORD),
                ("Reserved", ctypes.POINTER(ctypes.c_ulong))]


class HIDD_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Size", wt.ULONG), ("VendorID", wt.USHORT), ("ProductID", wt.USHORT), ("VersionNumber", wt.USHORT)]


class HIDP_CAPS(ctypes.Structure):
    _fields_ = [("Usage", wt.USHORT), ("UsagePage", wt.USHORT), ("InputReportByteLength", wt.USHORT),
                ("OutputReportByteLength", wt.USHORT), ("FeatureReportByteLength", wt.USHORT),
                ("Reserved", wt.USHORT * 17)] + [(n, wt.USHORT) for n in (
                    "NumberLinkCollectionNodes", "NumberInputButtonCaps", "NumberInputValueCaps",
                    "NumberInputDataIndices", "NumberOutputButtonCaps", "NumberOutputValueCaps",
                    "NumberOutputDataIndices", "NumberFeatureButtonCaps", "NumberFeatureValueCaps",
                    "NumberFeatureDataIndices")]


class OVERLAPPED(ctypes.Structure):
    _fields_ = [("Internal", ctypes.c_void_p), ("InternalHigh", ctypes.c_void_p),
                ("Offset", wt.DWORD), ("OffsetHigh", wt.DWORD), ("hEvent", ctypes.c_void_p)]


class WINUSB_SETUP_PACKET(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("RequestType", ctypes.c_ubyte), ("Request", ctypes.c_ubyte),
                ("Value", wt.USHORT), ("Index", wt.USHORT), ("Length", wt.USHORT)]


class WINUSB_PIPE_INFORMATION(ctypes.Structure):
    _fields_ = [("PipeType", ctypes.c_int), ("PipeId", ctypes.c_ubyte),
                ("MaximumPacketSize", wt.USHORT), ("Interval", ctypes.c_ubyte)]


setupapi.SetupDiGetClassDevsW.restype = ctypes.c_void_p
setupapi.SetupDiGetClassDevsW.argtypes = [ctypes.POINTER(GUID), wt.LPCWSTR, wt.HWND, wt.DWORD]
setupapi.SetupDiEnumDeviceInterfaces.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(GUID),
                                                 wt.DWORD, ctypes.POINTER(SP_DEVICE_INTERFACE_DATA)]
setupapi.SetupDiGetDeviceInterfaceDetailW.argtypes = [ctypes.c_void_p, ctypes.POINTER(SP_DEVICE_INTERFACE_DATA),
                                                      ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD),
                                                      ctypes.c_void_p]
setupapi.SetupDiDestroyDeviceInfoList.argtypes = [ctypes.c_void_p]
kernel32.CreateFileW.restype = ctypes.c_void_p
kernel32.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p, wt.DWORD, wt.DWORD, ctypes.c_void_p]
kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
kernel32.CreateEventW.restype = ctypes.c_void_p
kernel32.CreateEventW.argtypes = [ctypes.c_void_p, wt.BOOL, wt.BOOL, wt.LPCWSTR]
kernel32.ResetEvent.argtypes = [ctypes.c_void_p]
kernel32.WaitForSingleObject.argtypes = [ctypes.c_void_p, wt.DWORD]
kernel32.GetOverlappedResult.argtypes = [ctypes.c_void_p, ctypes.POINTER(OVERLAPPED), ctypes.POINTER(wt.DWORD), wt.BOOL]
kernel32.CancelIoEx.argtypes = [ctypes.c_void_p, ctypes.POINTER(OVERLAPPED)]
kernel32.WriteFile.argtypes = [ctypes.c_void_p, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), ctypes.POINTER(OVERLAPPED)]
kernel32.ReadFile.argtypes = [ctypes.c_void_p, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), ctypes.POINTER(OVERLAPPED)]
hid_dll.HidD_GetHidGuid.argtypes = [ctypes.POINTER(GUID)]
hid_dll.HidD_GetAttributes.argtypes = [ctypes.c_void_p, ctypes.POINTER(HIDD_ATTRIBUTES)]
hid_dll.HidD_GetPreparsedData.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
hid_dll.HidD_FreePreparsedData.argtypes = [ctypes.c_void_p]
hid_dll.HidP_GetCaps.argtypes = [ctypes.c_void_p, ctypes.POINTER(HIDP_CAPS)]
winusb.WinUsb_Initialize.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
winusb.WinUsb_Free.argtypes = [ctypes.c_void_p]
winusb.WinUsb_QueryPipe.argtypes = [ctypes.c_void_p, ctypes.c_ubyte, ctypes.c_ubyte, ctypes.POINTER(WINUSB_PIPE_INFORMATION)]
winusb.WinUsb_SetPipePolicy.argtypes = [ctypes.c_void_p, ctypes.c_ubyte, wt.ULONG, wt.ULONG, ctypes.c_void_p]
winusb.WinUsb_ControlTransfer.argtypes = [ctypes.c_void_p, WINUSB_SETUP_PACKET, ctypes.c_void_p, wt.ULONG,
                                          ctypes.POINTER(wt.ULONG), ctypes.c_void_p]
winusb.WinUsb_ReadPipe.argtypes = [ctypes.c_void_p, ctypes.c_ubyte, ctypes.c_void_p, wt.ULONG,
                                   ctypes.POINTER(wt.ULONG), ctypes.POINTER(OVERLAPPED)]
winusb.WinUsb_GetOverlappedResult.argtypes = [ctypes.c_void_p, ctypes.POINTER(OVERLAPPED), ctypes.POINTER(wt.DWORD), wt.BOOL]
winusb.WinUsb_AbortPipe.argtypes = [ctypes.c_void_p, ctypes.c_ubyte]
winusb.WinUsb_FlushPipe.argtypes = [ctypes.c_void_p, ctypes.c_ubyte]


def _interface_paths(guid, needle):
    hdev = setupapi.SetupDiGetClassDevsW(ctypes.byref(guid), None, None, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE)
    if not hdev or hdev == INVALID_HANDLE_VALUE:
        return []
    out = []
    try:
        i = 0
        while True:
            did = SP_DEVICE_INTERFACE_DATA()
            did.cbSize = ctypes.sizeof(did)
            if not setupapi.SetupDiEnumDeviceInterfaces(hdev, None, ctypes.byref(guid), i, ctypes.byref(did)):
                break
            i += 1
            req = wt.DWORD(0)
            setupapi.SetupDiGetDeviceInterfaceDetailW(hdev, ctypes.byref(did), None, 0, ctypes.byref(req), None)
            if req.value <= 4:
                continue
            buf = ctypes.create_string_buffer(req.value)
            ctypes.cast(buf, ctypes.POINTER(wt.DWORD))[0] = 8
            if setupapi.SetupDiGetDeviceInterfaceDetailW(hdev, ctypes.byref(did), buf, req.value, None, None):
                path = ctypes.wstring_at(ctypes.addressof(buf) + 4)
                if needle in path.lower():
                    out.append(path)
    finally:
        setupapi.SetupDiDestroyDeviceInfoList(hdev)
    return out


def find_rom_hid():
    guid = GUID()
    hid_dll.HidD_GetHidGuid(ctypes.byref(guid))
    for path in _interface_paths(guid, "vid_15a2&pid_0080"):
        h = kernel32.CreateFileW(path, 0, FILE_SHARE_RW, None, OPEN_EXISTING, 0, None)
        if not h or h == INVALID_HANDLE_VALUE:
            continue
        try:
            pp = ctypes.c_void_p()
            if not hid_dll.HidD_GetPreparsedData(h, ctypes.byref(pp)):
                continue
            caps = HIDP_CAPS()
            hid_dll.HidP_GetCaps(pp, ctypes.byref(caps))
            hid_dll.HidD_FreePreparsedData(pp)
            if caps.UsagePage == 0xFF00 and caps.Usage == 1:
                return {"path": path, "inLen": caps.InputReportByteLength, "outLen": caps.OutputReportByteLength}
        finally:
            kernel32.CloseHandle(h)
    return None


def find_cafe_winusb():
    guids = set()
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Enum\USB\VID_CAFE&PID_5053") as key:
            i = 0
            while True:
                try:
                    sub = winreg.EnumKey(key, i)
                except OSError:
                    break
                i += 1
                try:
                    with winreg.OpenKey(key, sub + r"\Device Parameters") as dp:
                        for name in ("DeviceInterfaceGUIDs", "DeviceInterfaceGUID"):
                            try:
                                val, _ = winreg.QueryValueEx(dp, name)
                                guids.update(val if isinstance(val, list) else [val])
                            except OSError:
                                pass
                except OSError:
                    pass
    except OSError:
        pass
    for g in guids:
        guid = GUID()
        ctypes.memmove(ctypes.byref(guid), uuid.UUID(g.strip("{}")).bytes_le, 16)
        paths = _interface_paths(guid, "vid_cafe&pid_5053")
        if paths:
            return paths[0]
    return None


# ---------------------------------------------------------------- ROM transport (Win32 HID)
class RomHid:
    """i.MX6ULL boot ROM serial downloader over the Windows HID stack."""

    def __init__(self, info):
        self.in_len, self.out_len = info["inLen"], info["outLen"]
        self.h = kernel32.CreateFileW(info["path"], GENERIC_READ | GENERIC_WRITE, FILE_SHARE_RW, None,
                                      OPEN_EXISTING, FILE_FLAG_OVERLAPPED, None)
        if not self.h or self.h == INVALID_HANDLE_VALUE:
            raise OSError(f"cannot open ROM HID device (error {kernel32.GetLastError()})")
        self.ev = kernel32.CreateEventW(None, True, False, None)

    def close(self):
        if self.h:
            kernel32.CloseHandle(self.h)
            self.h = None
        if self.ev:
            kernel32.CloseHandle(self.ev)
            self.ev = None

    def _io(self, write, buf, length, timeout_ms):
        ov = OVERLAPPED()
        ov.hEvent = self.ev
        kernel32.ResetEvent(self.ev)
        n = wt.DWORD(0)
        fn = kernel32.WriteFile if write else kernel32.ReadFile
        if not fn(self.h, buf, length, ctypes.byref(n), ctypes.byref(ov)):
            err = kernel32.GetLastError()
            if err != ERROR_IO_PENDING:
                raise OSError(err, f"HID {'write' if write else 'read'} failed ({err})")
            if kernel32.WaitForSingleObject(self.ev, timeout_ms) != WAIT_OBJECT_0:
                kernel32.CancelIoEx(self.h, ctypes.byref(ov))
                kernel32.GetOverlappedResult(self.h, ctypes.byref(ov), ctypes.byref(n), True)
                raise TimeoutError("HID transfer timed out")
            if not kernel32.GetOverlappedResult(self.h, ctypes.byref(ov), ctypes.byref(n), False):
                err = kernel32.GetLastError()
                raise OSError(err, f"HID {'write' if write else 'read'} failed ({err})")
        return n.value

    def report_out(self, rid, payload):
        buf = bytearray(self.out_len)
        buf[0] = rid
        buf[1:1 + len(payload)] = payload
        raw = (ctypes.c_char * self.out_len).from_buffer(buf)
        if self._io(True, raw, self.out_len, 15000) != self.out_len:
            raise OSError("short HID write")

    def report_in(self, rid, timeout_ms=15000):
        buf = (ctypes.c_ubyte * self.in_len)()
        n = self._io(False, buf, self.in_len, timeout_ms)
        data = bytes(buf[:n])
        if not data or data[0] != rid:
            raise RuntimeError(f"unexpected ROM report id={data[:1].hex()} (wanted {rid})")
        return data[1:]

    def command(self, cmd, addr, data=b"", read_len=0, status=None):
        pkt = bytearray(16)
        struct.pack_into(">HI", pkt, 0, cmd, addr)
        pkt[6] = 0x20 if read_len else 0
        struct.pack_into(">I", pkt, 7, read_len or len(data))
        self.report_out(1, pkt)
        for off in range(0, len(data), 1024):
            self.report_out(2, data[off:off + 1024])
        hab = struct.unpack_from("<I", self.report_in(3))[0]
        if hab != HAB_OPEN:
            raise RuntimeError(f"ROM security state 0x{hab:08x} is not open")
        if status is not None:
            st = struct.unpack_from("<I", self.report_in(4))[0]
            if st != status:
                raise RuntimeError(f"ROM rejected command 0x{cmd:04x}: 0x{st:08x}")
        out = bytearray()
        while len(out) < read_len:
            out += self.report_in(4)[:64]
        return bytes(out[:read_len])

    def jump(self, addr):
        pkt = bytearray(16)
        struct.pack_into(">HI", pkt, 0, 0x0B0B, addr)
        self.report_out(1, pkt)
        try:
            self.report_in(3, 3000)
            r4 = self.report_in(4, 1500)
        except (OSError, TimeoutError):
            return  # device left ROM (disconnect) or stayed silent: jump taken
        st = struct.unpack_from("<I", r4, 0)[0]
        if st == 0x900DD009:
            return
        raise RuntimeError(f"ROM reported an error after JUMP_ADDRESS: 0x{st:08x}")


# ---------------------------------------------------------------- RAM loader transport (WinUSB)
class _Slot:
    def __init__(self):
        self.buf = (ctypes.c_ubyte * 512)()
        self.ev = kernel32.CreateEventW(None, True, False, None)
        self.ov = OVERLAPPED()


class CafeUsb:
    """U-Boot f_sdp (Lefony RAM recovery, CAFE:5053) over WinUSB, exact-length SET_REPORTs."""

    RING = 64

    def __init__(self, path):
        self.dev = kernel32.CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_RW, None,
                                        OPEN_EXISTING, FILE_FLAG_OVERLAPPED, None)
        if not self.dev or self.dev == INVALID_HANDLE_VALUE:
            raise OSError(f"cannot open CAFE:5053 (error {kernel32.GetLastError()})")
        self.h = ctypes.c_void_p()
        if not winusb.WinUsb_Initialize(self.dev, ctypes.byref(self.h)):
            raise OSError(f"WinUsb_Initialize failed ({kernel32.GetLastError()})")
        self.pipe = None
        for i in range(8):
            pi = WINUSB_PIPE_INFORMATION()
            if not winusb.WinUsb_QueryPipe(self.h, 0, i, ctypes.byref(pi)):
                break
            if pi.PipeId & 0x80:
                self.pipe = pi.PipeId
                break
        if self.pipe is None:
            raise RuntimeError("no interrupt IN pipe")
        t = wt.ULONG(30000)
        winusb.WinUsb_SetPipePolicy(self.h, self.pipe, PIPE_TRANSFER_TIMEOUT, 4, ctypes.byref(t))
        winusb.WinUsb_SetPipePolicy(self.h, 0, PIPE_TRANSFER_TIMEOUT, 4, ctypes.byref(t))
        self.slots = [_Slot() for _ in range(self.RING)]
        # f_sdp's sdp_init() waits for the HID report descriptor request (HidUsb would send it).
        setup = WINUSB_SETUP_PACKET(0x81, 0x06, 0x2200, 0, 76)
        buf = (ctypes.c_ubyte * 76)()
        n = wt.ULONG(0)
        winusb.WinUsb_ControlTransfer(self.h, setup, buf, 76, ctypes.byref(n), None)
        winusb.WinUsb_FlushPipe(self.h, self.pipe)
        stale = 0
        while stale < 8:
            try:
                self.read_packets(1, timeout_ms=150)
                stale += 1
            except TimeoutError:
                break
        if stale >= 8:
            raise RuntimeError("RAM loader is streaming stale reports (wedged). Re-enter ROM recovery.")

    def close(self):
        if self.h:
            winusb.WinUsb_Free(self.h)
            self.h = None
        if self.dev:
            kernel32.CloseHandle(self.dev)
            self.dev = None

    def set_report(self, rid, payload):
        raw = bytes([rid]) + payload
        buf = (ctypes.c_ubyte * len(raw)).from_buffer_copy(raw)
        n = wt.ULONG(0)
        setup = WINUSB_SETUP_PACKET(0x21, 0x09, 0x0200 | rid, 0, len(raw))
        if not winusb.WinUsb_ControlTransfer(self.h, setup, buf, len(raw), ctypes.byref(n), None) or n.value != len(raw):
            raise OSError(f"SET_REPORT {rid} failed ({kernel32.GetLastError()})")

    def _issue(self, s):
        s.ov = OVERLAPPED()
        s.ov.hEvent = s.ev
        kernel32.ResetEvent(s.ev)
        if not winusb.WinUsb_ReadPipe(self.h, self.pipe, s.buf, 512, None, ctypes.byref(s.ov)):
            err = kernel32.GetLastError()
            if err != ERROR_IO_PENDING:
                raise OSError(f"ReadPipe failed ({err})")

    def read_packets(self, count, timeout_ms=10000):
        depth = min(self.RING, count)
        issued = 0
        out = []
        for s in self.slots[:depth]:
            self._issue(s)
            issued += 1
        i = 0
        try:
            while len(out) < count:
                s = self.slots[i % depth]
                if kernel32.WaitForSingleObject(s.ev, timeout_ms) != WAIT_OBJECT_0:
                    raise TimeoutError(f"no USB report after {len(out)}/{count}")
                n = wt.DWORD(0)
                if not winusb.WinUsb_GetOverlappedResult(self.h, ctypes.byref(s.ov), ctypes.byref(n), False):
                    raise OSError(f"ReadPipe completion failed ({kernel32.GetLastError()})")
                out.append(bytes(s.buf[:n.value]))
                if issued < count:
                    self._issue(s)
                    issued += 1
                i += 1
        except Exception:
            winusb.WinUsb_AbortPipe(self.h, self.pipe)
            for k in range(depth):
                n = wt.DWORD(0)
                winusb.WinUsb_GetOverlappedResult(self.h, ctypes.byref(self.slots[k].ov), ctypes.byref(n), True)
            raise
        return out

    def command(self, cmd, addr, data=b"", read_len=0, status=None, jump=False):
        pkt = bytearray(16)
        struct.pack_into(">HI", pkt, 0, cmd, addr)
        pkt[6] = 0x20 if read_len else 0
        struct.pack_into(">I", pkt, 7, read_len or len(data))
        self.set_report(1, bytes(pkt))
        for off in range(0, len(data), 1024):
            self.set_report(2, data[off:off + 1024].ljust(1024, b"\0"))
        want = 1 + (1 if status is not None else 0) + (read_len + 63) // 64
        pk = self.read_packets(want)
        if len(pk[0]) != 5 or pk[0][0] != 3 or struct.unpack_from("<I", pk[0], 1)[0] != HAB_OPEN:
            raise RuntimeError(f"bad security report {pk[0][:8].hex()} (len {len(pk[0])})")
        rest = pk[1:]
        if status is not None:
            if len(rest[0]) != 65 or rest[0][0] != 4:
                raise RuntimeError(f"bad status report {rest[0][:8].hex()}")
            st = struct.unpack_from("<I", rest[0], 1)[0]
            if st != status:
                raise RuntimeError(f"command 0x{cmd:04x} rejected: 0x{st:08x}")
            rest = rest[1:]
        out = bytearray()
        for p in rest:
            if len(p) != 65 or p[0] != 4:
                raise RuntimeError(f"bad data report {p[:8].hex()} (len {len(p)})")
            out += p[1:65]
        # Let U-Boot process the IN completion (and run a jumped-to script) before the next SETUP.
        time.sleep(0.02 if jump else 0.002)
        return bytes(out[:read_len])

    def write(self, addr, data):
        self.command(0x0404, addr, data, status=0x88888888)

    def read(self, addr, length):
        return self.command(0x0101, addr, read_len=length)

    def run(self, cmd):
        lowered = cmd.lower()
        for part in [p.strip() for p in cmd.split("&&")]:
            if not part.startswith(ALLOWED_PREFIXES):
                raise ValueError(f"refusing non-allowlisted U-Boot command: {part!r}")
        if any(w in lowered for w in FORBIDDEN_WORDS):
            raise ValueError(f"refusing U-Boot command: {cmd!r}")
        self.write(STATUS, bytes(4))
        body = f"if {cmd}; then mw.l {STATUS:x} {DONE:x}; else mw.l {STATUS:x} {FAIL:x}; fi"
        self.write(SCRIPT, uboot_script(body))
        self.command(0x0B0B, SCRIPT, jump=True)
        st = struct.unpack("<I", self.read(STATUS, 4))[0]
        if st == DONE:
            return True
        if st == FAIL:
            return False
        raise RuntimeError(f"script did not run (status 0x{st:08x})")


def uboot_script(text):
    payload = (text + "\n").encode()
    img = bytearray(72 + len(payload))
    struct.pack_into(">I", img, 0, 0x27051956)
    struct.pack_into(">I", img, 12, len(img) - 64)
    img[28:32] = bytes([5, 2, 6, 0])
    name = b"Prime NAND backup"
    img[32:32 + len(name)] = name
    struct.pack_into(">I", img, 64, len(payload))
    img[72:] = payload
    struct.pack_into(">I", img, 24, zlib.crc32(bytes(img[64:])))
    struct.pack_into(">I", img, 4, zlib.crc32(bytes(img[:64])))
    return bytes(img)


def open_cafe(wait_s=0):
    end = time.time() + wait_s
    while True:
        path = find_cafe_winusb()
        if path:
            time.sleep(0.5)
            return CafeUsb(path)
        if time.time() >= end:
            raise RuntimeError("Lefony RAM loader (CAFE:5053 on WinUSB) not found")
        time.sleep(0.5)


def budget_ms(dev):
    if not dev.run("hprecoverybudget"):
        raise RuntimeError("hprecoverybudget failed")
    magic, ver, remaining, total = struct.unpack("<4I", dev.read(BUDGET_REPORT, 16))
    if (magic, ver, total) != (0x36445242, 1, 5400000):
        raise RuntimeError("unexpected recovery budget report")
    return remaining


# ---------------------------------------------------------------- stages
def stage_boot(_args):
    imx_path = os.path.join(RELEASE_DIR, "recovery.imx")
    imx = open(imx_path, "rb").read()
    if hashlib.sha256(imx).hexdigest() != RECOVERY_IMX_SHA256:
        raise SystemExit("recovery.imx SHA-256 mismatch; refusing to boot it")
    ivt, entry, _, dcd_ptr, _, self_addr = struct.unpack_from("<6I", imx, 0)
    if ivt != 0x402000D1 or entry != 0x87800000 or self_addr != 0x877FF400:
        raise SystemExit("unexpected recovery.imx IVT")
    dcd_off = dcd_ptr - self_addr
    dcd_len = struct.unpack_from(">H", imx, dcd_off + 1)[0]
    if imx[dcd_off] != 0xD2 or dcd_len != 488:
        raise SystemExit("unexpected recovery.imx DCD")

    if find_cafe_winusb():
        log("RAM loader is already running; nothing to boot.")
        return
    info = find_rom_hid()
    if not info:
        raise SystemExit("ROM recovery (15A2:0080) not found. Bridge the recovery pads and press RESET.")
    rom = RomHid(info)
    try:
        log("ROM: writing DCD (DDR setup)")
        rom.command(0x0A0A, 0x00910000, imx[dcd_off:dcd_off + dcd_len], status=0x128A8A12)
        log(f"ROM: uploading recovery.imx ({len(imx)} bytes) to RAM")
        rom.command(0x0404, self_addr, imx, status=0x88888888)
        log("ROM: reading the upload back")
        back = bytearray()
        while len(back) < len(imx):
            n = min(1024, len(imx) - len(back))
            back += rom.command(0x0101, self_addr + len(back), read_len=n)
        if bytes(back) != imx:
            raise SystemExit("RAM readback mismatch; not jumping")
        log("ROM: readback verified; starting the RAM loader")
        rom.command(0x0C0C, 0, status=0x900DD009)
        rom.jump(self_addr)
    finally:
        rom.close()
    dev = open_cafe(wait_s=30)
    try:
        log(f"RAM loader up on WinUSB; recovery budget {budget_ms(dev) / 60000:.1f} min")
    finally:
        dev.close()


def find_reloc(dev, marker):
    for base in range(0x8FF00000, 0x90000000, 0x1000):
        if dev.read(base, 16) == marker:
            return base
    raise RuntimeError("could not locate relocated U-Boot")


def stage_info(_args):
    imx = open(os.path.join(RELEASE_DIR, "recovery.imx"), "rb").read()
    marker = imx[0xC00:0xC10]
    dev = open_cafe()
    try:
        info = {"budget_min": round(budget_ms(dev) / 60000, 1)}
        reloc = find_reloc(dev, marker)
        delta = reloc - UBOOT_LINK_BASE
        mtd_ptr = struct.unpack("<I", dev.read(NAND_INFO_LINK + delta, 4))[0]
        mtd = dev.read(mtd_ptr, 64)
        w = struct.unpack("<16I", mtd)
        name = dev.read(w[14], 16).split(b"\0")[0].decode(errors="replace")
        if name != "nand0":
            raise RuntimeError(f"unexpected mtd name {name!r}")
        info.update(reloc=hex(reloc), mtd_ptr=hex(mtd_ptr), mtd_type=mtd[0], mtd_flags=hex(w[1]),
                    size=struct.unpack_from("<Q", mtd, 8)[0], erasesize=w[4], writesize=w[5],
                    writebufsize=w[6], oobsize=w[7], oobavail=w[8])
        chip = dev.read(mtd_ptr, 8192)
        open(os.path.join(OUT_DIR, "nand_chip_struct.bin"), "wb").write(chip)
        onfi = chip.find(b"ONFI")
        if onfi >= 0:
            p = chip[onfi:onfi + 256]
            info["onfi"] = {"manufacturer": p[32:44].decode(errors="replace").strip(),
                            "model": p[44:64].decode(errors="replace").strip(),
                            "jedec_id": hex(p[64]),
                            "data_bytes_per_page": struct.unpack_from("<I", p, 80)[0],
                            "spare_bytes_per_page": struct.unpack_from("<H", p, 84)[0],
                            "pages_per_block": struct.unpack_from("<I", p, 92)[0],
                            "blocks_per_lun": struct.unpack_from("<I", p, 96)[0],
                            "ecc_bits": p[112]}
        # BCH controller layout chosen by U-Boot (32-bit copies only).
        regs = {"LAYOUTSELECT": 0x01808070, "FLASH0LAYOUT0": 0x01808080, "FLASH0LAYOUT1": 0x01808090}
        ok = dev.run(" && ".join(f"cp.l {a:08x} {STATUS + 0x100 + 4 * i:08x} 1" for i, a in enumerate(regs.values())))
        if ok:
            vals = struct.unpack("<3I", dev.read(STATUS + 0x100, 12))
            info["bch"] = {k: hex(v) for k, v in zip(regs, vals)}
            l0, l1 = vals[1], vals[2]
            info["bch_decoded"] = {"nblocks": l0 >> 24, "meta_size": (l0 >> 16) & 0xFF,
                                   "ecc0_bits": ((l0 >> 11) & 0x1F) * 2, "gf13_0": not (l0 >> 10) & 1,
                                   "data0_size": (l0 & 0x3FF) * 4, "page_size": l1 >> 16,
                                   "eccn_bits": ((l1 >> 11) & 0x1F) * 2, "datan_size": (l1 & 0x3FF) * 4}
        info["crc32_cmd"] = dev.run(f"crc32 {READBACK:08x} 10 {STATUS + 0x10:08x}")
        info["raw_page"] = info["writesize"] + info["oobsize"]
        info["raw_block"] = info["raw_page"] * PAGES_PER_BLOCK
        json.dump(info, open(os.path.join(OUT_DIR, "info.json"), "w"), indent=2)
        log(json.dumps(info, indent=2))
    finally:
        dev.close()


def stage_backup(args):
    info = json.load(open(os.path.join(OUT_DIR, "info.json")))
    if info["size"] != 0x20000000 or info["erasesize"] != ERASE_SIZE or info["writesize"] != 2048:
        raise SystemExit("unexpected NAND geometry in info.json")
    raw_block = info["raw_block"]
    image_path = os.path.join(OUT_DIR, "nand_raw.bin")
    prog_path = os.path.join(OUT_DIR, "progress.json")
    prog = json.load(open(prog_path)) if os.path.exists(prog_path) else {"raw_block": raw_block, "blocks": {}}
    if prog["raw_block"] != raw_block:
        raise SystemExit("progress.json was made with another geometry")
    if not os.path.exists(image_path):
        with open(image_path, "wb") as f:
            f.truncate(raw_block * BLOCKS)
    todo = [b for b in range(BLOCKS) if str(b) not in prog["blocks"]]
    log(f"backup: {len(todo)} of {BLOCKS} blocks left ({raw_block} raw bytes/block)")
    if not todo:
        return
    dev = open_cafe()
    try:
        remaining = budget_ms(dev)
        log(f"recovery budget: {remaining / 60000:.1f} min")
        use_crc = info.get("crc32_cmd", False)
        crc_order = None
        t0 = time.time()
        done_bytes = 0
        batches = 0
        with open(image_path, "r+b") as img:
            i = 0
            while i < len(todo):
                first = todo[i]
                n = 1
                while n < BATCH_BLOCKS and i + n < len(todo) and todo[i + n] == first + n:
                    n += 1
                cmd = f"nand read.raw {READBACK:08x} {first * ERASE_SIZE:x} {n * PAGES_PER_BLOCK:x}"
                if use_crc:
                    cmd += "".join(f" && crc32 {READBACK + k * raw_block:08x} {raw_block:x} {STATUS + 0x10 + 4 * k:08x}"
                                   for k in range(n))
                if not dev.run(cmd):
                    raise RuntimeError(f"U-Boot failed reading blocks {first}..{first + n - 1}")
                crcs = dev.read(STATUS + 0x10, 4 * n) if use_crc else None
                data = dev.read(READBACK, raw_block * n)
                if not use_crc:
                    if not dev.run(f"nand read.raw {READBACK:08x} {first * ERASE_SIZE:x} {n * PAGES_PER_BLOCK:x}"):
                        raise RuntimeError("second read failed")
                    if dev.read(READBACK, raw_block * n) != data:
                        raise RuntimeError(f"blocks {first}..{first + n - 1}: two reads differ")
                for k in range(n):
                    blk = data[k * raw_block:(k + 1) * raw_block]
                    host = zlib.crc32(blk)
                    if use_crc:
                        dev_be = struct.unpack_from(">I", crcs, 4 * k)[0]
                        dev_le = struct.unpack_from("<I", crcs, 4 * k)[0]
                        if crc_order is None:
                            crc_order = "be" if host == dev_be else "le" if host == dev_le else None
                        expect = dev_be if crc_order == "be" else dev_le
                        if crc_order is None or host != expect:
                            raise RuntimeError(f"block {first + k}: USB data CRC mismatch")
                    img.seek((first + k) * raw_block)
                    img.write(blk)
                    prog["blocks"][str(first + k)] = {"crc32": f"{host:08x}", "sha256": hashlib.sha256(blk).hexdigest()}
                img.flush()
                os.fsync(img.fileno())
                tmp = prog_path + ".tmp"
                json.dump(prog, open(tmp, "w"))
                os.replace(tmp, prog_path)
                i += n
                batches += 1
                done_bytes += raw_block * n
                el = time.time() - t0
                rate = done_bytes / el
                left = (len(todo) - i) * raw_block / rate if rate else 0
                if batches % 8 == 0 or i == len(todo):
                    log(f"block {first + n - 1:4d}/{BLOCKS - 1}  {rate / 1024:6.0f} KiB/s  ETA {left / 60:5.1f} min")
                if batches % 64 == 0:
                    remaining = budget_ms(dev)
                    if remaining < 5 * 60000:
                        log("recovery window nearly used up; stopping cleanly. Re-enter ROM recovery and run boot + backup to resume.")
                        return
        log("backup complete; computing whole-image SHA-256")
        h = hashlib.sha256()
        with open(image_path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        prog["image_sha256"] = h.hexdigest()
        json.dump(prog, open(prog_path, "w"))
        log(f"nand_raw.bin SHA-256 {prog['image_sha256']}")
    finally:
        dev.close()


def stage_selftest(_args):
    """Read one block twice to measure speed and raw-read stability."""
    info = json.load(open(os.path.join(OUT_DIR, "info.json")))
    rb = info["raw_block"]
    dev = open_cafe()
    try:
        reads = []
        for _ in range(2):
            if not dev.run(f"nand read.raw {READBACK:08x} 0 {PAGES_PER_BLOCK:x}"):
                raise RuntimeError("nand read.raw failed")
            t = time.time()
            reads.append(dev.read(READBACK, rb))
            log(f"block 0: {rb} bytes in {time.time() - t:.2f}s ({rb / (time.time() - t) / 1024:.0f} KiB/s)")
        diff = sum(1 for a, b in zip(*reads) if a != b)
        log(f"block 0 read twice: {diff} differing bytes")
        open(os.path.join(OUT_DIR, "block0_raw.bin"), "wb").write(reads[0])
    finally:
        dev.close()


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("stage", choices=["boot", "info", "selftest", "backup"])
    a = ap.parse_args()
    os.makedirs(OUT_DIR, exist_ok=True)
    try:
        {"boot": stage_boot, "info": stage_info, "selftest": stage_selftest, "backup": stage_backup}[a.stage](a)
    except Exception as e:
        log(f"ERROR: {e}")
        sys.exit(1)
