#!/usr/bin/env python3
"""Windows native WinUSB app & developer-key CLI for Lefony OS (HP Prime G2, 64B or 128B OOB)."""
from __future__ import annotations

import argparse
import ctypes
import ctypes.wintypes as wt
import json
import os
import struct
import sys
import uuid
import winreg
from pathlib import Path

ROOT = Path(os.environ.get("LEFONY_WORK_DIR", Path(__file__).resolve().parent.parent))
SDK_TOOLS = ROOT / "src" / "lefony" / "sdk" / "tools"
MSYS_USR_BIN = ROOT / "msys64" / "usr" / "bin"
DEFAULT_DEV_PUB = ROOT / "build" / "app-keys" / "dev-public.pem"

sys.path.insert(0, str(SDK_TOOLS))
import bulk_transfer  # noqa: E402
import device  # noqa: E402
import keys_device  # noqa: E402
import signing  # noqa: E402

VID = 0xCAFE
PID = 0x5052
VALID_BACKUP_BYTES = (
    512 * 64 * 2112,
    512 * 64 * 2176,
    1024 * 64 * 2112,
    1024 * 64 * 2176,
)

setupapi = ctypes.WinDLL("setupapi", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
winusb = ctypes.WinDLL("winusb", use_last_error=True)

INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_SHARE_READ = 1
FILE_SHARE_WRITE = 2
OPEN_EXISTING = 3
FILE_FLAG_OVERLAPPED = 0x40000000
DIGCF_PRESENT = 0x02
DIGCF_DEVICEINTERFACE = 0x10
PIPE_TRANSFER_TIMEOUT = 0x03


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wt.DWORD),
        ("Data2", wt.WORD),
        ("Data3", wt.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class SP_DEVICE_INTERFACE_DATA(ctypes.Structure):
    _fields_ = [
        ("cbSize", wt.DWORD),
        ("InterfaceClassGuid", GUID),
        ("Flags", wt.DWORD),
        ("Reserved", ctypes.POINTER(ctypes.c_ulong)),
    ]


class WINUSB_SETUP_PACKET(ctypes.Structure):
    _pack_ = 1
    _fields_ = [
        ("RequestType", ctypes.c_ubyte),
        ("Request", ctypes.c_ubyte),
        ("Value", wt.USHORT),
        ("Index", wt.USHORT),
        ("Length", wt.USHORT),
    ]


setupapi.SetupDiGetClassDevsW.restype = ctypes.c_void_p
setupapi.SetupDiGetClassDevsW.argtypes = [ctypes.POINTER(GUID), wt.LPCWSTR, wt.HWND, wt.DWORD]
setupapi.SetupDiEnumDeviceInterfaces.argtypes = [
    ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(GUID), wt.DWORD, ctypes.POINTER(SP_DEVICE_INTERFACE_DATA),
]
setupapi.SetupDiGetDeviceInterfaceDetailW.argtypes = [
    ctypes.c_void_p, ctypes.POINTER(SP_DEVICE_INTERFACE_DATA), ctypes.c_void_p, wt.DWORD,
    ctypes.POINTER(wt.DWORD), ctypes.c_void_p,
]
setupapi.SetupDiDestroyDeviceInfoList.argtypes = [ctypes.c_void_p]

kernel32.CreateFileW.restype = ctypes.c_void_p
kernel32.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p, wt.DWORD, wt.DWORD, ctypes.c_void_p]
kernel32.CloseHandle.argtypes = [ctypes.c_void_p]

winusb.WinUsb_Initialize.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
winusb.WinUsb_Free.argtypes = [ctypes.c_void_p]
winusb.WinUsb_SetPipePolicy.argtypes = [ctypes.c_void_p, ctypes.c_ubyte, wt.ULONG, wt.ULONG, ctypes.c_void_p]
winusb.WinUsb_ControlTransfer.argtypes = [
    ctypes.c_void_p, WINUSB_SETUP_PACKET, ctypes.c_void_p, wt.ULONG, ctypes.POINTER(wt.ULONG), ctypes.c_void_p,
]
winusb.WinUsb_WritePipe.argtypes = [
    ctypes.c_void_p, ctypes.c_ubyte, ctypes.c_void_p, wt.ULONG, ctypes.POINTER(wt.ULONG), ctypes.c_void_p,
]
winusb.WinUsb_ReadPipe.argtypes = [
    ctypes.c_void_p, ctypes.c_ubyte, ctypes.c_void_p, wt.ULONG, ctypes.POINTER(wt.ULONG), ctypes.c_void_p,
]


def ensure_openssl_on_path() -> None:
    cur = os.environ.get("PATH", "")
    msys = str(MSYS_USR_BIN)
    if msys.lower() not in cur.lower():
        os.environ["PATH"] = cur + os.pathsep + msys


def guid_from_str(s: str) -> GUID:
    b = uuid.UUID(s.strip("{}")).bytes_le
    g = GUID()
    ctypes.memmove(ctypes.byref(g), b, 16)
    return g


def _enum_interface_paths(guid: GUID, substr: str) -> list[str]:
    hdev = setupapi.SetupDiGetClassDevsW(ctypes.byref(guid), None, None, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE)
    if not hdev or hdev == INVALID_HANDLE_VALUE:
        return []
    paths: list[str] = []
    try:
        idx = 0
        while True:
            did = SP_DEVICE_INTERFACE_DATA()
            did.cbSize = ctypes.sizeof(did)
            if not setupapi.SetupDiEnumDeviceInterfaces(hdev, None, ctypes.byref(guid), idx, ctypes.byref(did)):
                break
            idx += 1
            req = wt.DWORD(0)
            setupapi.SetupDiGetDeviceInterfaceDetailW(hdev, ctypes.byref(did), None, 0, ctypes.byref(req), None)
            if req.value <= 4:
                continue
            buf = ctypes.create_string_buffer(req.value)
            ctypes.cast(buf, ctypes.POINTER(wt.DWORD))[0] = 8 if ctypes.sizeof(ctypes.c_void_p) == 8 else 6
            if not setupapi.SetupDiGetDeviceInterfaceDetailW(hdev, ctypes.byref(did), buf, req.value, None, None):
                continue
            path = ctypes.wstring_at(ctypes.addressof(buf) + 4)
            if substr in path.lower():
                paths.append(path)
    finally:
        setupapi.SetupDiDestroyDeviceInfoList(hdev)
    return paths


def find_winusb_device_paths(vid: int = VID, pid: int = PID) -> list[str]:
    subkey = rf"SYSTEM\CurrentControlSet\Enum\USB\VID_{vid:04X}&PID_{pid:04X}"
    guids: set[str] = set()
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey) as key:
            i = 0
            while True:
                try:
                    inst = winreg.EnumKey(key, i)
                    i += 1
                except OSError:
                    break
                try:
                    with winreg.OpenKey(key, inst + r"\Device Parameters") as dp:
                        for name in ("DeviceInterfaceGUIDs", "DeviceInterfaceGUID"):
                            try:
                                val, _ = winreg.QueryValueEx(dp, name)
                                if isinstance(val, list):
                                    guids.update(val)
                                elif isinstance(val, str):
                                    guids.add(val)
                            except OSError:
                                pass
                except OSError:
                    pass
    except OSError:
        pass

    substr = f"vid_{vid:04x}&pid_{pid:04x}"
    paths: list[str] = []
    seen: set[str] = set()
    for gstr in guids:
        try:
            g = guid_from_str(gstr)
        except Exception:
            continue
        for p in _enum_interface_paths(g, substr):
            if p.lower() not in seen:
                seen.add(p.lower())
                paths.append(p)
    return paths


class WinUSBTransport:
    """Bounded app-management + developer-key WinUSB transport (never issues firmware requests)."""

    READ_REQUESTS = (0x58, 0x60, 0x68, 0x6a, 0x6b, 0x6d, 0x6e, 0x80, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88)
    WRITE_REQUESTS = (0x59, 0x5a, 0x5b, 0x60, 0x63, 0x64, 0x65, 0x66, 0x67, 0x6a, 0x6c, 0x81, 0x82)

    def __init__(self, vid: int = VID, pid: int = PID) -> None:
        paths = find_winusb_device_paths(vid, pid)
        if not paths:
            raise RuntimeError(
                f"Lefony OS USB device ({vid:04X}:{pid:04X}) not bound to WinUSB. "
                "Open Zadig -> Options -> List All Devices -> select 'Lefony OS Hardware Diagnostics' "
                f"({vid:04X} {pid:04X}) -> install WinUSB driver."
            )
        self.path = paths[0]
        self.hfile = kernel32.CreateFileW(
            self.path,
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED,
            None,
        )
        if not self.hfile or self.hfile == INVALID_HANDLE_VALUE:
            err = ctypes.get_last_error() or ctypes.windll.kernel32.GetLastError()
            raise RuntimeError(f"Failed to open WinUSB device {self.path} (Win32 error {err})")

        self.hwinusb = ctypes.c_void_p()
        if not winusb.WinUsb_Initialize(self.hfile, ctypes.byref(self.hwinusb)):
            err = ctypes.windll.kernel32.GetLastError()
            kernel32.CloseHandle(self.hfile)
            self.hfile = None
            raise RuntimeError(f"WinUsb_Initialize failed (Win32 error {err})")

        for pipe, timeout_ms in ((0x00, 5000), (0x01, 15000), (0x81, 15000)):
            val = wt.ULONG(timeout_ms)
            winusb.WinUsb_SetPipePolicy(self.hwinusb, pipe, PIPE_TRANSFER_TIMEOUT, ctypes.sizeof(val), ctypes.byref(val))

    def close(self) -> None:
        if getattr(self, "hwinusb", None):
            winusb.WinUsb_Free(self.hwinusb)
            self.hwinusb = None
        if getattr(self, "hfile", None):
            kernel32.CloseHandle(self.hfile)
            self.hfile = None

    def __enter__(self) -> "WinUSBTransport":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _ctrl_in(self, req_type: int, request: int, value: int, index: int, length: int) -> bytes:
        pkt = WINUSB_SETUP_PACKET(req_type, request, value & 0xFFFF, index & 0xFFFF, length & 0xFFFF)
        buf = (ctypes.c_ubyte * max(length, 1))()
        done = wt.ULONG(0)
        if not winusb.WinUsb_ControlTransfer(self.hwinusb, pkt, buf, length, ctypes.byref(done), None):
            err = ctypes.windll.kernel32.GetLastError()
            raise RuntimeError(f"WinUSB control IN 0x{request:02X} failed (Win32 error {err})")
        return bytes(buf[: done.value])

    def _ctrl_out(self, req_type: int, request: int, data: bytes, value: int, index: int) -> None:
        length = len(data)
        pkt = WINUSB_SETUP_PACKET(req_type, request, value & 0xFFFF, index & 0xFFFF, length & 0xFFFF)
        buf = (ctypes.c_ubyte * max(length, 1))()
        if length:
            buf[:length] = data
        done = wt.ULONG(0)
        if not winusb.WinUsb_ControlTransfer(self.hwinusb, pkt, buf, length, ctypes.byref(done), None):
            err = ctypes.windll.kernel32.GetLastError()
            raise RuntimeError(f"WinUSB control OUT 0x{request:02X} failed (Win32 error {err})")
        if done.value != length:
            raise RuntimeError(f"Short WinUSB control OUT 0x{request:02X}: {done.value}/{length}")

    def read(self, request: int, value: int = 0, index: int = 0, length: int = 64) -> bytes:
        if request not in self.READ_REQUESTS or not 0 <= length <= 512:
            raise RuntimeError(f"Blocked read request 0x{request:02X} (len={length})")
        return self._ctrl_in(0xC0, request, value, index, length)

    def write(self, request: int, data: bytes = b"", value: int = 0, index: int = 0) -> None:
        if request not in self.WRITE_REQUESTS or len(data) > 512:
            raise RuntimeError(f"Blocked write request 0x{request:02X} (len={len(data)})")
        self._ctrl_out(0x40, request, data, value, index)

    def _bulk_read_ctrl(self, request: int, value: int = 0, index: int = 0, length: int = 64, standard: bool = False) -> bytes:
        if standard:
            if request != 6 or value != 0x200:
                raise RuntimeError("Unexpected standard descriptor probe")
            return self._ctrl_in(0x80, request, value, index, length)
        return self.read(request, value=value, index=index, length=length)

    def _bulk_write_ctrl(self, request: int, data: bytes = b"", value: int = 0, index: int = 0) -> None:
        self.write(request, data, value=value, index=index)

    def _send_pipe(self, block: bytes) -> None:
        buf = (ctypes.c_ubyte * len(block)).from_buffer_copy(block)
        done = wt.ULONG(0)
        if not winusb.WinUsb_WritePipe(self.hwinusb, 0x01, buf, len(block), ctypes.byref(done), None):
            err = ctypes.windll.kernel32.GetLastError()
            raise RuntimeError(f"WinUSB WritePipe failed (Win32 error {err})")
        if done.value != len(block):
            raise RuntimeError(f"Short WinUSB WritePipe: {done.value}/{len(block)}")

    def _recv_pipe(self, size: int) -> bytes:
        buf = (ctypes.c_ubyte * size)()
        done = wt.ULONG(0)
        if not winusb.WinUsb_ReadPipe(self.hwinusb, 0x81, buf, size, ctypes.byref(done), None):
            err = ctypes.windll.kernel32.GetLastError()
            raise RuntimeError(f"WinUSB ReadPipe failed (Win32 error {err})")
        if done.value != size:
            raise RuntimeError(f"Short WinUSB ReadPipe: {done.value}/{size}")
        return bytes(buf[: done.value])

    def bulk_upload(self, target: int, data: bytes, **kwargs) -> bool:
        if target != 2:
            raise ValueError("Only app-package bulk upload (target=2) is permitted")
        desc = self._bulk_read_ctrl(6, value=0x200, length=32, standard=True)
        if not bulk_transfer.available(desc):
            return False
        return bulk_transfer.upload(self._bulk_read_ctrl, self._bulk_write_ctrl, self._send_pipe, target, data, **kwargs)

    def bulk_download(self, target: int, length: int, **kwargs):
        if target != 5:
            raise ValueError("Only app-package bulk readback (target=5) is permitted")
        desc = self._bulk_read_ctrl(6, value=0x200, length=32, standard=True)
        if not bulk_transfer.available(desc):
            return None
        return bulk_transfer.download(self._bulk_read_ctrl, self._bulk_write_ctrl, self._recv_pipe, target, length, **kwargs)


class Prime128AppClient(device.Client):
    """App client that accepts both 64B-OOB (2112 B/page) and 128B-OOB (2176 B/page) NAND geometry."""

    def status(self):
        values = struct.unpack("<16I", self.read(0x60, 64))
        if (
            values[0] != 0x3141464C
            or values[1] not in (1, 2)
            or values[8] != 1
            or values[9] not in VALID_BACKUP_BYTES
            or (values[1] == 1 and values[6:8] != (device.PROFILE, device.SLOTS))
            or (values[1] == 2 and (values[6] != 2 or values[7] > device.BLOCKS))
        ):
            raise device.DeviceError(f"Unsupported app installation protocol or storage geometry: {values}")
        return dict(
            zip(
                (
                    "magic", "protocol", "state", "error", "received", "length", "profile", "entries",
                    "abi", "backup_bytes", "backup_received", "storage_state", "progress", "target", "pending", "reserved",
                ),
                values,
            )
        )

    def space(self):
        values = struct.unpack("<12I", self.read(0x6B, 48))
        if values[0] != 0x5341464C or values[1] != 2:
            raise device.DeviceError(f"Unsupported space response: {values}")
        return dict(
            zip(
                (
                    "magic", "profile", "region_bytes", "capacity_bytes", "used_bytes", "available_bytes",
                    "entries", "block_bytes", "max_package", "max_data", "allocated_bytes", "overhead_bytes",
                ),
                values,
            )
        )


def make_clients(transport: WinUSBTransport):
    app = Prime128AppClient(transport)
    keys = keys_device.Client(transport)
    keys.app = app
    return app, keys


def cmd_status(args) -> None:
    with WinUSBTransport() as usb:
        app, keys = make_clients(usb)
        st = app.status()
        caps = app.capabilities(st)
        print("App storage status:", json.dumps(st, indent=2))
        print("App capabilities:", json.dumps(caps, indent=2))
        if st["state"] in (2, 6):
            print("Storage space:", json.dumps(app.space(), indent=2))
            print("Installed apps:", json.dumps(app.catalog(), indent=2))
        kst = keys.status()
        print("Developer key status:", json.dumps(kst, indent=2))
        if kst["registry"] in ("empty", "ready"):
            print("Enrolled developer keys:", json.dumps(keys.keys(), indent=2))


def cmd_enroll_key(args) -> None:
    ensure_openssl_on_path()
    pub = Path(args.public_key)
    if not pub.is_file():
        raise SystemExit(f"Public key not found: {pub}")
    with WinUSBTransport() as usb:
        app, keys = make_clients(usb)
        st = app.status()
        if st["state"] not in (2, 6):
            raise SystemExit(f"App storage not ready (state={st['state']}).")
        existing = keys.keys()["keys"]
        import hashlib
        fp = hashlib.sha256(signing.public_der(pub)).hexdigest()
        for k in existing:
            if k["fingerprint"] == fp and k["state"] == "active":
                print(f"Developer key ALREADY enrolled and active: {k['label']} ({fp})")
                return
        print(f"Sending developer-key enrollment request for '{args.label}'...")
        print(f"Fingerprint: {fp}")
        status = keys.begin("enroll", public_key=pub, label=args.label, notify=lambda msg: print(msg, flush=True))
        print("Current key status:", status["state"], flush=True)
        if args.no_wait:
            return
        print("Waiting up to 120s for approval on the calculator (press OK on Home screen)...", flush=True)
        final = keys.wait(timeout=120)
        print("Final key status:", json.dumps(final, indent=2))
        if final["state"] != "complete":
            raise SystemExit(f"Enrollment did not complete: {final['state']} ({final['error']})")


def cmd_install(args) -> None:
    ensure_openssl_on_path()
    pkg_path = Path(args.package)
    pub = Path(args.public_key)
    if not pkg_path.is_file():
        raise SystemExit(f"Package not found: {pkg_path}")
    pkg = pkg_path.read_bytes()
    with WinUSBTransport() as usb:
        app, _ = make_clients(usb)
        def show_progress(done, total):
            pct = 100.0 * done / total if total else 100.0
            print(f"\r  Uploading {pkg_path.name}: {done}/{total} bytes ({pct:.1f}%)", end="", flush=True)
        entry = app.install(pkg, [pub], progress=show_progress)
        print()
        print("INSTALLED & VERIFIED ON NAND:", json.dumps(entry, indent=2))
        icon_path = Path(args.icon) if args.icon else pkg_path.with_name(pkg_path.name.replace("-signed.lfapp", "-icon.lficon"))
        if icon_path.is_file():
            icon_bytes = icon_path.read_bytes()
            app.write(0x63, argument=len(icon_bytes))
            for off in range(0, len(icon_bytes), 512):
                app.write(0x64, icon_bytes[off : off + 512], off)
            app.write(0x6C)
            st = app.wait()
            if st["state"] != 6:
                raise SystemExit(f"Icon commit failed (state={st['state']}, error={st['error']})")
            print(f"ICON INSTALLED: {icon_path.name} ({len(icon_bytes)} B)")


def cmd_remove(args) -> None:
    with WinUSBTransport() as usb:
        app, _ = make_clients(usb)
        app.remove(args.app_id)
        print(f"Removed app '{args.app_id}'.")


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("status")

    ek = sub.add_parser("enroll-key")
    ek.add_argument("--public-key", default=str(DEFAULT_DEV_PUB))
    ek.add_argument("--label", default="NumPlay Local")
    ek.add_argument("--no-wait", action="store_true")

    inst = sub.add_parser("install")
    inst.add_argument("package")
    inst.add_argument("--public-key", default=str(DEFAULT_DEV_PUB))
    inst.add_argument("--icon", default=None)

    rm = sub.add_parser("remove")
    rm.add_argument("app_id")

    args = p.parse_args()
    {"status": cmd_status, "enroll-key": cmd_enroll_key, "install": cmd_install, "remove": cmd_remove}[args.cmd](args)


if __name__ == "__main__":
    main()
