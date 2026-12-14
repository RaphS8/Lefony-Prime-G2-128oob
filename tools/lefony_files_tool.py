#!/usr/bin/env python3
"""Push, list, and pull ROMs / PICO-8 carts / media files on Lefony OS over USB (WinUSB).

Examples:
  python lefony_files_tool.py push retrogo Tetris.gb SuperMario.nes Sonic.md
  python lefony_files_tool.py push numpico celeste.p8.png
  python lefony_files_tool.py push numview media.nv
  python lefony_files_tool.py list retrogo
  python lefony_files_tool.py pull retrogo numplay.sav ./retrogo_save.sav
"""
from __future__ import annotations

import argparse
import re
import sys
import unicodedata
import os
from pathlib import Path

ROOT = Path(os.environ.get("LEFONY_WORK_DIR", Path(__file__).resolve().parent.parent))
SDK_TOOLS = ROOT / "src" / "lefony" / "sdk" / "tools"
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(SDK_TOOLS))

import bulk_transfer  # noqa: E402
import device  # noqa: E402
import files_device  # noqa: E402
import lefony_app_tool as lat  # noqa: E402


class FileExchangeTransport(lat.WinUSBTransport):
    """Extends WinUSBTransport with bounded app-private file-exchange requests (0x70..0x75)."""

    READ_REQUESTS = lat.WinUSBTransport.READ_REQUESTS + (0x70, 0x72)
    WRITE_REQUESTS = lat.WinUSBTransport.WRITE_REQUESTS + (0x71, 0x72, 0x73, 0x74, 0x75)

    def bulk_upload(self, target: int, data: bytes, **kwargs) -> bool:
        if target not in (2, 3):
            raise ValueError(f"Unsupported bulk upload target {target}")
        desc = self._bulk_read_ctrl(6, value=0x200, length=32, standard=True)
        if not bulk_transfer.available(desc):
            return False
        return bulk_transfer.upload(self._bulk_read_ctrl, self._bulk_write_ctrl, self._send_pipe, target, data, **kwargs)

    def bulk_download(self, target: int, length: int, **kwargs):
        if target not in (4, 5):
            raise ValueError(f"Unsupported bulk download target {target}")
        desc = self._bulk_read_ctrl(6, value=0x200, length=32, standard=True)
        if not bulk_transfer.available(desc):
            return None
        return bulk_transfer.download(self._bulk_read_ctrl, self._bulk_write_ctrl, self._recv_pipe, target, length, **kwargs)


def sanitize_filename(name: str) -> str:
    """Convert any local filename to a valid Lefony ASCII app-file name (<= 48 chars)."""
    norm = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode("ascii")
    # Preserve extension(s) like .p8.png or .gb
    lower = norm.lower()
    if lower.endswith(".p8.png"):
        stem, ext = norm[:-7], ".p8.png"
    elif "." in norm:
        stem, ext = norm.rsplit(".", 1)
        ext = "." + re.sub(r"[^A-Za-z0-9]", "", ext)
    else:
        stem, ext = norm, ""
    stem = re.sub(r"[^A-Za-z0-9._ -]+", "_", stem).strip(" ._-")
    if not stem:
        stem = "file"
    max_stem = max(1, 48 - len(ext))
    return stem[:max_stem].rstrip(" ._-") + ext


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    sp_push = sub.add_parser("push", help="Upload one or more local files into an app's NAND storage")
    sp_push.add_argument("app_id", help="App ID (e.g. retrogo, numpico, numview)")
    sp_push.add_argument("files", nargs="+", help="Local file(s) or folder(s) to upload")
    sp_push.add_argument("--as", dest="remote_name", help="Override remote filename (single file only)")

    sp_list = sub.add_parser("list", help="List files and quota inside an app's NAND storage")
    sp_list.add_argument("app_id", help="App ID (e.g. retrogo, numpico, numview)")
    sp_list.add_argument("directory", nargs="?", default="", help="Optional subdirectory")

    sp_pull = sub.add_parser("pull", help="Download a file from an app's NAND storage")
    sp_pull.add_argument("app_id", help="App ID")
    sp_pull.add_argument("remote_path", help="Remote filename inside the app")
    sp_pull.add_argument("destination", help="Local destination path")
    sp_pull.add_argument("--replace", action="store_true", help="Overwrite local file if it exists")

    args = p.parse_args()

    with FileExchangeTransport() as transport:
        client = lat.Prime128AppClient(transport)
        fc = files_device.FileClient(client)

        if args.cmd == "list":
            info = fc.info(args.app_id)
            listing = fc.list(args.app_id, args.directory)
            used_kb = info["quota_committed_bytes"] / 1024.0
            quota_mb = info["quota_bytes"] / 1048576.0
            free_mb = info["shared_available_bytes"] / 1048576.0
            print(f"[{args.app_id}] {len(listing['entries'])} entry(ies) | app used: {used_kb:.1f} KiB / {quota_mb:.0f} MiB | NAND free: {free_mb:.2f} MiB")
            for e in listing["entries"]:
                tag = "<DIR>" if e["kind"] == "directory" else f"{e['bytes']:,} B"
                print(f"  {e['path']:<48s}  {tag}")

        elif args.cmd == "push":
            to_send: list[Path] = []
            for raw in args.files:
                path = Path(raw)
                if path.is_dir():
                    to_send.extend(sorted(f for f in path.iterdir() if f.is_file()))
                elif path.is_file():
                    to_send.append(path)
                else:
                    raise SystemExit(f"Not found: {path}")
            if not to_send:
                raise SystemExit("No files to upload.")
            if args.remote_name and len(to_send) != 1:
                raise SystemExit("--as can only be used with a single file.")
            for src in to_send:
                remote = args.remote_name if args.remote_name else sanitize_filename(src.name)
                print(f"Pushing {src.name} -> {args.app_id}:{remote} ({src.stat().st_size:,} B)...")
                res = fc.import_file(args.app_id, remote, src, replace=True)
                print(f"  OK ({res['bytes']:,} B, sha256={res['sha256'][:12]}...)")

        elif args.cmd == "pull":
            res = fc.export_file(args.app_id, args.remote_path, args.destination, replace=args.replace)
            print(f"Pulled {args.app_id}:{args.remote_path} -> {args.destination} ({res['bytes']:,} B)")


if __name__ == "__main__":
    main()
