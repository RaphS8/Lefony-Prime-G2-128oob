#!/usr/bin/env bash
set -euo pipefail
BASE="${LEFONY_WORK_DIR:-$(cd "$(dirname "$0")/.." && pwd)}"
PORT="$BASE/build/port"
OUT="$PORT/out"
KEYS="$BASE/build/keys"

export PATH="/ucrt64/bin:/usr/bin:$PATH"
export PKG_CONFIG_PATH="/ucrt64/lib/pkgconfig"

echo "=== 1. Generate app_trust_roots.h with official Lefony + local NumPlay keys ==="
python3 "$BASE/src/lefony/sdk/tools/signing.py" header \
  --public-key "$BASE/src/lefony/ports/lefony-prime-g2/app-signing.pub" \
  --public-key "$BASE/build/app-keys/dev-public.pem" \
  --output "$PORT/upsilon/ion/src/prime_g2/app_trust_roots.h"

echo "=== 2. Incrementally rebuild epsilon.bin ==="
(
  cd "$PORT/upsilon"
  make PLATFORM=prime_g2 -j8 epsilon.bin
)
cp "$PORT/upsilon/output/release/prime_g2/epsilon.bin" "$OUT/epsilon.bin"

echo "=== 3. Wrap into dual-boot lefony.zImage ==="
(
  export LEFONY_DUAL_BOOT=1
  LOADER_SRC="$BASE/src/lefony/native/prime_g2/nand_boot_capsule.S"
  LINKER_SCR="$BASE/src/lefony/native/prime_g2/nand_boot_capsule.ld"
  PAYLOAD="$OUT/epsilon.bin"
  OUTPUT="$OUT/lefony.zImage"
  PAYLOAD_BYTES=$(wc -c < "$PAYLOAD" | tr -d ' ')
  arm-none-eabi-gcc -c -mcpu=cortex-a7 -marm -ffreestanding \
    -DLEFONY_DUAL_BOOT_CAPSULE -DNATIVE_PAYLOAD_BYTES="$PAYLOAD_BYTES" \
    -o "${OUTPUT}.loader.o" "$LOADER_SRC"
  arm-none-eabi-ld -T "$LINKER_SCR" -o "${OUTPUT}.loader.elf" "${OUTPUT}.loader.o"
  arm-none-eabi-objcopy -O binary "${OUTPUT}.loader.elf" "${OUTPUT}.loader.bin"
  cp "${OUTPUT}.loader.bin" "$OUTPUT"
  dd if="$PAYLOAD" of="$OUTPUT" bs=4096 seek=1 conv=notrunc 2>/dev/null
  CAPSULE_BYTES=$(wc -c < "$OUTPUT" | tr -d ' ')
  perl -e 'print pack("V", $ARGV[0])' "$CAPSULE_BYTES" | \
    dd of="$OUTPUT" bs=1 seek=44 conv=notrunc 2>/dev/null
  rm -f "${OUTPUT}.loader.o" "${OUTPUT}.loader.elf" "${OUTPUT}.loader.bin"
)

echo "=== 4. Re-sign and verify descriptor.bin ==="
BASE="$BASE" python3 - <<'PY'
import struct, sys
from pathlib import Path
import os
BASE = Path(os.environ["BASE"])
OUT = BASE / "build/port/out"
KEYS = BASE / "build/keys"
sys.path.insert(0, str(BASE / "src/lefony/scripts"))
from prime_dual_boot_contract import sign_descriptor, verify_descriptor, require

lf = (OUT / "lefony.zImage").read_bytes()
hdr = struct.unpack_from("<16I", lf)
require(hdr[0] == 0xea00000e and hdr[9] == 0x016f2818 and hdr[10] == 0 and hdr[11] == len(lf), "bad zImage header")
require(hdr[12] == 0x354c464c and hdr[13] == 5 and hdr[14] == 1 and hdr[15] == 0, "bad LFL5 header")
require(struct.unpack_from("<I", lf, 0x1000)[0] == 0xea000006 and struct.unpack_from("<I", lf, 0x1020)[0] == 0xf10c00c0, "bad payload entry")

images = {
    "hp_image": (BASE / "HPPrime.img").read_bytes(),
    "lefony_image": lf,
    "lefony_dtb": (OUT / "lefony.dtb").read_bytes(),
    "rescue": lf,
}
desc = sign_descriptor(images, 20261226, KEYS / "release-private.pem")
(OUT / "descriptor.bin").write_bytes(desc)
checked = verify_descriptor(desc, KEYS / "release-public.pem", images)
print("Verified signed descriptor:", checked)
PY
ls -la "$OUT/lefony.zImage" "$OUT/descriptor.bin"
sha256sum "$OUT/lefony.zImage" "$OUT/descriptor.bin"
