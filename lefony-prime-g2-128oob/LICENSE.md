# Licensing

This repository preserves the exact licensing of the upstream projects it patches:

1. **Lefony Core Patches (`patches/lefony.patch`, `patches/upsilon.patch` Prime G2 code)**
   Licensed under **Creative Commons Attribution-NonCommercial-ShareAlike 4.0 International (CC BY-NC-SA 4.0)**, matching the upstream Lefony core firmware license.
   - Attribution: Original Lefony firmware and HP Prime G2 port by the Lefony authors; Upsilon / Epsilon calculator OS by the Upsilon & NumWorks contributors.
   - Non-Commercial: Not for commercial use.
   - ShareAlike: Derivatives of the core patches must remain under CC BY-NC-SA 4.0.
   - Full license text: https://creativecommons.org/licenses/by-nc-sa/4.0/legalcode

2. **U-Boot Patches (`patches/uboot-menu.patch`, `patches/uboot-recovery.patch`)**
   Licensed under the **GNU General Public License v2.0 or later (GPL-2.0-or-later)**, matching upstream Das U-Boot.

3. **Standalone Tools (`tools/*`)**
   Licensed under the **GNU General Public License v3.0 or later (GPL-3.0-or-later)**, matching upstream Lefony standalone tools.

4. **Excluded Proprietary / Private Material**
   This repository intentionally excludes HP Prime stock firmware (`HPPrime.img`), raw NAND backups, personal RSA signing keys (`*.pem`), and third-party game ROMs.
