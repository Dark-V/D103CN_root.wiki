# D103CN documentation and research

**Original successful rooting: firmware `4.5.6_1409`, board `R2405 v4`, Athena Linux `r2405_release`. Portable v2 is not hardware-verified.**

> [!CAUTION]
> Unofficial educational/research project. **Use at your own risk.** Rooting may permanently brick the device, destroy data or cause electrical/battery hazards. There is no guarantee of success, safe operation or recovery, and no promise of support, repair or replacement. Software is provided AS IS under [MIT](https://github.com/Dark-V/D103CN_root/blob/main/LICENSE).

> [!IMPORTANT]
> **After obtaining SSH access, block the vacuum's Internet/WAN access on your router/firewall, for both IPv4 and IPv6.** Preserve required LAN access and never expose SSH to the Internet. The SSH addon does not perform this isolation for you.

The minimal root runtime lives in [Dark-V/D103CN_root](https://github.com/Dark-V/D103CN_root). This Wiki holds research, source listings and optional SSH support, separate from the ten-file root runtime. [Русская навигация](Home-ru).

## Use the payload

- [Compatibility and verified results](Compatibility)
- [Portable v2 source listings and offline checks](Portable-payload-sources)
- [Install SSH and configure Wi-Fi](SSH) — requires existing root in the stock OS
- [Backup and recovery limitations](Backup-and-recovery)

## Research

- [How the FEL root method works](FEL-method)
- [Native NAND research](Native-NAND-research)
- [NAND backend and guarded writer source listings](Native-NAND-sources)
- [Native FEL probe source listings](Native-FEL-sources)
- [Original OTA BIN, authentication and download examples](Firmware)
- [Archived OTA utility source listings](OTA-tool-sources)

The first device returned `uid=0(root)` through UART and key-based SSH in stock Athena Linux using personalized v1. Portable v2 now acquires its own inputs, finds its own file and builds a same-size edit. It is compiled and checked against saved data, **not hardware-verified**. It is not a universal root installer or a verified full-brick restore. No first-device config/pages are distributed.

## Archive and provenance

- [Original project overview](Project-overview)
- [Original publishing checklist](Publishing) — describes the previous research bundle
- [Migration record](Migration)
- The `main` branch history has been reset; reference sources are preserved directly in this Wiki.

This is an unofficial owner-operated physical-access project, not an official Xiaomi, Dreame, Dustbuilder or Valetudo release. Original documentation/code is under the [MIT license](https://github.com/Dark-V/D103CN_root/blob/payload/LICENSE); third-party components retain their own licenses.
