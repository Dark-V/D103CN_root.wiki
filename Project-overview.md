# Xiaomi Mijia M30S / D103CN: FEL research and stock-OS root

English | [Русский](https://github.com/Dark-V/D103CN_root/wiki/Project-overview-ru)

An experimental research release for **xiaomi.vacuum.d103cn**, not a universal Dreame/Xiaomi installer.

UART root and SSH key-based login into **the original Athena Linux r2405_release** were demonstrated on one M30S with firmware **4.5.6_1409**, board **R2405 v4**, FEL SoC **1755**. The signed boot/rootfs images were not replaced. SSH access after a subsequent normal reboot has not yet been independently confirmed.

## Getting started

1. [Compatibility and verified results](https://github.com/Dark-V/D103CN_root/wiki/Compatibility).
2. [Downloading the original OTA BIN and required cookies](https://github.com/Dark-V/D103CN_root/wiki/Firmware).
3. [How FEL works and how root was obtained](https://github.com/Dark-V/D103CN_root/wiki/FEL-method).
4. [Physical backups and recovery limitations](https://github.com/Dark-V/D103CN_root/wiki/Backup-and-recovery).
5. If you **already have UART root**: [SSH installation and Wi-Fi setup](https://github.com/Dark-V/D103CN_root/wiki/SSH).
6. Before publishing: [GitHub checklist](https://github.com/Dark-V/D103CN_root/wiki/Publishing), [third-party licenses](https://github.com/Dark-V/D103CN_root/blob/payload/THIRD_PARTY.md).

## What this repository provides

| Component | Status |
| --- | --- |
| OTA download without HAR | An existing signed CDN URL needs no cookies; requesting a URL through the API requires manually supplied own-session credentials |
| Known BIN verification by SHA-256 and size | Works offline |
| Physical NAND reading through SRAM/FEL | Includes the previously tested reader; the portable PC wrapper is new and has not been tested on a second unit |
| Native NAND/NFTL writer sources | Research reference tied to an exact factory U-Boot and a specific filesystem layout |
| Automated first root through FEL on another unit | **Not ready. Personal NAND pages and the write plan are intentionally excluded** |
| SSH addon for an already rooted unit | Each owner supplies their own public key; the included ARM executable was tested on the first device |
| Full unbricking from BIN/raw backup | **Not implemented or verified** |

Do not run someone else's writer merely because the model name matches. Even two identical vacuums may store the same logical file in different physical NAND pages. This repository has no one-click root button or hidden automatic PROGRAM/ERASE operations.

## OTA Hello World: Python, no HAR

**Downloading from an existing valid signed CDN URL** requires no cookies. To request a URL from Xiaomi, this client uses the **`serviceToken` + `cUserId`** cookies and **`ssecurity`**, a POST/session secret, **not a cookie**. All values must belong to the same session of your own account. This project has not established an anonymous way to obtain a URL. The minimal Cookie header has not yet been tested separately against the server; the earlier successful request used the client's full header, including `yetAnotherServiceToken`. See [FIRMWARE.md](https://github.com/Dark-V/D103CN_root/wiki/Firmware) for details and the optional fallback.

Run from the repository root. Input is hidden; credentials are not saved in the source:

```python
from getpass import getpass
import sys
sys.dont_write_bytecode = True
sys.path.insert(0, "tools")
from ota_download import request_latest

reply = request_latest(
    service_token=getpass("serviceToken cookie: "),
    c_user_id=getpass("cUserId cookie: "),
    ssecurity=getpass("ssecurity (not a cookie): "),
)
result = reply.get("result", {})
print("API code:", reply.get("code"))
print("Version:", result.get("version"))
print("MD5:", result.get("md5"))
# Do not print the entire reply: it may contain a private signed URL.
```

This sends one read-only request to `POST https://api.mijia.tech/app/home/latest_version` for model `xiaomi.vacuum.d103cn`, not a firmware update command. The [request/encryption implementation](https://github.com/Dark-V/D103CN_root/wiki/OTA-tool-sources) is included; download commands and hash verification are documented separately.

## Quick local release checks

Python 3.10+, from this directory:

```powershell
py -3 tools/validate_release.py
py -3 tools/backup_nand.py
```

With no additional flags, both commands run **without USB, network access, emulation, or ARM code execution**. The first audits the public bundle; the second prints the backup plan. Also check shell syntax with `bash -n` where available.

Keep all HAR captures, downloaded firmware, dumps, generated SSH keys, and personalized installer archives **outside the repository**. Never publish a personalized SSH archive: it authorizes a specific owner's key.

This unofficial project is not affiliated with Xiaomi, Dreame, Dustbuilder, or Valetudo. Having root does not by itself make D103CN supported by Valetudo.
