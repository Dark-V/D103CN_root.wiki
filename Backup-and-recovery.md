# Backups and recovery: what is actually available

English | [Русский](https://github.com/Dark-V/D103CN_root/wiki/Backup-and-recovery-ru)

## Physical backup through FEL

Requirements: Python 3.10+, a compatible USB/libusb driver, and exactly one D103CN connected in FEL. Do not replace a random Unknown Device's driver: check its VID/PID first. Close other applications accessing FEL. This utility does not open COM/UART.

```powershell
py -3 -m pip install -r requirements.txt
py -3 exploit.py
py -3 exploit.py --capture --out ../D103CN-private/backup-01
```

Without `--capture`, this prints a plan only. With that flag, it uploads the project's reader to SRAM and executes it: a real hardware operation, but the reader contains no NAND PROGRAM/ERASE. The previously tested reader, SHA-256 `299109afbc3da067a0f7776f07ee21d83ab02fd4773c57836df6a8e8bf9edea4`, is embedded in `payload.json`. The new PC wrapper and v2 writer have not been hardware-tested; see the main README before any PREPARE/APPLY command.

Output includes `nand.raw.bin`, `.range.json`, `.hashes.jsonl`, and `receipt.json`. Progress displays pages, percentage, speed, and ETA. The complete raw capture is 285212672 bytes, including 128 OOB bytes per page, not a decoded logical ext4 image. A backup is incomplete until `complete=true`.

```powershell
py -3 exploit.py --verify-backup ../D103CN-private/backup-01/receipt.json
```

PIPE errors, timeouts, or sleep leave partial files intact. There are no automatic retries or resume: separate sessions must not be silently combined. Do not boot the stock OS between pieces or treat sampling as proof that the entire NAND remained unchanged. Use a new directory for a new full acquisition. The first device disconnected after approximately 30 minutes, so a backup may not fit into one session. This release does not yet automate the checked multi-session continuation procedure.

Copy the backup and journal to a separate physical medium. Raw NAND contains tokens, settings, identifiers, maps, and other personal data. Do not publish it, even "for diagnostics".

## What can be restored

If stock-OS root access still works, disable the SSH addon with:

```sh
sh /data/d103-ssh/uninstall.sh
```

This removes only its own startup line and enabled marker; UART, backups, host key, and the addon directory are retained. Existing SSH sessions may not terminate immediately. Do not blindly restore the entire `device.conf.before-ssh`: new factory settings may have been added since installation.

The Wi-Fi helper keeps a separate backup of the previous `wifi.conf` on the device. If the password was mistyped, use UART to retry; do not publish the configuration file or its base64 password field.

If all access is lost or NFTL is damaged, there is no published verified recovery command. Raw backups and OTA files help with later repair but provide no guarantee:

| File | Purpose | What it does not guarantee |
| --- | --- | --- |
| Original OTA BIN | Archive of the factory update package | Not a ready-to-flash burn image or a full copy of personal NAND |
| Raw NAND main+OOB | Current physical contents of the main NAND | Does not prove the writer can safely restore the whole capture |
| device.conf backup | Undoing a narrow edit while access still works | Not bootloader, MCU, or eFuse recovery |

**Do not use `sunxi-fel write ... firmware.bin`, `nandwrite`, `flash_eraseall`, or PhoenixSuit with this OTA as a "universal rollback".** Writing RAM is not flashing NAND; formats, bad blocks, ECC, and NFTL matter. This release has no full current backup of the MCU, dock, or OTP/eFuses.

## Electrical safety and temperature

Do not work on an exposed board while it is connected to a powered charging dock/mains section. Avoid shorting battery terminals or signal pads. If the board becomes noticeably hot, switch off power; a short runtime alone does not make overheating safe. An earlier RAM Linux reported 176–177 °C while the board felt cold; the cause was not established, and thermal protection was not disabled. That RAM Linux is not included in this release.
