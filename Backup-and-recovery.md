# Backups and recovery: what is actually available

English | [Русский](https://github.com/Dark-V/D103CN_root/wiki/Backup-and-recovery-ru)

## Physical backup through FEL

Requirements: Python 3.10+, a compatible USB/libusb driver, and exactly one D103CN connected in FEL. Do not replace a random Unknown Device's driver: check its VID/PID first. Close other applications accessing FEL. This utility does not open COM/UART.

```powershell
py -3 -m pip install -r requirements.txt
py -3 exploit.py
py -3 exploit.py --capture --out ../D103CN-private/backup-01
```

Without hardware flags, this prints a plan only. `--capture` uploads the project's reader to SRAM and executes it: a real hardware operation, but the reader contains no NAND PROGRAM/ERASE. The previously tested reader, SHA-256 `299109afbc3da067a0f7776f07ee21d83ab02fd4773c57836df6a8e8bf9edea4`, is embedded in `payload.json`. The new PC wrapper and v2 writer have not been hardware-tested; see the main README before any PREPARE/APPLY command.

Output includes `nand.raw.bin`, `.range.json`, `.hashes.jsonl`, and `receipt.json`. Progress displays pages, percentage, speed, and ETA. The complete raw capture is 285212672 bytes, including 128 OOB bytes per page, not a decoded logical ext4 image. A backup is incomplete until `complete=true`.

```powershell
py -3 exploit.py --verify-backup ../D103CN-private/backup-01/receipt.json
```

PIPE errors, timeouts, or sleep leave partial files and a prefix receipt intact. The first device left FEL after roughly 20–30 minutes; one uninterrupted full capture is not required. Return it to fresh FEL, without normally booting the stock OS, then explicitly continue the same capture:

```powershell
py -3 exploit.py --resume-capture ../D103CN-private/backup-01
```

Every saved chunk is checked locally; up to 256 captured pages in 32 batches are read again from the device before appending after the verified prefix. A mismatch or unjournaled/corrupt tail is a refusal, not permission to truncate it. Earlier receipts/sample checks are preserved. This does not prove unchanged full media or an atomic multi-session snapshot. USB errors stop the operation; there is no automatic retry. **This resume workflow has not yet been hardware-tested.**

A full backup is the default for PREPARE/APPLY. If the owner deliberately accepts less recovery coverage, a verified prefix of at least 4096 physical pages can supply the factory inputs. Add `--accept-partial-backup` to both PREPARE and APPLY; the latter additionally requires interactive `WRITE <sector> WITHOUT FULL BACKUP` approval. Full-backup APPLY also asks for `WRITE <sector>`. No flag or piped input silently approves the write. Live target/metadata checks, same RAM session, one-shot consumption and the ERASE prohibition remain. A partial capture is explicitly recorded as incomplete, not described as restorable full NAND. See the main README for the complete commands.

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
