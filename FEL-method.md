# How our FEL path works

English | [Русский](https://github.com/Dark-V/D103CN_root/wiki/FEL-method-ru)

This is physical access by an owner to their own device, not a remote cloud vulnerability or a way to access other people's vacuums.

```text
BootROM FEL → temporary SRAM/RAM code → factory NAND/NFTL backend
→ targeted edit of the existing device.conf in /data
→ normal boot of original boot/rootfs → UART root → individual SSH access
```

## What FEL provides

FEL is an Allwinner BootROM USB mode. On the investigated board it appears as `VID_1F3A:PID_EFE8`; Windows may label it Unknown Device. FEL can read/write **RAM** and execute code there. It does not understand ext4, file paths, SSH, or a "root request".

NAND access needs a separate reader/backend. This release's SRAM reader issues READ ID and READ and saves physical main+OOB data; it does not hide ECC/randomization. Accessing files additionally requires ECC, NFTL logical-to-physical mapping, the partition table, ext4, and journal handling. A raw dump cannot safely be edited by simply replacing matching text or hex bytes.

Entering FEL is board-specific. This release does not include photos with a verified testpoint/pinout for every revision. **Do not short random pads, power rails, or NAND signals.** If you lack a verified entry procedure, identify the exact board revision and pinout first. General references: [sunxi-tools](https://github.com/linux-sunxi/sunxi-tools), [xfel](https://github.com/xboot/xfel). A SoC appearing in another tool's table does not establish payload compatibility.

## What was done on the first device

1. A full raw main+OOB backup was collected with a hash journal; after USB disconnected, control pages were reread and compared. This multi-session backup was not claimed to be an atomic snapshot.
2. Exact factory components from this D103CN were used for DRAM and native U-Boot NAND/NFTL access. Bootloader patches existed only in RAM. The installation Linux with incorrect THS readings was not used in the successful native procedure.
3. The inode, size, and data block of `/data/config/miio/device.conf` were located in this unit's snapshot, and the current ext4 journal's effect was checked. All original assignments were preserved.
4. PREPARE checked the live page, NAND parameters, memory guards, and allowed edit range. APPLY was one-shot and bound to a nonce/the same RAM session. The factory paired PROGRAM sequence wrote one logical page, without ERASE. This is not a physically atomic write.
5. An independent reader confirmed the final data/ECC and unchanged neighbors. After normal boot of the original OS, UART returned `uid=0(root)`.

Why this yields root: factory scripts running as root source `device.conf` as shell code. The added command inherits root privileges. The UART service-media signature check was not forged and RSA was not broken. Real NAND was nevertheless modified: a "RAM-only payload" does not mean no persistent files were changed.

The initial short hook could start competing shells when the file was sourced repeatedly. After obtaining root, it was replaced with a singleton/getty hook:

```sh
mkdir /tmp/d103-uart 2>/dev/null && setsid /sbin/getty -n -l /bin/sh -L 115200 ttyS0 &
```

This explains the mechanism; it is **not an instruction to insert the line blindly into raw NAND**. It opens a local passwordless root shell, not "UART authentication". The `/tmp` lock disappears on reboot; if getty exits within the current session, this hook does not automatically respawn it. USB FEL and UART are separate connections. UART settings: 115200 8N1, no flow control. Verify signal levels and pinout separately; do not apply 5 V to signal lines.

## Portable v2 versus the original personalized chain

The archived [native sources](Native-NAND-sources) describe v1 and contain the original sector/file-length constants. They are reference material, not the portable launcher. A file path does not specify its physical address, and NFTL may relocate it.

The new v2 runtime includes physical acquisition with explicitly requested sampled resume, BCH32/BCH80 factory-component extraction, local DDR-trainer reconstruction, native logical reads, ext4/JBD2 discovery and a dynamic same-size single-page writer. It preserves this unit's assignments and neighbors. Metadata pages used in planning are reread before PREPARE and APPLY. A complete recent backup is the default; an incomplete verified prefix needs a separate flag and interactive risk approval. Actual fresh physical samples and live target checks remain required. Factory code, private pages and personal plans are not bundled.

**v2 is not hardware-verified.** The command sequence in the main README is experimental, not a claim that it has rooted another unit. PREPARE/APPLY need explicit acceptance flags. No-room configs, unsupported profiles or inconsistent metadata stop the tool. There is no erase/retry fallback. Do not run `writer_paired` alone or force its addresses. Full-brick recovery remains unverified. [Portable sources and offline checks](Portable-payload-sources).

The approach shares the general FEL/RAM/backup idea with [Dustbuilder](https://github.com/dgiese/dustbuilder-howto), but it is not their official felroot and does not assume another model's image is compatible with D103CN.
