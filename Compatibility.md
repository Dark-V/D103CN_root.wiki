# Compatibility and status

English | [Русский](https://github.com/Dark-V/D103CN_root/wiki/Compatibility-ru)

Status as of 2026-10-21. Results come from one physical device and its owner's normal-boot/SSH transcript, not testing across multiple units.

| Parameter | Tested configuration |
| --- | --- |
| Model | Xiaomi Mijia M30S, `xiaomi.vacuum.d103cn` |
| Board | R2405 v4 |
| Firmware | 4.5.6_1409 |
| OS | Athena Linux, r2405_release, ARM32 |
| SoC / FEL | Allwinner MR133/A50 family, sun8iw15p1, `1755` |
| NAND READ ID | `98 da 90 15 76 16 08 00` |
| NAND | 2048 blocks × 64 pages × 2048 main bytes; raw capture includes 128 OOB bytes per page |
| Raw backup | 131072 × 2176 = 285212672 bytes; not an ordinary ext4 image |
| Factory NAND backend | Two-plane, 4096-byte logical superpages, ECC mode 3 |
| Wi-Fi | wlan0, RTL8723DS; WPA2-PSK/CCMP at 2.4 GHz was tested |
| Init | Factory shell scripts/BusyBox, not systemd |

Verified: the initial UART hook was written through native FEL/NFTL and independently read back. The normally booted stock OS ran `id` and returned `uid=0(root)`. After obtaining UART access, the singleton/getty fix and Dropbear were installed. An OpenSSH client authenticated with an individual key, and `id` confirmed root.

Not verified: a second unit; another board/firmware revision; SSH persistence across every reboot, Wi-Fi reset, and OTA scenario; full flash restoration; Valetudo operation; or the absence of all cloud traffic.

Portable v2 changes not only the Python wrapper: it adds a persistent logical READ command and a dynamic native writer ABI. Neither the new worker nor writer has run on a board. They compiled with warnings treated as errors. The planner was checked on two actual saved captures of the same unit; the raw decoder reproduced the known factory inputs/trainer exactly. These are offline checks, not a second-device or hardware-write success. See [sources/checks](Portable-payload-sources).

The prebuilt SSH executable accepts clients only from `192.168.5.100/32` and `192.168.88.0/24`. This is an explicit first-release limitation, not support for arbitrary LANs. IPv6, password authentication, forwarding, and SFTP are disabled.
