# SSH in the stock OS

English | [Русский](https://github.com/Dark-V/D103CN_root/wiki/SSH-ru)

> [!CAUTION]
> Unofficial educational/research software, provided AS IS. **Use at your own risk:** permanent bricking, data loss and electrical/battery damage are possible. Root, safe operation, compatibility, restoration, support and repair are not guaranteed.

> [!IMPORTANT]
> **After obtaining SSH access, block the vacuum's Internet/WAN access on the router/firewall (IPv4 and IPv6), preserving required LAN access. Never expose SSH to the Internet.** The addon does not block the factory cloud or configure your router.

## Prerequisites

This is **stage two**: UART root must already work in the original OS. This package alone does not root a locked vacuum through USB. Do not expose port 22 to the WAN or reuse shared factory host keys.

The prebuilt binary accepts clients only from `192.168.5.100/32` (PC connected to the vacuum's AP) and `192.168.88.0/24` (home LAN). The supervisor binds only to wlan0 at `192.168.5.1` or `192.168.88.x`. Source filtering is built into Dropbear before the SSH handshake; iptables is not required. Another subnet requires adapting **both** filters and testing the new binary, not merely changing the IP in the SSH command.

## 1. Your own key and personalized archive

Download the [optional SSH support archive](https://raw.githubusercontent.com/wiki/Dark-V/D103CN_root/attachments/ssh-support.zip) and extract it outside the root runtime folder. SHA256: `f1533fbf5ebf684224abeefa841482bee59e597bfab498ef9b8ff4842a236d99`. Enter its `SSH-support` directory before the commands below. It includes the binary, build/runtime sources and license notices, but no authorized_keys or private host/client keys. For a local Wiki export, use `attachments/ssh-support.zip` directly.

On Windows, in **PowerShell**, not UART:

```powershell
ssh-keygen -t ed25519 -f "$env:USERPROFILE\.ssh\d103cn_ed25519" -C D103CN-owner
py -3 tools/prepare_ssh.py --public-key "$env:USERPROFILE\.ssh\d103cn_ed25519.pub" --out ../D103CN-private/ssh-01
```

If that key already exists, do not overwrite it: use its existing `.pub` or choose a new filename. The private key stays on the PC; only your public key goes into the package. However, **do not publish the personalized archive**: other people would install authorization for your key. The public release intentionally contains no `authorized_keys`.

## 2. Transfer over the local AP, without Internet access

Connect the PC to the vacuum's existing AP. In the tested setup, the vacuum was `192.168.5.1` and the PC was `192.168.5.100/24`. Do not assign an occupied IP or unnecessarily change your home network's default gateway. The factory AP may turn off after roughly 30 minutes, disconnecting the link independently of SSH.

On the PC, serve **only the personalized archive directory**, not your home directory or a repository containing keys:

```powershell
py -3 -m http.server 8765 --bind 192.168.5.100 --directory ../D103CN-private/ssh-01
```

In UART, enter one command at a time, without copying prompt text such as `~ #`:

```sh
cd /tmp
curl -f http://192.168.5.100:8765/d103-ssh-personal.tar.gz -o d103-ssh-personal.tar.gz
```

Check against the SHA-256 printed by `prepare_ssh.py`, replacing `YOUR_SHA256` with that hash:

```sh
echo 'YOUR_SHA256  /tmp/d103-ssh-personal.tar.gz' | sha256sum -c -
```

Only after `OK`:

```sh
tar -xzf /tmp/d103-ssh-personal.tar.gz -C /tmp
sh /tmp/d103-ssh-package/install.sh
```

HTTP traffic stays on the local AP between the vacuum and PC, not the Internet. The hash detects corruption/tampering if compared over a trusted channel; it is not an author's digital signature. Stop the HTTP server with Ctrl+C after transfer. Never serve HAR captures or private keys from that directory.

The installer checks the model, expected UART singleton hook, package integrity, permissions, unused port, and binary execution. It creates `/data/d103-ssh`, generates a **unique Ed25519 host key on the robot**, backs up device.conf, and adds a separate background startup line. It does not change the root password, boot/rootfs, or thermal protection, and refuses to overwrite an existing installation. systemd, `pkg`, and `apt` are not required.

## 3. Home-router Wi-Fi and Internet isolation

Before connecting the vacuum to your home router, block its Internet/WAN access; if it is already connected, apply the block now. This is required by this guide, not an optional effect of installing SSH. Preserve only required LAN/DHCP access, cover IPv4 and IPv6, and verify the result. The SSH LAN filter alone **does not block cloud traffic or DNS**. Account for firewall rule order and your actual bridging/routing; do not copy an unverified generic rule.

In UART:

```sh
sh /data/d103-ssh/wifi-connect.sh
# To explicitly show the password while entering it:
sh /data/d103-ssh/wifi-connect.sh --show-password
```

The SSID is prompted locally. The helper supports ordinary ASCII SSIDs (letters/digits/spaces/dots/hyphens/underscores) and 8–63-byte WPA2 passphrases. Complex SSIDs and WPA3-only networks are not promised. Do not put SSIDs/passwords in GitHub. `#pwd_b64` is **reversible encoding, not encryption**.

For `WRONG_KEY` or `4WAY_HANDSHAKE`, check password/input and 2.4 GHz WPA2 settings. Do not print the entire wifi.conf. Get the IP from `WIFI_OK`, UART `ifconfig wlan0`, or your router's DHCP leases. A DHCP reservation must use **your own** MAC address.

## 4. Login and acceptance checks

From a PC on the home LAN, replace `ROBOT_IP` with the actual `192.168.88.x` address:

PowerShell:

```powershell
ssh -o ConnectTimeout=5 -o IdentitiesOnly=yes -i "$env:USERPROFILE\.ssh\d103cn_ed25519" root@ROBOT_IP
```

Windows CMD uses a different variable syntax:

```cmd
ssh -o ConnectTimeout=5 -o IdentitiesOnly=yes -i "%USERPROFILE%\.ssh\d103cn_ed25519" root@ROBOT_IP
```

On the first connection, compare the host fingerprint against the installer's output or `/data/d103-ssh/host-key-public.txt` through trusted UART. Do not blindly disable host-key verification.

```sh
id
hostname
```

Expected: `uid=0(root)` on `r2405_release`. **After this first successful SSH login, make sure the vacuum is disconnected from the Internet/WAN while local SSH still works.** If the block was set beforehand, verify it still applies. Do not forward port 22 from WAN. Then perform a **normal reboot** and test login again using the same key. Do not claim verified SSH persistence until that check passes. OTA/reset may modify the hook. Login on the first device is confirmed; this final reboot check is not yet recorded in the release status.

If it fails, check power/network, `netstat -lnt`, and `/tmp/d103-ssh.log` through UART. An unsupported subnet cannot be fixed by changing a password. `Connection refused` means no listener/a different address; a timeout may indicate AP, routing, or firewall issues rather than a broken key.

SFTP and forwarding are disabled. Modern `scp` uses SFTP by default and is not promised here. To disable the addon, run `sh /data/d103-ssh/uninstall.sh`; see [backup/recovery](https://github.com/Dark-V/D103CN_root/wiki/Backup-and-recovery).
