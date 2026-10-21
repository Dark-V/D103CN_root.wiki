# Original BIN: download sources and authentication

> Commands on this page use the archived research tools, not the slim `payload` branch. Copy the four complete listings from [OTA tool sources](https://github.com/Dark-V/D103CN_root/wiki/OTA-tool-sources) into a separate directory under `tools/` using their original filenames, then run the commands from its parent directory. Do not rely on pre-cleanup commit URLs; the full tool sources are preserved on this Wiki. No firmware or credentials are included.

English | [Русский](https://github.com/Dark-V/D103CN_root/wiki/Firmware-ru)

## Known original file

| Field | Value |
| --- | --- |
| Model | xiaomi.vacuum.d103cn |
| Version | 4.5.6_1409 |
| Filename | d103cn_4.5.6_1409_original.bin |
| Size | 46012176 bytes |
| MD5 | f9b53e46142ad4075c4734b65228ea09 |
| SHA-256 | a47e9020afcfac8b38586f2d8230a36825c1f660231edd94967e6c783f0bd8f4 |
| Metadata endpoint | `POST https://api.mijia.tech/app/home/latest_version` |
| Payload before encryption | `{"model":"xiaomi.vacuum.d103cn"}` |
| Download host | `https://iot-ota-cdn.io.mi.com` |
| Object filename | `f9b53e46142ad4075c4734b65228ea09_upd_xiaomi.vacuum.d103cn.bin` |

No permanent complete URL is provided. Xiaomi's successful response contained a signed CDN URL; joining the hostname and filename does not recover its path or signature. The script requests a fresh URL without printing it. The vendor may change the API, revoke access, or return a newer latest version. `latest_version` is not a guaranteed archive of version 1409.

## Can I download without cookies?

Yes: **downloading through an existing valid signed CDN URL** needs no cookies. The URL itself grants temporary download access, so treat it as private. Put your own complete URL on one line in a file outside the repository:

```powershell
py -3 tools/ota_download.py --download --url-file ../D103CN-private/ota-url.txt --out ../D103CN-private/d103cn_4.5.6_1409_original.bin
```

This command does not call the account API or ask for cookies. The downloader accepts only HTTPS `iot-ota-cdn.io.mi.com` and the exact known D103CN object filename, then checks its size, MD5, and SHA-256. We have not confirmed a permanent public unauthenticated download URL. A signed URL cannot be reconstructed from its filename alone.

## No URL yet: exact authentication fields, without HAR

**HAR is not required.** Enter values manually at hidden local prompts. Use your own active Xiaomi Home service session (`api.mijia.tech`), not arbitrary cookies from the `account.xiaomi.com` login page.

| Value | Location and purpose |
| --- | --- |
| `serviceToken` | Request cookie; session authorization. Required by this client |
| `cUserId` | Request cookie; account identifier. Required by this client |
| `ssecurity` | Authorized API-session secret/POST field used for signing and RC4. **Not a cookie**; cookies alone are insufficient |
| `yetAnotherServiceToken` | Additional cookie present in the earlier successful full header; optional input with `--with-another-token` |
| `_nonce`, `signature`, `rc4_hash__`, `data` | Generated/encrypted by the code; no manual copying needed |

All values must belong to **the same session**. `PassportDeviceId`, `countryCode`, `locale`, `timezone`, `channel`, `timezone_id`, `is_daylight`, and `dst_offset` appeared in the original full cookie header, but have not been established as mandatory authentication fields and are excluded from the minimal client. This request sends no `userId`, DID, local miio token, or SSH keys.

Important limitation: the previous successful request used the client's full header. **The sufficiency of just `serviceToken/cUserId` has not been tested separately against the server**, so this minimal example is not a newly verified login flow. If rejected, check session validity/consistency and the additional `yetAnotherServiceToken`; a 403 alone does not prove another cookie is mandatory. Automatic login and universal extraction of ssecurity from a browser page are not implemented.

Never put values in source files, GitHub Issues, online decoders, or screenshots. Credentials are not sent to third-party services. If exposed, revoke/refresh the corresponding Xiaomi sessions.

## Commands

Run from the repository root. Personal files are stored alongside it, **not inside it**.

```powershell
# Print the utility's mode, without network access or credentials.
py -3 tools/ota_download.py

# One metadata request, without installation or file download.
py -3 tools/ota_download.py --query

# Download only if the server returns the EXACT known version and MD5.
py -3 tools/ota_download.py --download --out ../D103CN-private/d103cn_4.5.6_1409_original.bin

# Optionally prompt for yetAnotherServiceToken as well.
py -3 tools/ota_download.py --query --with-another-token

# Independently verify an existing BIN offline.
py -3 tools/verify_ota.py ../D103CN-private/d103cn_4.5.6_1409_original.bin
```

No cookies are bundled, and no HAR is read. Cookies are sent only to the exact HTTPS host `api.mijia.tech`; the CDN receives a separate request **without Xiaomi cookies**. Redirects are refused. Errors do not print the signed URL. An existing BIN is never overwritten. A short Python Hello World is included directly in the [README](https://github.com/Dark-V/D103CN_root/wiki/Project-overview).

401/403: check your own session/access; do not try other people's cookies. If latest-version returns a newer version, the script refuses to label it 1409. If hashes fail, do not use the file.

## What kind of BIN is this, and can it unbrick a device?

This is an encrypted outer **ZIP OTA** containing `update.img_enc` and `random_signed`. Keeping the BIN provides an original OTA archive, but it is **not raw NAND**, a ready-to-flash PhoenixSuit/LiveSuit burn image, or a FEL recovery command.

7-Zip recognizes the outer ZIP; `update.img_enc` has an additional encryption layer. The published downloader does not decrypt or flash anything. Factory firmware files, service signatures, and manufacturer keys are not included. Keep the original BIN unchanged and extract working copies into a separate directory.

Primary reference for metadata API semantics: [Xiaomi MIOT SDK, getLatestVersion(model)](https://miecosystem.github.io/miot-plugin-sdk/module-miot_service_smarthome.html). The size/hashes above were measured from the local download on 2026-10-18; later availability of the same version is not guaranteed.
