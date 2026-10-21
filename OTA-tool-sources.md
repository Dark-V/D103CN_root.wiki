# Archived OTA utility sources

Reference sources migrated verbatim from the original public repository. These are not a portable first-root installer. Do not execute a writer without a device-specific verified plan and independent backup.

Pre-cleanup source revision: `fd3918f4be6be1f790e89043a7e09232d72b1150` (provenance identifier only; the main branch history has been reset). Original project code remains under the [MIT license](https://github.com/Dark-V/root_D103CN/blob/payload/LICENSE).

## `tools/common.py`

Original source path: `tools/common.py` (full listing below).

````python
"""Public tooling helpers. No network, USB, emulation or device imports."""
from __future__ import annotations

import hashlib
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
OTA_SIZE = 46_012_176
OTA_MD5 = "f9b53e46142ad4075c4734b65228ea09"
OTA_SHA256 = "a47e9020afcfac8b38586f2d8230a36825c1f660231edd94967e6c783f0bd8f4"
SSH_SHA256 = "80352ba2da65ff85317059e3a376bbc1ab2dcff43aca4135106d032d3d5adf64"
READER_SHA256 = "299109afbc3da067a0f7776f07ee21d83ab02fd4773c57836df6a8e8bf9edea4"


def digest(path: Path, algorithm: str = "sha256") -> str:
    result = hashlib.new(algorithm)
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(chunk)
    return result.hexdigest()


def private_destination(path: Path) -> Path:
    path = path.expanduser().resolve()
    if path == REPO or REPO in path.parents:
        raise ValueError("Private output must be OUTSIDE the public repository")
    return path
````

## `tools/xiaomi_session.py`

Original source path: `tools/xiaomi_session.py` (full listing below).

````python
"""Xiaomi own-session RC4-drop1024 request format. No HAR required or parsed."""
from __future__ import annotations

import base64
import gzip
import hashlib
import json
import os
import time

MODEL = "xiaomi.vacuum.d103cn"


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def signed_nonce(secret: str, nonce: str) -> str:
    return b64(hashlib.sha256(base64.b64decode(secret, validate=True) +
                             base64.b64decode(nonce, validate=True)).digest())


def rc4_chunks(key: bytes, chunks: list[bytes]) -> list[bytes]:
    if not key:
        raise ValueError("Empty RC4 key")
    state = list(range(256))
    j = 0
    for i in range(256):
        j = (j + state[i] + key[i % len(key)]) & 255
        state[i], state[j] = state[j], state[i]
    i = j = 0

    def next_byte():
        nonlocal i, j
        i = (i + 1) & 255
        j = (j + state[i]) & 255
        state[i], state[j] = state[j], state[i]
        return state[(state[i] + state[j]) & 255]

    for _ in range(1024):
        next_byte()
    return [bytes(byte ^ next_byte() for byte in chunk) for chunk in chunks]


def decrypt_response(text: str, secret: str, nonce: str):
    key = base64.b64decode(signed_nonce(secret, nonce))
    raw = rc4_chunks(key, [base64.b64decode(text)])[0]
    if raw.startswith(b"\x1f\x8b"):
        raw = gzip.decompress(raw)
    return json.loads(raw.decode("utf-8"))


def signature(path: str, params: dict, sn: str) -> str:
    parts = ["POST", path, *(f"{k}={v}" for k, v in params.items()), sn]
    return b64(hashlib.sha1("&".join(parts).encode()).digest())


def encrypted_params(path: str, payload: dict, secret: str):
    nonce = b64(os.urandom(8) + int(time.time() / 60).to_bytes(4, "big"))
    sn = signed_nonce(secret, nonce)
    params = {"data": json.dumps(payload, ensure_ascii=False, separators=(",", ":"))}
    params["rc4_hash__"] = signature(path, params, sn)
    encrypted = rc4_chunks(base64.b64decode(sn), [v.encode() for v in params.values()])
    result = {key: b64(value) for key, value in zip(params, encrypted)}
    result.update(signature=signature(path, result, sn), _nonce=nonce, ssecurity=secret)
    return result, nonce
````

## `tools/ota_download.py`

Original source path: `tools/ota_download.py` (full listing below).

````python
"""Manual own-session values OR a signed CDN URL -> known OTA download. No HAR.

No OTA installation, RPC, device commands, arbitrary host or firmware flashing.
"""
from __future__ import annotations

import argparse
from getpass import getpass
import hashlib
import json
import os
from pathlib import Path
import sys
from urllib.error import HTTPError
from urllib.parse import urlencode, urlparse
from urllib.request import Request, HTTPRedirectHandler, build_opener

sys.dont_write_bytecode = True
from common import OTA_MD5, OTA_SHA256, OTA_SIZE, private_destination
from xiaomi_session import MODEL, encrypted_params, decrypt_response

HOST = "https://api.mijia.tech"
ENDPOINT = "/home/latest_version"
CDN = "iot-ota-cdn.io.mi.com"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("HTTP redirect refused; no credentials forwarded")


def metadata(secret: str, cookie: str, user_agent: str):
    params, nonce = encrypted_params(ENDPOINT, {"model": MODEL}, secret)
    request = Request(HOST + "/app" + ENDPOINT, method="POST",
                      data=urlencode(params).encode(), headers={
                          "User-Agent": user_agent, "Cookie": cookie,
                          "Content-Type": "application/x-www-form-urlencoded",
                          "miot-encrypt-algorithm": "ENCRYPT-RC4",
                          "miot-accept-encoding": "GZIP", "Accept-Encoding": "identity"})
    with build_opener(NoRedirect).open(request, timeout=30) as response:
        raw = response.read(4 * 1024 * 1024 + 1)
    if len(raw) > 4 * 1024 * 1024:
        raise ValueError("Metadata response too large")
    try:
        return json.loads(raw.decode())
    except ValueError:
        return decrypt_response(raw.decode(), secret, nonce)


def request_latest(*, service_token: str, c_user_id: str, ssecurity: str,
                   another_service_token: str = "", user_agent: str = "Python-urllib"):
    """No HAR. Minimum selected auth fields; other session cookie requirements may vary."""
    values = [service_token, c_user_id, another_service_token]
    if not service_token or not c_user_id or any(any(c in v for c in "\r\n;") for v in values):
        raise ValueError("Missing or invalid own-session cookie value")
    cookie = "serviceToken=" + service_token + "; cUserId=" + c_user_id
    if another_service_token:
        cookie += "; yetAnotherServiceToken=" + another_service_token
    return metadata(ssecurity, cookie, user_agent)


def urls(value):
    if isinstance(value, dict):
        for item in value.values():
            yield from urls(item)
    elif isinstance(value, list):
        for item in value:
            yield from urls(item)
    elif isinstance(value, str):
        parsed = urlparse(value)
        if (parsed.scheme == "https" and parsed.hostname == CDN and parsed.port in (None, 443)
                and parsed.username is None and parsed.password is None
                and parsed.path.endswith("_upd_xiaomi.vacuum.d103cn.bin")):
            yield value


def download(url: str, destination: Path):
    if list(urls(url)) != [url] or not urlparse(url).path.rsplit("/", 1)[-1].startswith(OTA_MD5 + "_"):
        raise ValueError("Refusing URL outside exact known D103CN official OTA object")
    destination = private_destination(destination)
    partial = destination.with_suffix(destination.suffix + ".part")
    if destination.exists() or partial.exists():
        raise ValueError("Destination/partial already exists; preserve it")
    destination.parent.mkdir(parents=True, exist_ok=True)
    # Deliberately separate request: no Xiaomi cookies or HAR headers to CDN.
    request = Request(url, headers={"User-Agent": "Mozilla/5.0"})
    size, md5, sha = 0, hashlib.md5(), hashlib.sha256()
    with build_opener(NoRedirect).open(request, timeout=60) as response, partial.open("xb") as output:
        if response.status != 200:
            raise ValueError("Unexpected HTTP status")
        for chunk in iter(lambda: response.read(1024 * 1024), b""):
            size += len(chunk)
            if size > OTA_SIZE:
                raise ValueError("Unexpected size; .part preserved, not a verified OTA")
            output.write(chunk)
            md5.update(chunk)
            sha.update(chunk)
    if (size, md5.hexdigest(), sha.hexdigest()) != (OTA_SIZE, OTA_MD5, OTA_SHA256):
        raise ValueError("Known OTA hashes/size mismatch; unverified .part preserved")
    # Same-directory hard link publishes completed bytes without overwrite.
    # Unsupported filesystem: fail and preserve the complete .part file.
    os.link(partial, destination)
    partial.unlink()  # Only our completed temporary download, after full hash check.
    print("VERIFIED OTA: 4.5.6_1409, 46012176 bytes, SHA256=" + OTA_SHA256)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--query", action="store_true")
    parser.add_argument("--download", action="store_true")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--url-file", type=Path, help="own signed CDN URL in private file; no cookies or API call")
    parser.add_argument("--with-another-token", action="store_true", help="also prompt for own yetAnotherServiceToken")
    args = parser.parse_args()
    if args.download and args.out is None:
        parser.error("--download requires --out outside repository")
    if args.out:
        private_destination(args.out)
    if args.url_file:
        if not args.download or args.query:
            parser.error("--url-file requires --download, not --query")
        private_destination(args.url_file)
        download(args.url_file.read_text(encoding="utf-8").strip(), args.out)
        return
    if not (args.query or args.download):
        print("OFFLINE ONLY. No HAR required. --query/--download prompts for your own session values.")
        return
    answer = request_latest(service_token=getpass("Own serviceToken cookie: "),
                            c_user_id=getpass("Own cUserId cookie: "),
                            ssecurity=getpass("Own ssecurity (POST secret, not cookie): "),
                            another_service_token=getpass("Own yetAnotherServiceToken cookie: ")
                            if args.with_another_token else "")
    if not isinstance(answer, dict) or answer.get("code") != 0 or not isinstance(answer.get("result"), dict):
        raise ValueError("API rejected query; session may have expired; response withheld")
    result = answer["result"]
    version = result.get("version", result.get("version_name"))
    known = version == "4.5.6_1409" and str(result.get("md5", "")).lower() == OTA_MD5
    links = list(dict.fromkeys(urls(result)))
    print(json.dumps({"known_1409_metadata": known, "official_cdn_candidates": len(links),
                      "signed_urls_printed": False, "firmware_installation_sent": False}))
    if args.download:
        if not known or len(links) != 1:
            raise ValueError("Expected exact known 1409 metadata and one official CDN URL")
        download(links[0], args.out)


if __name__ == "__main__":
    try:
        main()
    except HTTPError as error:
        print(f"STOP: HTTP {error.code}; URL and response hidden", file=sys.stderr)
        raise SystemExit(2)
    except Exception as error:
        # Never print urllib exception strings: they may contain a signed URL.
        print("STOP: " + type(error).__name__ + "; private details withheld. See docs/FIRMWARE.md", file=sys.stderr)
        raise SystemExit(2)
````

## `tools/verify_ota.py`

Original source path: `tools/verify_ota.py` (full listing below).

````python
"""Offline verification of the known, unmodified D103CN 4.5.6_1409 OTA."""
import argparse
import json
from pathlib import Path
import sys
import zipfile

sys.dont_write_bytecode = True
from common import OTA_SIZE, OTA_MD5, OTA_SHA256, digest


def verify(path: Path) -> dict:
    checks = {
        "size": path.stat().st_size == OTA_SIZE,
        "md5": digest(path, "md5") == OTA_MD5,
        "sha256": digest(path) == OTA_SHA256,
        "zip": zipfile.is_zipfile(path),
    }
    if checks["zip"]:
        with zipfile.ZipFile(path) as archive:
            checks["members"] = sorted(archive.namelist()) == ["random_signed", "update.img_enc"]
    return {"version": "4.5.6_1409", "checks": checks, "passed": all(checks.values()),
            "firmware_installed": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path)
    args = parser.parse_args()
    result = verify(args.file)
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result["passed"] else 1)
````
