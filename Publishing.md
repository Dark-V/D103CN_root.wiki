# Publishing on GitHub

English | [Русский](https://github.com/Dark-V/D103CN_root/wiki/Publishing-ru)

Publish **only this repository's contents**, not the parent research workspace. Tools deliberately create private installer archives and backups outside the repository so they cannot be swept up by Upload files.

```powershell
py -3 tools/validate_release.py
```

Expect `PASS`. Checks cover the public file allowlist, hashes, Python syntax, local Markdown links, ARM ELF properties, and indicators of personal data. This assists publication hygiene; it is not a guarantee against every possible secret or a hardware test.

To create a ZIP copy of the public bundle, choose an output path outside the repository:

```powershell
py -3 tools/make_public_zip.py --out ../D103CN-public.zip
```

After intentional source/documentation changes, review the diff and rerun checks, then refresh the manifest with `py -3 tools/validate_release.py --write-manifest`. This flag cannot bypass binary hash pins. The manifest provides integrity checks, not a trusted publisher's signature.

Do not add HAR/cookies, `.ssh`, client private/public authorization keys, generated host keys, Wi-Fi configurations, serial/DID/miio tokens, NAND dumps/maps, factory OTA/rootfs/U-Boot, or personal before/candidate/receipt files. The original upstream Dropbear source archive may contain publicly known test keys/vectors; never use them as real credentials. That archive is included with its exact upstream hash, not taken from the device's working data directory.

For manual uploads, include the documents, `tools`, `fel`, `research`, `ssh`, `licenses`, `third_party`, `release.json`, manifest, and dotfiles. Do not add a generated personalized SSH archive. Retain third-party licenses.

Using Git from the repository root (run by the publisher):

```powershell
git init -b main
git add .
git diff --cached --stat
git status --short
# Review staged files before committing. Then:
git commit -m "Publish experimental D103CN FEL research and SSH addon"
# Create YOUR OWN empty GitHub repository and insert its URL:
git remote add origin https://github.com/YOUR_ACCOUNT/YOUR_REPOSITORY.git
git push -u origin main
```

Do not describe this bundle as a verified mass-deployment one-click root or full unbricking solution. Those claims require a portable first-stage FEL installer and acceptance testing on a second device. Keep the release limitations clear: one tested board/firmware, first SSH login verified, separate reboot confirmation pending.

A sanitized compatibility report may include model, board revision, firmware, FEL SoC, NAND ID, `id` output, connection method, and normal-reboot outcome. Exclude MAC, serial, DID, personal LAN IPs, tokens, and dump files.
