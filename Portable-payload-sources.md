# Portable v2: sources and offline checks

This is the development snapshot for the minimal public runtime. v1 root was demonstrated on one device; **the new native worker/writer ABI v2 has not been hardware-tested**.

Runtime modules are included as readable source strings in `Release/exploit.py`; `Release/payload.json` holds their native sections and reconstruction profile, not proprietary factory code. The per-device plan is created from the owner's actual files. No fixed target sector or personal page is bundled.

The helper scripts below document the original workspace build/check process; their paths reference local captured artifacts and are not end-user installation commands. Use the main README for installation.

## Offline evidence

Only parsing of actual saved bytes, compilation/ELF inspection and shell/Python syntax checks were used. No CPU/NAND emulator, fabricated media, USB access or ARM execution was used. The two logical captures are from the **same** physical unit, not two devices. Native readback is not an independent full restore proof.

### d103_portable_factory_check_20261021.json

```json
{
  "passed": true,
  "factory_components_matched": 3,
  "DDR_sections_matched": 5,
  "source": "existing physical capture",
  "USB_opened": false,
  "emulation_run": false,
  "firmware_executed": false
}
```

### d103_public_payload_checks_20261021.json

```json
{
  "passed": true,
  "public_entrypoint_sha256": "d262589e62ed353b94da97e22ea2024418449861aff917555cb37eba924a1df1",
  "payload_sha256": "4ba56f8348d23b14c59b59c6395ba682ca037ee8a8abbaa85b686c6a20254364",
  "public_files": 9,
  "real_captures": [
    {
      "real_capture": "d103_nftl_20261020_fel0828",
      "metadata_pages": 46,
      "matched": true
    },
    {
      "real_capture": "d103_nftl",
      "metadata_pages": 124,
      "matched": true
    }
  ],
  "own_factory_inputs_loaded": true,
  "factory_ELF_required": false,
  "hardware_verified_v2": false,
  "USB_opened": false,
  "emulation_run": false,
  "firmware_executed": false
}
```

### d103_resume_approval_checks_20261021.json

```json
{
  "passed": true,
  "real_saved_capture_checks": [
    {
      "actual_saved_pages": 128,
      "prefix_hash_verified": true,
      "sample_batches_bounded": 16,
      "source_unchanged": true
    },
    {
      "actual_saved_pages": 131072,
      "prefix_hash_verified": true,
      "sample_batches_bounded": 32,
      "source_unchanged": true
    }
  ],
  "noninteractive_approval_refused": true,
  "approval_before_USB_and_consumed_marker": true,
  "hardware_resume_tested": false,
  "NAND_write_tested": false,
  "USB_opened": false,
  "emulation_run": false
}
```

### d103_partial_factory_checks_20261021.json

```json
{
  "passed": true,
  "physical_prefix_pages": 4096,
  "matched_factory_files": 5,
  "input_is_actual_saved_capture_prefix": true,
  "source_unchanged": true,
  "partial_requires_explicit_authorization": true,
  "append_function_preserved_real_prefix": true,
  "verified_pages_after_append": 4104,
  "USB_opened": false,
  "ARM_executed": false,
  "emulation_run": false
}
```

## Changes found by static comparison

- The v2 worker originally omitted VERIFY/VERIFY_SPARE buffer guard initialization; it is now restored to match the paired callback contract.
- TOC1 contains a certificate and binary with the same u-boot name; the extractor now selects the binary item kind.
- Standard bchlib cannot initialize BCH80. The included standalone GF/Berlekamp-Massey/Chien decoder corrected both saved TOC0 copies; each full result matches the pinned original SHA256.
- Config assignment bytes, inode size and neighbors are preserved; inode/data allocation bits and journal aliasing are checked before constructing the candidate.

## Source listings

### work/d103_portable/filesystem.py

SHA256: `fc46a702d8ec5f7856608b09855e9ccec9c8af84cb5fc8c44f94159b6a925a08`

```python
"""Pure ext4/JBD2 parsing of captured bytes. No USB, emulator or disk writes."""

from __future__ import annotations

import hashlib

import struct

import zlib

from dataclasses import dataclass

MAGIC = 0xc03b3998

# Parser provenance: inspect_fresh_ext4.py SHA256=d744dbbf0704f87d9105aa4b468347fb7804c378eac6719cb7c8a4b41c5d06c0

class Invalid(ValueError):
    pass

def u16(data, off):
    return struct.unpack_from('<H', data, off)[0]

def u32(data, off):
    return struct.unpack_from('<I', data, off)[0]

class Snapshot:
    def __init__(self, data, mapping):
        self.data, self.mapping, self.touched = data, mapping, set()
        self.partition_bounded_by_capture = False

    def read(self, offset, size):
        if offset < 0 or size < 0 or offset + size > len(self.data):
            raise Invalid('read outside captured logical image')
        pages = set(range(offset // 4096, (offset + size + 4095) // 4096)) if size else set()
        absent = pages - self.mapping
        if absent:
            raise Invalid('unmapped logical page: ' + str(min(absent)))
        self.touched.update(pages)
        return self.data[offset:offset + size]

    def partition(self, name):
        copies = []
        for first in (0, 4, 8, 12):
            try:
                raw = self.read(first * 4096, 16384)
            except Invalid:
                continue
            if raw[8:16] != b'softw411' or zlib.crc32(raw[4:]) != u32(raw, 0):
                continue
            count = u32(raw, 24)
            if count > (len(raw) - 32) // 128:
                raise Invalid('invalid sunxi partition count')
            layout = []
            for n in range(count):
                off = 32 + n * 128
                ah, al, lh, ll = struct.unpack_from('<4I', raw, off)
                label = raw[off + 32:off + 48].split(b'\0')[0].decode('ascii')
                layout.append((label, ((ah << 32) | al) * 512, ((lh << 32) | ll) * 512))
            copies.append(layout)
        if not copies or any(c != copies[0] for c in copies):
            raise Invalid('no CRC-valid agreeing sunxi partition table')
        matches = [p for p in copies[0] if p[0] == name]
        if len(matches) != 1:
            raise Invalid('missing/ambiguous/boundless partition')
        _, start, size = matches[0]
        if not size:
            # The factory last UDISK entry extends to the media end. A sparse
            # reconstruction does not prove that end, so use ONLY the captured
            # image as a read bound and label it explicitly, never as capacity.
            if matches[0] != copies[0][-1] or name != 'UDISK' or start >= len(self.data):
                raise Invalid('unbounded non-final partition')
            size = len(self.data) - start
            self.partition_bounded_by_capture = True
        if start + size > len(self.data):
            raise Invalid('partition exceeds logical reconstruction')
        return start, size, len(copies)

@dataclass(frozen=True)
class Inode:
    number: int
    offset: int
    raw: bytes
    mode: int
    size: int
    flags: int

class Ext4:
    def __init__(self, snapshot, start, size):
        self.snapshot, self.start, self.size = snapshot, start, size
        sb = self.read(1024, 1024)
        if u16(sb, 56) != 0xef53:
            raise Invalid('bad ext4 magic')
        log = u32(sb, 24)
        if log > 2:
            raise Invalid('unsupported ext4 block size')
        self.bs = 1024 << log
        self.blocks, self.inodes = u32(sb, 4), u32(sb, 0)
        self.first, self.bpg, self.ipg = u32(sb, 20), u32(sb, 32), u32(sb, 40)
        self.isize = u16(sb, 88)
        self.compat, self.incompat, self.rocompat = (u32(sb, i) for i in (92, 96, 100))
        # Narrow captured layout only; no 64bit, inline, encryption, bigalloc,
        # metadata_csum or external journal guesses.
        if self.incompat & ~0x246 or self.rocompat & ~0x7f:
            raise Invalid('unsupported filesystem feature flags')
        if (not self.blocks or self.blocks * self.bs > size or not self.ipg or
                not self.bpg or not self.inodes or self.isize < 128 or
                self.isize > self.bs or self.isize & (self.isize - 1) or
                self.first != (1 if self.bs == 1024 else 0)):
            raise Invalid('invalid ext4 geometry')
        self.journal_ino, self.journal_dev = u32(sb, 224), u32(sb, 228)
        self.dirty = bool(self.incompat & 4)
        self.state = u16(sb, 58)

    def read(self, offset, size):
        if offset < 0 or size < 0 or offset + size > self.size:
            raise Invalid('read outside partition')
        return self.snapshot.read(self.start + offset, size)

    def block(self, number):
        if not self.first <= number < self.blocks:
            raise Invalid('invalid filesystem block')
        return self.read(number * self.bs, self.bs)

    def inode(self, number):
        if not 1 <= number <= self.inodes:
            raise Invalid('invalid inode number')
        group, index = divmod(number - 1, self.ipg)
        if group >= (self.blocks - self.first + self.bpg - 1) // self.bpg:
            raise Invalid('inode group outside filesystem')
        gd = self.read((self.first + 1) * self.bs + group * 32, 32)
        table = u32(gd, 8)
        if not self.first <= table < self.blocks:
            raise Invalid('invalid inode table')
        off = table * self.bs + index * self.isize
        if off + self.isize > self.blocks * self.bs:
            raise Invalid('inode table extends outside filesystem')
        raw = self.read(off, self.isize)
        mode, flags = u16(raw, 0), u32(raw, 32)
        if flags & (0x800 | 0x10000000 | 0x40000000):
            raise Invalid('unsupported encrypted/inline/casefold inode')
        size = u32(raw, 4) | (u32(raw, 108) << 32)
        if size > 64 * 1024 * 1024:
            raise Invalid('inspection file size limit exceeded')
        return Inode(number, off, raw, mode, size, flags)

    def map_block(self, inode, logical):
        if logical < 0 or logical * self.bs >= inode.size:
            raise Invalid('file block outside inode size')
        if inode.flags & 0x80000:
            node, expected, seen = inode.raw[40:100], None, set()
            lower, upper = 0, 1 << 32
            while True:
                magic, entries, maximum, depth = struct.unpack_from('<4H', node)
                if (magic != 0xf30a or depth > 5 or entries > maximum or
                        maximum > (len(node) - 12) // 12 or
                        expected is not None and depth != expected):
                    raise Invalid('invalid extent node')
                keys = [u32(node, 12 + i * 12) for i in range(entries)]
                if (keys != sorted(set(keys)) or any(not lower <= k < upper for k in keys)):
                    raise Invalid('unordered/out-of-range extent keys')
                if not depth:
                    end = lower
                    selected = None
                    for i, key in enumerate(keys):
                        off = 12 + i * 12
                        encoded = u16(node, off + 4)
                        length = encoded if encoded <= 32768 else encoded - 32768
                        physical = u32(node, off + 8) | (u16(node, off + 6) << 32)
                        if (not length or key < end or key + length > upper or
                                physical < self.first or physical + length > self.blocks):
                            raise Invalid('invalid/overlapping extent')
                        end = key + length
                        if key <= logical < end:
                            selected = None if encoded > 32768 else physical + logical - key
                    return selected
                candidates = [i for i, key in enumerate(keys) if key <= logical]
                if not candidates:
                    return None
                i = candidates[-1]
                lower = keys[i]
                upper = keys[i + 1] if i + 1 < entries else upper
                off = 12 + i * 12
                physical = u32(node, off + 4) | (u16(node, off + 8) << 32)
                if physical in seen:
                    raise Invalid('cyclic extent tree')
                seen.add(physical)
                node, expected = self.block(physical), depth - 1
        pointers = struct.unpack_from('<15I', inode.raw, 40)
        if logical < 12:
            physical = pointers[logical]
        else:
            relative, per = logical - 12, self.bs // 4
            for depth in (1, 2, 3):
                if relative < per ** depth:
                    physical = pointers[11 + depth]
                    for level in range(depth, 0, -1):
                        if not physical:
                            return None
                        index, relative = divmod(relative, per ** (level - 1))
                        physical = u32(self.block(physical), index * 4)
                    break
                relative -= per ** depth
            else:
                raise Invalid('traditional block map capacity exceeded')
        if physical and not self.first <= physical < self.blocks:
            raise Invalid('invalid data block pointer')
        return physical or None

    def file_read(self, inode, offset=0, size=None):
        size = inode.size - offset if size is None else size
        if offset < 0 or size < 0 or offset + size > inode.size:
            raise Invalid('read outside file')
        result = bytearray()
        while len(result) < size:
            at = offset + len(result)
            number, within = divmod(at, self.bs)
            physical = self.map_block(inode, number)
            data = self.block(physical) if physical is not None else bytes(self.bs)
            result.extend(data[within:within + min(size - len(result), self.bs - within)])
        return bytes(result)

    def lookup(self, path):
        parts = path.split('/')
        if not path.startswith('/') or any(p in ('.', '..') for p in parts):
            raise Invalid('expected absolute normalized filesystem path')
        current = self.inode(2)
        for name in (p.encode('utf-8') for p in parts if p):
            if current.mode & 0xf000 != 0x4000:
                raise Invalid('non-directory or symlink in path; not followed')
            if len(name) > 255 or current.size % self.bs:
                raise Invalid('invalid name or directory size')
            matches = []
            for at in range(0, current.size, self.bs):
                data = self.file_read(current, at, self.bs)
                pos = 0
                while pos < self.bs:
                    if pos + 8 > self.bs:
                        raise Invalid('truncated directory record')
                    ino, length = u32(data, pos), u16(data, pos + 4)
                    namelen = data[pos + 6] if self.incompat & 2 else u16(data, pos + 6)
                    if length < 8 or length % 4 or pos + length > self.bs or namelen > min(255, length - 8):
                        raise Invalid('invalid directory record')
                    if ino and data[pos + 8:pos + 8 + namelen] == name:
                        matches.append(ino)
                    pos += length
            if len(matches) != 1:
                raise Invalid('path component missing or duplicated')
            current = self.inode(matches[0])
        return current

    def journal(self):
        if not self.compat & 4:
            return {'present': False, 'replayed': False}
        if self.journal_dev or not self.journal_ino:
            raise Invalid('external/missing journal not supported')
        inode = self.inode(self.journal_ino)
        if inode.mode & 0xf000 != 0x8000:
            raise Invalid('journal inode is not regular')
        raw = self.file_read(inode, 0, 1024)
        fields = struct.unpack_from('>12I', raw)
        magic, kind, _, blocksize, maximum, first, sequence, start, error, compat, incompat, rocompat = fields
        if (magic != 0xc03b3998 or kind not in (3, 4) or blocksize != self.bs or
                not 0 < first < maximum or maximum * blocksize > inode.size or
                start and not first <= start < maximum):
            raise Invalid('invalid journal superblock')
        return {'present': True, 'inode': inode.number, 'bytes': inode.size,
                'superblock_sha256': hashlib.sha256(raw).hexdigest(),
                'version': kind - 2, 'block_size': blocksize, 'maxlen': maximum,
                'first': first, 'sequence': sequence, 'start': start, 'errno': error,
                'feature_compat': hex(compat), 'feature_incompat': hex(incompat),
                'feature_ro_compat': hex(rocompat), 'replayed': False,
                'active_log_indicated': start != 0}

# Parser provenance: inspect_jbd2_log.py SHA256=8c4c36a0dfbfa770e3d154f4c9556d3201671aadfe42e26bac5ac4690a09d405

def scan(read_block, *, first, maximum, start, sequence, block_size,
         filesystem_blocks, uuid):
    if (not 0 < first < maximum or block_size not in (1024, 2048, 4096) or
            len(uuid) != 16 or not 0 <= sequence <= 0xffffffff or
            start and not first <= start < maximum):
        raise Invalid('invalid journal scan geometry')
    if not start:
        return [], {}, {'reason': 'clean_journal_start_zero', 'blocks_scanned': 0,
                        'uncommitted_tags_discarded': 0, 'uuid_mismatches': 0,
                        'revoked_payloads': 0}
    position, consumed, mismatches = start, 0, 0
    transactions, tags, revokes = [], [], []
    descriptor_count = revoke_count = 0
    def take():
        nonlocal position, consumed
        if consumed >= maximum - first:
            raise Invalid('journal traversal wrapped into already visited log')
        at = position
        raw = read_block(at)
        if len(raw) != block_size:
            raise Invalid('short journal block')
        position += 1
        if position == maximum: position = first
        consumed += 1
        return at, raw
    while True:
        log_at, raw = take()
        magic, kind, serial = struct.unpack_from('>3I', raw)
        if magic != MAGIC or serial != sequence:
            stop = 'magic_boundary' if magic != MAGIC else 'sequence_boundary'
            boundary_at = log_at
            break
        if kind == 1:
            descriptor_count += 1
            offset, entries = 12, []
            while True:
                if offset + 8 > block_size:
                    raise Invalid('descriptor has no bounded LAST_TAG')
                target, reserved, flags = struct.unpack_from('>IHH', raw, offset)
                offset += 8
                # DELETED is not approximated. Old recovery ignores this bit;
                # this inspector deliberately rejects that untested layout.
                if flags & ~0xb or reserved or not 0 <= target < filesystem_blocks:
                    raise Invalid('unsupported tag flags/checksum or target block')
                if not flags & 2:
                    if offset + 16 > block_size:
                        raise Invalid('descriptor UUID outside block')
                    if raw[offset:offset + 16] != uuid: mismatches += 1
                    offset += 16
                entries.append((target, flags))
                if flags & 8: break
            for target, flags in entries:
                data_at, payload = take()
                if flags & 1:
                    # Undo the journal's escaped leading magic in RAM only.
                    if payload[:4] != bytes(4):
                        raise Invalid('escaped payload has nonzero leading word')
                    payload = struct.pack('>I', MAGIC) + payload[4:]
                tags.append((target, data_at, flags, payload))
        elif kind == 5:
            revoke_count += 1
            used = struct.unpack_from('>I', raw, 12)[0]
            if not 16 <= used <= block_size or used % 4:
                raise Invalid('invalid revoke byte count')
            values = list(struct.unpack_from('>' + 'I' * ((used - 16) // 4), raw, 16))
            if any(v >= filesystem_blocks for v in values):
                raise Invalid('revoke target outside filesystem')
            revokes.extend(values)
        elif kind == 2:
            # Feature-compatible checksum is disabled by the caller. Reject
            # unexpected checksum-bearing commits instead of trusting them.
            if any(raw[12:16]) or any(raw[16:48]):
                raise Invalid('unexpected commit checksum fields')
            transactions.append({'sequence': sequence, 'commit_log_block': log_at,
                                 'descriptors': descriptor_count, 'revoke_records': revoke_count,
                                 'tags': tags, 'revokes': revokes})
            tags, revokes = [], []
            descriptor_count = revoke_count = 0
            sequence = (sequence + 1) & 0xffffffff
        else:
            raise Invalid('unsupported record type in active transaction')
    # Work in transaction order, avoiding signed/wrapped tid comparisons.
    latest_revoke = {}
    for index, transaction in enumerate(transactions):
        for target in transaction['revokes']: latest_revoke[target] = index
    candidate, revoked = {}, 0
    for index, transaction in enumerate(transactions):
        for target, log_at, flags, body in transaction['tags']:
            if latest_revoke.get(target, -1) >= index:
                revoked += 1
            else:
                candidate[target] = body
    return transactions, candidate, {
        'reason': stop, 'next_sequence': sequence, 'boundary_log_block': boundary_at,
        'blocks_scanned': consumed, 'uncommitted_tags_discarded': len(tags),
        'uncommitted_revokes_discarded': len(revokes), 'uuid_mismatches': mismatches,
        'revoked_payloads': revoked}

def analyze(fs):
    journal = fs.journal()
    if (not journal.get('present') or journal['version'] != 2 or journal['errno'] or
            int(journal['feature_compat'], 16) or int(journal['feature_ro_compat'], 16) or
            int(journal['feature_incompat'], 16) & ~1):
        raise Invalid('journal features outside narrow inspected format')
    inode = fs.inode(journal['inode'])
    # Holes in a journal are corruption, not zero-filled end-of-log boundaries.
    def read_block(at):
        physical = fs.map_block(inode, at)
        if physical is None: raise Invalid('journal contains a hole/unwritten extent')
        return fs.block(physical)
    sb = read_block(0)
    transactions, candidate, stop = scan(
        read_block, first=journal['first'], maximum=journal['maxlen'],
        start=journal['start'], sequence=journal['sequence'], block_size=fs.bs,
        filesystem_blocks=fs.blocks, uuid=sb[48:64])
    if not int(journal['feature_incompat'], 16) & 1 and any(t['revokes'] for t in transactions):
        raise Invalid('revoke records without journal revoke feature')
    # Candidate targets must not modify the journal's own storage.
    journal_blocks = {fs.map_block(inode, i) for i in range(journal['maxlen'])}
    if None in journal_blocks or len(journal_blocks)!=journal['maxlen'] or set(candidate) & journal_blocks:
        raise Invalid('journal hole or self-targeting replay record')
    report = {'journal': journal, 'scan_stop': stop,
              'committed_transaction_count': len(transactions),
              'candidate_block_count': len(candidate),
              'transactions': [{'sequence': t['sequence'], 'commit_log_block': t['commit_log_block'],
                                'descriptors': t['descriptors'], 'tag_count': len(t['tags']),
                                'revoke_records': t['revoke_records'], 'revoke_count': len(t['revokes'])}
                               for t in transactions],
              'candidate_blocks': []}
    for number, body in sorted(candidate.items()):
        original = fs.block(number)
        report['candidate_blocks'].append({'filesystem_block': number,
                                           'source_sha256': hashlib.sha256(original).hexdigest(),
                                           'candidate_sha256': hashlib.sha256(body).hexdigest(),
                                           'would_change': original != body})
    return report, candidate

class CandidateView(Snapshot):
    """Immutable base plus RAM-only replacement blocks, no reset/clean marking."""
    def __init__(self, base, start, block_size, candidate):
        super().__init__(base.data, base.mapping)
        self.base, self.start, self.bs = base, start, block_size
        self.candidate = candidate

    def read(self, offset, size):
        # Require original media coverage too, even when a candidate could fill
        # a hole. This is intentionally stricter than actual journal recovery.
        result = bytearray(self.base.read(offset, size))
        lo = max(0, (offset - self.start) // self.bs)
        hi = max(0, (offset + size - self.start + self.bs - 1) // self.bs)
        for number in range(lo, hi):
            body = self.candidate.get(number)
            if body is None: continue
            if len(body) != self.bs: raise Invalid('invalid candidate block length')
            at = self.start + number * self.bs
            left, right = max(at, offset), min(at + self.bs, offset + size)
            if left < right: result[left - offset:right - offset] = body[left - at:right - at]
        return bytes(result)
```

### work/d103_portable/planner.py

SHA256: `f790a1c7c82072289d4deab1bf8c39ddc6507e43ecb7bec6a69bc020f1e1f837`

```python
"""Device-specific same-size UART plan from an ECC-verified logical capture.

This parses real captured bytes. It never emulates a CPU, opens USB, mounts,
replays a journal onto disk, changes an inode or writes a source image.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re

from filesystem import Snapshot, Ext4, Invalid, CandidateView, analyze, u16, u32

COMMAND = b'sh<>/dev/ttyS0>&0&\n'
REQUIRED = {b'vendor', b'model', b'mac', b'mjac_i2c', b'mjac_gpio'}


def sha(body):
    return hashlib.sha256(body).hexdigest()


def uart_candidate(original):
    if not original or len(original) > 4096 or not original.endswith(b'\n'):
        raise Invalid('config must be bounded and newline-terminated')
    if any(byte < 32 and byte != 10 or byte > 126 for byte in original):
        raise Invalid('unsupported config encoding/control bytes')
    assignments, values = [], {}
    for line in original.splitlines():
        if not line or line.startswith(b'#'):
            continue
        if not re.fullmatch(rb'[a-z_][a-z0-9_]*=[A-Za-z0-9_./:-]+', line):
            raise Invalid('unexpected commands, existing hook or config syntax')
        key, value = line.split(b'=', 1)
        if key not in REQUIRED or key in values:
            raise Invalid('unexpected/duplicate configuration key')
        values[key] = value
        assignments.append(line)
    if set(values) != REQUIRED or values[b'vendor'] != b'dreame' or values[b'model'] != b'xiaomi.vacuum.d103cn':
        raise Invalid('not the expected D103CN/MJAC configuration')
    if not re.fullmatch(rb'(?:[A-Fa-f0-9]{2}:){5}[A-Fa-f0-9]{2}', values[b'mac']):
        raise Invalid('invalid original MAC')
    if not values[b'mjac_i2c'].startswith(b'/dev/') or not values[b'mjac_gpio'].startswith(b'/sys/'):
        raise Invalid('unexpected MJAC paths')
    candidate = b'\n'.join(assignments) + b'\n' + COMMAND
    slack = len(original) - len(candidate)
    if slack < 0:
        raise Invalid('no room for a same-size hook; inode growth is NOT implemented')
    if slack == 1:
        candidate += b'\n'
    elif slack >= 2:
        candidate += b'#' + b' ' * (slack - 2) + b'\n'
    if len(candidate) != len(original):
        raise Invalid('same-size invariant failed')
    after_assignments = [line for line in candidate.splitlines() if b'=' in line and not line.startswith(b'#')]
    if after_assignments != assignments:
        raise Invalid('factory assignments changed')
    return candidate


class LiveSnapshot(Snapshot):
    """Bounded, cached reads from a real logical reader; never fills missing pages."""
    class Length:
        def __init__(self, size):
            self.size = size

        def __len__(self):
            return self.size

    def __init__(self, read_page, sectors):
        if not isinstance(sectors, int) or sectors <= 0 or sectors % 8:
            raise Invalid('invalid live logical capacity')
        super().__init__(self.Length(sectors * 512), set())
        self.read_page, self.cache = read_page, {}

    def read(self, offset, size):
        if offset < 0 or size < 0 or offset + size > len(self.data):
            raise Invalid('live logical read outside capacity')
        result = bytearray()
        while len(result) < size:
            position = offset + len(result)
            number, within = divmod(position, 4096)
            if number not in self.cache:
                body = self.read_page(number * 8)
                if not isinstance(body, bytes) or len(body) != 4096:
                    raise Invalid('short/non-byte logical read; no zero filling')
                self.cache[number] = body
                self.mapping.add(number)
            self.touched.add(number)
            count = min(size - len(result), 4096 - within)
            result.extend(self.cache[number][within:within + count])
        return bytes(result)


def make_plan(data, manifest):
    if (len(data) % 4096 or not data or sha(data) != manifest.get('logical_snapshot_sha256')
            or 'ecc_failures' not in manifest or manifest['ecc_failures'] != []):
        raise Invalid('snapshot hash/geometry/ECC evidence missing or invalid')
    mapping = manifest.get('mapping')
    if not isinstance(mapping, dict) or not mapping:
        raise Invalid('logical mapping evidence is required')
    mapped = {int(page) for page in mapping}
    if any(page < 0 or (page + 1) * 4096 > len(data) for page in mapped):
        raise Invalid('mapping outside captured image')
    return _make_plan(Snapshot(data, mapped), sha(data))


def make_live_plan(read_page, sectors):
    return _make_plan(LiveSnapshot(read_page, sectors), None)


def _make_plan(capture, snapshot_sha256):
    start, bound, copies = capture.partition('UDISK')
    fs = Ext4(capture, start, bound)
    journal, replay = analyze(fs)
    # Legacy JBD2 descriptor tag UUID is not compared by Linux 4.9 recovery;
    # count_tags/do_one_pass skip it. It is NOT the journal superblock UUID.
    # Record this observation, do not invent a mount/replay rejection here.
    # Source: https://github.com/torvalds/linux/blob/v4.9/fs/jbd2/recovery.c
    recovered = Ext4(CandidateView(capture, start, fs.bs, replay), start, bound)
    path = '/config/miio/device.conf'
    inode, after_replay = fs.lookup(path), recovered.lookup(path)
    if inode.mode & 0xf000 != 0x8000 or not 0 < inode.size <= fs.bs or u16(inode.raw, 26) != 1:
        raise Invalid('requires one existing regular-file data block')
    if inode.flags & (0x10 | 0x20 | 0x4000):
        raise Invalid('immutable/append-only/journal-data target is unsupported')
    if inode.raw != after_replay.raw or inode.offset != after_replay.offset:
        raise Invalid('target inode changes under the committed journal')
    original = fs.file_read(inode)
    if original != recovered.file_read(after_replay):
        raise Invalid('target contents change under journal recovery')
    block = fs.map_block(inode, 0)
    if block is None or block != recovered.map_block(after_replay, 0) or block in replay:
        raise Invalid('hole or target data block is replayed/remapped')
    # Require allocation bits in both views. Never put a hook into a freed
    # inode/block or the journal's own storage, even if a stale directory points
    # at bytes that look like a config file.
    for view in (fs, recovered):
        group, bit = divmod(inode.number - 1, view.ipg)
        descriptor = view.read((view.first + 1) * view.bs + group * 32, 32)
        bitmap = view.block(u32(descriptor, 4))
        if bit >= len(bitmap) * 8 or not bitmap[bit // 8] & (1 << (bit % 8)):
            raise Invalid('target inode is not allocated')
        group, bit = divmod(block - view.first, view.bpg)
        descriptor = view.read((view.first + 1) * view.bs + group * 32, 32)
        bitmap = view.block(u32(descriptor, 0))
        if bit >= len(bitmap) * 8 or not bitmap[bit // 8] & (1 << (bit % 8)):
            raise Invalid('target data block is not allocated')
        log = view.inode(view.journal_ino)
        if block in {view.map_block(log, i) for i in range(journal['journal']['maxlen'])}:
            raise Invalid('target aliases journal storage')
    candidate = uart_candidate(original)
    block_before = fs.block(block)
    block_after = candidate + block_before[len(candidate):]
    absolute = start + block * fs.bs
    page, offset = divmod(absolute, 4096)
    if len(candidate) > 4096 - offset:
        raise Invalid('target crosses a logical write page')
    before = capture.read(page * 4096, 4096)
    after = before[:offset] + candidate + before[offset + len(candidate):]
    if len(after) != 4096 or after[:offset] != before[:offset] or after[offset + len(candidate):] != before[offset + len(candidate):]:
        raise Invalid('neighbor preservation failed')
    changed_fs = Ext4(CandidateView(capture, start, fs.bs, {block: block_after}), start, bound)
    next_journal, next_replay = analyze(changed_fs)
    if next_journal != journal or next_replay != replay:
        raise Invalid('target edit changes the journal interpretation')
    final_blocks = dict(replay)
    final_blocks[block] = block_after
    final = Ext4(CandidateView(capture, start, fs.bs, final_blocks), start, bound)
    final_inode = final.lookup(path)
    if final_inode.raw != inode.raw or final.file_read(final_inode) != candidate:
        raise Invalid('candidate does not survive the parsed committed journal')
    # Every metadata/journal/directory page used in the decision must be checked
    # against LIVE logical reads before PREPARE/APPLY. File bytes alone are insufficient.
    guards = [{'sector': number * 8, 'sha256': sha(capture.read(number * 4096, 4096))}
              for number in sorted(capture.touched)]
    result = {
        'format': 2, 'target': path, 'logical_sector': page * 8,
        'file_offset': offset, 'original_bytes': len(original), 'candidate_bytes': len(candidate),
        'partition_start_sector': start // 512, 'filesystem_end_sector': (start + fs.blocks * fs.bs) // 512,
        'valid_MBR_copies': copies, 'filesystem_block_size': fs.bs,
        'inode': inode.number, 'inode_offset': inode.offset, 'filesystem_data_block': block,
        'logical_snapshot_sha256': snapshot_sha256,
        'source_kind': 'ecc_verified_reconstruction' if snapshot_sha256 else 'live_native_logical_reads',
        'original_config_sha256': sha(original), 'candidate_config_sha256': sha(candidate),
        'logical_page_before_sha256': sha(before), 'logical_page_candidate_sha256': sha(after),
        'all_original_assignments_preserved': True, 'logical_page_only_file_prefix_changed': True,
        'target_data_block_not_in_current_committed_journal': True,
        'target_inode_identical_before_after_RAM_recovery': True, 'modeled_edit_and_recovery_commute': True,
        'live_guard_pages': guards, 'live_guards_verified': False,
        'journal_tag_uuid_observations': journal['scan_stop']['uuid_mismatches'],
        'journal_tag_uuid_is_not_a_recovery_identity_check': True,
        'requires_dynamic_payload_abi': 2, 'hardware_write_authorized': False,
        'USB_opened': False, 'emulation_run': False, 'source_modified': False,
        'inode_size_changed': False, 'journal_written': False,
        'warning': 'PRIVATE pages contain this device\'s values and neighboring data. Never publish.',
    }
    result['guard_set_sha256'] = sha(json.dumps(guards, sort_keys=True, separators=(',', ':')).encode('ascii'))
    return result, before, after


def generate(snapshot, output):
    if output.exists():
        raise Invalid('preserve previous plans; choose a new output directory')
    raw = snapshot.read_bytes()
    manifest = json.loads(snapshot.with_suffix('.json').read_text(encoding='utf-8'))
    result, before, after = make_plan(raw, manifest)
    if sha(snapshot.read_bytes()) != result['logical_snapshot_sha256']:
        raise Invalid('source changed while planning')
    output.mkdir(parents=True, exist_ok=False)
    (output / 'before.bin').write_bytes(before)
    (output / 'after.bin').write_bytes(after)
    (output / 'plan.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    (output / '.gitignore').write_text('*\n', encoding='ascii')
    return {key: result[key] for key in ('logical_sector', 'file_offset', 'original_bytes', 'inode', 'USB_opened', 'emulation_run')}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--snapshot', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(generate(args.snapshot, args.out), indent=2))
```

### work/d103_portable/transport.py

SHA256: `a9b3470a5dbb3261df6f3b28b769755502ac15870357964ff6b02508144475ae`

```python
"""Bounded FEL transport. USB imported only by an explicit connection."""

from __future__ import annotations

import ctypes

import hashlib

import json

import os

from pathlib import Path

import struct

from datetime import datetime, timedelta, timezone

HERE = Path(__file__).resolve().parent

SESSION = 0x4b570000

def sha(data):
    return hashlib.sha256(data).hexdigest()

def pin(path, digest):
    body = path.read_bytes()
    if sha(body) != digest:
        raise ValueError('Pinned input differs: ' + path.name)
    return body

def private(path):
    path = path.expanduser().resolve()
    if path == HERE or HERE in path.parents:
        raise ValueError('Private inputs/sessions must be OUTSIDE this repository')
    return path

def checksum(body):
    value = 2166136261
    for byte in body:
        value = ((value ^ byte) * 16777619) & 0xffffffff
    return value

def inspect_prefix(raw):
    """Validate every saved byte/chunk; a partial prefix is not a full backup."""
    expected, batches, digest = 0, 0, hashlib.sha256()
    with raw.open('rb') as data, raw.with_suffix(raw.suffix + '.hashes.jsonl').open() as journal:
        for line in journal:
            item = json.loads(line)
            if (type(item['first']) is not int or type(item['count']) is not int or
                    item['first'] != expected or not 1 <= item['count'] <= 8):
                raise ValueError('Backup journal gap/overlap')
            body = data.read(item['count'] * 2176)
            if len(body) != item['count'] * 2176 or sha(body) != item['sha256']:
                raise ValueError('Backup hash differs')
            digest.update(body)
            expected += item['count']
            batches += 1
            if expected > 131072:
                raise ValueError('Backup exceeds media')
        if data.read(1):
            raise ValueError('Unjournaled backup bytes; preserve files and inspect, do not overwrite')
    return {'pages_captured': expected, 'bytes': expected * 2176, 'batches': batches,
            'sha256': digest.hexdigest(), 'complete': expected == 131072}


def verify_backup(receipt, fresh=True, allow_partial=False):
    record = json.loads(receipt.read_text(encoding='utf-8'))
    if record.get('fresh_fel_acquisition') is not True:
        raise ValueError('Own physical FEL capture receipt required')
    raw = Path(record['raw_file']).resolve()
    if raw.parent != receipt.resolve().parent:
        raise ValueError('Backup/receipt must be colocated')
    geometry = json.loads(raw.with_suffix(raw.suffix + '.range.json').read_text())
    if geometry != {'first': 0, 'pages': 131072, 'stride': 2176, 'id': '98da901576160800'}:
        raise ValueError('Wrong NAND geometry')
    found = inspect_prefix(raw)
    if not found['pages_captured']:
        raise ValueError('Capture has no verified pages')
    if record.get('sha256') is not None and found['sha256'] != record['sha256']:
        raise ValueError('Backup receipt hash differs')
    if record.get('complete') is True and not found['complete']:
        raise ValueError('Receipt claims full backup but data is partial')
    if not found['complete'] and not allow_partial:
        raise ValueError('Backup is partial; resume it or explicitly use --accept-partial-backup')
    start = datetime.fromisoformat(record['started_utc'])
    end = datetime.fromisoformat(record.get('completed_utc') or record.get('last_capture_utc') or
                                 record.get('resumed_utc') or record['started_utc'])
    now = datetime.now(timezone.utc)
    if (start.tzinfo is None or end.tzinfo is None or not start <= end <= now or
            fresh and now - start > timedelta(hours=6)):
        raise ValueError('Backup timestamps invalid/stale')
    return raw, found['sha256']

class Fel:
    def __init__(self, ranges):
        # USB dependencies are intentionally imported only for explicit hardware phases.
        import usb1
        import libusb_package
        from usb1 import _libusb1
        if os.name == 'nt':
            _libusb1.loadLibrary(ctypes.WinDLL(str(libusb_package.get_library_path())))
        self.ctx, self.h, self.ranges = usb1.USBContext(), None, ranges
        try:
            devices = [d for d in self.ctx.getDeviceList() if (d.getVendorID(), d.getProductID()) == (0x1f3a, 0xefe8)]
            if len(devices) != 1:
                raise ValueError('Expected exactly one FEL device')
            setting = next(s for s in devices[0].iterSettings() if s.getNumber() == 0 and s.getAlternateSetting() == 0)
            endpoints = [e.getAddress() for e in setting.iterEndpoints() if e.getAttributes() & 3 == 2]
            self.epin = next(e for e in endpoints if e & 0x80)
            self.epout = next(e for e in endpoints if not e & 0x80)
            self.h = devices[0].open()
            self.h.claimInterface(0)
        except BaseException:
            self.close()
            raise

    def close(self):
        try:
            if self.h is not None:
                self.h.releaseInterface(0)
        finally:
            if self.h is not None:
                self.h.close()
            self.ctx.close()

    def send(self, body):
        if self.h.bulkWrite(self.epout, body, timeout=180000) != len(body):
            raise ValueError('Short USB write')

    def recv(self, count):
        result = bytearray()
        while len(result) < count:
            part = self.h.bulkRead(self.epin, count - len(result), timeout=180000)
            if not part:
                raise ValueError('Short USB read')
            result.extend(part)
        return bytes(result)

    def transport(self, mode, value):
        count = len(value) if mode == 0x12 else value
        self.send(struct.pack('<8sIIHI10s', b'AWUC', count, 0x0c000000, mode, count, b''))
        if mode == 0x12:
            self.send(value)
            result = None
        else:
            result = self.recv(count)
        status = self.recv(13)
        if status[:4] != b'AWUS' or status[-1] != 0:
            raise ValueError('USB transport failed; do not retry automatically')
        return result

    def request(self, command, address=0, count=0):
        self.transport(0x12, struct.pack('<4I', command, address, count, 0))

    def status(self):
        if self.transport(0x11, 8) not in (b'\xff\xff' + b'\0' * 6, b'\0' * 8):
            raise ValueError('FEL status failed')

    def version(self):
        self.request(1)
        body = self.transport(0x11, 32)
        self.status()
        if body[:8] != b'AWUSBFEX' or struct.unpack_from('<I', body, 8)[0] != 0x00175500:
            raise ValueError('Wrong FEL SoC')

    def read(self, address, count):
        extra = [(0, 0xc000), (0x36000, 0x36500), (0x40010000, 0x40010400),
                 (0x4b540000, 0x4b548080), (0x4b54a000, 0x4b54b030),
                 (0x4b550000, 0x4b555080), (SESSION, SESSION + 64)]
        if count <= 0 or not any(lo <= address < address + count <= hi for lo, hi in self.ranges + extra):
            raise ValueError('Read outside prepared ranges')
        result = bytearray()
        for offset in range(0, count, 32768):
            size = min(32768, count - offset)
            self.request(0x103, address + offset, size)
            result.extend(self.transport(0x11, size))
            self.status()
        return bytes(result)

    def write(self, address, body):
        if not body or not any(lo <= address < address + len(body) <= hi for lo, hi in self.ranges):
            raise ValueError('Write outside prepared ranges')
        for offset in range(0, len(body), 32768):
            part = body[offset:offset + 32768]
            self.request(0x101, address + offset, len(part))
            self.transport(0x12, part)
            self.status()

    def execute(self):
        self.request(0x102, 0x28000)
        self.status()

def dram_sections(raw):
    header = struct.unpack_from('<16sHHIIIIIHHHHHH', raw)
    if header[0][:7] != b'\x7fELF\x01\x01\x01' or header[2] != 40 or header[4] != 0x28000 or header[11] != 40:
        raise ValueError('Wrong DDR ELF')
    images = []
    for i in range(header[12]):
        s = struct.unpack_from('<10I', raw, header[6] + i * 40)
        if not s[2] & 2 or not s[5]:
            continue
        at, count = s[3], s[5]
        if s[1] == 8 or not (at == 0x28000 and count <= 256 or 0x38000 <= at < at + count <= 0x59000):
            raise ValueError('DDR section outside isolated SRAM')
        body = raw[s[4]:s[4] + count]
        if len(body) != count:
            raise ValueError('Truncated DDR section')
        images.append((at, body, 'DDR'))
    return images

def upload(fel, images):
    for at, body, _ in images:
        fel.write(at, body)
        if fel.read(at, len(body)) != body:
            raise ValueError('Uploaded image readback differs')
```

### work/d103_portable/factory.py

SHA256: `5bac08c15fe071e6a5fbb72b69c2e79c40837df5e33ef905651fc4e1d37956e9`

```python
"""Extract pinned factory inputs from the owner's raw NAND capture, offline.

BCH decoding of saved bytes only: no CPU emulation, USB, firmware execution
or source modification. No owner config/page candidate is copied.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import struct

BROM_SHA256 = '3d43859543c8c507b3b995bd6e4583d047c3e577cd803ce3adb3ef19d9beaa0c'


def sha(body):
    return hashlib.sha256(body).hexdigest()


def mask(seed, count=1168):
    def step(s):
        return (s >> 1) | (((s ^ (s >> 1)) & 1) << 14)
    for _ in range(15):
        seed = step(seed)
    result = bytearray()
    for _ in range(count):
        result.append(seed & 255)
        for _ in range(8):
            seed = step(seed)
    return bytes(result)


class BCH80:
    """Binary shortened BCH(14,80), primitive polynomial 0x5803.

    General GF arithmetic + Berlekamp-Massey/Chien search. Bit order matches
    NAND swap_bits=True. No native library, firmware code or CPU emulator.
    """
    def __init__(self):
        self.n = (1 << 14) - 1
        self.exp, self.log = [0] * (2 * self.n), [0] * (self.n + 1)
        value = 1
        for i in range(self.n):
            self.exp[i], self.log[value] = value, i
            value <<= 1
            if value & (1 << 14):
                value ^= 0x5803
        self.exp[self.n:] = self.exp[:self.n]
        generator, seen = 1, set()
        for root in range(1, 161):
            if root in seen:
                continue
            orbit, at = [], root
            while at not in orbit:
                orbit.append(at)
                seen.add(at)
                at = at * 2 % self.n
            coefficients = [1]
            for at in orbit:
                nxt = [0] * (len(coefficients) + 1)
                for j, coefficient in enumerate(coefficients):
                    nxt[j] ^= self.mul(coefficient, self.exp[at])
                    nxt[j + 1] ^= coefficient
                coefficients = nxt
            if any(c not in (0, 1) for c in coefficients):
                raise ValueError('BCH generator field error')
            polynomial = sum(c << j for j, c in enumerate(coefficients))
            product = 0
            while polynomial:
                low = polynomial & -polynomial
                product ^= generator << (low.bit_length() - 1)
                polynomial ^= low
            generator = product
        self.degree = generator.bit_length() - 1
        if not 1100 <= self.degree <= 1120:
            raise ValueError('Unexpected BCH80 degree: ' + str(self.degree))
        self.generator = generator
        self.reverse = bytes(int(f'{i:08b}'[::-1], 2) for i in range(256))

    def mul(self, a, b):
        return self.exp[self.log[a] + self.log[b]] if a and b else 0

    def div(self, a, b):
        if not b:
            raise ValueError('BCH division by zero')
        return self.exp[(self.log[a] - self.log[b]) % self.n] if a else 0

    def remainder(self, word):
        while word.bit_length() > self.degree:
            word ^= self.generator << (word.bit_length() - self.degree - 1)
        return word

    def correct(self, body):
        if len(body) != 1168:
            raise ValueError('Wrong BCH80 codeword length')
        padding = 1120 - self.degree
        word = int.from_bytes(body.translate(self.reverse), 'big') >> padding
        residue = self.remainder(word)
        if residue:
            syndrome = [0] * 161
            while residue:
                low = residue & -residue
                power = low.bit_length() - 1
                for j in range(1, 161):
                    syndrome[j] ^= self.exp[j * power % self.n]
                residue ^= low
            current, previous, degree, distance, scale = [1], [1], 0, 1, 1
            for step in range(160):
                delta = syndrome[step + 1]
                for j in range(1, degree + 1):
                    delta ^= self.mul(current[j] if j < len(current) else 0, syndrome[step + 1 - j])
                if not delta:
                    distance += 1
                    continue
                saved = current[:]
                factor = self.div(delta, scale)
                current.extend([0] * max(0, len(previous) + distance - len(current)))
                for j, coefficient in enumerate(previous):
                    current[j + distance] ^= self.mul(factor, coefficient)
                if 2 * degree <= step:
                    degree = step + 1 - degree
                    previous, scale, distance = saved, delta, 1
                else:
                    distance += 1
            if not 1 <= degree <= 80:
                raise ValueError('Uncorrectable BCH80 page')
            errors = []
            for position in range(len(body) * 8 - padding):
                x, value = self.exp[(-position) % self.n], 0
                for coefficient in reversed(current[:degree + 1]):
                    value = self.mul(value, x) ^ coefficient
                if not value:
                    errors.append(position)
            if len(errors) != degree:
                raise ValueError('BCH80 roots outside shortened codeword')
            for position in errors:
                word ^= 1 << position
            if self.remainder(word):
                raise ValueError('BCH80 corrected parity differs')
        return (word << padding).to_bytes(len(body), 'big').translate(self.reverse)[:1024]


def build_dram(toc0, profile):
    import base64
    d = profile['dram']
    if sha(toc0) != d['toc0_sha256']:
        raise ValueError('Unsupported TOC0/DDR profile; no training image generated')
    blob = bytearray(d['factory_bytes'])
    for s in d['factory_segments']:
        body = toc0[s['source']:s['source'] + s['bytes']]
        if len(body) != s['bytes']:
            raise ValueError('Truncated factory DDR core')
        blob[s['target']:s['target'] + s['bytes']] = body
    for patch in d['patches']:
        offset = int(patch['original_address'], 16) - 0x20000
        before, after = bytes.fromhex(patch['before']), bytes.fromhex(patch['after'])
        if len(before) != len(after) or blob[offset:offset + len(before)] != before:
            raise ValueError('Factory DDR relocation differs')
        blob[offset:offset + len(after)] = after
    images = []
    for s in d['sections']:
        body = bytes(blob) if s['name'] == '.factory' else base64.b64decode(s['base64'], validate=True)
        if len(body) != s['bytes'] or sha(body) != s['sha256']:
            raise ValueError('Reconstructed DDR section differs')
        at = s['address']
        if not (at == 0x28000 and len(body) <= 256 or 0x38000 <= at < at + len(body) <= 0x59000):
            raise ValueError('DDR image outside SRAM')
        images.append((at, body, 'DDR:' + s['name']))
    return images


class Decode:
    def __init__(self, raw, brom):
        import bchlib
        if sha(brom) != BROM_SHA256:
            raise ValueError('Unsupported BootROM')
        size = raw.stat().st_size
        if size % 2176 or not 4096 <= size // 2176 <= 131072:
            raise ValueError('Factory extraction requires at least the first 4096 physical pages with OOB')
        self.pages = size // 2176
        self.stream = raw.open('rb')
        self.masks = [mask(seed) for seed in struct.unpack_from('<128H', brom, 0xb3ac)]
        self.bch32 = bchlib.BCH(32, 0x5803, swap_bits=True)
        self.bch80 = BCH80()

    def close(self):
        self.stream.close()

    def raw_page(self, row):
        if not 0 <= row < self.pages:
            raise ValueError('Physical read outside captured prefix')
        self.stream.seek(row * 2176)
        body = self.stream.read(2176)
        if len(body) != 2176:
            raise ValueError('Truncated physical capture')
        return body

    def codeword(self, body, row, users, strength):
        descrambled = bytes(a ^ b for a, b in zip(body, self.masks[row % (128 if strength == 80 else 64)]))
        data, parity = bytearray(descrambled[:1024 + users]), bytearray(descrambled[1024 + users:])
        bch = self.bch32
        if bch.decode(data, parity) < 0:
            raise ValueError('Uncorrectable factory page')
        bch.correct(data, parity)
        if bch.encode(data) != bytes(parity):
            raise ValueError('Factory BCH re-encode differs')
        return bytes(data[:1024])

    def page0(self, row):
        raw = self.raw_page(row)
        body = bytes(a ^ b for a, b in zip(raw[:1168], self.masks[row % 128]))
        return self.bch80.correct(body)

    def page1(self, row):
        raw = self.raw_page(row)
        return (self.codeword(raw[:1024] + raw[2048:2112], row, 8, 32) +
                self.codeword(raw[1024:2048] + raw[2112:2168], row, 0, 32))


def container(body, kind):
    length_at, checksum_at = (28, 12) if kind == 0 else (36, 20)
    length = struct.unpack_from('<I', body, length_at)[0]
    if not 64 <= length <= 2 * 1024 * 1024 or length % 4 or len(body) < length:
        raise ValueError('Factory container length invalid')
    data = bytearray(body[:length])
    expected = struct.unpack_from('<I', data, checksum_at)[0]
    struct.pack_into('<I', data, checksum_at, 0x5f0a6c39)
    if sum(struct.unpack('<%dI' % (length // 4), data)) & 0xffffffff != expected:
        raise ValueError('Factory container checksum differs')
    return body[:length]


def extract(raw, brom_path, output, profile):
    if output.exists():
        raise ValueError('Preserve previous factory input directory')
    brom = brom_path.read_bytes()
    codec = Decode(raw, brom)
    copies0, copies1 = [], []
    try:
        for row in range(0, 512, 64):
            try:
                header = codec.page0(row)
                if header[:8] != b'TOC0.GLH':
                    continue
                length = struct.unpack_from('<I', header, 28)[0]
                if not 64 <= length <= 0x20000:
                    continue
                body = b''.join(codec.page0(p) for p in range(row, row + (length + 1023) // 1024))
                body = container(body, 0)
                if sha(body) == profile['dram']['toc0_sha256']:
                    copies0.append(body)
            except ValueError:
                continue
        if not copies0 or any(body != copies0[0] for body in copies0):
            raise ValueError('No BCH80-verified, exact SHA256-matching TOC0/DDR copy')
        print('TOC0 BCH80 + SHA256 verified copies:', len(copies0), flush=True)
        for row in range(512, 4096, 64):
            try:
                header = codec.page1(row)
                if not header.startswith(b'sunxi-secure'):
                    continue
                length = struct.unpack_from('<I', header, 36)[0]
                if not 64 <= length <= 2 * 1024 * 1024 or row + (length + 2047) // 2048 > 4096:
                    continue
                body = b''.join(codec.page1(p) for p in range(row, row + (length + 2047) // 2048))
                copies1.append(container(body, 1))
            except ValueError:
                continue
        if not copies1 or any(body != copies1[0] for body in copies1):
            raise ValueError('Missing/disagreeing BCH-verified TOC1 copies')
        print('TOC1 verified copies:', len(copies1), flush=True)
    finally:
        codec.close()
    toc = copies1[0]
    count = struct.unpack_from('<I', toc, 32)[0]
    if not 1 <= count <= 64 or 64 + count * 368 > len(toc):
        raise ValueError('Invalid TOC1 item count')
    needed = {'u-boot': ('u-boot.bin', 'uboot_sha256'), 'soc-cfg': ('soc-cfg.bin', 'fex_sha256'), 'dtb': ('dtb.dtb', 'dtb_sha256')}
    found = {}
    for i in range(count):
        at = 64 + i * 368
        name = toc[at:at + 64].split(b'\0', 1)[0].decode('ascii')
        if name not in needed:
            continue
        offset, size, encrypted, kind = struct.unpack_from('<4I', toc, at + 64)
        if kind == 2:  # Same name also labels its certificate, not its binary.
            continue
        if kind != (3 if name == 'u-boot' else 4):
            raise ValueError('Unexpected factory component kind')
        if encrypted or offset + size > len(toc) or name in found:
            raise ValueError('Invalid factory component')
        body = toc[offset:offset + size]
        if sha(body) != profile['factory'][needed[name][1]]:
            raise ValueError('Unsupported factory component: ' + name + ' SHA256=' + sha(body))
        found[name] = body
    if set(found) != set(needed):
        raise ValueError('Factory component missing')
    build_dram(copies0[0], profile)
    output.mkdir(parents=True, exist_ok=False)
    for name, body in found.items():
        (output / needed[name][0]).write_bytes(body)
    (output / 'toc0.bin').write_bytes(copies0[0])
    (output / 'brom.bin').write_bytes(brom)
    (output / '.gitignore').write_text('*\n')
    print('Factory inputs reconstructed from this capture; no owner config copied.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--raw', required=True, type=Path)
    parser.add_argument('--brom', required=True, type=Path)
    parser.add_argument('--out', required=True, type=Path)
    parser.add_argument('--profile', type=Path, default=Path(__file__).with_name('payload-v2.json'))
    args = parser.parse_args()
    extract(args.raw, args.brom, args.out, json.loads(args.profile.read_text()))
```

### work/d103_portable/acquisition.py

SHA256: `086359f295bc918e2f46db8f63c801eda161e7f305b72dad20faa569627351cf`

```python
"""Pinned SRAM-only raw reader, used only by explicit hardware commands."""
from datetime import datetime, timezone
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import struct
import time

from transport import Fel, pin, private, sha, inspect_prefix, verify_backup

PAGES, STRIDE = 131072, 2176
GEOMETRY = {'first': 0, 'pages': PAGES, 'stride': STRIDE, 'id': '98da901576160800'}
BROM_SHA256 = '3d43859543c8c507b3b995bd6e4583d047c3e577cd803ce3adb3ef19d9beaa0c'


def reader_image(profile):
    reader = profile['physical_reader']
    body = base64.b64decode(reader['base64'], validate=True)
    if len(body) != reader['bytes'] or sha(body) != reader['sha256'] or not 0 < len(body) < 0x6000:
        raise ValueError('Wrong pinned physical reader')
    return body


def open_reader(profile):
    body = reader_image(profile)
    fel = Fel([(0x28000, 0x28000 + len(body)), (0x2e000, 0x2e120),
               (0x2e100, 0x2e120), (0x30000, 0x30000 + 8 * STRIDE)])
    try:
        fel.version()
        brom = fel.read(0, 0xc000)
        if sha(brom) != BROM_SHA256:
            raise ValueError('Unsupported BootROM; reader not executed')
        fel.write(0x28000, body)
        if fel.read(0x28000, len(body)) != body:
            raise ValueError('Reader upload differs')
        return fel, brom
    except BaseException:
        fel.close()
        raise


def physical_read(fel, first, count):
    if not 0 <= first < PAGES or not 1 <= count <= 8 or first + count > PAGES:
        raise ValueError('Invalid physical read')
    request = struct.pack('<8I', 0x34314452, first, count, 0, 0, 0, 0, 0)
    fel.write(0x2e100, request)
    if fel.read(0x2e100, 32) != request:
        raise ValueError('Physical request differs')
    fel.execute()
    report = fel.read(0x2e000, 288)
    q = struct.unpack_from('<8I', report, 256)
    if (struct.unpack_from('<I', report)[0] != 0x3331444e or
            struct.unpack_from('<II', report, 8) != (0x90, 1) or
            struct.unpack_from('<I', report, 204)[0] != 0xd103c113 or
            q[:4] != (0x34314452, first, count, STRIDE) or q[4:7] != (0x90, count, 0)):
        raise ValueError('Physical reader failed/ID differs')
    return fel.read(0x30000, count * STRIDE)


def append_chunk(output, journal, first, count, body):
    """Append a completed read, never seek over/rewrite the saved prefix."""
    if (not 0 <= first < PAGES or not 1 <= count <= 8 or first + count > PAGES or
            len(body) != count * STRIDE or output.tell() != first * STRIDE):
        raise ValueError('Append position/count differs; preserve capture without overwriting it')
    output.write(body)
    output.flush()
    if output.tell() != (first + count) * STRIDE:
        raise ValueError('Appended capture length differs')
    journal.write(json.dumps({'first': first, 'count': count, 'sha256': sha(body)}) + '\n')
    journal.flush()


def capture(profile, folder, resume=False):
    folder = private(folder)
    raw = folder / 'nand.raw.bin'
    receipt_path = folder / 'receipt.json'
    resume_from = 0
    if resume:
        # No truncation, replacement or guessed FF fill. An interrupted journal
        # line/tail is a hard refusal, not permission to discard captured bytes.
        saved_raw, saved_hash = verify_backup(receipt_path, fresh=False, allow_partial=True)
        if saved_raw != raw.resolve():
            raise ValueError('Resume receipt points to a different raw file')
        state = inspect_prefix(raw)
        if state['complete']:
            print('BACKUP_ALREADY_COMPLETE. No USB opened.', flush=True)
            return
        resume_from = state['pages_captured']
        previous = receipt_path.read_bytes()
        receipt = json.loads(previous)
        stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
        # Read-only comparison BEFORE any append/receipt replacement.
        samples = compare_live(profile, raw, saved_hash)
        (folder / ('resume-samples-' + stamp + '.json')).write_text(json.dumps(samples, indent=2) + '\n')
        (folder / ('receipt-before-resume-' + stamp + '.json')).write_bytes(previous)
        receipt.update(single_power_session=False, atomic_snapshot_guaranteed=False,
                       owner_requested_sampled_resume=True, resumed_from_page=resume_from,
                       resumed_utc=datetime.now(timezone.utc).isoformat(), sample_verification=samples)
        receipt.pop('failure_type', None)
        print('RESUME_VERIFIED: continue from physical page %d; earlier bytes stay unchanged.' % resume_from, flush=True)
    else:
        folder.mkdir(parents=True, exist_ok=False)
        (folder / '.gitignore').write_text('*\n')
        raw.with_suffix('.bin.range.json').write_text(json.dumps(GEOMETRY, indent=2) + '\n')
        receipt = {'complete': False, 'fresh_fel_acquisition': True, 'raw_file': str(raw),
                   'nand_program_or_erase': False, 'linux_booted': False,
                   'restore_verified': False, 'automatic_resume': False,
                   'single_power_session': True, 'atomic_snapshot_guaranteed': False,
                   'reader_sha256': profile['physical_reader']['sha256'],
                   'started_utc': datetime.now(timezone.utc).isoformat()}
    fel, started = None, time.monotonic()
    try:
        fel, brom = open_reader(profile)
        if resume:
            if (folder / 'brom.bin').read_bytes() != brom:
                raise ValueError('Saved/live BootROM differs')
        else:
            (folder / 'brom.bin').write_bytes(brom)
        digest = hashlib.sha256()
        if resume:
            with raw.open('rb') as saved:
                for chunk in iter(lambda: saved.read(1024 * 1024), b''):
                    digest.update(chunk)
        with raw.open('ab' if resume else 'xb') as output, raw.with_suffix('.bin.hashes.jsonl').open('a' if resume else 'x') as journal:
            for first in range(resume_from, PAGES, 8):
                count = min(8, PAGES - first)
                body = physical_read(fel, first, count)
                append_chunk(output, journal, first, count, body)
                digest.update(body)
                completed = first + count
                if (completed - resume_from) % 256 == 0 or completed == PAGES:
                    elapsed = time.monotonic() - started
                    speed = (completed - resume_from) * STRIDE / max(elapsed, 0.001)
                    eta = (PAGES - completed) * STRIDE / max(speed, 1)
                    print('Backup %d/%d (%.1f%%) | %.1f KiB/s | ETA %.0fs' %
                          (completed, PAGES, completed / PAGES * 100, speed / 1024, eta), flush=True)
            os.fsync(output.fileno())
            os.fsync(journal.fileno())
        if sha(raw.read_bytes()) != digest.hexdigest():
            raise ValueError('Saved backup readback differs')
        receipt.update(complete=True, sha256=digest.hexdigest(), bytes=PAGES * STRIDE,
                       completed_utc=datetime.now(timezone.utc).isoformat())
        print('BACKUP_OK. Keep all files private. Full restore has NOT been verified.', flush=True)
    except BaseException as error:
        receipt['failure_type'] = type(error).__name__
        raise
    finally:
        # Preserve a useful VERIFIED prefix receipt on normal USB disconnect.
        # If an OS/file error damaged the local journal, do not bless its tail.
        try:
            prefix = inspect_prefix(raw)
            receipt.update(prefix, last_capture_utc=datetime.now(timezone.utc).isoformat())
            if not prefix['complete'] and prefix['pages_captured']:
                print('CAPTURE_PARTIAL: %d verified pages saved. After fresh FEL use --resume-capture "%s"' %
                      (prefix['pages_captured'], folder), flush=True)
        except (OSError, ValueError) as error:
            receipt.update(complete=False, prefix_verification_error=type(error).__name__)
        receipt_path.write_text(json.dumps(receipt, indent=2) + '\n')
        if fel is not None:
            fel.close()


def compare_live(profile, raw, expected_sha256):
    """Always perform fresh actual reads; never trust an external sample JSON."""
    size = raw.stat().st_size
    pages = size // STRIDE
    if size % STRIDE or pages < 8 or pages > PAGES:
        raise ValueError('Physical comparison requires a nonempty verified prefix')
    starts = sample_starts(pages)
    fel, results = None, []
    try:
        fel, _ = open_reader(profile)
        with raw.open('rb') as source:
            for first in sorted(starts):
                source.seek(first * STRIDE)
                expected = source.read(8 * STRIDE)
                body = physical_read(fel, first, 8)
                if body != expected:
                    raise ValueError('Live physical sample differs from backup; no write allowed')
                results.append({'first': first, 'pages': 8, 'sha256': sha(body)})
                print('Backup/device sample match: %d/%d batches' % (len(results), len(starts)), flush=True)
        fel.version()
    finally:
        if fel is not None:
            fel.close()
    return {'all_samples_match': True, 'pages_checked': len(starts) * 8, 'captured_pages': pages,
            'raw_sha256': expected_sha256, 'full_media_identity_proven': False,
            'sample_batches': results, 'checked_utc': datetime.now(timezone.utc).isoformat()}


def sample_starts(pages):
    """Up to 32 bounded batches, distributed over the ACTUAL captured prefix."""
    if type(pages) is not int or not 8 <= pages <= PAGES:
        raise ValueError('Wrong captured prefix geometry')
    batches = pages // 8
    # Include known factory-copy starts if present, and the captured tail.
    starts = {p for p in (0, 256, 512, 1280, 2048, 2816, (batches - 1) * 8) if p + 8 <= pages}
    total = min(32, batches)
    for slot in range(total):
        if len(starts) >= total:
            break
        first, last = slot * batches // total, (slot + 1) * batches // total
        starts.add((first + secrets.randbelow(last - first)) * 8)
    while len(starts) < total:
        starts.add(secrets.randbelow(batches) * 8)
    return sorted(starts)
```

### work/d103_portable/portable.py

SHA256: `39a4334d5d9cfa0865a0c6be0bfc5f662ae38e9a5b6ad4c888378406872b92c8`

```python
"""Experimental per-device FEL planner and single-page stock-OS UART writer.

No hardware access by default. The v2 native ABI is compiled, NOT hardware
verified. Existing first-device success belongs to v1, not to this launcher.
"""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import secrets
import struct
import sys

sys.dont_write_bytecode = True
from planner import make_live_plan, generate
from transport import Fel, pin, private, checksum, upload, verify_backup
from factory import build_dram, extract
from acquisition import capture, compare_live

HERE = Path(__file__).resolve().parent
PAYLOAD_SHA256 = '4ba56f8348d23b14c59b59c6395ba682ca037ee8a8abbaa85b686c6a20254364'
BROM_SHA256 = '3d43859543c8c507b3b995bd6e4583d047c3e577cd803ce3adb3ef19d9beaa0c'
BEFORE, AFTER, CHECK, STATE, LIVE, OUTPUT = 0x4b550040, 0x4b552040, 0x4b554040, 0x4b570000, 0x4b57ff00, 0x4b600040
MAGIC = 0xd1035032


def sha(body):
    return hashlib.sha256(body).hexdigest()


def load_images(folder):
    raw = pin(HERE / 'payload-v2.json', PAYLOAD_SHA256)
    build = json.loads(raw)
    if build['abi'] != 2 or build['logical_capacity_sectors'] != 462848 or build['max_read_pages'] != 16:
        raise ValueError('Unsupported native ABI/capacity')
    folder = private(folder)
    factory = build['factory']
    uboot = bytearray(pin(folder / 'u-boot.bin', factory['uboot_sha256']))
    for patch in factory['uboot_ram_patches']:
        at = patch['offset']
        previous, replacement = bytes.fromhex(patch['before']), bytes.fromhex(patch['after'])
        if len(previous) != len(replacement) or uboot[at:at + len(previous)] != previous:
            raise ValueError('Wrong factory instruction')
        uboot[at:at + len(replacement)] = replacement
    if sha(uboot) != factory['ram_uboot_sha256']:
        raise ValueError('RAM U-Boot patch differs')
    images = [(0x4a000000, bytes(uboot), 'factory'),
              (0x4b500000, pin(folder / 'soc-cfg.bin', factory['fex_sha256']), 'FEX'),
              (0x4b520000, pin(folder / 'dtb.dtb', factory['dtb_sha256']), 'DTB')]
    for s in build['sections']:
        at, count, region = s['address'], s['bytes'], s['region']
        valid = {'worker': at == 0x28000 and count <= 256 or 0x4b000000 <= at < at + count <= 0x4b010000,
                 'writer': 0x59250000 <= at < at + count <= 0x59260000,
                 'pair': 0x59240000 <= at < at + count <= 0x59250000 or 0x4b010000 <= at < at + count <= 0x4b011000}
        if not valid.get(region) or not 0 < count <= 65536:
            raise ValueError('Invalid native RAM reservation')
        body = bytes(count) if s['zero'] else base64.b64decode(s['base64'], validate=True)
        if len(body) != count or sha(body) != s['sha256']:
            raise ValueError('Native section hash differs')
        images.append((at, body, region + ':' + s['name']))
    ranges = sorted((at, at + len(body)) for at, body, _ in images)
    if any(hi > next_lo for (_, hi), (next_lo, _) in zip(ranges, ranges[1:])):
        raise ValueError('Overlapping images')
    trainer = build_dram(pin(folder / 'toc0.bin', build['dram']['toc0_sha256']), build)
    brom = pin(folder / 'brom.bin', BROM_SHA256)
    return build, images, trainer, brom


def connect(images, trainer):
    ranges = [(at, at + len(body)) for at, body, _ in images + trainer]
    ranges += [(0x36200, 0x36220), (BEFORE, BEFORE + 4096), (AFTER, AFTER + 4096),
               (OUTPUT - 64, OUTPUT + 65536 + 64), (STATE, STATE + 64), (LIVE, LIVE + 16)]
    return Fel(ranges)


def report(fel, nonce, mode):
    raw = fel.read(0x36000, 256)
    r = struct.unpack('<64I', raw)
    if (r[0], r[2], r[63]) != (0xd1034e50, nonce, 0xd1034e5f):
        raise ValueError('Stale native report')
    if (r[1], r[3], r[7]) != (0x90, 0, mode):
        raise ValueError('Native failure: stage=%x error=%x mode=%d' % (r[1], r[3], r[7]))
    return r


def command(fel, nonce, op, first=0, second=0, third=0):
    body = struct.pack('<8I', MAGIC, 2, op, nonce, first, second, third, (~nonce) & 0xffffffff)
    fel.write(0x36200, body)
    if fel.read(0x36200, 32) != body:
        raise ValueError('Control upload differs')
    fel.execute()
    return report(fel, nonce, 10 + op)


def read_pages(fel, nonce, sector, count=1):
    r = command(fel, nonce, 2, sector, count)
    body = fel.read(OUTPUT, count * 4096)
    if r[31] != count or checksum(body) != r[29]:
        raise ValueError('Logical read checksum/count differs')
    return body


def verify_guards(fel, nonce, guards):
    for index, guard in enumerate(guards):
        if sha(read_pages(fel, nonce, guard['sector'])) != guard['sha256']:
            raise ValueError('Filesystem metadata changed; no write allowed')
        if (index + 1) % 32 == 0 or index + 1 == len(guards):
            print('Metadata checked: %d/%d pages' % (index + 1, len(guards)), flush=True)


def prepare(args):
    build, images, trainer, brom = load_images(args.inputs)
    raw, backup_hash = verify_backup(args.backup, allow_partial=args.accept_partial_backup)
    backup_pages = raw.stat().st_size // 2176
    if backup_pages < 4096:
        raise ValueError('At least the first 4096 verified physical pages are needed for factory inputs')
    complete_backup = backup_pages == 131072
    if not complete_backup:
        print('WARNING: partial backup (%d/131072 pages). APPLY will require separate explicit approval.' % backup_pages, flush=True)
    session = private(args.session)
    session.mkdir(parents=True, exist_ok=False)
    nonce = secrets.randbits(32)
    receipt = {'prepared': False, 'nonce': nonce, 'payload_sha256': PAYLOAD_SHA256,
               'inputs': str(private(args.inputs)), 'backup': str(args.backup.resolve()),
               'backup_sha256': backup_hash, 'backup_pages': backup_pages,
               'backup_complete': complete_backup,
               'hardware_verified_release': False, 'emulation_run': False}
    fel = None
    try:
        # Execute the proven physical reader first; reject a different unit or
        # changed backup. This is not a claim of full byte-for-byte identity.
        samples = compare_live(build, raw, backup_hash)
        (session / 'samples.json').write_text(json.dumps(samples, indent=2) + '\n')
        fel = connect(images, trainer)
        fel.version()
        if fel.read(0, 32) != brom[:32]:
            raise ValueError('BootROM differs')
        print('Stock DDR preparation, then filesystem discovery with PROGRAM/ERASE denied.', flush=True)
        upload(fel, trainer)
        fel.execute()
        dram = struct.unpack('<320I', fel.read(0x36000, 1280))
        if dram[:4] != (0xd103dd02, 0x90, 512, 0) or dram[127] != 0xd103ddff:
            raise ValueError('DDR preparation failed; power cycle, no retry')
        if fel.read(0x40010000, 1024) != struct.pack('<256I', *(0xa5d10300 ^ i for i in range(256))):
            raise ValueError('DDR readback differs')
        upload(fel, images)
        control = struct.pack('<8I', 0xd1034e43, 1, 1, nonce, 4224, 0, 0, 0)
        fel.write(0x36200, control)
        if fel.read(0x36200, 32) != control:
            raise ValueError('Init control differs')
        fel.execute()
        report(fel, nonce, 10)
        plan, before, after = make_live_plan(lambda sector: read_pages(fel, nonce, sector), build['logical_capacity_sectors'])
        print('Located device.conf: sector=%d offset=%d bytes=%d' %
              (plan['logical_sector'], plan['file_offset'], plan['original_bytes']), flush=True)
        verify_guards(fel, nonce, plan['live_guard_pages'])
        for at, body in ((BEFORE, before), (AFTER, after)):
            fel.write(at, body)
            if fel.read(at, 4096) != body:
                raise ValueError('Private candidate upload differs')
        r = command(fel, nonce, 3, plan['logical_sector'], plan['file_offset'], plan['original_bytes'])
        if checksum(before) != r[29] or fel.read(CHECK, 4096) != before:
            raise ValueError('Live target differs after planning')
        state = struct.unpack('<11I', fel.read(STATE, 44))
        expected = (MAGIC, nonce, plan['logical_sector'], plan['file_offset'], plan['original_bytes'],
                    checksum(before), checksum(after), 1, 0)
        if state[:9] != expected or not state[9] <= plan['logical_sector'] < state[10] - 7:
            raise ValueError('Native prepared edit differs')
        plan['live_guards_verified'] = True
        plan['USB_opened'] = True
        raw_plan = (json.dumps(plan, indent=2) + '\n').encode('utf-8')
        (session / 'plan.json').write_bytes(raw_plan)
        (session / 'before.bin').write_bytes(before)
        (session / 'after.bin').write_bytes(after)
        (session / '.gitignore').write_text('*\n')
        receipt.update(prepared=True, plan_sha256=sha(raw_plan),
                       prepared_utc=datetime.now(timezone.utc).isoformat())
        fel.version()
        print('PREPARE_OK: own target found and verified. No PROGRAM enabled.', flush=True)
    except BaseException as error:
        receipt['failure_type'] = type(error).__name__
        raise
    finally:
        (session / 'prepare.json').write_text(json.dumps(receipt, indent=2) + '\n')
        if fel is not None:
            fel.close()


def apply(args):
    session = private(args.session)
    receipt = json.loads((session / 'prepare.json').read_text())
    if not receipt.get('prepared') or receipt['payload_sha256'] != PAYLOAD_SHA256:
        raise ValueError('No matching successful preparation')
    age = datetime.now(timezone.utc) - datetime.fromisoformat(receipt['prepared_utc'])
    if not timedelta(0) <= age < timedelta(minutes=10):
        raise ValueError('Prepared RAM session expired')
    plan = json.loads(pin(session / 'plan.json', receipt['plan_sha256']))
    before = pin(session / 'before.bin', plan['logical_page_before_sha256'])
    after = pin(session / 'after.bin', plan['logical_page_candidate_sha256'])
    if plan['format'] != 2 or plan['live_guards_verified'] is not True:
        raise ValueError('Live guard checks missing')
    _, images, trainer, brom = load_images(Path(receipt['inputs']))
    raw, backup_hash = verify_backup(Path(receipt['backup']), allow_partial=args.accept_partial_backup)
    backup_pages = raw.stat().st_size // 2176
    if backup_hash != receipt.get('backup_sha256') or backup_pages != receipt.get('backup_pages'):
        raise ValueError('Backup changed after PREPARE; prepare again from fresh FEL')
    partial = backup_pages != 131072
    if partial and (not args.accept_partial_backup or receipt.get('backup_complete') is not False):
        raise ValueError('Partial backup needs --accept-partial-backup and its own prepared session')
    approval = confirm_apply(plan['logical_sector'], backup_pages, partial)
    # Waiting for the human must not silently extend a powered RAM session.
    if datetime.now(timezone.utc) - datetime.fromisoformat(receipt['prepared_utc']) >= timedelta(minutes=10):
        raise ValueError('RAM session expired while waiting for approval; no write attempted')
    # Consume before any hardware action; never delete this marker for a retry.
    with (session / 'APPLY-CONSUMED').open('xb') as marker:
        marker.write(b'Consumed one-shot write attempt. Never retry this session.\n')
        marker.flush()
        import os
        os.fsync(marker.fileno())
    nonce, fel = receipt['nonce'], None
    result = {'passed': False, 'NAND_write_attempted': False, 'stock_OS_root_verified': False,
              'backup_complete': not partial, 'backup_pages': backup_pages,
              'human_approval': approval, 'partial_backup_risk_accepted': partial}
    try:
        fel = connect(images, trainer)
        fel.version()
        if fel.read(0, 32) != brom[:32] or struct.unpack('<2I', fel.read(LIVE, 8)) != (MAGIC, nonce):
            raise ValueError('Wrong powered RAM session')
        state = struct.unpack('<11I', fel.read(STATE, 44))
        if state[:9] != (MAGIC, nonce, plan['logical_sector'], plan['file_offset'], plan['original_bytes'],
                         checksum(before), checksum(after), 1, 0):
            raise ValueError('Prepared state changed/consumed')
        for at, body, name in images:
            if name.startswith(('worker:', 'writer:', 'pair:')) and not name.endswith('.bss'):
                if fel.read(at, len(body)) != body:
                    raise ValueError('Prepared executable changed')
        verify_guards(fel, nonce, plan['live_guard_pages'])
        if any(fel.read(at, 4096) != body for at, body in ((BEFORE, before), (AFTER, after), (CHECK, before))):
            raise ValueError('Prepared page changed')
        print('APPLY: one device-specific logical page; paired PROGRAM, no ERASE.', flush=True)
        result['NAND_write_attempted'] = True
        r = command(fel, nonce, 4)
        if fel.read(CHECK, 4096) != after or checksum(after) != r[29] or r[32] != 5 or r[40:48] != (0xd1035751, 0, 2, 8, 0, 0, 2, 2):
            raise ValueError('Write/readback differs; no retry')
        fel.version()
        result['passed'] = True
        print('NATIVE_READBACK_OK. Normal boot and physical UART id are still required.', flush=True)
    except BaseException as error:
        result['failure_type'] = type(error).__name__
        raise
    finally:
        (session / 'apply.json').write_text(json.dumps(result, indent=2) + '\n')
        if fel is not None:
            fel.close()


def confirm_apply(sector, backup_pages, partial):
    """A flag is not a yes: require a person in an interactive PC terminal."""
    print('NAND WRITE APPROVAL: one logical 4096-byte page at sector %d; no ERASE.' % sector, flush=True)
    print('Verified backup: %d/131072 physical pages. Full-brick restore is NOT verified.' % backup_pages, flush=True)
    phrase = 'WRITE %d' % sector
    if partial:
        print('WARNING: NO FULL BACKUP. Uncaptured data cannot be restored from this capture.', flush=True)
        phrase += ' WITHOUT FULL BACKUP'
    if not sys.stdin.isatty():
        raise ValueError('Interactive approval required; run APPLY directly in a PC terminal, not a pipe')
    print('To approve, type exactly: ' + phrase, flush=True)
    if input('Approval (anything else cancels): ').strip() != phrase:
        raise ValueError('Write cancelled by owner; NAND was not touched')
    return {'typed_phrase': phrase, 'approved_utc': datetime.now(timezone.utc).isoformat()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--prepare', action='store_true')
    mode.add_argument('--apply', action='store_true')
    mode.add_argument('--capture', action='store_true', help='explicit hardware: full raw backup + BootROM')
    mode.add_argument('--resume-capture', type=Path, metavar='BACKUP_DIRECTORY', help='fresh FEL: verify prefix + samples, then append')
    mode.add_argument('--verify-backup', type=Path, metavar='RECEIPT', help='offline integrity check, including old backups')
    mode.add_argument('--plan-snapshot', type=Path)
    mode.add_argument('--extract-factory', type=Path, metavar='RAW_BACKUP', help='offline: derive own factory inputs')
    parser.add_argument('--out', type=Path)
    parser.add_argument('--inputs', type=Path)
    parser.add_argument('--backup', type=Path)
    parser.add_argument('--brom', type=Path)
    parser.add_argument('--session', type=Path)
    parser.add_argument('--accept-unverified-hardware', action='store_true')
    parser.add_argument('--accept-nand-write', action='store_true')
    parser.add_argument('--accept-partial-backup', action='store_true', help='explicitly permit PREPARE/APPLY with an incomplete verified prefix')
    args = parser.parse_args()
    if args.verify_backup:
        raw, digest = verify_backup(args.verify_backup, fresh=False, allow_partial=True)
        print(json.dumps({'complete': raw.stat().st_size == 131072 * 2176,
                          'pages_captured': raw.stat().st_size // 2176,
                          'sha256': digest, 'bytes': raw.stat().st_size,
                          'USB_opened': False, 'restore_verified': False}, indent=2))
    elif args.plan_snapshot:
        if args.out is None:
            parser.error('snapshot planning requires --out outside this directory')
        print(json.dumps(generate(args.plan_snapshot, private(args.out)), indent=2))
    elif args.extract_factory:
        if args.out is None or args.brom is None:
            parser.error('--extract-factory requires --brom and new --out')
        profile = json.loads(pin(HERE / 'payload-v2.json', PAYLOAD_SHA256))
        extract(args.extract_factory, args.brom, private(args.out), profile)
    elif args.resume_capture:
        if args.out is not None or args.accept_nand_write:
            parser.error('--resume-capture takes an existing backup directory, not --out/write authorization')
        profile = json.loads(pin(HERE / 'payload-v2.json', PAYLOAD_SHA256))
        capture(profile, args.resume_capture, resume=True)
    elif args.capture:
        if args.out is None or args.accept_nand_write:
            parser.error('--capture requires a new private --out and no write authorization')
        profile = json.loads(pin(HERE / 'payload-v2.json', PAYLOAD_SHA256))
        capture(profile, args.out)
    elif args.prepare or args.apply:
        if not args.accept_unverified_hardware or args.session is None:
            parser.error('v2 is unverified: requires --accept-unverified-hardware and --session')
        if args.prepare:
            if args.accept_nand_write or args.inputs is None or args.backup is None:
                parser.error('PREPARE requires inputs/backup, not write authorization')
            prepare(args)
        else:
            if not args.accept_nand_write:
                parser.error('APPLY additionally requires --accept-nand-write')
            apply(args)
    else:
        pin(HERE / 'payload-v2.json', PAYLOAD_SHA256)
        print('OFFLINE: no USB opened. v2 finds its own device.conf; no fixed target sector.')
        print('Compiled, not hardware verified. --capture and --extract-factory obtain this device\'s inputs.')


if __name__ == '__main__':
    try:
        main()
    except (Exception, KeyboardInterrupt) as error:
        raise SystemExit('STOP: ' + str(error) + '\nPreserve backup/session; never auto-retry.')
```

### work/d103_portable/build_native.py

SHA256: `5bc3cda36b44b657fab9db4b70ce5dd0fbe2c8959d47281104b5eacb3bde92cd`

```python
"""Compile and inspect ARM objects only. Never imports USB or emulators."""
from pathlib import Path
import base64
import hashlib
import json
import os
import struct
import subprocess

ROOT = Path(__file__).resolve().parents[2]
SOURCE = Path(__file__).resolve().parent / 'native'
OUT = ROOT / 'outputs/d103_portable_native_v2'
ZIG = ROOT / 'work/arm_audit_deps/ziglang/zig.exe'


def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for part in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(part)
    return h.hexdigest()


def inspect(path):
    with path.open('rb') as stream:
        h = struct.unpack('<16sHHIIIIIHHHHHH', stream.read(52))
        if h[0][:7] != b'\x7fELF\x01\x01\x01' or h[2] != 40 or h[11] != 40 or h[12] > 256:
            raise ValueError('Not bounded ARM ELF32')
        stream.seek(h[6])
        table = [struct.unpack('<10I', stream.read(40)) for _ in range(h[12])]
        names_section = table[h[13]]
        stream.seek(names_section[4])
        names = stream.read(names_section[5])
        sections, symbols = [], {}
        for s in table:
            if s[1] == 2:
                strings = table[s[6]]
                stream.seek(strings[4])
                strings = stream.read(strings[5])
                stream.seek(s[4])
                if s[9] != 16:
                    raise ValueError('Unknown symbol format')
                for _ in range(s[5] // 16):
                    name, value, _, info, _, index = struct.unpack('<IIIBBH', stream.read(16))
                    if index and info & 15 in (1, 2):
                        label = strings[name:].split(b'\0', 1)[0].decode('ascii')
                        if label:
                            symbols[label] = value
            if not s[2] & 2 or not s[5]:
                continue
            if s[5] > 65536:
                raise ValueError('Oversized allocated section')
            stream.seek(s[4])
            body = bytes(s[5]) if s[1] == 8 else stream.read(s[5])
            sections.append({'name': names[s[0]:].split(b'\0', 1)[0].decode('ascii'),
                             'address': s[3], 'bytes': s[5], 'zero': s[1] == 8,
                             'sha256': hashlib.sha256(body).hexdigest(),
                             'base64': '' if s[1] == 8 else base64.b64encode(body).decode()})
        return h[4], sections, symbols


def main():
    OUT.mkdir(exist_ok=True)
    environment = os.environ.copy()
    environment.update(TMP=str(ROOT / 'work/.native-tmp'), TEMP=str(ROOT / 'work/.native-tmp'),
                       ZIG_GLOBAL_CACHE_DIR=str(ROOT / 'work/.native-cache'),
                       ZIG_LOCAL_CACHE_DIR=str(ROOT / 'work/.native-cache'))
    common = [str(ZIG), 'cc', '-target', 'arm-freestanding-eabi', '-mcpu=cortex_a7', '-marm',
              '-mfloat-abi=soft', '-ffreestanding', '-fno-builtin', '-fno-stack-protector',
              '-fno-unwind-tables', '-fno-asynchronous-unwind-tables', '-fno-pic', '-Os', '-g',
              '-nostdlib', '-Wall', '-Wextra', '-Werror', '-Wl,--build-id=none', '-Wl,--no-gc-sections']
    writer = OUT / 'writer.elf'
    subprocess.run(common + ['-Wl,-e,writer_apply', '-Wl,-T,' + str(SOURCE / 'writer.ld'), str(SOURCE / 'writer.c'),
                             '-o', str(writer)], check=True, env=environment)
    _, writer_sections, symbols = inspect(writer)
    exports = ('metadata_load_boot', 'metadata_open', 'metadata_read', 'writer_prepare', 'writer_apply', 'writer_report')
    if any(name not in symbols for name in exports):
        raise ValueError('Missing exported symbol; observed: ' + ', '.join(sorted(symbols)))
    if any(not 0x59250000 <= s['address'] < s['address'] + s['bytes'] <= 0x59260000 for s in writer_sections):
        raise ValueError('Writer exceeds reserved RAM')
    flags = ['-D' + name.upper() + '=' + hex(symbols[name]) for name in exports]
    worker = OUT / 'worker.elf'
    subprocess.run(common + flags + ['-Wl,-e,_start', '-Wl,-T,' + str(SOURCE / 'worker.ld'),
                   str(SOURCE / 'entry.S'), str(SOURCE / 'worker.c'), '-o', str(worker)],
                   check=True, env=environment)
    entry, worker_sections, _ = inspect(worker)
    if entry != 0x28000 or any(not (s['address'] == 0x28000 and s['bytes'] <= 256 or
            0x4b000000 <= s['address'] < s['address'] + s['bytes'] <= 0x4b010000) for s in worker_sections):
        raise ValueError('Worker exceeds reserved RAM')
    previous = ROOT / 'work/root_D103CN-minimal/payload.json'
    if digest(previous) != 'e2a7c27fd02c7431b79d00fec5671adcdd2a528eef0809e46a090304c87352d2':
        raise ValueError('Pinned v1 physical callback source differs')
    old = json.loads(previous.read_text())
    sections = []
    for region, values in [('worker', worker_sections), ('writer', writer_sections),
                           ('pair', [s for s in old['sections'] if s['region'] == 'pair'])]:
        for s in values:
            sections.append(dict(s, region=region))
    ranges = sorted((s['address'], s['address'] + s['bytes']) for s in sections)
    if any(hi > next_lo for (_, hi), (next_lo, _) in zip(ranges, ranges[1:])):
        raise ValueError('Allocated objects overlap')
    result = {'abi': 2, 'entry': entry, 'logical_capacity_sectors': 462848,
              'read_buffer': 0x4b600040, 'max_read_pages': 16,
              'writer_sha256': digest(writer), 'worker_sha256': digest(worker),
              'symbols': {name: symbols[name] for name in exports}, 'sections': sections,
              'factory': {key: old[key] for key in ('uboot_sha256', 'ram_uboot_sha256', 'fex_sha256',
                          'dtb_sha256', 'dram_elf_sha256', 'uboot_ram_patches')},
              'source_files': {p.name: digest(p) for p in sorted(SOURCE.iterdir()) if p.is_file()},
              'hardware_verified': False, 'emulation_run': False, 'USB_opened': False,
              'first_device_v1_is_not_v2_verification': True}
    (OUT / 'payload-v2.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({'compiled': True, 'worker_bytes': worker.stat().st_size,
                      'writer_bytes': writer.stat().st_size, 'allocated_bytes': sum(s['bytes'] for s in sections),
                      'payload_sha256': digest(OUT / 'payload-v2.json'),
                      'hardware_verified': False, 'emulation_run': False}, indent=2))


if __name__ == '__main__':
    main()
```

### work/d103_portable/add_dram_profile.py

SHA256: `eb65de5e3552281d840f71e4ec90d92e0332731f69f1ef55afd7cba242b8e002`

```python
"""Pack only original-project DDR wrapper sections, never factory code bytes."""
from pathlib import Path
import base64
import hashlib
import json
import struct

ROOT = Path(__file__).resolve().parents[2]
profile = ROOT / 'outputs/d103_portable_native_v2/payload-v2.json'
build = json.loads(profile.read_text())
path = ROOT / 'outputs/d103_ramroot/factory_probe.elf'
raw = path.read_bytes()
if hashlib.sha256(raw).hexdigest() != build['factory']['dram_elf_sha256']:
    raise ValueError('Unknown original DDR wrapper')
h = struct.unpack_from('<16sHHIIIIIHHHHHH', raw)
table = [struct.unpack_from('<10I', raw, h[6] + i * 40) for i in range(h[12])]
strings = table[h[13]]
names = raw[strings[4]:strings[4] + strings[5]]
sections = []
for s in table:
    if not s[2] & 2 or not s[5]:
        continue
    name = names[s[0]:].split(b'\0', 1)[0].decode('ascii')
    body = raw[s[4]:s[4] + s[5]]
    item = {'name': name, 'address': s[3], 'bytes': s[5],
            'sha256': hashlib.sha256(body).hexdigest()}
    if name != '.factory':
        item['base64'] = base64.b64encode(body).decode()
    sections.append(item)
original = json.loads((ROOT / 'outputs/d103_ramroot/factory_probe_build.json').read_text())
build['dram'] = {'toc0_sha256': original['source_sha256'], 'factory_bytes': 0x18480,
                 'factory_segments': [{'target': 0x80, 'source': 0x80, 'bytes': 0x400},
                                      {'target': 0x480, 'source': 0xf80, 'bytes': 0x18000}],
                 'patches': original['changes'], 'sections': sections}
reader = (ROOT / 'work/root_D103CN/fel/reader/pages.bin').read_bytes()
if hashlib.sha256(reader).hexdigest() != '299109afbc3da067a0f7776f07ee21d83ab02fd4773c57836df6a8e8bf9edea4':
    raise ValueError('Physical reader differs')
build['physical_reader'] = {'bytes': len(reader), 'sha256': hashlib.sha256(reader).hexdigest(),
                           'base64': base64.b64encode(reader).decode('ascii')}
out = profile.parent / 'payload-v2-complete.json'
data = (json.dumps(build, indent=2) + '\n').encode('utf-8')
out.write_bytes(data)
print('Combined payload SHA256=' + hashlib.sha256(data).hexdigest())
print('Factory instructions are excluded; generated locally from the owner TOC0.')
```

### work/d103_portable/check_saved_captures.py

SHA256: `7f58cf31a4075c21dcf17aedfc9bfc2ceaf54e99e4f78374096dec7401d37342`

```python
"""Verify the planner against existing real captures; no synthetic media/CPU."""
from pathlib import Path
import hashlib
import json

from planner import make_plan, make_live_plan

ROOT = Path(__file__).resolve().parents[2]
reports = []
for folder in ('d103_nftl_20261020_fel0828', 'd103_nftl'):
    path = ROOT / 'outputs' / folder / 'logical_snapshot.bin'
    data = path.read_bytes()
    manifest = json.loads(path.with_suffix('.json').read_text())
    expected, before, after = make_plan(data, manifest)
    calls = []
    def read_existing_page(sector):
        if str(sector // 8) not in manifest['mapping']:
            raise ValueError('uncaptured page')
        calls.append(sector)
        return data[sector * 512:sector * 512 + 4096]
    actual, live_before, live_after = make_live_plan(read_existing_page, len(data) // 512)
    assert live_before == before and live_after == after
    for key in ('logical_sector', 'file_offset', 'original_bytes', 'inode', 'guard_set_sha256'):
        assert expected[key] == actual[key], key
    assert all(len(data[g['sector'] * 512:g['sector'] * 512 + 4096]) == 4096 and
               hashlib.sha256(data[g['sector'] * 512:g['sector'] * 512 + 4096]).hexdigest() == g['sha256']
               for g in actual['live_guard_pages'])
    old = ROOT / 'outputs/d103_root_options/root_variants/compact-uart-fresh-20261020-v2/private'
    if folder.endswith('fel0828'):
        assert before == (old / 'logical-page.before.bin').read_bytes()
        assert after == (old / 'logical-page.candidate.bin').read_bytes()
    reports.append({'capture': folder, 'logical_sector': actual['logical_sector'],
                    'file_offset': actual['file_offset'], 'config_bytes': actual['original_bytes'],
                    'metadata_guard_pages': len(actual['live_guard_pages']),
                    'read_interface_calls': len(calls), 'private_content_printed': False})
report = {'passed': True, 'real_captures_checked': len(reports), 'cases': reports,
          'USB_opened': False, 'emulation_run': False, 'ARM_executed': False,
          'new_hardware_verified': False}
(ROOT / 'outputs/d103_portable_planner_checks_20261021.json').write_text(json.dumps(report, indent=2) + '\n')
print(json.dumps(report, indent=2))
```

### work/d103_portable/check_factory_capture.py

SHA256: `f57c58fd5847d1e99b5b111694877f8238be892c1c47dbf0983042086e5ec359`

```python
"""Decode ONLY an existing capture and compare existing factory section bytes."""
from pathlib import Path
import hashlib
import json
import struct
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'work/arm_audit_deps'))
from factory import extract, build_dram

profile = json.loads((ROOT / 'outputs/d103_portable_native_v2/payload-v2-complete.json').read_text())
out = ROOT / 'outputs/d103_portable_factory_from_raw_20261021_checked'
extract(ROOT / 'outputs/d103_recovery/fresh_acquisitions/2026-10-20_evening_01/nand.raw.bin',
        ROOT / 'outputs/d103_a50_brom.bin', out, profile)
for name, original in [('u-boot.bin', '06_u-boot.bin'), ('soc-cfg.bin', '09_soc-cfg.bin'), ('dtb.dtb', '10_dtb.dtb')]:
    assert (out / name).read_bytes() == (ROOT / 'outputs/d103_factory_components' / original).read_bytes(), name
raw = (ROOT / 'outputs/d103_ramroot/factory_probe.elf').read_bytes()
h = struct.unpack_from('<16sHHIIIIIHHHHHH', raw)
sections = [struct.unpack_from('<10I', raw, h[6] + i * 40) for i in range(h[12])]
for address, body, name in build_dram((out / 'toc0.bin').read_bytes(), profile):
    matches = [s for s in sections if s[3] == address and s[2] & 2 and s[5]]
    assert len(matches) == 1, name
    s = matches[0]
    assert body == raw[s[4]:s[4] + s[5]], name
report = {'passed': True, 'factory_components_matched': 3, 'DDR_sections_matched': 5,
          'source': 'existing physical capture', 'USB_opened': False,
          'emulation_run': False, 'firmware_executed': False}
(ROOT / 'outputs/d103_portable_factory_check_20261021.json').write_text(json.dumps(report, indent=2) + '\n')
print(json.dumps(report))
```

### work/d103_portable/check_public.py

SHA256: `999205b2fd49df43cf6cd481634178591649ab2adf3ac47c416eaa71578b0ab1`

```python
"""Check real captures and the bundled entry point. No VM, synthetic media or USB."""
from pathlib import Path
import ast
import hashlib
import json
import runpy
import sys

ROOT = Path(__file__).resolve().parents[2]
public = ROOT / 'outputs/d103_public_payload_v2'
entry = public / 'exploit.py'
ast.parse(entry.read_text(encoding='utf-8'))
scope = runpy.run_path(str(entry), run_name='offline_public_check')
scope['pin'](public / 'payload.json', scope['PAYLOAD_SHA256'])
build, images, trainer, brom = scope['load_images'](ROOT / 'outputs/d103_portable_factory_from_raw_20261021')
assert len(brom) == 0xc000 and len(trainer) == len(build['dram']['sections']) == 5
assert all(hashlib.sha256(body).hexdigest() == section['sha256']
           for section in build['sections']
           for at, body, name in images if at == section['address'])
assert all(not any(name == banned or name.startswith(banned + '.') for name in sys.modules)
           for banned in ('usb1', 'libusb_package', 'unicorn', 'qemu'))
cases = []
for folder in ('d103_nftl_20261020_fel0828', 'd103_nftl'):
    path = ROOT / 'outputs' / folder / 'logical_snapshot.bin'
    data = path.read_bytes()
    manifest = json.loads(path.with_suffix('.json').read_text())
    planner = sys.modules['planner']
    plan, before, after = planner.make_plan(data, manifest)
    calls = []
    def real_read(sector):
        assert str(sector // 8) in manifest['mapping']
        calls.append(sector)
        return data[sector * 512:sector * 512 + 4096]
    found, live_before, live_after = planner.make_live_plan(real_read, len(data) // 512)
    assert before == live_before and after == live_after
    assert plan['guard_set_sha256'] == found['guard_set_sha256']
    assert len(before) == len(after) == 4096
    if folder.endswith('fel0828'):
        first = ROOT / 'outputs/d103_root_options/root_variants/compact-uart-fresh-20261020-v2/private'
        assert before == (first / 'logical-page.before.bin').read_bytes()
        assert after == (first / 'logical-page.candidate.bin').read_bytes()
    cases.append({'real_capture': folder, 'metadata_pages': len(calls), 'matched': True})
report = {'passed': True, 'public_entrypoint_sha256': hashlib.sha256(entry.read_bytes()).hexdigest(),
          'payload_sha256': scope['PAYLOAD_SHA256'], 'public_files': len(list(public.iterdir())),
          'real_captures': cases, 'own_factory_inputs_loaded': True,
          'factory_ELF_required': False, 'hardware_verified_v2': False,
          'USB_opened': False, 'emulation_run': False, 'firmware_executed': False}
(ROOT / 'outputs/d103_public_payload_checks_20261021.json').write_text(json.dumps(report, indent=2) + '\n')
print(json.dumps(report, indent=2))
```

### work/d103_portable/check_resume_and_approval.py

SHA256: `144b05351b61366c4f5970b8afc735b17bef618d92517069fdd47b50ff940f75`

```python
"""Actual saved-byte parsing/selection and refusal of piped approval; no emulator."""
from pathlib import Path
import ast
import hashlib
import json
import runpy
import sys

ROOT = Path(__file__).resolve().parents[2]
scope = runpy.run_path(str(ROOT / 'outputs/d103_public_payload_v2/exploit.py'), run_name='resume_offline_check')
transport, acquisition = sys.modules['transport'], sys.modules['acquisition']
cases = []
for relative, expected_pages in [('outputs/d103_fel_v13/first128.raw.bin', 128),
                                  ('outputs/d103_recovery/fresh_acquisitions/2026-10-20_evening_01/nand.raw.bin', 131072)]:
    path = ROOT / relative
    before = hashlib.sha256(path.read_bytes()).hexdigest()
    result = transport.inspect_prefix(path)
    assert result['pages_captured'] == expected_pages
    assert result['complete'] == (expected_pages == 131072)
    assert result['sha256'] == before
    starts = acquisition.sample_starts(expected_pages)
    assert len(starts) == min(32, expected_pages // 8) == len(set(starts))
    assert all(0 <= start and start + 8 <= expected_pages for start in starts)
    with path.open('rb') as saved:
        for start in starts:
            saved.seek(start * 2176)
            assert len(saved.read(8 * 2176)) == 8 * 2176
    assert hashlib.sha256(path.read_bytes()).hexdigest() == before
    cases.append({'actual_saved_pages': expected_pages, 'prefix_hash_verified': True,
                  'sample_batches_bounded': len(starts), 'source_unchanged': True})
if sys.stdin.isatty():
    raise ValueError('This check must use noninteractive stdin; never type an approval in a test')
try:
    known_plan = json.loads((ROOT / 'outputs/d103_portable_plan_v2_20261021/plan.json').read_text())
    scope['confirm_apply'](known_plan['logical_sector'], 128, True)
except ValueError as error:
    assert 'Interactive approval required' in str(error)
else:
    raise AssertionError('Noninteractive approval must be rejected')
# Static ordering: consent precedes the durable marker and all USB connections.
function = next(n for n in ast.walk(ast.parse((ROOT / 'work/d103_portable/portable.py').read_text()))
                if isinstance(n, ast.FunctionDef) and n.name == 'apply')
calls = [n for n in ast.walk(function) if isinstance(n, ast.Call)]
approval = min(n.lineno for n in calls if isinstance(n.func, ast.Name) and n.func.id == 'confirm_apply')
connection = min(n.lineno for n in calls if isinstance(n.func, ast.Name) and n.func.id == 'connect')
marker = min(n.lineno for n in calls if isinstance(n.func, ast.Attribute) and n.func.attr == 'open')
assert approval < marker < connection
assert 'usb1' not in sys.modules and 'libusb_package' not in sys.modules and 'unicorn' not in sys.modules
report = {'passed': True, 'real_saved_capture_checks': cases,
          'noninteractive_approval_refused': True, 'approval_before_USB_and_consumed_marker': True,
          'hardware_resume_tested': False, 'NAND_write_tested': False,
          'USB_opened': False, 'emulation_run': False}
(ROOT / 'outputs/d103_resume_approval_checks_20261021.json').write_text(json.dumps(report, indent=2) + '\n')
print(json.dumps(report, indent=2))
```

### work/d103_portable/check_partial_factory.py

SHA256: `c5de3658b2b75aa6ac1c1ddc13de7ed0bc7d84e4e0787cfe856f1a6049da50af`

```python
"""Extract from an ACTUAL saved 4096-page prefix; not generated NAND/CPU emulation."""
from pathlib import Path
import hashlib
import json
import runpy
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'work/arm_audit_deps'))
folder = ROOT / 'outputs/d103_actual_prefix_factory_resume_check_20261021'
folder.mkdir(exist_ok=False)
raw = ROOT / 'outputs/d103_recovery/fresh_acquisitions/2026-10-20_evening_01/nand.raw.bin'
prefix = folder / 'first4096.raw.bin'
with raw.open('rb') as source:
    actual = source.read(4096 * 2176)
assert len(actual) == 4096 * 2176
prefix.write_bytes(actual)
sys.argv = ['exploit.py', '--extract-factory', str(prefix), '--brom', str(ROOT / 'outputs/d103_a50_brom.bin'),
            '--out', str(folder / 'factory')]
runpy.run_path(str(ROOT / 'outputs/d103_public_payload_v2/exploit.py'), run_name='__main__')
known = ROOT / 'outputs/d103_portable_factory_from_raw_20261021'
names = ('brom.bin', 'toc0.bin', 'u-boot.bin', 'soc-cfg.bin', 'dtb.dtb')
assert all((folder / 'factory' / name).read_bytes() == (known / name).read_bytes() for name in names)
assert prefix.read_bytes() == actual
transport, acquisition = sys.modules['transport'], sys.modules['acquisition']
source_record = raw.with_name('physical_backup_receipt.json')
record = json.loads(source_record.read_text())
record.update(complete=False, raw_file=str(prefix), bytes=len(actual),
              sha256=hashlib.sha256(actual).hexdigest(), derived_prefix_for_offline_check=True)
receipt = folder / 'receipt.json'
receipt.write_text(json.dumps(record))
prefix.with_suffix('.bin.range.json').write_bytes(raw.with_suffix('.bin.range.json').read_bytes())
expected = 0
with raw.with_suffix('.bin.hashes.jsonl').open() as original, prefix.with_suffix('.bin.hashes.jsonl').open('x') as journal:
    for line in original:
        item = json.loads(line)
        assert item['first'] == expected
        if expected + item['count'] > 4096:
            break
        journal.write(line)
        expected += item['count']
        if expected == 4096:
            break
assert expected == 4096
assert transport.verify_backup(receipt, fresh=False, allow_partial=True) == (prefix, record['sha256'])
try:
    transport.verify_backup(receipt, fresh=False)
except ValueError as error:
    assert 'Backup is partial' in str(error)
else:
    raise AssertionError('Partial prefix must require explicit authorization')
with raw.open('rb') as source:
    source.seek(4096 * 2176)
    actual_next_chunk = source.read(8 * 2176)
with prefix.open('ab') as output, prefix.with_suffix('.bin.hashes.jsonl').open('a') as journal:
    acquisition.append_chunk(output, journal, 4096, 8, actual_next_chunk)
assert prefix.read_bytes() == actual + actual_next_chunk
assert transport.inspect_prefix(prefix)['pages_captured'] == 4104
assert 'usb1' not in sys.modules and 'libusb_package' not in sys.modules and 'unicorn' not in sys.modules
report = {'passed': True, 'physical_prefix_pages': 4096, 'matched_factory_files': len(names),
          'input_is_actual_saved_capture_prefix': True, 'source_unchanged': True,
          'partial_requires_explicit_authorization': True,
          'append_function_preserved_real_prefix': True, 'verified_pages_after_append': 4104,
          'USB_opened': False, 'ARM_executed': False, 'emulation_run': False}
(ROOT / 'outputs/d103_partial_factory_checks_20261021.json').write_text(json.dumps(report, indent=2) + '\n')
print(json.dumps(report))
```

### work/d103_portable/native/core.c

SHA256: `f5dec1eb1bf5e9a04f000af1a09313c3aed329a3d98ccf3450b9455a07020662`

```c
/* RAM-only, READ-ONLY metadata/NFTL adapter. No hardware entry point.
 * Requires a separately initialized/pinned factory physical page reader,
 * verified 32-KiB boot-info in RAM, original U-Boot BSS/heap/config setup.
 * Not an installer. No program, erase, badmark, flush or close is exposed.
 */
#include <stdint.h>
#define B 0x4a000000u
#define W(a) (*(volatile uint32_t *)(uintptr_t)(a))
#define H(a) (*(volatile uint16_t *)(uintptr_t)(a))
typedef uint32_t (*f1)(uint32_t);
typedef int (*f4)(uint32_t,uint32_t,uint32_t,uint32_t);
struct parameters {
 uint32_t boot,info,request,main,spare,raw_reader;
 uint32_t context,partition,physical,reads,write_attempts,stage;
};
static struct parameters *active;
static void fill(uint32_t p,uint32_t n,uint8_t value) {
 for(uint32_t i=0;i<n;i++)*(volatile uint8_t *)(uintptr_t)(p+i)=value;
}
static void copy(uint32_t dst,uint32_t src,uint32_t n) {
 for(uint32_t i=0;i<n;i++)*(volatile uint8_t *)(uintptr_t)(dst+i)=*(volatile uint8_t *)(uintptr_t)(src+i);
}
static int deny(void) {active->write_attempts++;return -1;}
static int raw_row(uint32_t row) {
 if(row>=131072)return -213;
 uint32_t r=active->request;
 W(r)=0;W(r+4)=row/64;W(r+8)=row%64;W(r+12)=4;
 W(r+16)=active->main;W(r+20)=active->spare;W(r+24)=8;
 int result=(int)((f1)(uintptr_t)active->raw_reader)(r);
 active->reads++;
 return result;
}
int metadata_load_boot(struct parameters *p) {
 active=p;p->context=0;p->partition=0;p->physical=0;
 p->reads=0;p->write_attempts=0;p->stage=0;
 if(p->raw_reader!=B+0x7a52cu || (p->request&63) || (p->main&63) || (p->spare&63))return -211;
 const uint32_t starts[4]={1216,1984,2752,3520};
 for(unsigned c=0;c<4;c++)for(unsigned page=0;page<16;page++) {
  int result=raw_row(starts[c]+page);
  if(result)return result;
  uint32_t expected=p->boot+page*2048;
  if(!c)copy(expected,p->main,2048);
  else for(unsigned i=0;i<2048;i++)
   if(*(volatile uint8_t *)(uintptr_t)(expected+i)!=*(volatile uint8_t *)(uintptr_t)(p->main+i))return -212;
 }
 if(W(p->boot)!=0xaa55a5a5u || W(p->boot+4)!=32768)return -214;
 p->stage=1;
 return 0;
}
static int super_read(uint32_t chip,uint32_t block,uint32_t page,uint32_t sectors,uint32_t data,uint32_t spare) {
 if(chip || block<33 || block>=1024 || page>=64 || (sectors && sectors!=8))return -201;
 for(uint32_t plane=0;plane<2;plane++) {
  int result=raw_row((block*2+plane)*64+page);
  if(result)return result; /* ECC warning/error is not silently accepted. */
  if(data)copy(data+plane*2048,active->main,2048);
  if(spare) {
   if(!plane)copy(spare,active->spare,8);
   else {copy(spare+8,active->spare+1,7);*(volatile uint8_t *)(uintptr_t)(spare+15)=255;}
  }
 }
 return 0;
}
static uint32_t alloc(uint32_t bytes) {
 return ((f1)(B+0x56f70u))(bytes);
}
int metadata_open(struct parameters *p) {
 active=p;p->context=0;p->partition=0;p->physical=0;
 p->reads=0;p->write_attempts=0;p->stage=1;
 if(p->raw_reader!=B+0x7a52cu || (p->request&63) || (p->main&63) || (p->spare&63) ||
    W(p->boot)!=0xaa55a5a5u || W(p->boot+4)!=32768 || W(p->boot+0x18)!=33 ||
    W(p->boot+0x204)!=11 || W(p->boot+0x30)!=0x63726365u)return -202;
 uint32_t info=p->info;
 fill(info,0x9c4,0);
 H(info)=0;H(info+2)=8;H(info+4)=16;H(info+6)=64;H(info+8)=1024;H(info+10)=1;
 W(info+0x9b4)=10000;W(info+0x9b8)=1;W(info+0x9c0)=p->boot;
 W(B+0xfe5a8u)=p->boot;
 const uint32_t slots[4]={0x30,0x28,0x2c,0x34};
 const uint32_t sizes[4]={4096,2048,4096,0xd88};
 for(unsigned i=0;i<4;i++) {
  uint32_t memory=alloc(sizes[i]);
  if(!memory)return -203;
  W(info+slots[i])=memory;fill(memory,sizes[i],255);
 }
 p->stage=2;
 /* Existing valid captured metadata path of the original factory routine.
  * Deliberately no secure-storage probe/update or blank-NAND provisioning.
  */
 if(((f4)(B+0x705c0u))(info,0,33,0))return -204;
 uint32_t physical=W(info+0x38);
 if(!physical || W(physical+0x30) || H(physical+0x1c)!=33 ||
    H(physical+0x1e) || H(physical+0x20)!=1023 || H(physical+0x22) ||
    H(physical+0xa)!=991 || W(physical+0x18)!=462848)return -205;
 p->physical=physical;
 W(physical+0x38)=(uint32_t)(uintptr_t)super_read;
 W(physical+0x3c)=(uint32_t)(uintptr_t)deny;
 W(physical+0x40)=(uint32_t)(uintptr_t)deny;
 uint32_t partition=((f1)(B+0x6c630u))(physical);
 if(!partition)return -206;
 p->partition=partition;
 /* Defense in depth: reject at public partition callbacks as well. */
 W(partition+0x54)=(uint32_t)(uintptr_t)deny;
 W(partition+0x5c)=(uint32_t)(uintptr_t)deny;
 W(partition+0x64)=(uint32_t)(uintptr_t)deny;
 uint32_t context=alloc(0x48);
 if(!context)return -207;
 fill(context,0x48,0);W(context+4)=partition;p->stage=3;
 if(((f4)(B+0x6bd7cu))(context,0,0,0))return -208;
 p->context=context;p->stage=4;
 if(p->write_attempts)return -209;
 return 0;
}
int metadata_read(struct parameters *p,uint32_t sector,uint32_t count,uint32_t buffer) {
 if(active!=p || p->stage!=4 || !p->context || p->write_attempts || !count ||
    sector>=462848 || count>462848-sector)return -210;
 return ((f4)(uintptr_t)W(p->context+0x28))(p->context,sector,count,buffer);
}
```

### work/d103_portable/native/entry.S

SHA256: `0175e6f1848fc9fd5cf194269d98c3b95e81268e79f0b6222bc2b8561cefcf01`

```asm
.syntax unified
.cpu cortex-a7
.arm
.section .entry,"ax",%progbits
.global _start
.type _start,%function
_start:
    push {r0-r12,lr}
    mrs r4,cpsr
    /* Check the CPU before touching the unproven DRAM stack. Do not disable
     * MMU/caches or change exception vectors to force compatibility. */
    ldr r0,=0x36000
    ldr r1,=0xd1034e50
    str r1,[r0]
    mov r1,#8
    str r1,[r0,#4]
    ldr r1,=0x36200
    ldr r1,[r1,#12]
    str r1,[r0,#8]
    str r4,[r0,#16]
    ldr r1,=0xd1034e5f
    str r1,[r0,#252]
    and r1,r4,#31
    cmp r1,#19
    bne preflight_reject
    mrc p15,0,r1,c1,c0,0
    str r1,[r0,#20]
    tst r1,#0x1000
    bne preflight_reject
    tst r1,#5
    bne preflight_reject
    mrc p15,0,r1,c0,c0,5
    str r1,[r0,#24]
    tst r1,#255
    bne preflight_reject
    cpsid if
    mov r5,sp
    ldr sp,=0x4b030000
    push {r4,r5}
    mov r0,r4
    ldr r3,=probe_main
    blx r3
    pop {r4,r5}
    mov sp,r5
    msr cpsr_cxsf,r4
    pop {r0-r12,pc}
preflight_reject:
    mvn r1,#99
    str r1,[r0,#12]
    mov r1,#0xe0
    str r1,[r0,#4]
    dsb sy
    msr cpsr_cxsf,r4
    pop {r0-r12,pc}
.size _start,.-_start
```

### work/d103_portable/native/physical.c

SHA256: `8ea48f95105d08df6b3ff9de366b4515f7df18311fde5690118768369c6da39b`

```c
/* HELD experimental RAM probe. NOT a root/flash/OTA installer.
 * Requires a separately verified fresh DRAM init and image readback.
 * Mode 0: RAM/bootstrap only. Mode 1: one physical NAND page, no NFTL.
 * MMIO behavior, DMA coherency and FEL return remain untested on hardware.
 */
#include <stdint.h>
#define W(a) (*(volatile uint32_t *)(uintptr_t)(a))
#define B 0x4a000000u
#define CTX (B+0xfe5d0u)
#define NSI (B+0xfe5b4u)
#define NDFC 0x04011000u
#define REP ((volatile uint32_t *)0x36000u)
#define CMD ((volatile uint32_t *)0x36200u)
#define DATA 0x4b400040u
#define SPARE 0x4b401040u
#define REQ 0x4b402000u
#define TEMP 0x4b403000u
#define ID (TEMP+0x200u)
typedef int (*f0)(void);
typedef int (*f1)(uint32_t);
typedef int (*f2)(uint32_t,uint32_t);
typedef int (*f3)(uint32_t,uint32_t,uint32_t);
static void zero(uint32_t start,uint32_t end) {
 for(uint32_t p=start;p<end;p+=4)W(p)=0;
}
static uint32_t sum(uint32_t start,uint32_t bytes) {
 uint32_t h=2166136261u;
 for(uint32_t p=start;p<start+bytes;p++)h=(h^*(volatile uint8_t *)(uintptr_t)p)*16777619u;
 return h;
}
static void finish(int error) {
 REP[3]=(uint32_t)error;
 __asm__ volatile("dsb sy; isb":::"memory");
 REP[1]=error?0xe0u:0x90u;
}
void probe_main(uint32_t entry_cpsr) {
 uint32_t sctlr,mpidr;
 __asm__ volatile("mrc p15,0,%0,c1,c0,0":"=r"(sctlr));
 __asm__ volatile("mrc p15,0,%0,c0,c0,5":"=r"(mpidr));
 for(unsigned i=0;i<64;i++)REP[i]=0;
 REP[0]=0xd1034e50u;REP[1]=0x10;REP[2]=CMD[3];
 REP[4]=entry_cpsr;REP[5]=sctlr;REP[6]=mpidr;REP[63]=0xd1034e5fu;
 /* No attempt to change MMU/cache/security world or move exception vectors. */
 if((entry_cpsr&31)!=19 || (sctlr&0x1005u) || (mpidr&0xffu)) {finish(-100);return;}
 if(CMD[0]!=0xd1034e43u || CMD[1]!=1 || CMD[2]>1 || CMD[4]!=4224u || CMD[5] || CMD[6] || CMD[7]) {finish(-101);return;}
 REP[7]=CMD[2];REP[8]=CMD[4];
 /* Linked-address use: no relocation. Raw relocation records are intentionally
  * discarded by BSS clear only AFTER the original image is uploaded/verified. */
 zero(B+0xc467cu,B+0x100d70u);
 ((f2)(B+0x1449cu))(0x4b100000u,0x200000u);
 ((f0)(B+0x5950u))();
 if(((f1)(B+0x5a28u))(0x4b500000u)) {finish(-102);return;}
 W(B+0xad828u)=0x4b520000u;
 REP[9]=W(B+0xc4ce4u);REP[10]=W(B+0xc4cdcu);
 REP[11]=W(B+0xad750u+0x1cu);REP[12]=W(B+0xad828u);
 REP[1]=0x20;
 if(CMD[2]==0) {finish(0);return;} /* No controller/MMIO in bootstrap mode. */
 ((f0)(B+0x7123cu))();
 if(((f1)(B+0x767acu))(CTX)) {finish(-103);return;}
 REP[1]=0x30;
 int result=((f1)(B+0x78eecu))(CTX);
 REP[13]=(uint32_t)result;REP[14]=W(NDFC+0xc00u);
 /* Factory controller init discards reset errors. Refuse stuck reset. */
 if(result || (REP[14]&2)) {finish(-104);return;}
 zero(TEMP,TEMP+0x240u);W(TEMP+0x104u)=CTX;
 result=((f2)(B+0x73568u))(TEMP,0);
 if(result) {finish(-105);return;}
 result=((f3)(B+0x737c0u))(TEMP,0,ID);
 REP[15]=W(ID);REP[16]=W(ID+4);
 if(result || REP[15]!=0x1590da98u || REP[16]!=0x00081676u) {finish(-106);return;}
 REP[1]=0x40;
 result=((f2)(B+0x758d4u))(NSI,CTX);
 uint32_t nci=W(NSI+8);
 REP[17]=(uint32_t)result;REP[18]=nci;
 if(result || W(NSI)!=1 || W(CTX+0xcu)!=1 || nci!=B+0xff6dcu) {finish(-107);return;}
 if(W(nci+0x18)!=2048 || W(nci+0x1c)!=4 || W(nci+0x20)!=64 ||
    W(nci+0xb8)!=3 || W(nci+0x104)!=CTX || W(nci+0x108)!=B+0xc1f84u) {finish(-108);return;}
 W(B+0xff6d8u)=NSI;
 ((f0)(B+0x7c134u))();
 for(uint32_t p=DATA-64;p<DATA+2048+64;p++)*(volatile uint8_t *)(uintptr_t)p=0xcdu;
 for(uint32_t p=SPARE-64;p<SPARE+8+64;p++)*(volatile uint8_t *)(uintptr_t)p=0xcdu;
 W(REQ)=0;W(REQ+4)=66;W(REQ+8)=0;W(REQ+12)=4;
 W(REQ+16)=DATA;W(REQ+20)=SPARE;W(REQ+24)=8;
 REP[1]=0x50;
 result=((f1)(B+0x7a52cu))(REQ);
 REP[19]=(uint32_t)result;REP[20]=W(NDFC);REP[21]=W(NDFC+0x34u);
 for(unsigned i=0;i<64;i++) {
  if(*(volatile uint8_t *)(uintptr_t)(DATA-64+i)!=0xcd ||
     *(volatile uint8_t *)(uintptr_t)(DATA+2048+i)!=0xcd ||
     *(volatile uint8_t *)(uintptr_t)(SPARE-64+i)!=0xcd ||
     *(volatile uint8_t *)(uintptr_t)(SPARE+8+i)!=0xcd) {finish(-109);return;}
 }
 if(result) {finish(result);return;} /* ECC-limit 10 is not silently accepted. */
 if(((REP[20]>>24)&15)!=15 || (REP[21]&0x21u)) {finish(-110);return;}
 REP[22]=sum(DATA,2048);REP[23]=sum(SPARE,8);REP[24]=2048;REP[25]=8;
 finish(0);
 /* Deliberately no NAND_close/NFTL/flush/secure-storage/format/program/erase.
  * Controller/clocks are not restored; a fresh FEL power cycle is required
  * before any further hardware operation. No automatic retry is provided. */
}
```

### work/d103_portable/native/worker.c

SHA256: `d13be973cd1a69f004433d311d67b30161e5168a0f043e25c8ce94c4a9e18d2d`

```c
/* Persistent READ/PREPARE/APPLY session; new hardware ABI, not yet verified. */
#define probe_main physical_probe_main
#include "physical.c"
#undef probe_main
#define P 0x4b54b000u
#define BOOT 0x4b540040u
#define INFO 0x4b54a000u
#define BEFORE 0x4b550040u
#define AFTER 0x4b552040u
#define CHECK 0x4b554040u
#define STATE 0x4b570000u
#define LIVE 0x4b57ff00u
#define MBR 0x4b580040u
#define OUTPUT 0x4b600040u
#define VERIFY 0x4b404040u
#define VERIFY_SPARE 0x4b405040u
#define MAGIC 0xd1035032u
static void pattern(uint32_t at,uint32_t n) {
 for(uint32_t i=0;i<n;i++)*(volatile uint8_t *)(uintptr_t)(at+i)=0xcd;
}
static int guard(uint32_t at,uint32_t n) {
 for(unsigned i=0;i<64;i++)
  if(*(volatile uint8_t *)(uintptr_t)(at-64+i)!=0xcd ||
     *(volatile uint8_t *)(uintptr_t)(at+n+i)!=0xcd)return -1;
 return 0;
}
static int guards(void) {
 return guard(BOOT,32768) || guard(BEFORE,4096) || guard(AFTER,4096) ||
  guard(CHECK,4096) || guard(MBR,16384) || guard(OUTPUT,65536) ||
  guard(DATA,2048) || guard(SPARE,8) || guard(VERIFY,2048) || guard(VERIFY_SPARE,8);
}
static void init(uint32_t cpsr) {
 physical_probe_main(cpsr);
 if(REP[1]!=0x90 || REP[3] || REP[7]!=1)return;
 W(LIVE)=0;
 pattern(BOOT-64,32768+128);pattern(BEFORE-64,4096+128);
 pattern(AFTER-64,4096+128);pattern(CHECK-64,4096+128);
 pattern(MBR-64,16384+128);pattern(OUTPUT-64,65536+128);
 pattern(VERIFY-64,2048+128);pattern(VERIFY_SPARE-64,8+128);
 zero(P,P+48);zero(STATE,STATE+64);
 W(P)=BOOT;W(P+4)=INFO;W(P+8)=REQ;W(P+12)=DATA;W(P+16)=SPARE;W(P+20)=B+0x7a52cu;
 REP[1]=0x60;int r=((f1)(METADATA_LOAD_BOOT))(P);REP[36]=(uint32_t)r;
 if(r || W(P+36)!=64 || guards()){finish(r?r:-801);return;}
 REP[1]=0x68;r=((f1)(METADATA_OPEN))(P);REP[37]=(uint32_t)r;
 if(r || W(P+44)!=4 || W(P+40) || guards()){finish(r?r:-802);return;}
 W(LIVE+4)=CMD[3];W(LIVE)=MAGIC;REP[7]=10;REP[27]=W(P+44);REP[30]=W(P+40);
 __asm__ volatile("dsb sy":::"memory");finish(0);
}
void probe_main(uint32_t cpsr) {
 if(CMD[0]==0xd1034e43u){init(cpsr);return;}
 for(unsigned i=0;i<64;i++)REP[i]=0;
 REP[0]=0xd1034e50u;REP[1]=0x70;REP[2]=CMD[3];REP[4]=cpsr;REP[63]=0xd1034e5fu;
 if(CMD[0]!=MAGIC || CMD[1]!=2 || CMD[3]!=W(LIVE+4) || W(LIVE)!=MAGIC ||
    CMD[7]!=~CMD[3] || W(P+44)!=4 || W(P+40) || guards()){finish(-803);return;}
 uint32_t op=CMD[2];REP[7]=10+op;
 int r=0;
 if(op==2) {
  uint32_t sector=CMD[4],pages=CMD[5];
  if(CMD[6] || !pages || pages>16 || (sector&7u) || sector>=462848u || pages*8>462848u-sector){finish(-804);return;}
  for(uint32_t i=0;i<pages;i++) {
   r=((int(*)(uint32_t,uint32_t,uint32_t,uint32_t))(METADATA_READ))(P,sector+i*8,8,OUTPUT+i*4096);
   if(r)break;
  }
  REP[31]=pages;REP[29]=sum(OUTPUT,pages*4096);
 } else if(op==3) {
  r=((int(*)(uint32_t,uint32_t,uint32_t,uint32_t,uint32_t))(WRITER_PREPARE))(P,CMD[3],CMD[4],CMD[5],CMD[6]);
  REP[29]=sum(CHECK,4096);
 } else if(op==4) {
  if(CMD[4] || CMD[5] || CMD[6]){finish(-805);return;}
  r=((int(*)(uint32_t,uint32_t))(WRITER_APPLY))(P,CMD[3]);
  for(unsigned i=0;i<8;i++)REP[32+i]=W(WRITER_REPORT+i*4);
  for(unsigned i=0;i<8;i++)REP[40+i]=W(0x4b406000u+i*4);
  REP[29]=sum(CHECK,4096);
 } else r=-806;
 if(!r && (guards() || W(P+40)))r=-807;
 finish(r);
}
```

### work/d103_portable/native/worker.ld

SHA256: `7cb13e9f61610b0c2f23ee987ec1d235d565040bdef4c9f0b473a4327f69d29b`

```text
ENTRY(_start)
PHDRS { sram PT_LOAD FLAGS(5); code PT_LOAD FLAGS(7); }
SECTIONS {
 . = 0x28000;
 .entry : { KEEP(*(.entry)) } :sram
 . = 0x4b000000;
 .text : { *(.text*) } :code
 .rodata : { *(.rodata*) } :code
 .data : { *(.data*) } :code
 .bss : { *(.bss*) *(COMMON) } :code
 /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.comment*) *(.note*) }
}
ASSERT(SIZEOF(.entry) <= 256, "SRAM entry too large")
ASSERT(. < 0x4b010000, "worker exceeds reservation")
```

### work/d103_portable/native/writer.c

SHA256: `7c1eca45f7e7aaed7004d83df4c0943362f8df21c2218e61ffc0229e31b874c0`

```c
/* Dynamic, single-page UART edit over the pinned factory NFTL backend.
 * No sector/file-length constant from the first device. No erase or retry.
 * NOT hardware verified: this is a new ABI, separate from the v1 payload.
 */
#include "core.c"
#define PADDR 0x4b54b000u
#define BEFORE 0x4b550040u
#define AFTER 0x4b552040u
#define CHECK 0x4b554040u
#define STATE 0x4b570000u
#define MBR 0x4b580040u
#define PROGRAM_STATE 0x4b406000u
#define MAGIC 0xd1035032u
struct edit_state {
 uint32_t magic,nonce,sector,offset,length,before_hash,after_hash,prepared,used;
 uint32_t udisk_start,udisk_end;
};
volatile uint32_t writer_report[8];
static int equal(uint32_t a,uint32_t b,uint32_t n) {
 for(uint32_t i=0;i<n;i++)
  if(*(volatile uint8_t *)(uintptr_t)(a+i)!=*(volatile uint8_t *)(uintptr_t)(b+i))return 0;
 return 1;
}
static uint32_t hash(uint32_t at,uint32_t n) {
 uint32_t h=2166136261u;
 for(uint32_t i=0;i<n;i++)h=(h^*(volatile uint8_t *)(uintptr_t)(at+i))*16777619u;
 return h;
}
static uint32_t crc32(uint32_t at,uint32_t n) {
 uint32_t c=~0u;
 for(uint32_t i=0;i<n;i++) {
  c^=*(volatile uint8_t *)(uintptr_t)(at+i);
  for(unsigned bit=0;bit<8;bit++)c=(c>>1)^((0u-(c&1u))&0xedb88320u);
 }
 return ~c;
}
static int ptr(uint32_t p,uint32_t n) {
 return p>=0x4b100000u && p<=0x4b300000u-n;
}
static int valid(struct parameters *p) {
 return (uintptr_t)p==PADDR && active==p && p->stage==4 &&
  ptr(p->context,0x48) && ptr(p->partition,0x68) && ptr(p->physical,0x44) &&
  !p->write_attempts && W(p->context+0x28)==B+0x6bd1cu &&
  W(p->context+0x2c)==B+0x6bd14u && W(p->context+0x30)==B+0x6bd04u &&
  W(p->context+0x34)==B+0x6bd0cu;
}
static void disable_writer(struct parameters *p) {
 W(p->physical+0x3c)=(uint32_t)(uintptr_t)deny;
 W(p->partition+0x5c)=(uint32_t)(uintptr_t)deny;
}
static int failed(struct parameters *p,int error) {
 disable_writer(p);writer_report[1]=(uint32_t)error;return error;
}
/* Independently restrict writes to the LIVE CRC-valid UDISK partition.
 * A caller cannot turn a valid dynamic sector into a boot/rootfs write.
 */
static int udisk(struct parameters *p,uint32_t *low,uint32_t *high) {
 uint32_t good=0;
 for(uint32_t copy=0;copy<4;copy++) {
  for(uint32_t page=0;page<4;page++) {
   int r=metadata_read(p,copy*32+page*8,8,MBR+page*4096);
   if(r)return r;
  }
  if(W(MBR+8)!=0x74666f73u || W(MBR+12)!=0x31313477u ||
     crc32(MBR+4,16380)!=W(MBR))continue;
  uint32_t count=W(MBR+24),found=0,lo=0,hi=0;
  if(!count || count>127)return -721;
  for(uint32_t i=0;i<count;i++) {
   uint32_t entry=MBR+32+i*128;
   if(W(entry+32)!=0x53494455u || H(entry+36)!=0x004bu)continue;
   if(found++ || W(entry) || W(entry+8))return -722;
   lo=W(entry+4);uint32_t size=W(entry+12);
   if(!lo || lo>=462848u || size>462848u-lo || (!size && i+1!=count))return -723;
   hi=size?lo+size:462848u;
  }
  if(found!=1 || (good && (lo!=*low || hi!=*high)))return -724;
  *low=lo;*high=hi;good++;
 }
 return good?0:-725;
}
int writer_prepare(struct parameters *p,uint32_t nonce,uint32_t sector,uint32_t offset,uint32_t length) {
 volatile struct edit_state *s=(volatile struct edit_state *)(uintptr_t)STATE;
 if(!valid(p) || s->prepared || s->used || (sector&7u) || !length ||
    offset>=4096u || length>4096u-offset || sector>462848u-8u)return -701;
 if(W(p->partition+0x54)!=(uint32_t)(uintptr_t)deny ||
    W(p->partition+0x64)!=(uint32_t)(uintptr_t)deny ||
    W(p->physical+0x40)!=(uint32_t)(uintptr_t)deny)return -702;
 uint32_t lo=0,hi=0;int r=udisk(p,&lo,&hi);
 if(r)return r;
 if(sector<lo || sector+8u>hi)return -703;
 r=metadata_read(p,sector,8,CHECK);
 if(r)return r;
 if(!equal(CHECK,BEFORE,4096) || !equal(BEFORE,AFTER,offset) ||
    !equal(BEFORE+offset+length,AFTER+offset+length,4096-offset-length))return -704;
 s->magic=MAGIC;s->nonce=nonce;s->sector=sector;s->offset=offset;s->length=length;
 s->before_hash=hash(BEFORE,4096);s->after_hash=hash(AFTER,4096);
 s->udisk_start=lo;s->udisk_end=hi;s->prepared=1;
 __asm__ volatile("dsb sy":::"memory");
 return 0;
}
int writer_apply(struct parameters *p,uint32_t nonce) {
 volatile struct edit_state *s=(volatile struct edit_state *)(uintptr_t)STATE;
 if(!valid(p) || s->magic!=MAGIC || s->nonce!=nonce || !s->prepared || s->used ||
    (s->sector&7u) || !s->length || s->offset>=4096u || s->length>4096u-s->offset ||
    s->sector<s->udisk_start || s->sector>462848u-8u || s->sector+8u>s->udisk_end)return -711;
 s->used=1; /* Any attempt, including an error, consumes this RAM session. */
 for(unsigned i=0;i<8;i++)writer_report[i]=0;
 writer_report[0]=1;
 if(hash(BEFORE,4096)!=s->before_hash || hash(AFTER,4096)!=s->after_hash ||
    !equal(BEFORE,AFTER,s->offset) ||
    !equal(BEFORE+s->offset+s->length,AFTER+s->offset+s->length,4096-s->offset-s->length))
  return failed(p,-712);
 int result=metadata_read(p,s->sector,8,CHECK);
 if(result || !equal(CHECK,BEFORE,4096))return failed(p,result?result:-713);
 W(PROGRAM_STATE)=0xd1035751u;W(PROGRAM_STATE+4)=2;
 for(uint32_t i=8;i<32;i+=4)W(PROGRAM_STATE+i)=0;
 W(p->physical+0x3c)=0x59240000u;
 W(p->partition+0x5c)=B+0x6c54cu;
 writer_report[0]=2;
 result=((f4)(uintptr_t)W(p->context+0x2c))(p->context,s->sector,8,AFTER);
 writer_report[2]=(uint32_t)result;
 if(result || p->write_attempts || W(PROGRAM_STATE+20))return failed(p,result?result:-714);
 writer_report[0]=3;
 result=((int(*)(uint32_t,uint32_t))(uintptr_t)W(p->context+0x30))(p->context,1000);
 writer_report[3]=(uint32_t)result;
 if(result || p->write_attempts || W(PROGRAM_STATE+20))return failed(p,result?result:-715);
 writer_report[0]=4;disable_writer(p);
 if(W(PROGRAM_STATE+4) || W(PROGRAM_STATE+8)!=2 || W(PROGRAM_STATE+12)!=8 ||
    W(PROGRAM_STATE+24)!=2 || W(PROGRAM_STATE+28)!=2)return failed(p,-716);
 result=metadata_read(p,s->sector,8,CHECK);
 if(result || !equal(CHECK,AFTER,4096))return failed(p,result?result:-717);
 writer_report[0]=5;writer_report[4]=p->write_attempts;writer_report[5]=2;
 return 0;
}
```

### work/d103_portable/native/writer.ld

SHA256: `3c3683acd10114a898cd7ee659d7eb77ef210a3f3e2513b39cfcc4d88aee0f83`

```text
ENTRY(writer_apply)
SECTIONS {
 . = 0x59250000;
 .text : { *(.text*) }
 .rodata : { *(.rodata*) }
 .data : { *(.data*) }
 .bss : { *(.bss*) *(COMMON) }
 /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.comment*) *(.note*) }
}
```

### work/native_metadata/checked_paired_program.c

SHA256: `341b424e7c1a2e22261f2a47595e214480f344430b14a004f451099b203bbd47`

```c
/* HELD two-plane callback. No bootstrap, USB, erase or hardware permission.
 * Factory modes: BEGIN(req,1), END(req), BEGIN(req,2), END(req).
 * No STATUS/READ may be inserted between the two halves. A failed/ambiguous
 * half poisons the whole session; this does NOT promise physical atomicity.
 * This ABI deliberately has a different state magic from the old writer.
 */
#include <stdint.h>
#define W(a) (*(volatile uint32_t *)(uintptr_t)(a))
#define BYTE(a) (*(volatile uint8_t *)(uintptr_t)(a))
#define B 0x4a000000u
#define CTX (B+0xfe5d0u)
#define NSI (B+0xfe5b4u)
#define NCI (B+0xff6dcu)
#define DATA 0x4b400040u
#define SPARE 0x4b401040u
#define REQ 0x4b402000u
#define VERIFY 0x4b404040u
#define VERIFY_SPARE 0x4b405040u
#define STATE 0x4b406000u
#define MAGIC 0xd1035751u
typedef int (*f1)(uint32_t);
typedef int (*f2)(uint32_t,uint32_t);
struct state { uint32_t magic,remaining,attempts,phase; int32_t result;
               uint32_t poisoned,begin_calls,verified; };
static int fail(struct state *s,int error) {
 s->result=error;s->poisoned=1;s->remaining=0;return error;
}
static int input(uint32_t p,uint32_t size) {
 return p>=0x4b100000u && p<=0x4b300000u-size;
}
static int guards(uint32_t p,uint32_t size) {
 for(uint32_t i=0;i<64;i++)
  if(BYTE(p-64+i)!=0xcd || BYTE(p+size+i)!=0xcd)return -1;
 return 0;
}
static int all_guards(void) {
 return guards(DATA,2048) || guards(SPARE,8) ||
        guards(VERIFY,2048) || guards(VERIFY_SPARE,8);
}
static int cleanup(void) {
 return W(CTX+0x4a4) || W(CTX+0x4e4) || (W(0x04011034u)&0x21u) ||
        ((W(0x04011000u)>>24)&15u)!=15u;
}
static uint8_t spare_byte(uint32_t p,uint32_t plane,uint32_t i) {
 return plane ? (i?BYTE(p+7+i):255) : BYTE(p+i);
}
static void request(uint32_t block,uint32_t page,uint32_t main,uint32_t spare) {
 W(REQ)=0;W(REQ+4)=block;W(REQ+8)=page;W(REQ+12)=4;
 W(REQ+16)=main;W(REQ+20)=spare;W(REQ+24)=8;
}
int checked_paired_program(uint32_t chip,uint32_t block,uint32_t page,
                           uint32_t sectors,uint32_t main,uint32_t spare) {
 struct state *s=(struct state *)(uintptr_t)STATE;
 if(chip || block<33 || block>=1024 || page>=64 || sectors!=8 ||
    !input(main,4096) || !(input(spare,16) ||
       (spare>=0x4b020000u && spare<=0x4b030000u-16)) ||
    !(main+4096<=spare || spare+16<=main))return fail(s,-460);
 if(s->magic!=MAGIC || s->remaining<2 || s->remaining>4096 ||
    s->attempts>4096-s->remaining || s->poisoned ||
    (s->phase && s->phase!=8) || s->begin_calls>s->attempts ||
    s->verified>s->begin_calls)return fail(s,-461);
 if(BYTE(spare)!=255)return fail(s,-462);
 /* Host still MUST hash/pin the full RAM image and constrain logical writes. */
 if(W(B+0x7a638)!=0xe59f329cu || W(B+0x7a52c)!=0xe59f30f4u ||
    W(B+0x73694)!=0xe92d4037u || W(B+0x789c8)!=0xe8bd8070u ||
    W(B+0x789f0)!=0xe8bd8070u || W(B+0x78a64)!=0xe1a00000u ||
    W(B+0x7a6a0)!=0xeb3e5656u || W(0x4b010000u)!=0xe92d4008u)
  return fail(s,-463);
 if(W(B+0xff6d8)!=NSI || W(NSI)!=1 || W(NSI+8)!=NCI ||
    W(NCI+0x18)!=2048 || W(NCI+0x1c)!=4 || W(NCI+0x20)!=64 ||
    W(NCI+0x28)!=1 || W(NCI+0xb8)!=3 || W(NCI+0xec)!=8 ||
    W(NCI+0xf4) || W(NCI+0xf8) || W(NCI+0xfc) ||
    W(NCI+0x104)!=CTX || W(NCI+0x108)!=B+0xc1f84u ||
    W(CTX+0x49c)!=1 || W(CTX+0x1c))return fail(s,-464);
 if(all_guards())return fail(s,-465);
 s->remaining-=2;s->attempts+=2;s->phase=1;s->result=0;
 int r=((f1)(B+0x73694u))(NCI);
 if(r)return fail(s,r);
 for(uint32_t plane=0;plane<2;plane++) {
  for(uint32_t i=0;i<2048;i++)BYTE(DATA+i)=BYTE(main+plane*2048+i);
  for(uint32_t i=0;i<8;i++)BYTE(SPARE+i)=spare_byte(spare,plane,i);
  request(block*2+plane,page,DATA,SPARE);
  s->phase=2+plane;s->begin_calls++;
  r=((f2)(B+0x7a638u))(REQ,plane+1);
  if(r)return fail(s,r);
  r=((f1)(B+0x7a8ecu))(REQ);
  if(r)return fail(s,r);
  if(cleanup())return fail(s,-466);
  /* No flash command between END(mode 1) and BEGIN(mode 2). */
 }
 s->phase=4;r=((f1)(B+0x73694u))(NCI);
 if(r)return fail(s,r);
 for(uint32_t plane=0;plane<2;plane++) {
  request(block*2+plane,page,VERIFY,VERIFY_SPARE);s->phase=5+plane;
  r=((f1)(B+0x7a52cu))(REQ);
  if(r)return fail(s,r);
  if(cleanup())return fail(s,-466);
  if(all_guards())return fail(s,-465);
  for(uint32_t i=0;i<2048;i++)
   if(BYTE(VERIFY+i)!=BYTE(main+plane*2048+i))return fail(s,-467);
  for(uint32_t i=0;i<8;i++)
   if(BYTE(VERIFY_SPARE+i)!=spare_byte(spare,plane,i))return fail(s,-468);
  s->verified++;
 }
 s->phase=8;s->result=0;return 0;
}
```

### work/native_metadata/checked_begin_status.S

SHA256: `1230a3632d214cfe3c7b74c4f63aa5da89880930642160e577ebb67e4b3fc9ee`

```asm
/* ONLY for the exact pinned BEGIN stack frame at 4a07a638.
 * Replace BL at 4a07a6a0 with BL 4b010000 in a HELD RAM candidate.
 * This preserves the original STATUS check and aborts BEGIN on failure,
 * before DMA/ECC/PROGRAM setup. Never patch a persistent boot image.
 */
.syntax unified
.arm
.section .begin_status,"ax",%progbits
.global checked_begin_status
.type checked_begin_status,%function
checked_begin_status:
 push {r3,lr}              /* Keep original BEGIN frame and 8-byte alignment. */
 ldr ip, status_target
 blx ip
 cmp r0,#0
 pop {r3,lr}
 bxeq lr                  /* Normal BEGIN resumes at 4a07a6a4. */
 mov r6,r0                /* BEGIN epilogue returns r6. */
 ldr pc, begin_failure_exit
status_target: .word 0x4a073694
begin_failure_exit: .word 0x4a07a8d0
.size checked_begin_status,.-checked_begin_status
```

### outputs/d103_fel_v13/pages.c

SHA256: `1108a6ed789f0ca9684f2808d22c460c21ec17403411d1bacb36e0fbafe3fc27`

```c
/* Raw physical NAND acquisition: 2048 data + 128 OOB, no ECC/randomizer.
 * Only on an exact, repeated TC58NVG1S3H ID. Request at 0x2e100,
 * bounded up to 8 pages, data at 0x30000. Commands 00h/30h only.
 */
#include <stdint.h>
#define R(a) (*(volatile uint32_t *)(uintptr_t)(a))
#define N 0x04011000u
struct request { uint32_t magic, first, count, stride, stage, done, error, status; };
#define Q ((volatile struct request *)0x2e100u)
#ifdef BULK_BUFFER
#define OUT ((volatile uint8_t *)0x38000u)
#define MAX_PAGES 48
#else
#define OUT ((volatile uint8_t *)0x30000u)
#define MAX_PAGES 8
#endif
static int clear(uint32_t bits) {
 for(unsigned n=0;n<1000000;n++)if(!(R(N+4)&bits))return 1;
 return 0;
}
static int set(uint32_t bits) {
 for(unsigned n=0;n<1000000;n++)if((R(N+4)&bits)==bits)return 1;
 return 0;
}
static int command(uint32_t cmd) {
 if(!clear(8))return 1;
 R(N+4)=2;R(N+0x24)=cmd;
 if(!clear(8))return 2;
 if(!set(2))return 3;
 R(N+4)=2;return 0;
}
void read_verified_pages(void) {
 Q->stage=1;Q->done=0;Q->error=0;Q->stride=2176;
 if(Q->magic!=0x34314452 || Q->count<1 || Q->count>MAX_PAGES || Q->first>131072-Q->count){Q->error=10;return;}
 static const uint8_t expected[8]={0x98,0xda,0x90,0x15,0x76,0x16,0x08,0};
 for(unsigned j=0;j<8;j++){
  if(*(volatile uint8_t *)(0x2e000+120+j)!=expected[j] ||
     *(volatile uint8_t *)(0x2e000+144+j)!=expected[j]){Q->error=11;return;}
 }
 if(R(0x2e000+108)!=3 || R(0x2e000+132)!=3){Q->error=12;return;}
 R(N)=0x40;R(N+0x34)=0x4a800008; /* CE0 held, no ECC or randomizer */
 for(unsigned page=0;page<Q->count;page++){
  unsigned row=Q->first+page;
  Q->stage=0x10;
  R(N+0x14)=row<<16;R(N+0x18)=row>>16;
  int rc=command(0x004c0000);if(rc){Q->error=0x100+rc;break;}
  Q->stage=0x20;
  rc=command(0x00400030);if(rc){Q->error=0x200+rc;break;}
  /* Allow tWB before polling R/B; NAND itself signals completion. */
  for(unsigned n=0;n<1000;n++)__asm__ volatile("nop":::"memory");
  if(!set(1u<<8)){Q->error=0x204;break;}
  Q->stage=0x30;
  for(unsigned offset=0;offset<2176;){
   unsigned bytes=2176-offset;if(bytes>1024)bytes=1024;
   R(N+0x20)=bytes;
   rc=command(0x00200000);if(rc){Q->error=0x300+rc;break;}
#ifdef BULK_BUFFER
   /* Experimental bulk variant: aligned word copy. */
   for(unsigned j=0;j<bytes;j+=4)
    *(volatile uint32_t *)(OUT+page*2176+offset+j)=R(N+0x400+j);
#else
   /* Preserve the exact eight-page payload used for the long acquisition. */
   for(unsigned j=0;j<bytes;j++)
    OUT[page*2176+offset+j]=*((volatile uint8_t *)(N+0x400+j));
#endif
   offset+=bytes;
  }
  if(Q->error)break;
  Q->done++;
 }
 Q->status=R(N+4);R(N)=0;
 if(!Q->error)Q->stage=0x90;
}
```

### outputs/d103_fel_v13/probe.c

SHA256: `cb02974c6e650c75862dfcd1d3224ad06711cc66a067f88c09f6f5dc4f00fb42`

```c
/* A50 NDFC v2 read-only ID probe. Register sequence checked against the
 * D103CN's own BROM (SHA recorded by host); no vendor object linked.
 * Key correction: enable NDFC_GLB_CFG bit 0 at +0xc00, not CTL bit 0.
 * Probe command: READ ID (90h). Optional pages.c adds READ (00h/30h).
 * Bounded loops throughout.
 * No PMIC, DDR, NAND program/erase, reset-chip, or feature commands.
 */
#include <stdint.h>
#define R(a) (*(volatile uint32_t *)(uintptr_t)(a))
#define N 0x04011000u
#define P 0x0300b048u
#define C 0x03001000u
struct attempt { uint32_t ce, stage, status, command; uint8_t id[8]; };
struct report {
 uint32_t magic, version, stage, restored;
 uint32_t original_gpio[9], original_clk0, original_clk1, original_bgr;
 uint32_t global_before, global_enabled, global_after, ndfc_version;
 uint32_t ctl, status_init, timing, cfg[3];
 struct attempt attempt[4];
 uint32_t final_status, sentinel;
};
#define REP ((volatile struct report *)0x0002e000u)
_Static_assert(sizeof(struct report)==208,"report layout");
static void delay(unsigned n) { while(n--) __asm__ volatile("nop":::"memory"); }
static int wait_clear(uint32_t addr,uint32_t bits) {
 for(unsigned n=0;n<1000000;n++) if(!(R(addr)&bits))return 1;
 return 0;
}
static int wait_set(uint32_t addr,uint32_t bits) {
 for(unsigned n=0;n<1000000;n++) if((R(addr)&bits)==bits)return 1;
 return 0;
}
static void read_id(unsigned index,unsigned ce) {
 volatile struct attempt *a=&REP->attempt[index];
 a->ce=ce;a->stage=1;
 for(unsigned j=0;j<8;j++)a->id[j]=0xee;
 if(!wait_clear(N+4,8)){a->stage=0xe1;goto done;}
 R(N)=ce<<24; /* SDR, AHB internal SRAM, CE automatic */
 R(N+0x34)=0x4a800008u; /* BROM disables ECC for ID */
 R(N+0xc)=0;R(N+0x10)=0xff;
 R(N+4)=2;R(N+0x14)=0;R(N+0x18)=0;R(N+0x20)=8;
 __asm__ volatile("dsb sy":::"memory");
 R(N+0x24)=0x00680090u;
 a->stage=2;
 if(!wait_clear(N+4,8)){a->stage=0xe2;goto done;}
 if(!wait_set(N+4,2)){a->stage=0xe3;goto done;}
 for(unsigned j=0;j<8;j++)a->id[j]=*((volatile uint8_t *)(N+0x400+j));
 R(N+4)=2;a->stage=3;
done:
 a->status=R(N+4);a->command=R(N+0x24);
}
__attribute__((used,noinline)) void probe_main(void) {
 for(unsigned i=0;i<sizeof(struct report)/4;i++)((volatile uint32_t *)REP)[i]=0;
 REP->magic=0x3331444e;REP->version=13;REP->stage=0x10;
 REP->sentinel=0xd103c113;
 for(unsigned j=0;j<9;j++)REP->original_gpio[j]=R(P+j*4);
 REP->original_clk0=R(C+0x810);REP->original_clk1=R(C+0x814);
 REP->original_bgr=R(C+0x82c);
 /* Clock from OSC24M: same divisors as BROM, no PLL changes. */
 R(C+0x82c)=REP->original_bgr&~0x10001u;
 R(C+0x810)=0x80000001;R(C+0x814)=0x80000000;
 R(C+0x82c)=REP->original_bgr|0x10001u;delay(10000);
 REP->global_before=R(N+0xc00);REP->ndfc_version=R(N+0x2f0);
 if(REP->ndfc_version!=2){REP->stage=0xe0;goto restore_clocks;}
 R(P)=0x22222222;R(P+4)=0x22222222;
 R(P+8)=(REP->original_gpio[2]&~0xfu)|2u;
 /* BROM pull mask: PC3/4 CE1/CE0, PC6/7 R/B; also PC16 pull-up.
  * Signal names confirmed independently by the factory TOC1 DTB. */
 R(P+0x1c)=0x5140;R(P+0x20)=1;
 R(N+0xc00)=0x101; /* BROM 0x43a0: GLOBAL ENABLE + channel reset. */
 if(!wait_clear(N+0xc00,2)){REP->stage=0xe1;goto restore_controller;}
 REP->global_enabled=R(N+0xc00);
 R(N)=0;R(N+0xc)=0;R(N+0x10)=0xff;R(N+8)=0;
 REP->status_init=R(N+4);REP->ctl=R(N);REP->timing=R(N+0x10);
 REP->cfg[0]=R(P);REP->cfg[1]=R(P+4);REP->cfg[2]=R(P+8);
 REP->stage=0x20;
 for(unsigned j=0;j<4;j++)read_id(j,j/2);
#ifdef READ_PAGES
 extern void read_verified_pages(void);
 read_verified_pages();
#endif
 REP->final_status=R(N+4);REP->stage=0x80;
restore_controller:
 R(N+0xc00)=0;REP->global_after=R(N+0xc00);
restore_clocks:
 R(C+0x82c)=REP->original_bgr;
 R(C+0x810)=REP->original_clk0;R(C+0x814)=REP->original_clk1;
 for(unsigned j=0;j<9;j++)if(j!=3)R(P+j*4)=REP->original_gpio[j];
 REP->restored=1;
 if(REP->stage==0x80)REP->stage=0x90;
 __asm__ volatile("dsb sy; isb":::"memory");
}
```

### outputs/d103_fel_v13/start.S

SHA256: `db0c01e67562c11e6a25ed7eb5589aa6336e2aefbbc9eebe7298817a1b3c62ad`

```asm
.syntax unified
.cpu cortex-a7
.arm
.section .text.entry,"ax",%progbits
.global _start
.type _start,%function
_start:
    push {r4-r11, lr}
    ldr r4, =saved_sp
    str sp, [r4]
    ldr sp, =0x00037000
    bl probe_main
    ldr r4, =saved_sp
    ldr sp, [r4]
    pop {r4-r11, pc}
.size _start, .-_start
.section .data
.align 2
saved_sp: .word 0
```

### outputs/d103_fel_v13/probe.ld

SHA256: `e3476c44a6044c2415acd757566668bea5129c63c3e63a1a61a2aae0854499e7`

```text
ENTRY(_start)
SECTIONS {
 . = 0x28000;
 .text : ALIGN(4) { KEEP(*(.text.entry)) *(.text*) }
 .rodata : ALIGN(4) { *(.rodata*) }
 .data : ALIGN(4) { *(.data*) }
 .bss (NOLOAD) : ALIGN(4) { *(.bss*) *(COMMON) }
 __image_end = .;
 /DISCARD/ : { *(.comment) *(.note*) *(.ARM.exidx*) *(.ARM.extab*) }
}
ASSERT(__image_end < 0x2e000, "Payload overlaps report")
```
