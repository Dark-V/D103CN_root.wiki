# Native FEL/NAND reference sources — not a public installer

These are the original C/assembly/linker sources used for the experimental native path on the first D103CN. They contain hard-coded firmware ABI entrypoints and example target layout constants. Historical `HELD` / `untested` comments are preserved as source provenance; current acceptance scope is in `../docs/COMPATIBILITY.md`.

Included:

- `native_probe`: CPU-state checks, factory RAM bootstrap / physical read, bounded SRAM return wrapper.
- `native_metadata/core.c`: read-only adapter to exact factory NFTL entrypoints, write/erase callbacks denied.
- `checked_paired_program.c` + `checked_begin_status.S`: checked factory two-plane PROGRAM sequence, poisoned session on ambiguity, no erase or retries.
- `writer_paired.c`: narrow logical write/flush/readback and before-image/neighbor guards.
- `uart_install_probe.c`: nonce-bound PREPARE/APPLY wrapper for the original one-page experiment.

Not included: factory firmware binaries, owner dumps/configs, live sessions, physical target pages, personal candidate plans, DRAM payloads or an executable host write launcher. Compiling these snippets is not equivalent to assembling a safe installer. No compile/test command here executes ARM code on the PC or opens USB.

## Original factory pins

| Component | SHA-256 |
| --- | --- |
| Factory U-Boot | af53835f08f4102914df3dfa3d475704e0a6c95c631df50bf5e5d4ea51316c29 |
| FEX | 4808e35157516634763ec17cffb5bc9a7d7423d6ec0220eb57d8874e1b8d1511 |
| DTB | 9c0780ca1d16f4c23d39724f1f2cd66709319bc188ad5b10d83335140fa9294a |
| Original checked pair ELF | 338c3a0ea1288fd971c61e0c46b03da590602a4d4c5668e3253564b15e081a0c |
| Original writer ELF | 6c1d1c5374604fbccf95c48a29d084acb4bcfa0851f834f6c539f0b5a32f0a86 |
| Original wrapper ELF | 7835c9df7bc38c28d9b69eb0660d674878f308d440cc0f4138dcdd933e28e05b |

These hashes identify the experiment, not interchangeable files for every D103CN. Do not weaken pins to make another image pass. No redistributed ELF or proprietary U-Boot is needed for understanding the code.

## Missing work for a reusable first-root installer

Read each unit's own NAND; certify ECC/randomizer/NFTL mapping; locate its ext4 target and committed journal state; preserve assignments/identity; generate a fresh before/candidate plan; prove live bytes/mapping match; construct and pin exact compatible RAM components; make explicit two-phase write authorization and independent readback; validate rollback and stock boot. Hard-coded logical sector/file offset constants in these sources must not be treated as a universal address table.

The original no-erase hook was short and later required singleton/getty repair from stock OS. A larger stable hook cannot simply be inserted into the original 142-byte file without a new filesystem plan. No one-click first-root command is promised in this publication.

## Migrated source code

- [NAND backend and guarded writer](https://github.com/Dark-V/D103CN_root/wiki/Native-NAND-sources)
- [FEL probe](https://github.com/Dark-V/D103CN_root/wiki/Native-FEL-sources)
