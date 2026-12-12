# Fresh-Clone Reproduction

From a clean checkout of this repository (no vendor directory, no
local postfiatd tree required):

```sh
git clone https://github.com/araupooo/postfiatd-shamap-integrity-proof
cd postfiatd-shamap-integrity-proof/scripts
sh run_all.sh --verify-digests
```

What happens, in order:

1. The committed deterministic outputs (`extract_inventory.log`,
   `shamap_harness.log`, `inventory.json`, `../../shamap-inventory.md`)
   are verified against `scripts/outputs/SHA256SUMS` before any
   regeneration; the manifest must list exactly those four entries
   with full 64-hex digests.
2. Pinned postfiatd `0085a1ff885d6a446369cf73a4430f75af22be55` is
   cloned shallow by SHA into `scripts/vendor/postfiatd` (or taken
   from `$POSTFIATD_SOURCE`); HEAD and a clean tracked tree are
   verified, and extractor inputs are taken from pinned git objects
   via `git archive`, not the working tree.
3. The inventory is regenerated and must diff empty against the
   committed `shamap-inventory.md` and `inventory.json`.
4. The SHAMap harness runs (84 cases) and must print
   `shamap_harness: ALL CHECKS PASSED`.
5. Digests are verified again after regeneration.
6. Tamper negative tests: an appended line in a copied harness log
   must fail `sha256sum -c`, and a shrunk one-entry manifest must be
   rejected by the completeness check.

Expected final line: `run_all: ALL HARNESSES PASSED`, exit code 0.
Requirements: POSIX sh, python3 (stdlib only), git, sha256sum, tar.
