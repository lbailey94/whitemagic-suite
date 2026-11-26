# WhiteMagic Suite

Self-contained packaging, verification, and multi-host wiring for the **WhiteMagic** local memory + adaptive harness + kernel confinement stack — delivered in **`< 20 MB`** `.tar.zst` archives (`< 100 MB` budget).

## Included Components

- **`whitemagic-core`** ([`lbailey94/whitemagic`](https://github.com/lbailey94/whitemagic)): Gen3 LMDB Substrate, Grimoire v2 (`wm-grimoire-profile/1.1`), MCP server, and `wm doctor --suite`.
- **`whitemagic-agy-kit`** ([`lbailey94/whitemagic-agy-kit`](https://github.com/lbailey94/whitemagic-agy-kit)): Multi-host harness for Antigravity, Codex, and Cursor (`wm-squeeze`, `wm_fast` MCP, `wm-handoff`, `wm-cpr-bridge`, `wm-sidecar`).
- **`mandala-gate-lite`** ([`lbailey94/mandala`](https://github.com/lbailey94/mandala)): Kernel-confined Landlock + Bubblewrap runner profiles, fail-closed controller (`--auto-runner`), and SHA-256 `PROVENANCE.json`.
- **`continuity-receipt`** ([`lbailey94/continuity-receipt`](https://github.com/lbailey94/continuity-receipt)): Offline-verifiable Causal Provenance Receipt (`continuity-receipt/0.5`, `wm-receipt/1.2`, `mandala-cpr-pointer/0.5`) schemas & verifier.
- **`wm3-tui`** & **`wm-sandbox`**: Terminal operator cockpit (`/grimoire`, `/receipts`, `/sandbox`) and Rust Landlock LSM supervisor.
- **`whitemagic-gen4`** (`src` / `full`): Companion Gen4 runtime (`wm4-mcp`).

## Bundle Flavors

| Archive | Contents | Target |
| :--- | :--- | :--- |
| `whitemagic-suite-linux-x86_64-full.tar.zst` | Prebuilt `wm`, `wm4-mcp`, `wm3-tui`, `wm-sandbox`, `wm-squeeze`, `wm-codegraph`, `muninn-engine` + runtime kits | Linux `x86_64` turnkey workstation |
| `whitemagic-suite-linux-x86_64-harness.tar.zst` | Prebuilt harness & Landlock binaries (`wm-squeeze`, `wm-codegraph`, `wm-sandbox`, `wm3-tui`, `muninn-engine`) + runtime kits | Linux `x86_64` lightweight harness |
| `whitemagic-suite-src.tar.zst` | Clean source trees across all suite repos (no binaries, no cached weights) | Linux `aarch64`, macOS `arm64`/`x86_64`, source builds |

> Local Tricameral model weights are intentionally excluded from bundles and can be fetched on demand after install via `wm-models pull huginn | ravens | tricameral`.

## Quickstart

```bash
mkdir whitemagic-suite && tar --zstd -xf whitemagic-suite-linux-x86_64-full.tar.zst -C whitemagic-suite
cd whitemagic-suite

# 1. Fail-closed verification of SHA256SUMS, sbom.cdx.json, and RELEASE_RECEIPT.json
./install-suite.sh --verify

# 2. Preview changes without touching host configs
./install-suite.sh --dry-run --hosts agy,codex,cursor

# 3. Install into ~/.local/{bin,share/whitemagic/suite}, wire host adapters, and run wm grimoire --suite
./install-suite.sh --hosts all --guard-mode advisory --check
```

Cleanly remove suite artifacts and WhiteMagic hooks/MCP entries (while preserving unrelated user MCP servers and Codex bundled plugins) with:

```bash
./install-suite.sh --uninstall
```

## Provenance, Signing & Build from Checkouts

- Every archive ships `SHA256SUMS`, CycloneDX 1.5 `sbom.cdx.json`, and `RELEASE_RECEIPT.json` (`wm-receipt/1.2` + `continuity-receipt/0.5`).
- Maintainers can emit HMAC-SHA256-signed release receipts by exporting `WM_SUITE_SIGNING_KEY` when running `./build_suite_bundle.py`, and verifiers can enforce HMAC checks via `WM_SUITE_SIGNING_KEY=... ./install-suite.sh --verify`.
- See [ARCHITECTURE.md](ARCHITECTURE.md), [COMPATIBILITY_MATRIX.md](COMPATIBILITY_MATRIX.md), and [suite.lock.json](suite.lock.json) for architecture diagrams, OS/Landlock compatibility, and pinned commits.

## Testing

```bash
python3 tests/test_suite_e2e.py
```

Runs an isolated-`HOME` end-to-end verification from the unpacked `linux-x86_64-full` tarball: archive size bounds (`< 100 MB`), fail-closed tamper checks, Codex/Cursor host config preservation, `wm grimoire --suite --json`, `wm doctor --suite --json`, live `wm-sidecar` + `wm-squeeze --mandala-exec` CPR ledger verification, and `--uninstall`.
