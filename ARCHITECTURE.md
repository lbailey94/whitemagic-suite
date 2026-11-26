# WhiteMagic Suite Architecture

The **WhiteMagic Suite** packages WhiteMagic Core (Gen3 Substrate + Grimoire v2), the multi-host Turbo Harness (`whitemagic-agy-kit`), Mandala kernel confinement (`MANDALA_OS/gate-lite`), Causal Provenance Receipts (`continuity-receipt`), and the `wm3-tui` operator cockpit (+ `wm-sandbox`) into self-contained, cryptographically verifiable archives under **100 MB** (`src`, `linux-x86_64-harness`, `linux-x86_64-full`).

## 1. End-to-End Adaptive & Confinement Control Plane

```mermaid
flowchart LR
  G["wm grimoire --suite --write\n(wm-grimoire-profile/1.1 + Chapters I-VIII)"] -->|"writes grimoire_profile.json\n& suite_manifest.json"| H["Host Adapters\nAGY · Codex · Cursor · OpenCode · Claude"]
  H -->|"PreToolUse / PostToolUse / Stop"| SQ["wm-squeeze (--pre-tool / --post-tool / --mandala-exec)"]
  SQ -->|"--mandala-guard / --mandala-exec"| SB["wm-sandbox & Mandala gate-lite\n(--auto-runner -> Landlock + bwrap)"]
  SB -->|"mandala-cpr-pointer/0.5\n(+ HMAC-SHA256)"| BR["wm-cpr-bridge -> cpr_bridge.jsonl"]
  G --> SC["wm-sidecar (127.0.0.1 loopback)\n/api/status · /api/receipt · /healthz"]
  BR --> SC
  SC -->|"live bus + local cache fallback"| TUI["wm3-tui Cockpit\n/grimoire · /receipts · /sandbox"]
  H -->|"5-tool fast MCP (~8.8 KB cap)"| WF["wm_fast MCP + wm_fast_stats.jsonl"]
  WF --> SC
```

## 2. Core Dataflows

1. **Grimoire v2 Discovery & Per-Host Adaptation (`wm grimoire --suite`)**
   - Reads `$XDG_DATA_HOME/whitemagic/suite_manifest.json` (`agy_kit_dir`, `mandala_dir`, `wm3_tui_bin`, `wm4_mcp_bin`, `wm_fast_mcp`), probes `wm-sandbox --probe`, inspects local runtimes, and writes `$XDG_DATA_HOME/whitemagic/grimoire_profile.json` (`wm-grimoire-profile/1.1`) plus resumable setup progression `grimoire_state.json` (Chapters I–VIII).
   - Emits per-host `host_profiles` (`agy`, `codex`, `cursor`, `claude`, `opencode`, `tui`) consumed directly by `wm-squeeze` (bounding file-read clamps), `stop_telemetry.py`, `wm-handoff`, `wm-reset`, `wm-sidecar`, and Mandala `gate_lite/ctl.py` (`--auto-runner`).
   - Supports declarative `.wm-grimoire.toml` / `.json` overrides via `--apply` and closed-loop telemetry tightening via `--tune --write`.

2. **Host-Agnostic Hook & Confinement Bridge (`wm-squeeze` + Mandala `gate-lite`)**
   - `wm-squeeze` enforces read-range clamping, safe wrapper compression (`CoACT`), and `--mandala-guard advisory|strict|off`.
   - `wm-squeeze --mandala-exec` executes under `wm-sandbox` (Linux Landlock LSM + `PR_SET_NO_NEW_PRIVS`) when available, emits `mandala-cpr-pointer/0.5` with optional HMAC-SHA256 (`WM_CPR_HMAC_KEY` / `WM_CONFINEMENT_SIGNING_KEY`), and publishes via `wm-cpr-bridge` + loopback `wm-sidecar`.
   - `gate_lite/orchestrator.py` and runner `PROVENANCE.json` files verify `wm-sandbox` against pinned SHA-256 (`1d05bdea4652df9f5ef0cfff95421686c90e6ddeb26f4d600326df210625a549`). Prebuilt suite bundles preserve binaries verbatim without re-stripping so digest attestation holds cleanly.

3. **Operator Cockpit (`wm3-tui`) & Suite Diagnostics (`wm doctor --suite`)**
   - `wm3-tui` reads `grimoire_profile.json`, `wm_fast_stats.jsonl`, `cpr_bridge.jsonl`, `wm-sandbox --probe`, and `sidecar.json`, displaying live indicators and `/grimoire`, `/receipts`, and `/sandbox` overlays.
   - `wm doctor --suite --json` validates six checks (`suite_hooks`, `sandbox_probe`, `sidecar_bus`, `mandala_preflight`, `wm_fast_mcp`, `key_permissions`) without mutating missing stores.

## 3. Bundle Flavors & Integrity Chain

- **`whitemagic-suite-src.tar.zst`**: Complete clean source trees (`agy-kit`, `mandala-gate-lite`, `wm3-tui`, `wm-core`, `continuity-receipt`, `wm-gen4`) + build/install scripts; buildable on Linux/macOS targets with Rust & Python.
- **`whitemagic-suite-linux-x86_64-harness.tar.zst`**: Prebuilt lightweight multi-host harness (`wm-squeeze`, `wm-codegraph`, `wm-sandbox`, `wm3-tui`, `muninn-engine`) + `agy-kit` + `mandala-gate-lite` + `continuity-receipt` (no source compilers required).
- **`whitemagic-suite-linux-x86_64-full.tar.zst`**: Everything in `harness` plus prebuilt `wm` (linked also to `wm3` on install) and `wm4-mcp`.

Every archive carries a CycloneDX 1.5 SBOM (`sbom.cdx.json`), complete `SHA256SUMS`, and dual-schema `RELEASE_RECEIPT.json` (`wm-receipt/1.2` + `continuity-receipt/0.5`) verified fail-closed by `install-suite.sh --verify` before touching any host file.
