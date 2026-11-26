# WhiteMagic Suite Compatibility Matrix

## 1. Platform & Bundle Support

| Target OS / Arch | Supported Flavor(s) | Kernel Confinement | Notes |
| :--- | :--- | :--- | :--- |
| Linux `x86_64` (kernel 5.13+ / 6.7+) | `linux-x86_64-full`, `linux-x86_64-harness`, `src` | Linux Landlock LSM + `bwrap` (`bwrap-landlock-v1`, `landlock-wm-v1`) | ABI probed live via `wm-sandbox --probe`; prebuilt `wm-sandbox` SHA-256 pinned in `suite.lock.json` and Mandala `PROVENANCE.json` |
| Linux `aarch64` | `src` (`--mode source`) | Linux Landlock LSM + `bwrap` | Build Rust binaries locally via Cargo (`install-suite.sh --mode source`) |
| macOS `arm64` / `x86_64` | `src` (`--mode source`) | Host-limited (`sandbox-exec` / degraded Mandala fallback) | Includes `wm_node.rs` monotonic `temp_path()` UDS fix for 104B `sun_path` limit |

## 2. Host Harness Integration

| Agent Host | Integration Surface | Non-Destructive Guarantees |
| :--- | :--- | :--- |
| **Antigravity (`agy`)** | `whitemagic-agy-kit` plugin (`~/.gemini/config/plugins/whitemagic-agy-kit`), `fast` MCP (`wm_fast`), `wm-sidecar` loopback bus, `~/.gemini/config/mcp_config.json` | Validates plugin with `agy plugin validate --strict`; preserves user-installed plugins and MCP servers |
| **Codex CLI (`codex`)** | `~/.codex/hooks.json` (`PreToolUse`, `PostToolUse` via `wm-squeeze --host codex`) + `[mcp_servers.wm_fast]` in `~/.codex/config.toml` | Preserves `[plugins."browser@openai-bundled"]`, `[plugins."unified-computer-use@openai-bundled"]`, and all unrelated user MCP tables on install & `--uninstall` |
| **Cursor (`cursor`)** | `~/.cursor/hooks.json` (7 hook events), `~/.cursor/mcp.json` (`wm_fast`, optional sovereign MCPs), rules & `fresh-verifier` agent | Preserves unrelated `mcpServers` and hooks on install & `--uninstall` |
| **Claude / OpenCode** | Configured via `wm setup` / `wm grimoire --suite --write` (`host_profiles`) | Timestamped backups created prior to any JSON/JSONC/TOML mutation |

## 3. Optional Companions (Excluded from `<100 MB` Core Bundles)

- **Tricameral Local Spores (`muninn-engine`)**: `wm-models pull huginn | ravens | tricameral` fetches local quantized micro-organ checkpoints into `$WM_MODELS_DIR` without inflating suite tarballs beyond `100 MB`.
- **Network Defense & Memory Audit**: `citadel-defense` and `agent-memory-integrity` (commits pinned in `suite.lock.json`) integrate over CPR/sidecar telemetry streams when deployed alongside the suite.

## 4. Runtime Prerequisites

- **Prebuilt (`linux-x86_64-harness` / `linux-x86_64-full`)**: `bash`, `python3` (>= 3.10), `tar`, `zstd`; `node` recommended for `wm_fast` (`mcp-server.mjs`); optional `bwrap` for combined namespace+Landlock `bwrap-landlock-v1` runner profile.
- **Source (`--mode source`)**: All of the above plus Rust toolchain (`cargo`, `rustc` >= 1.85; `>= 1.88` for optional `muninn-engine`).
