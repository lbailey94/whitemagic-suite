#!/usr/bin/env bash
# WhiteMagic Suite Installer (verify-first, host-preserving, clean uninstall).
set -euo pipefail

BUNDLE_ROOT="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
DATA_HOME="${XDG_DATA_HOME:-${HOME}/.local/share}/whitemagic"
SUITE_DIR="${DATA_HOME}/suite"
LOCAL_BIN="${HOME}/.local/bin"
MANIFEST_PATH="${DATA_HOME}/suite_manifest.json"
FAST_MCP_DIR="${DATA_HOME}/wm-fast-mcp"

HOSTS="all"
PROFILE="standard"
MODE="auto"
GUARD_MODE="advisory"
VERIFY_ONLY=0
DRY_RUN=0
RUN_CHECK=0
UNINSTALL=0

usage() {
    cat <<'EOF'
Usage: ./install-suite.sh [OPTIONS]
  --verify                 Verify SHA256SUMS and RELEASE_RECEIPT.json fail-closed (no host writes)
  --hosts <list|all>       Host adapters to wire: agy,codex,cursor or all (default: all)
  --profile <p>            minimal | standard | full | ci (default: standard)
  --mode <m>               prebuilt | source (default: prebuilt if bin/ present, else source)
  --guard-mode <g>         advisory | strict | off (default: advisory)
  --dry-run                Verify bundle and show planned changes without modifying host files
  --check                  Run post-install health check (wm doctor --suite / wm-sandbox --probe)
  --uninstall              Remove suite payload, symlinks, and WhiteMagic hooks/MCPs (preserves Codex plugins & user MCPs)
  -h, --help               Show this help
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --verify) VERIFY_ONLY=1; shift ;;
        --hosts) HOSTS="${2:?--hosts requires value}"; shift 2 ;;
        --hosts=*) HOSTS="${1#--hosts=}"; shift ;;
        --profile) PROFILE="${2:?--profile requires value}"; shift 2 ;;
        --profile=*) PROFILE="${1#--profile=}"; shift ;;
        --mode) MODE="${2:?--mode requires value}"; shift 2 ;;
        --mode=*) MODE="${1#--mode=}"; shift ;;
        --guard-mode) GUARD_MODE="${2:?--guard-mode requires value}"; shift 2 ;;
        --guard-mode=*) GUARD_MODE="${1#--guard-mode=}"; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        --check) RUN_CHECK=1; shift ;;
        --uninstall) UNINSTALL=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "ERROR: Unknown flag: $1" >&2; usage >&2; exit 2 ;;
    esac
done

case "$GUARD_MODE" in
    advisory|strict|off) ;;
    *) echo "ERROR: Invalid --guard-mode '$GUARD_MODE' (expected advisory|strict|off)" >&2; exit 2 ;;
esac

verify_bundle() {
    python3 -S -B - "$BUNDLE_ROOT" <<'PY'
import hashlib, hmac, json, os, sys
from pathlib import Path

root = Path(sys.argv[1]).resolve()
sums_path = root / "SHA256SUMS"
receipt_path = root / "RELEASE_RECEIPT.json"
sbom_path = root / "sbom.cdx.json"

for req in (sums_path, receipt_path, sbom_path):
    if not req.is_file():
        print(f"VERIFY FAILED: missing {req.name}", file=sys.stderr)
        sys.exit(1)

def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

seen = set()
for raw_line in sums_path.read_text(encoding="utf-8").splitlines():
    line = raw_line.strip()
    if not line:
        continue
    parts = line.split("  ", 1)
    if len(parts) != 2:
        print(f"VERIFY FAILED: malformed SHA256SUMS line: {line}", file=sys.stderr)
        sys.exit(1)
    expected_hex, rel = parts
    target = (root / rel).resolve()
    try:
        target.relative_to(root)
    except ValueError:
        print(f"VERIFY FAILED: path escapes root: {rel}", file=sys.stderr)
        sys.exit(1)
    if not target.is_file():
        print(f"VERIFY FAILED: missing payload file {rel}", file=sys.stderr)
        sys.exit(1)
    actual = sha256_file(target)
    if actual != expected_hex:
        print(f"VERIFY FAILED: SHA-256 mismatch on {rel} (got {actual}, expected {expected_hex})", file=sys.stderr)
        sys.exit(1)
    seen.add(rel)

receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
actual_sums_sha = f"sha256:{sha256_file(sums_path)}"
actual_sbom_sha = f"sha256:{sha256_file(sbom_path)}"
if receipt.get("sums_sha256") != actual_sums_sha:
    print(f"VERIFY FAILED: RELEASE_RECEIPT sums_sha256 mismatch ({receipt.get('sums_sha256')} != {actual_sums_sha})", file=sys.stderr)
    sys.exit(1)
if receipt.get("sbom_sha256") != actual_sbom_sha:
    print(f"VERIFY FAILED: RELEASE_RECEIPT sbom_sha256 mismatch", file=sys.stderr)
    sys.exit(1)
if receipt.get("file_count") != len(seen):
    print(f"VERIFY FAILED: file_count mismatch ({receipt.get('file_count')} != {len(seen)})", file=sys.stderr)
    sys.exit(1)

core = {
    k: v
    for k, v in receipt.items()
    if k not in ("canonical_payload_sha256", "signature", "signature_alg")
}
canonical = json.dumps(core, sort_keys=True, separators=(",", ":")).encode("utf-8")
recomputed = f"sha256:{hashlib.sha256(canonical).hexdigest()}"
if receipt.get("canonical_payload_sha256") != recomputed:
    print("VERIFY FAILED: RELEASE_RECEIPT canonical_payload_sha256 mismatch", file=sys.stderr)
    sys.exit(1)

key = os.environ.get("WM_SUITE_SIGNING_KEY", "").strip()
if key:
    expected_sig = f"hmac-sha256:{hmac.new(key.encode('utf-8'), canonical, hashlib.sha256).hexdigest()}"
    if receipt.get("signature") != expected_sig:
        print("VERIFY FAILED: RELEASE_RECEIPT HMAC signature mismatch", file=sys.stderr)
        sys.exit(1)

sb = root / "bin" / "wm-sandbox"
lock_path = root / "suite.lock.json"
if sb.is_file() and lock_path.is_file():
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    pinned = lock.get("wm_sandbox_sha256")
    if pinned and sha256_file(sb) != pinned:
        print("VERIFY FAILED: bin/wm-sandbox SHA-256 does not match suite.lock.json", file=sys.stderr)
        sys.exit(1)

print(f"[OK] Verified {len(seen)} files, SHA256SUMS, sbom.cdx.json, and RELEASE_RECEIPT.json ({receipt.get('flavor', 'unknown')})")
PY
}

atomic_install_bin() {
    local src="$1" dst="$2"
    local tmp="${dst}.tmp.$$"
    mkdir -p "$(dirname "$dst")"
    cp "$src" "$tmp"
    chmod 0755 "$tmp"
    mv -f "$tmp" "$dst"
}

run_uninstall() {
    echo "=== Uninstalling WhiteMagic Suite ==="
    if [ -x "${LOCAL_BIN}/wm" ]; then
        PATH="${LOCAL_BIN}:${PATH}" "${LOCAL_BIN}/wm" setup --remove --write >/dev/null 2>&1 || true
    fi

    python3 -S -B - "$DATA_HOME" "$LOCAL_BIN" "$MANIFEST_PATH" <<'PY'
import json, re, shutil, sys
from datetime import datetime
from pathlib import Path

home = Path.home()
data_home = Path(sys.argv[1])
local_bin = Path(sys.argv[2])
manifest_path = Path(sys.argv[3])
ts = datetime.now().strftime("%Y%m%d_%H%M%S")

installed_bins = []
if manifest_path.is_file():
    try:
        m = json.loads(manifest_path.read_text(encoding="utf-8"))
        installed_bins = m.get("installed_bins") or []
    except Exception:
        installed_bins = []

for b in installed_bins:
    bp = Path(b)
    if bp.is_symlink() or bp.is_file():
        bp.unlink(missing_ok=True)
for extra in ("wm3", "wm-tui"):
    ep = local_bin / extra
    if ep.is_symlink():
        ep.unlink(missing_ok=True)

# Clean Codex hooks + only WhiteMagic MCP tables (preserve plugins & unrelated MCPs)
codex_hooks = home / ".codex" / "hooks.json"
if codex_hooks.is_file():
    try:
        data = json.loads(codex_hooks.read_text(encoding="utf-8"))
        hooks = data.get("hooks") or {}
        for ev, lst in list(hooks.items()):
            if isinstance(lst, list):
                hooks[ev] = [
                    ent for ent in lst
                    if not (isinstance(ent, dict) and any(
                        "wm-squeeze" in str(h.get("command", ""))
                        for h in (ent.get("hooks") or []) if isinstance(h, dict)
                    ))
                ]
        codex_hooks.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    except Exception:
        pass

codex_toml = home / ".codex" / "config.toml"
if codex_toml.is_file():
    shutil.copy2(codex_toml, codex_toml.with_name(f"config.toml.bak-{ts}"))
    txt = codex_toml.read_text(encoding="utf-8")
    for sec in ("wm_fast", "whitemagic", "whitemagic_readonly"):
        txt = re.sub(
            rf"(?ms)^(?:# WhiteMagic[^\n]*\n)?\[mcp_servers\.{re.escape(sec)}\]\n.*?(?=\n\[|\Z)",
            "",
            txt,
        )
    txt = re.sub(r"\n{3,}", "\n\n", txt).strip()
    codex_toml.write_text((txt + "\n") if txt else "", encoding="utf-8")

# Clean Cursor hooks + WhiteMagic MCP entries (preserve user MCPs)
cursor_hooks = home / ".cursor" / "hooks.json"
if cursor_hooks.is_file():
    try:
        hdata = json.loads(cursor_hooks.read_text(encoding="utf-8"))
        hooks = hdata.get("hooks") or {}
        for ev, lst in list(hooks.items()):
            if isinstance(lst, list):
                hooks[ev] = [
                    it for it in lst
                    if not (isinstance(it, dict) and any(
                        tok in str(it.get("command", ""))
                        for tok in ("wm-squeeze", "session_start_brief.py", "stop_telemetry.py")
                    ))
                ]
        cursor_hooks.write_text(json.dumps(hdata, indent=2) + "\n", encoding="utf-8")
    except Exception:
        pass

cursor_mcp = home / ".cursor" / "mcp.json"
if cursor_mcp.is_file():
    try:
        mdata = json.loads(cursor_mcp.read_text(encoding="utf-8"))
        servers = mdata.get("mcpServers") or {}
        for k in ("wm_fast", "whitemagic", "tricameral", "grok", "firecrawl", "whitemagic_gen4"):
            servers.pop(k, None)
        cursor_mcp.write_text(json.dumps(mdata, indent=2) + "\n", encoding="utf-8")
    except Exception:
        pass

for rp in (
    home / ".cursor" / "rules" / "whitemagic-turbo.mdc",
    home / ".cursor" / "agents" / "fresh-verifier.md",
    home / ".cursor" / "hooks" / "session_start_brief.py",
    home / ".cursor" / "hooks" / "stop_telemetry.py",
    home / ".gemini" / "antigravity-cli" / "statusline.py",
):
    rp.unlink(missing_ok=True)

shutil.rmtree(home / ".gemini" / "config" / "plugins" / "whitemagic-agy-kit", ignore_errors=True)
shutil.rmtree(data_home / "suite", ignore_errors=True)
shutil.rmtree(data_home / "wm-fast-mcp", ignore_errors=True)
manifest_path.unlink(missing_ok=True)
print("Uninstalled WhiteMagic Suite while preserving Codex plugins and user MCP entries.")
PY
}

if [ "$UNINSTALL" -eq 1 ]; then
    run_uninstall
    exit 0
fi

verify_bundle
if [ "$VERIFY_ONLY" -eq 1 ]; then
    exit 0
fi

if [ "$MODE" = "auto" ]; then
    if [ -d "${BUNDLE_ROOT}/bin" ]; then
        MODE="prebuilt"
    else
        MODE="source"
    fi
fi

if [ "$DRY_RUN" -eq 1 ]; then
    echo "[DRY-RUN] Verified bundle at ${BUNDLE_ROOT}"
    echo "[DRY-RUN] Would install to ${SUITE_DIR}, binaries to ${LOCAL_BIN} (mode=${MODE}, hosts=${HOSTS}, profile=${PROFILE}, guard=${GUARD_MODE})"
    exit 0
fi

echo "=== 1. Deploying WhiteMagic Suite Payload to ${SUITE_DIR} ==="
mkdir -p "$DATA_HOME" "$LOCAL_BIN" "$SUITE_DIR"
for comp in agy-kit mandala-gate-lite continuity-receipt; do
    if [ -d "${BUNDLE_ROOT}/${comp}" ]; then
        rm -rf "${SUITE_DIR:?}/${comp}"
        cp -a "${BUNDLE_ROOT}/${comp}" "${SUITE_DIR}/${comp}"
    fi
done
for f in suite.lock.json RELEASE_RECEIPT.json sbom.cdx.json SHA256SUMS ARCHITECTURE.md COMPATIBILITY_MATRIX.md; do
    if [ -f "${BUNDLE_ROOT}/${f}" ]; then
        cp -f "${BUNDLE_ROOT}/${f}" "${SUITE_DIR}/${f}"
    fi
done

INSTALLED_BINS=()
echo "=== 2. Installing Binaries (mode=${MODE}, profile=${PROFILE}) ==="
if [ "$MODE" = "prebuilt" ]; then
    if [ ! -d "${BUNDLE_ROOT}/bin" ]; then
        echo "ERROR: --mode prebuilt requested but ${BUNDLE_ROOT}/bin is absent." >&2
        exit 1
    fi
    for b in "${BUNDLE_ROOT}/bin/"*; do
        [ -f "$b" ] || continue
        bname="$(basename "$b")"
        if [ "$PROFILE" = "minimal" ] && { [ "$bname" = "wm" ] || [ "$bname" = "wm4-mcp" ]; }; then
            continue
        fi
        atomic_install_bin "$b" "${LOCAL_BIN}/${bname}"
        INSTALLED_BINS+=("${LOCAL_BIN}/${bname}")
    done
else
    command -v cargo >/dev/null 2>&1 || { echo "ERROR: --mode source requires Cargo." >&2; exit 1; }
    if [ -d "${BUNDLE_ROOT}/wm3-tui" ]; then
        cargo build --release --manifest-path "${BUNDLE_ROOT}/wm3-tui/Cargo.toml"
        atomic_install_bin "${BUNDLE_ROOT}/wm3-tui/target/release/wm3-tui" "${LOCAL_BIN}/wm3-tui"
        atomic_install_bin "${BUNDLE_ROOT}/wm3-tui/target/release/wm-sandbox" "${LOCAL_BIN}/wm-sandbox"
        INSTALLED_BINS+=("${LOCAL_BIN}/wm3-tui" "${LOCAL_BIN}/wm-sandbox")
    fi
    if [ "$PROFILE" != "minimal" ] && [ -d "${BUNDLE_ROOT}/wm-core" ]; then
        cargo build --release --manifest-path "${BUNDLE_ROOT}/wm-core/Cargo.toml" -p wm-gen3-harness --bin wm
        atomic_install_bin "${BUNDLE_ROOT}/wm-core/target/release/wm" "${LOCAL_BIN}/wm"
        INSTALLED_BINS+=("${LOCAL_BIN}/wm")
    fi
fi

if [ -x "${LOCAL_BIN}/wm" ]; then
    ln -sf "${LOCAL_BIN}/wm" "${LOCAL_BIN}/wm3"
    INSTALLED_BINS+=("${LOCAL_BIN}/wm3")
fi
if [ -x "${LOCAL_BIN}/wm3-tui" ]; then
    ln -sf "${LOCAL_BIN}/wm3-tui" "${LOCAL_BIN}/wm-tui"
    INSTALLED_BINS+=("${LOCAL_BIN}/wm-tui")
fi

echo "=== 3. Writing suite_manifest.json ==="
BINS_JOINED=""
if [ "${#INSTALLED_BINS[@]}" -gt 0 ]; then
    BINS_JOINED="$(printf '%s\n' "${INSTALLED_BINS[@]}")"
fi
export SUITE_DIR LOCAL_BIN DATA_HOME FAST_MCP_DIR MANIFEST_PATH BINS_JOINED
python3 -S -B - <<'PY'
import json, os
from pathlib import Path

suite_dir = Path(os.environ["SUITE_DIR"])
local_bin = Path(os.environ["LOCAL_BIN"])
data_home = Path(os.environ["DATA_HOME"])
fast_mcp = Path(os.environ["FAST_MCP_DIR"]) / "mcp-server.mjs"
manifest_path = Path(os.environ["MANIFEST_PATH"])

receipt_file = suite_dir / "RELEASE_RECEIPT.json"
flavor = "unknown"
suite_version = "1.0.0"
if receipt_file.is_file():
    try:
        r = json.loads(receipt_file.read_text(encoding="utf-8"))
        flavor = r.get("flavor", flavor)
        suite_version = r.get("suite_version", suite_version)
    except Exception:
        pass

bins = [b for b in os.environ.get("BINS_JOINED", "").splitlines() if b.strip()]
obj = {
    "schema": "whitemagic-suite-manifest/1.0",
    "suite_version": suite_version,
    "flavor": flavor,
    "install_dir": str(suite_dir),
    "agy_kit_dir": str(suite_dir / "agy-kit"),
    "mandala_dir": str(suite_dir / "mandala-gate-lite"),
    "continuity_receipt_dir": str(suite_dir / "continuity-receipt"),
    "wm3_tui_bin": str(local_bin / "wm3-tui") if (local_bin / "wm3-tui").exists() else "",
    "wm4_mcp_bin": str(local_bin / "wm4-mcp") if (local_bin / "wm4-mcp").exists() else "",
    "wm_fast_mcp": str(fast_mcp),
    "installed_bins": bins,
}
manifest_path.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")
print(f"Wrote {manifest_path}")
PY

echo "=== 4. Wiring Host Harness Adapters (hosts=${HOSTS}) ==="
if [ -f "${SUITE_DIR}/agy-kit/install.sh" ]; then
    if [ "$MODE" = "prebuilt" ]; then
        WM_SKIP_CARGO=1 WM_HOSTS="$HOSTS" PATH="${LOCAL_BIN}:${PATH}" \
            bash "${SUITE_DIR}/agy-kit/install.sh" --hosts "$HOSTS" --skip-tricameral-engine
    else
        WM_HOSTS="$HOSTS" PATH="${LOCAL_BIN}:${PATH}" \
            bash "${SUITE_DIR}/agy-kit/install.sh" --hosts "$HOSTS" --skip-tricameral-engine
    fi
fi

# Refresh suite_manifest.json with all installed bin tools from agy-kit too
python3 -S -B - <<'PY'
import json, os
from pathlib import Path

local_bin = Path(os.environ["LOCAL_BIN"])
manifest_path = Path(os.environ["MANIFEST_PATH"])
if manifest_path.is_file():
    m = json.loads(manifest_path.read_text(encoding="utf-8"))
    existing = set(m.get("installed_bins") or [])
    for cand in (
        "wm-sim", "agy-bench", "agy-mode", "agy-token-audit", "wm-local-digest",
        "wm-dream", "wm-handoff", "wm-reset", "wm-cpr-bridge", "wm-models",
        "wm-huginn", "wm-muninn", "wm-tricameral", "wm-tricameral-mcp",
        "wm-grok-swarm", "wm-grok-fleet", "wm-grok-mcp", "wm-vps", "wm-triage",
        "wm-squeeze", "wm-codegraph", "wm-sandbox", "wm3-tui", "wm", "wm3", "wm-tui", "wm4-mcp", "muninn-engine",
    ):
        p = local_bin / cand
        if p.exists() or p.is_symlink():
            existing.add(str(p))
    m["installed_bins"] = sorted(existing)
    manifest_path.write_text(json.dumps(m, indent=2) + "\n", encoding="utf-8")
PY

if [ -x "${LOCAL_BIN}/wm" ]; then
    echo "=== 5. Synthesizing Grimoire v2 Profile (--guard-mode ${GUARD_MODE}) ==="
    PATH="${LOCAL_BIN}:${PATH}" "${LOCAL_BIN}/wm" grimoire --suite --guard-mode "$GUARD_MODE" --write --json >/dev/null || true
    if [ "$RUN_CHECK" -eq 1 ] || [ "$PROFILE" = "ci" ]; then
        echo "=== 6. Running Suite Health Check ==="
        PATH="${LOCAL_BIN}:${PATH}" "${LOCAL_BIN}/wm" doctor --suite --json || true
    fi
elif [ "$RUN_CHECK" -eq 1 ] && [ -x "${LOCAL_BIN}/wm-sandbox" ]; then
    PATH="${LOCAL_BIN}:${PATH}" "${LOCAL_BIN}/wm-sandbox" --probe || true
fi

echo "[OK] WhiteMagic Suite installed (hosts=${HOSTS}, mode=${MODE}, guard=${GUARD_MODE})."
