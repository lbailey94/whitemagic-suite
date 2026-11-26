#!/usr/bin/env python3
"""
WhiteMagic Suite Bundle Packager (stdlib Python 3).

Produces three <100 MB self-contained `.tar.zst` distributions under `dist/`:
  - whitemagic-suite-src.tar.zst
  - whitemagic-suite-linux-x86_64-harness.tar.zst
  - whitemagic-suite-linux-x86_64-full.tar.zst

Each archive contains SHA256SUMS, CycloneDX 1.5 `sbom.cdx.json`, dual-tagged
`RELEASE_RECEIPT.json` (`wm-receipt/1.2` + `continuity-receipt/0.5`), and
`install-suite.sh`. Prebuilt binaries are copied verbatim without stripping so
pinned SHA-256 attestations (e.g. `wm-sandbox` in Mandala gate-lite) match.
"""
from __future__ import annotations

import argparse
import getpass
import hashlib
import hmac
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

SUITE_ROOT = Path(__file__).resolve().parent
DEFAULT_LIMIT_BYTES = 100_000_000  # Strict <100 MB under decimal & binary MiB.

BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".woff", ".woff2",
    ".ttf", ".otf", ".zst", ".gz", ".xz", ".zip", ".tar", ".so", ".a",
    ".o", ".rlib", ".rmeta", ".bin", ".tm7b", ".gguf", ".safetensors",
    ".pdf", ".pyc", ".pyo",
}

MANDATORY_ZERO_PII_PREFIXES = (
    "install-suite.sh",
    "suite.lock.json",
    "ARCHITECTURE.md",
    "COMPATIBILITY_MATRIX.md",
    "README.md",
    "LICENSE",
    "sbom.cdx.json",
    "agy-kit/",
    "mandala-gate-lite/",
    "wm3-tui/",
    "continuity-receipt/",
)

UPSTREAM_LEGACY_PREFIXES = ("wm-core/", "wm-gen4/")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def resolve_repos_dir(explicit: str | None) -> Path:
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit).expanduser().resolve())
    env_dir = os.environ.get("WM_SUITE_REPOS_DIR", "").strip()
    if env_dir:
        candidates.append(Path(env_dir).expanduser().resolve())
    candidates.extend([SUITE_ROOT / "repos", SUITE_ROOT.parent / "repos"])
    for cand in candidates:
        if cand.is_dir() and (cand / "whitemagic-agy-kit").is_dir():
            return cand
    raise SystemExit(
        f"ERROR: Could not locate companion repos directory; tried {[str(c) for c in candidates]}"
    )


def resolve_bin_dir(explicit: str | None) -> Path:
    if explicit:
        return Path(explicit).expanduser().resolve()
    env_dir = os.environ.get("WM_SUITE_BIN_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    return (Path.home() / ".local" / "bin").resolve()


def resolve_mcp_server_mjs(repos_dir: Path) -> Path | None:
    data_home = Path(os.environ.get("XDG_DATA_HOME") or (Path.home() / ".local" / "share"))
    candidates = [
        repos_dir / "whitemagic-agy-kit" / "plugin" / "dist" / "mcp-server.mjs",
        repos_dir / "whitemagic-agy-kit" / "tools" / "agy-turbo-mcp" / "dist" / "mcp-server.mjs",
        data_home / "whitemagic" / "wm-fast-mcp" / "mcp-server.mjs",
    ]
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def copy_tree_filtered(src: Path, dst: Path, ignore_fn, *, skip_broken_symlinks: bool = True) -> None:
    """Copy directory tree deterministically with filter callback."""
    dst.mkdir(parents=True, exist_ok=True)
    for root, dirs, files in os.walk(src, followlinks=False):
        root_p = Path(root)
        rel_root = root_p.relative_to(src)
        rel_parts = rel_root.parts
        kept_dirs = []
        for d in sorted(dirs):
            if not ignore_fn(rel_parts + (d,), is_dir=True, full_path=root_p / d):
                kept_dirs.append(d)
        dirs[:] = kept_dirs

        target_root = dst / rel_root
        target_root.mkdir(parents=True, exist_ok=True)
        for fname in sorted(files):
            fp = root_p / fname
            if fp.is_symlink() and not fp.exists() and skip_broken_symlinks:
                continue
            if ignore_fn(rel_parts + (fname,), is_dir=False, full_path=fp):
                continue
            out_file = target_root / fname
            if fp.is_symlink():
                target = Path(os.readlink(fp))
                if target.is_absolute():
                    continue
                shutil.copy2(fp, out_file, follow_symlinks=True)
            else:
                shutil.copy2(fp, out_file)


def make_ignore(
    *,
    excluded_dir_names: set[str],
    excluded_top_dirs: set[str] | None = None,
    excluded_rel_paths: set[str] | None = None,
    excluded_exts: set[str] | None = None,
    excluded_file_names: set[str] | None = None,
):
    top_dirs = excluded_top_dirs or set()
    rel_paths = excluded_rel_paths or set()
    exts = excluded_exts or set()
    fnames = excluded_file_names or set()

    def _ignore(parts: tuple[str, ...], *, is_dir: bool, full_path: Path) -> bool:
        rel_str = "/".join(parts)
        if parts and parts[0] in top_dirs:
            return True
        if rel_str in rel_paths:
            return True
        if any(p in excluded_dir_names for p in parts):
            return True
        if not is_dir:
            name = parts[-1]
            if name in fnames:
                return True
            if any(name.endswith(ext) for ext in exts):
                return True
        return False

    return _ignore


def scan_stage_for_pii(stage_dir: Path, flavor: str) -> dict:
    users = sorted({u for u in (getpass.getuser(), "lucas") if u and u.isalnum()})
    pattern = re.compile(r"(?:/home/|/Users/)(?:" + "|".join(re.escape(u) for u in users) + r")\b")
    blocking_hits: list[dict] = []
    upstream_hits: list[dict] = []

    for fp in sorted(stage_dir.rglob("*")):
        if not fp.is_file() or fp.is_symlink():
            continue
        rel = fp.relative_to(stage_dir).as_posix()
        if any(rel.endswith(ext) for ext in BINARY_EXTENSIONS):
            continue
        try:
            size = fp.stat().st_size
        except OSError:
            continue
        if size > 2_500_000:
            continue
        try:
            raw = fp.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw[:4096]:
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        for lineno, line in enumerate(text.splitlines(), start=1):
            if pattern.search(line):
                rec = {"path": rel, "line": lineno, "excerpt": line.strip()[:140]}
                if rel.startswith(UPSTREAM_LEGACY_PREFIXES) and flavor == "src":
                    upstream_hits.append(rec)
                else:
                    blocking_hits.append(rec)

    if blocking_hits:
        preview = "\n".join(f"  - {h['path']}:{h['line']}: {h['excerpt']}" for h in blocking_hits[:10])
        raise RuntimeError(
            f"Zero-PII audit FAILED closed for flavor '{flavor}' ({len(blocking_hits)} hit(s)):\n{preview}"
        )

    return {
        "policy": "zero-operator-home-pii",
        "scanned_users": users,
        "blocking_hits": 0,
        "upstream_legacy_hits_count": len(upstream_hits),
        "upstream_legacy_hits": upstream_hits[:25],
    }


def write_stage_metadata(
    stage_dir: Path,
    *,
    flavor: str,
    lock_data: dict,
    bin_hashes: dict[str, str],
    pii_audit: dict,
    created_at_utc: str,
) -> dict:
    # Remove any prior metadata before hashing content files
    for meta_name in ("SHA256SUMS", "sbom.cdx.json", "RELEASE_RECEIPT.json"):
        mp = stage_dir / meta_name
        if mp.exists():
            mp.unlink()

    file_entries: list[tuple[str, str, int]] = []
    for fp in sorted(stage_dir.rglob("*")):
        if not fp.is_file() or fp.is_symlink():
            continue
        rel = fp.relative_to(stage_dir).as_posix()
        if rel in ("SHA256SUMS", "RELEASE_RECEIPT.json"):
            continue
        file_entries.append((rel, sha256_file(fp), fp.stat().st_size))

    # Build CycloneDX 1.5 SBOM first so it is hashed into SHA256SUMS too
    components_cdx = []
    for name, info in (lock_data.get("components") or {}).items():
        if flavor not in (info.get("bundle_flavors") or []):
            continue
        components_cdx.append({
            "type": "application",
            "name": name,
            "version": info.get("commit", "unknown")[:12],
            "description": info.get("role", ""),
            "externalReferences": [
                {"type": "vcs", "url": info.get("repo_url", "")}
            ] if info.get("repo_url") else [],
            "properties": [
                {"name": "wm:path_rel", "value": info.get("path_rel", "")},
                {"name": "wm:commit", "value": info.get("commit", "")},
            ],
        })
    for bname, bhash in sorted(bin_hashes.items()):
        components_cdx.append({
            "type": "application",
            "name": f"bin/{bname}",
            "version": lock_data.get("suite_version", "1.0.0"),
            "hashes": [{"alg": "SHA-256", "content": bhash}],
        })

    sbom_obj = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": created_at_utc,
            "component": {
                "type": "application",
                "name": f"whitemagic-suite-{flavor}",
                "version": lock_data.get("suite_version", "1.0.0"),
            },
        },
        "components": components_cdx,
    }
    sbom_path = stage_dir / "sbom.cdx.json"
    sbom_bytes = (json.dumps(sbom_obj, indent=2) + "\n").encode("utf-8")
    sbom_path.write_bytes(sbom_bytes)
    sbom_sha256 = sha256_bytes(sbom_bytes)
    file_entries.append(("sbom.cdx.json", sbom_sha256, len(sbom_bytes)))
    file_entries.sort(key=lambda item: item[0])

    sums_lines = [f"{digest}  {rel}\n" for rel, digest, _ in file_entries]
    sums_bytes = "".join(sums_lines).encode("utf-8")
    (stage_dir / "SHA256SUMS").write_bytes(sums_bytes)
    sums_sha256 = sha256_bytes(sums_bytes)

    receipt_core = {
        "schema": "wm-receipt/1.2",
        "cpr_schema": "continuity-receipt/0.5",
        "flavor": flavor,
        "suite_version": lock_data.get("suite_version", "1.0.0"),
        "created_at_utc": created_at_utc,
        "file_count": len(file_entries),
        "sums_sha256": f"sha256:{sums_sha256}",
        "sbom_sha256": f"sha256:{sbom_sha256}",
        "wm_sandbox_sha256": bin_hashes.get("wm-sandbox") or lock_data.get("wm_sandbox_sha256"),
        "prebuilt_binaries": bin_hashes,
        "components": {
            k: {
                "commit": v.get("commit"),
                "repo_url": v.get("repo_url"),
            }
            for k, v in (lock_data.get("components") or {}).items()
            if flavor in (v.get("bundle_flavors") or [])
        },
        "pii_audit": pii_audit,
    }
    canonical = json.dumps(receipt_core, sort_keys=True, separators=(",", ":")).encode("utf-8")
    receipt_obj = dict(receipt_core)
    receipt_obj["canonical_payload_sha256"] = f"sha256:{sha256_bytes(canonical)}"

    signing_key = os.environ.get("WM_SUITE_SIGNING_KEY", "").strip()
    if signing_key:
        sig = hmac.new(signing_key.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
        receipt_obj["signature_alg"] = "hmac-sha256"
        receipt_obj["signature"] = f"hmac-sha256:{sig}"

    (stage_dir / "RELEASE_RECEIPT.json").write_text(
        json.dumps(receipt_obj, indent=2) + "\n", encoding="utf-8"
    )
    return receipt_obj


def stage_flavor(
    stage_dir: Path,
    *,
    flavor: str,
    repos_dir: Path,
    bin_dir: Path,
    lock_data: dict,
    created_at_utc: str,
) -> dict:
    # Shared root files
    shutil.copy2(SUITE_ROOT / "install-suite.sh", stage_dir / "install-suite.sh")
    os.chmod(stage_dir / "install-suite.sh", 0o755)
    shutil.copy2(SUITE_ROOT / "suite.lock.json", stage_dir / "suite.lock.json")
    shutil.copy2(SUITE_ROOT / "ARCHITECTURE.md", stage_dir / "ARCHITECTURE.md")
    shutil.copy2(SUITE_ROOT / "COMPATIBILITY_MATRIX.md", stage_dir / "COMPATIBILITY_MATRIX.md")
    for extra_doc in ("README.md", "LICENSE"):
        ep = SUITE_ROOT / extra_doc
        if ep.is_file():
            shutil.copy2(ep, stage_dir / extra_doc)

    # 1. whitemagic-agy-kit (all flavors)
    agy_src = repos_dir / "whitemagic-agy-kit"
    if not agy_src.is_dir():
        raise RuntimeError(f"Missing repo: {agy_src}")
    agy_ignore_dirs = {".git", "target", "node_modules", "__pycache__", ".pytest_cache", ".mypy_cache"}
    agy_ignore_top = {"tests"}
    copy_tree_filtered(
        agy_src,
        stage_dir / "agy-kit",
        make_ignore(
            excluded_dir_names=agy_ignore_dirs,
            excluded_top_dirs=agy_ignore_top,
            excluded_exts={".log"},
        ),
    )
    # Guarantee plugin/dist/mcp-server.mjs exists inside staged agy-kit
    mcp_dst = stage_dir / "agy-kit" / "plugin" / "dist" / "mcp-server.mjs"
    if not mcp_dst.is_file():
        mcp_src = resolve_mcp_server_mjs(repos_dir)
        if not mcp_src:
            raise RuntimeError("Missing built mcp-server.mjs for agy-kit wm_fast MCP")
        mcp_dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(mcp_src, mcp_dst)

    # 2. MANDALA_OS/gate-lite (all flavors)
    mandala_src = repos_dir / "MANDALA_OS" / "gate-lite"
    if not mandala_src.is_dir():
        raise RuntimeError(f"Missing repo: {mandala_src}")
    copy_tree_filtered(
        mandala_src,
        stage_dir / "mandala-gate-lite",
        make_ignore(
            excluded_dir_names={".git", ".venv", "__pycache__", ".pytest_cache", "evidence"},
            excluded_top_dirs={"evidence"},
        ),
    )

    # 3. continuity-receipt (all flavors)
    cpr_src = repos_dir / "continuity-receipt"
    if not cpr_src.is_dir():
        raise RuntimeError(f"Missing repo: {cpr_src}")
    copy_tree_filtered(
        cpr_src,
        stage_dir / "continuity-receipt",
        make_ignore(
            excluded_dir_names={".git", ".venv", "__pycache__", ".pytest_cache", "target"},
            excluded_rel_paths={"tools/cross_verification_scoreboard1.py"},
        ),
    )

    # 4. Source-flavor full Rust repos
    if flavor == "src":
        tui_src = repos_dir / "wm3-tui"
        if not tui_src.is_dir():
            raise RuntimeError(f"Missing repo: {tui_src}")
        copy_tree_filtered(
            tui_src,
            stage_dir / "wm3-tui",
            make_ignore(excluded_dir_names={".git", "target", ".venv"}),
        )

        wm_src = repos_dir / "WHITEMAGIC" / "WMv10"
        if not wm_src.is_dir():
            raise RuntimeError(f"Missing repo: {wm_src}")
        copy_tree_filtered(
            wm_src,
            stage_dir / "wm-core",
            make_ignore(
                excluded_dir_names={
                    ".git",
                    "target",
                    ".venv",
                    "node_modules",
                    "__pycache__",
                    "backups",
                    ".fastembed_cache",
                    ".pytest_cache",
                    ".mypy_cache",
                    ".ruff_cache",
                    ".sangha",
                },
                excluded_top_dirs={"research", "data", "backups"},
                excluded_exts={".bin", ".tm7b", ".gguf", ".safetensors", ".zst", ".mdb", ".onnx"},
            ),
        )

        gen4_src = repos_dir / "WHITEMAGIC" / "WMgen4"
        if gen4_src.is_dir():
            copy_tree_filtered(
                gen4_src,
                stage_dir / "wm-gen4",
                make_ignore(
                    excluded_dir_names={".git", "target", ".venv", "__pycache__"},
                    excluded_top_dirs={"hw", "spores", "benches"},
                    excluded_exts={".bin", ".tm7b", ".gguf"},
                ),
            )

    # 5. Prebuilt ELFs for binary flavors (copied verbatim WITHOUT strip!)
    bin_hashes: dict[str, str] = {}
    if flavor in ("linux-x86_64-harness", "linux-x86_64-full"):
        wanted_bins = ["wm-squeeze", "wm-codegraph", "wm-sandbox", "wm3-tui", "muninn-engine"]
        if flavor == "linux-x86_64-full":
            wanted_bins.extend(["wm", "wm4-mcp"])
        out_bin = stage_dir / "bin"
        out_bin.mkdir(parents=True, exist_ok=True)
        for bname in wanted_bins:
            src_bin = bin_dir / bname
            if not src_bin.is_file():
                raise RuntimeError(f"Missing prebuilt binary required for {flavor}: {src_bin}")
            dst_bin = out_bin / bname
            shutil.copy2(src_bin, dst_bin)
            os.chmod(dst_bin, 0o755)
            bin_hashes[bname] = sha256_file(dst_bin)

        expected_sb = lock_data.get("wm_sandbox_sha256")
        if expected_sb and bin_hashes.get("wm-sandbox") != expected_sb:
            raise RuntimeError(
                f"wm-sandbox SHA-256 mismatch! got={bin_hashes.get('wm-sandbox')} expected={expected_sb}"
            )

    pii_audit = scan_stage_for_pii(stage_dir, flavor)
    return write_stage_metadata(
        stage_dir,
        flavor=flavor,
        lock_data=lock_data,
        bin_hashes=bin_hashes,
        pii_audit=pii_audit,
        created_at_utc=created_at_utc,
    )


def pack_tar_zst(stage_dir: Path, out_archive: Path, *, max_bytes: int, zstd_level: int = 19) -> dict:
    out_archive.parent.mkdir(parents=True, exist_ok=True)
    tmp_archive = out_archive.with_suffix(".zst.tmp")
    if tmp_archive.exists():
        tmp_archive.unlink()
    tar_proc = subprocess.Popen(
        ["tar", "--sort=name", "--numeric-owner", "-C", str(stage_dir), "-cf", "-", "."],
        stdout=subprocess.PIPE,
    )
    assert tar_proc.stdout is not None
    zstd_proc = subprocess.run(
        ["zstd", "-T0", f"-{zstd_level}", "-q", "-f", "-o", str(tmp_archive)],
        stdin=tar_proc.stdout,
        capture_output=True,
    )
    tar_proc.stdout.close()
    tar_rc = tar_proc.wait()
    if tar_rc != 0 or zstd_proc.returncode != 0:
        raise RuntimeError(
            f"Compression failed for {out_archive.name}: tar={tar_rc}, zstd={zstd_proc.returncode} {zstd_proc.stderr.decode(errors='replace')}"
        )
    shutil.move(tmp_archive, out_archive)
    size_bytes = out_archive.stat().st_size
    if size_bytes >= max_bytes:
        raise RuntimeError(
            f"Bundle {out_archive.name} exceeded limit: {size_bytes} bytes >= {max_bytes} bytes"
        )
    return {
        "archive": out_archive.name,
        "bytes": size_bytes,
        "mib": round(size_bytes / (1024 * 1024), 2),
        "mb": round(size_bytes / 1_000_000, 2),
        "sha256": sha256_file(out_archive),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Build WhiteMagic Suite .tar.zst distribution bundles")
    ap.add_argument("--repos-dir", default=None, help="Directory holding companion repos")
    ap.add_argument("--bin-dir", default=None, help="Directory holding prebuilt ELFs (default ~/.local/bin)")
    ap.add_argument("--dist-dir", default=str(SUITE_ROOT / "dist"), help="Output directory")
    ap.add_argument("--zstd-level", type=int, default=19, help="zstd compression level (default 19)")
    ap.add_argument(
        "--flavors",
        default="src,linux-x86_64-harness,linux-x86_64-full",
        help="Comma-separated flavors to build",
    )
    args = ap.parse_args()

    repos_dir = resolve_repos_dir(args.repos_dir)
    bin_dir = resolve_bin_dir(args.bin_dir)
    dist_dir = Path(args.dist_dir).expanduser().resolve()
    dist_dir.mkdir(parents=True, exist_ok=True)
    lock_data = json.loads((SUITE_ROOT / "suite.lock.json").read_text(encoding="utf-8"))
    max_bytes = int(lock_data.get("max_bundle_bytes") or DEFAULT_LIMIT_BYTES)
    created_at_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    flavors = [f.strip() for f in args.flavors.split(",") if f.strip()]

    dist_bundles: list[dict] = []
    sum_lines: list[str] = []
    with tempfile.TemporaryDirectory(prefix="wm-suite-stage-") as td:
        tmp_root = Path(td)
        for flavor in flavors:
            stage_dir = tmp_root / flavor
            stage_dir.mkdir(parents=True, exist_ok=True)
            receipt = stage_flavor(
                stage_dir,
                flavor=flavor,
                repos_dir=repos_dir,
                bin_dir=bin_dir,
                lock_data=lock_data,
                created_at_utc=created_at_utc,
            )
            out_archive = dist_dir / f"whitemagic-suite-{flavor}.tar.zst"
            info = pack_tar_zst(stage_dir, out_archive, max_bytes=max_bytes, zstd_level=args.zstd_level)
            info["file_count"] = receipt["file_count"]
            info["sums_sha256"] = receipt["sums_sha256"]
            info["sbom_sha256"] = receipt["sbom_sha256"]
            dist_bundles.append(info)
            sum_lines.append(f"{info['sha256']}  {info['archive']}\n")
            print(
                f"[OK] {info['archive']}: {info['bytes']} bytes ({info['mb']} MB / {info['mib']} MiB), "
                f"files={info['file_count']}, sha256={info['sha256'][:16]}...",
                flush=True,
            )

    sums_bytes = "".join(sorted(sum_lines, key=lambda s: s.split()[-1])).encode("utf-8")
    (dist_dir / "SHA256SUMS").write_bytes(sums_bytes)
    dist_core = {
        "schema": "wm-receipt/1.2",
        "cpr_schema": "continuity-receipt/0.5",
        "suite_version": lock_data.get("suite_version", "1.0.0"),
        "created_at_utc": created_at_utc,
        "max_bundle_bytes": max_bytes,
        "wm_sandbox_sha256": lock_data.get("wm_sandbox_sha256"),
        "sums_sha256": f"sha256:{sha256_bytes(sums_bytes)}",
        "bundles": dist_bundles,
    }
    dist_canonical = json.dumps(dist_core, sort_keys=True, separators=(",", ":")).encode("utf-8")
    dist_receipt = dict(dist_core)
    dist_receipt["canonical_payload_sha256"] = f"sha256:{sha256_bytes(dist_canonical)}"
    signing_key = os.environ.get("WM_SUITE_SIGNING_KEY", "").strip()
    if signing_key:
        sig = hmac.new(signing_key.encode("utf-8"), dist_canonical, hashlib.sha256).hexdigest()
        dist_receipt["signature_alg"] = "hmac-sha256"
        dist_receipt["signature"] = f"hmac-sha256:{sig}"
    (dist_dir / "RELEASE_RECEIPT.json").write_text(
        json.dumps(dist_receipt, indent=2) + "\n", encoding="utf-8"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
