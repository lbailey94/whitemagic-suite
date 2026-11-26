#!/usr/bin/env python3
"""
Isolated-HOME End-to-End Integration Test for WhiteMagic Suite (Phase C4).

Verifies:
  1. All 3 dist/whitemagic-suite-*.tar.zst bundles exist and are strictly <100 MB.
  2. Unpacking `whitemagic-suite-linux-x86_64-full.tar.zst` verifies cleanly and
     fails closed on payload or RELEASE_RECEIPT.json tampering without touching HOME.
  3. Isolated-HOME install wires AGY, Codex, and Cursor while preserving pre-existing
     Codex plugins (`browser@openai-bundled`, `unified-computer-use@openai-bundled`)
     and unrelated user MCP servers.
  4. `suite_manifest.json`, `wm grimoire --suite --json` (`wm-grimoire-profile/1.1`
     + `grimoire_state.json`), and `wm doctor --suite --json` operate end-to-end.
  5. Live `wm-sidecar` loopback + `wm-squeeze --pre-tool` (AGY/Codex/Cursor) +
     `wm-squeeze --mandala-exec` signed `mandala-cpr-pointer/0.5` -> `cpr_bridge.jsonl`
     -> `/api/status` round-trip succeeds.
  6. `./install-suite.sh --uninstall` removes suite artifacts cleanly while still
     preserving Codex plugins and unrelated user MCPs.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

SUITE_ROOT = Path(__file__).resolve().parent.parent
DIST_DIR = SUITE_ROOT / "dist"
MAX_BUNDLE_BYTES = 100_000_000


def run(cmd: list[str], *, env: dict[str, str] | None = None, cwd: Path | None = None, input_text: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=env,
        input=input_text,
        text=True,
        capture_output=True,
    )


def assert_true(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def wait_for_sidecar(sidecar_json: Path, timeout: float = 8.0) -> str:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if sidecar_json.is_file():
            try:
                info = json.loads(sidecar_json.read_text(encoding="utf-8"))
                url = str(info.get("url") or "").rstrip("/")
                if url:
                    with urllib.request.urlopen(f"{url}/healthz", timeout=1.0) as resp:
                        if resp.status == 200:
                            return url
            except Exception:
                pass
        time.sleep(0.1)
    raise RuntimeError(f"Sidecar failed to come online at {sidecar_json}")


def main() -> int:
    # 1. Check bundle sizes
    expected_archives = [
        DIST_DIR / "whitemagic-suite-src.tar.zst",
        DIST_DIR / "whitemagic-suite-linux-x86_64-harness.tar.zst",
        DIST_DIR / "whitemagic-suite-linux-x86_64-full.tar.zst",
    ]
    for arc in expected_archives:
        assert_true(arc.is_file(), f"Missing distribution archive: {arc}")
        sz = arc.stat().st_size
        assert_true(0 < sz < MAX_BUNDLE_BYTES, f"Archive {arc.name} out of size bounds: {sz} bytes")
        print(f"[PASS] bundle size {arc.name}: {sz} bytes (< {MAX_BUNDLE_BYTES})")

    full_arc = DIST_DIR / "whitemagic-suite-linux-x86_64-full.tar.zst"
    with tempfile.TemporaryDirectory(prefix="wm-suite-e2e-") as td:
        root = Path(td)
        unpack = root / "unpack"
        tamper_a = root / "tamper_payload"
        tamper_b = root / "tamper_receipt"
        fake_home = root / "home"
        for d in (unpack, tamper_a, tamper_b, fake_home):
            d.mkdir(parents=True, exist_ok=True)

        # Unpack clean full bundle
        res = run(["tar", "--zstd", "-xf", str(full_arc), "-C", str(unpack)])
        assert_true(res.returncode == 0, f"tar unpack failed: {res.stderr}")

        # Seed isolated HOME with Codex bundled plugins + custom MCP and Cursor custom MCP
        (fake_home / ".codex").mkdir(parents=True, exist_ok=True)
        (fake_home / ".cursor").mkdir(parents=True, exist_ok=True)
        codex_seed = (
            'model = "gpt-5.4"\n\n'
            '[plugins."browser@openai-bundled"]\n'
            'enabled = true\n\n'
            '[plugins."unified-computer-use@openai-bundled"]\n'
            'enabled = true\n\n'
            '[mcp_servers.user_custom]\n'
            'command = "echo"\n'
            'args = ["hello"]\n'
        )
        (fake_home / ".codex" / "config.toml").write_text(codex_seed, encoding="utf-8")
        (fake_home / ".cursor" / "mcp.json").write_text(
            json.dumps({"mcpServers": {"user_custom": {"command": "echo", "args": ["cursor"]}}}, indent=2) + "\n",
            encoding="utf-8",
        )

        iso_env = {
            "HOME": str(fake_home),
            "XDG_DATA_HOME": str(fake_home / ".local" / "share"),
            "XDG_CONFIG_HOME": str(fake_home / ".config"),
            "XDG_CACHE_HOME": str(fake_home / ".cache"),
            "WM_HANDOFF_CACHE_DIR": str(fake_home / ".cache" / "wm-handoff"),
            "WM_GRIMOIRE_PROFILE": str(fake_home / ".local" / "share" / "whitemagic" / "grimoire_profile.json"),
            "WM_FAST_STATS": str(fake_home / ".local" / "share" / "whitemagic" / "wm_fast_stats.jsonl"),
            "WM_CPR_BRIDGE_LEDGER": str(fake_home / ".cache" / "wm-handoff" / "cpr_bridge.jsonl"),
            "WM_CPR_HMAC_KEY": "e2e-suite-hmac-test-key",
            "PATH": f"{fake_home / '.local' / 'bin'}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        }
        # Preserve nvm/node directory on PATH if node lives outside /usr/bin
        node_bin = shutil.which("node")
        if node_bin:
            iso_env["PATH"] = f"{Path(node_bin).parent}:{iso_env['PATH']}"

        # 2. Verify passes cleanly; tamper fail-closed checks
        v_ok = run(["bash", "./install-suite.sh", "--verify"], cwd=unpack, env=iso_env)
        assert_true(v_ok.returncode == 0, f"--verify failed: {v_ok.stdout}\n{v_ok.stderr}")
        print("[PASS] --verify succeeded on clean unpacked full archive")

        shutil.copytree(unpack, tamper_a / "bundle", symlinks=True)
        (tamper_a / "bundle" / "agy-kit" / "install.sh").write_text("#!/bin/sh\necho tampered\n", encoding="utf-8")
        v_bad_file = run(["bash", "./install-suite.sh", "--verify"], cwd=tamper_a / "bundle", env=iso_env)
        assert_true(v_bad_file.returncode != 0, "Tampered payload file unexpectedly passed --verify")

        shutil.copytree(unpack, tamper_b / "bundle", symlinks=True)
        rcpt_p = tamper_b / "bundle" / "RELEASE_RECEIPT.json"
        rcpt_obj = json.loads(rcpt_p.read_text(encoding="utf-8"))
        rcpt_obj["suite_version"] = "9.9.9-tampered"
        rcpt_p.write_text(json.dumps(rcpt_obj, indent=2) + "\n", encoding="utf-8")
        v_bad_rcpt = run(["bash", "./install-suite.sh", "--verify"], cwd=tamper_b / "bundle", env=iso_env)
        assert_true(v_bad_rcpt.returncode != 0, "Tampered RELEASE_RECEIPT.json unexpectedly passed --verify")
        assert_true(
            (fake_home / ".codex" / "config.toml").read_text(encoding="utf-8") == codex_seed,
            "Failed --verify modified HOME files",
        )
        print("[PASS] fail-closed tamper checks rejected modified payload and RELEASE_RECEIPT.json")

        # 3. Install full suite into isolated HOME
        inst = run(
            ["bash", "./install-suite.sh", "--hosts", "agy,codex,cursor", "--guard-mode", "advisory"],
            cwd=unpack,
            env=iso_env,
        )
        assert_true(inst.returncode == 0, f"install-suite.sh failed:\n{inst.stdout}\n{inst.stderr}")
        print("[PASS] isolated-HOME install-suite.sh exited 0")

        # Assert Codex & Cursor host wiring + preserved plugins/user MCPs
        codex_after = (fake_home / ".codex" / "config.toml").read_text(encoding="utf-8")
        assert_true('[plugins."browser@openai-bundled"]' in codex_after, "Missing Codex browser plugin")
        assert_true('[plugins."unified-computer-use@openai-bundled"]' in codex_after, "Missing Codex UCU plugin")
        assert_true("[mcp_servers.user_custom]" in codex_after, "Missing Codex user_custom MCP")
        assert_true("[mcp_servers.wm_fast]" in codex_after, "Missing Codex wm_fast MCP")
        assert_true((fake_home / ".codex" / "hooks.json").is_file(), "Missing ~/.codex/hooks.json")

        cursor_mcp = json.loads((fake_home / ".cursor" / "mcp.json").read_text(encoding="utf-8"))
        assert_true("user_custom" in cursor_mcp.get("mcpServers", {}), "Missing Cursor user_custom MCP")
        assert_true("wm_fast" in cursor_mcp.get("mcpServers", {}), "Missing Cursor wm_fast MCP")
        assert_true((fake_home / ".cursor" / "hooks.json").is_file(), "Missing ~/.cursor/hooks.json")
        print("[PASS] Codex/Cursor host configs wired and user plugins/MCPs preserved")

        # 4. suite_manifest.json + wm grimoire --suite --json + wm doctor --suite --json
        data_dir = fake_home / ".local" / "share" / "whitemagic"
        manifest_path = data_dir / "suite_manifest.json"
        assert_true(manifest_path.is_file(), "Missing suite_manifest.json")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        assert_true(Path(manifest["agy_kit_dir"]).is_dir(), "Invalid agy_kit_dir in suite_manifest.json")
        assert_true(Path(manifest["mandala_dir"]).is_dir(), "Invalid mandala_dir in suite_manifest.json")

        wm_bin = str(fake_home / ".local" / "bin" / "wm")
        store_dir = data_dir / "gen3"
        assert_true((data_dir / "grimoire_profile.json").is_file(), "install-suite.sh did not write grimoire_profile.json")
        assert_true((data_dir / "grimoire_state.json").is_file(), "install-suite.sh did not write grimoire_state.json")
        grim_res = run([wm_bin, "--store", str(store_dir), "grimoire", "--suite", "--json"], env=iso_env)
        assert_true(grim_res.returncode == 0, f"wm grimoire --suite --json failed: {grim_res.stderr}")
        grim = json.loads(grim_res.stdout)
        profile = json.loads((data_dir / "grimoire_profile.json").read_text(encoding="utf-8"))
        assert_true(profile.get("schema") == "wm-grimoire-profile/1.1", f"Bad profile schema: {profile.get('schema')}")
        assert_true(isinstance(profile.get("host_profiles"), dict) and "codex" in profile["host_profiles"], "Missing host_profiles")
        inv = profile.get("suite") or (grim.get("profile") or {}).get("suite") or {}
        assert_true(bool(inv.get("agy_kit_installer")), "agy_kit_installer resolved null")
        assert_true(bool(inv.get("mandala_gate_lite")), "mandala_gate_lite resolved null")
        assert_true((data_dir / "grimoire_state.json").is_file(), "Missing grimoire_state.json Chapters I-VIII state")
        print("[PASS] wm grimoire --suite --write --json produced wm-grimoire-profile/1.1 + Chapters I-VIII")

        # 5. Start live wm-sidecar + test wm doctor --suite + wm-squeeze hooks + --mandala-exec -> CPR bus
        sidecar_script = data_dir / "suite" / "agy-kit" / "plugin" / "sidecars" / "wm-sidecar" / "server.py"
        assert_true(sidecar_script.is_file(), f"Missing sidecar script: {sidecar_script}")
        sidecar_proc = subprocess.Popen(
            ["python3", "-S", "-B", str(sidecar_script)],
            env=iso_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            url = wait_for_sidecar(fake_home / ".cache" / "wm-handoff" / "sidecar.json")
            doc_res = run([wm_bin, "--store", str(store_dir), "doctor", "--suite", "--json"], env=iso_env)
            assert_true(doc_res.returncode == 0, f"wm doctor --suite --json failed: {doc_res.stderr}")
            doc = json.loads(doc_res.stdout)
            checks = {c["name"]: c["status"] for c in (doc.get("checks") or [])}
            assert_true(checks.get("sidecar_bus") == "ok", f"sidecar_bus not ok: {checks}")
            assert_true(checks.get("mandala_preflight") == "ok", f"mandala_preflight not ok: {checks}")
            print("[PASS] wm doctor --suite --json verified live sidecar_bus + mandala_preflight")

            sq_bin = str(fake_home / ".local" / "bin" / "wm-squeeze")
            for host_flag, payload in (
                ("agy", json.dumps({"tool_name": "read_file", "tool_input": {"path": "/tmp/x", "limit": 900}})),
                ("codex", json.dumps({"tool_name": "Bash", "tool_input": {"command": "git status"}})),
                ("cursor", json.dumps({"tool_name": "Shell", "tool_input": {"command": "git status"}})),
            ):
                hk = run([sq_bin, "--pre-tool", "--host", host_flag], env=iso_env, input_text=payload)
                assert_true(hk.returncode == 0, f"wm-squeeze --pre-tool --host {host_flag} failed: {hk.stderr}")

            me = run([sq_bin, "--mandala-exec", "--cwd", str(fake_home), "--", "echo", "SUITE_E2E_OK"], env=iso_env)
            assert_true(me.returncode == 0 and "SUITE_E2E_OK" in me.stdout, f"--mandala-exec failed: {me.stdout}\n{me.stderr}")

            ledger = fake_home / ".cache" / "wm-handoff" / "cpr_bridge.jsonl"
            assert_true(ledger.is_file(), "Missing cpr_bridge.jsonl after --mandala-exec")
            entries = [json.loads(l) for l in ledger.read_text(encoding="utf-8").splitlines() if l.strip()]
            assert_true(
                any(e.get("schema") == "mandala-cpr-pointer/0.5" and e.get("sig_status") == "verified" for e in entries),
                f"Missing signed mandala-cpr-pointer/0.5 in ledger: {entries}",
            )

            with urllib.request.urlopen(f"{url}/api/status", timeout=2.0) as resp:
                status_obj = json.loads(resp.read().decode("utf-8"))
            assert_true((status_obj.get("grimoire") or {}).get("present") is True, f"Sidecar missing grimoire summary: {status_obj}")
            with urllib.request.urlopen(f"{url}/api/receipts", timeout=2.0) as resp:
                rcpts_obj = json.loads(resp.read().decode("utf-8"))
            rcpts_list = rcpts_obj.get("receipts") if isinstance(rcpts_obj, dict) else rcpts_obj
            assert_true(
                any(isinstance(r, dict) and r.get("schema") == "mandala-cpr-pointer/0.5" and r.get("sig_status") == "verified" for r in (rcpts_list or [])),
                f"Sidecar /api/receipts missing signed mandala-cpr-pointer/0.5: {rcpts_obj}",
            )
            print("[PASS] live sidecar /api/status + /api/receipts + wm-squeeze hooks + signed mandala-cpr-pointer/0.5 verified")
        finally:
            sidecar_proc.terminate()
            try:
                sidecar_proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                sidecar_proc.kill()
                sidecar_proc.wait()

        # 6. Clean uninstall preserving Codex plugins & user MCPs
        un = run(["bash", "./install-suite.sh", "--uninstall"], cwd=unpack, env=iso_env)
        assert_true(un.returncode == 0, f"--uninstall failed: {un.stdout}\n{un.stderr}")
        assert_true(not (data_dir / "suite").exists(), "suite directory remained after --uninstall")
        assert_true(not manifest_path.exists(), "suite_manifest.json remained after --uninstall")
        codex_post = (fake_home / ".codex" / "config.toml").read_text(encoding="utf-8")
        assert_true('[plugins."browser@openai-bundled"]' in codex_post, "Uninstall removed Codex browser plugin!")
        assert_true('[plugins."unified-computer-use@openai-bundled"]' in codex_post, "Uninstall removed Codex UCU plugin!")
        assert_true("[mcp_servers.user_custom]" in codex_post, "Uninstall removed Codex user_custom MCP!")
        assert_true("[mcp_servers.wm_fast]" not in codex_post, "Uninstall left Codex wm_fast MCP behind!")
        cursor_post = json.loads((fake_home / ".cursor" / "mcp.json").read_text(encoding="utf-8"))
        assert_true("user_custom" in cursor_post.get("mcpServers", {}), "Uninstall removed Cursor user_custom MCP!")
        assert_true("wm_fast" not in cursor_post.get("mcpServers", {}), "Uninstall left Cursor wm_fast MCP behind!")
        print("[PASS] --uninstall removed suite cleanly while preserving Codex plugins & user MCPs")

    print("\nALL_SUITE_E2E_PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
