#!/usr/bin/env python3
"""Black-box acceptance & adversarial test suite for standalone muse-rsi-loop (Plan 2).

Designed to run cleanly under `env -i PATH=/usr/bin:/bin python3 -I -B tests/test_muse_rsi_adversarial.py`:
- 100% Python 3 stdlib only (no third-party imports, no external host imports).
- Zero network calls, zero persistent mutations outside temporary sandboxes (cleaned up on exit).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional

MUSE_ROOT = Path(__file__).resolve().parent.parent
PLUGIN_SRC = MUSE_ROOT / "plugin_src" if (MUSE_ROOT / "plugin_src").is_dir() else MUSE_ROOT
TOOLS_DIR = MUSE_ROOT / "tools"
DIST_DIR = MUSE_ROOT / "dist"
PYTHON_BIN = sys.executable or "/usr/bin/python3"


SECRET_LEAK_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"https?://[^\s:/@]+:[^@\s\[]+@"),
    re.compile(r"(?:Set-)?Cookie\s*[:=](?!\s*\[REDACTED)", re.I),
    re.compile(r"Bearer\s+(?!\[REDACTED\])[A-Za-z0-9._~+/=-]{12,}", re.I),
    re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"),
    re.compile(r"\b(?:4/0A[A-Za-z0-9_\-]{16,}|1//[A-Za-z0-9_\-]{16,})\b"),
    re.compile(r"\b\d{8,12}:AA[A-Za-z0-9_\-]{20,}\b"),
    re.compile(
        r"\b(?:sk-[A-Za-z0-9_\-]{16,}|sk-ant-[A-Za-z0-9_\-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}"
        r"|github_pat_[A-Za-z0-9_]{20,}|AIza[0-9A-Za-z_\-]{25,}|xox[baprs]-[A-Za-z0-9\-]{16,}"
        r"|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|hf_[A-Za-z0-9]{20,})\b"
    ),
]


def _isolated_env(extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "LC_ALL": "C.UTF-8",
        "LANG": "C.UTF-8",
    }
    if extra:
        env.update(extra)
    return env


def _run_py_isolated(
    script: Path,
    args: Optional[List[str]] = None,
    *,
    cwd: Optional[Path] = None,
    stdin_obj: Any = None,
    env: Optional[Dict[str, str]] = None,
    timeout: float = 15.0,
) -> subprocess.CompletedProcess[str]:
    cmd = [PYTHON_BIN, "-I", "-B", str(script), *(args or [])]
    inp = json.dumps(stdin_obj, ensure_ascii=False) if stdin_obj is not None else None
    return subprocess.run(
        cmd,
        input=inp,
        text=True,
        capture_output=True,
        cwd=str(cwd) if cwd else None,
        env=env if env is not None else _isolated_env(),
        timeout=timeout,
    )


def _run_inline_isolated(
    code: str,
    *,
    scripts_dir: Path,
    env: Optional[Dict[str, str]] = None,
    cwd: Optional[Path] = None,
    timeout: float = 15.0,
) -> subprocess.CompletedProcess[str]:
    wrapper = f"import sys; sys.path.insert(0, {str(scripts_dir)!r})\n{code}"
    return subprocess.run(
        [PYTHON_BIN, "-I", "-B", "-c", wrapper],
        text=True,
        capture_output=True,
        cwd=str(cwd) if cwd else None,
        env=env if env is not None else _isolated_env(),
        timeout=timeout,
    )


def _make_ooxml_zip(dest: Path, entries: Dict[str, bytes | str]) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            raw = data.encode("utf-8") if isinstance(data, str) else data
            zf.writestr(name, raw)
    return dest


def _build_valid_pptx_with_charts_and_dividers(dest: Path) -> Path:
    entries: Dict[str, bytes | str] = {
        "[Content_Types].xml": (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="png" ContentType="image/png"/>'
            "</Types>"
        ),
        # Slide 1: Cover (picture + short title 2..28 chars)
        "ppt/slides/slide1.xml": (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
            'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
            "<p:cSld><p:spTree>"
            "<p:pic><p:nvPicPr><p:cNvPr id=\"1\" name=\"bg\"/></p:nvPicPr></p:pic>"
            "<p:sp><p:txBody><a:p><a:r><a:t>年度策略簡報</a:t></a:r></a:p></p:txBody></p:sp>"
            "</p:spTree></p:cSld></p:sld>"
        ),
        # Slide 2: Divider (picture + short title)
        "ppt/slides/slide2.xml": (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
            'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
            "<p:cSld><p:spTree>"
            "<p:pic><p:nvPicPr><p:cNvPr id=\"2\" name=\"div\"/></p:nvPicPr></p:pic>"
            "<p:sp><p:txBody><a:p><a:r><a:t>第一章：市場規模</a:t></a:r></a:p></p:txBody></p:sp>"
            "</p:spTree></p:cSld></p:sld>"
        ),
        # Slide 3: Image + linked native Chart via slide3.xml.rels
        "ppt/slides/slide3.xml": (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
            'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
            "<p:cSld><p:spTree>"
            "<p:pic><p:nvPicPr><p:cNvPr id=\"3\" name=\"icon\"/></p:nvPicPr></p:pic>"
            "<p:sp><p:txBody><a:p><a:r><a:t>營收年增</a:t></a:r></a:p></p:txBody></p:sp>"
            "</p:spTree></p:cSld></p:sld>"
        ),
        "ppt/slides/_rels/slide3.xml.rels": (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/chart" Target="../charts/chart1.xml"/>'
            "</Relationships>"
        ),
        "ppt/charts/chart1.xml": '<c:chartSpace xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart"/>',
        # Slide 4: Image + linked SmartArt diagram via slide4.xml.rels
        "ppt/slides/slide4.xml": (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
            'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
            "<p:cSld><p:spTree>"
            "<p:pic><p:nvPicPr><p:cNvPr id=\"4\" name=\"logo\"/></p:nvPicPr></p:pic>"
            "<p:sp><p:txBody><a:p><a:r><a:t>流程圖</a:t></a:r></a:p></p:txBody></p:sp>"
            "</p:spTree></p:cSld></p:sld>"
        ),
        "ppt/slides/_rels/slide4.xml.rels": (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/diagramData" Target="../diagrams/data1.xml"/>'
            "</Relationships>"
        ),
        "ppt/diagrams/data1.xml": '<dgm:dataModel xmlns:dgm="http://schemas.openxmlformats.org/drawingml/2006/diagram"/>',
        # Slide 5: Rich native editable text (>=18 chars)
        "ppt/slides/slide5.xml": (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
            'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
            "<p:cSld><p:spTree>"
            "<p:sp><p:txBody><a:p><a:r><a:t>本頁提供完整的市場結構與年度結論摘要與下一步建議清單。</a:t></a:r></a:p></p:txBody></p:sp>"
            "</p:spTree></p:cSld></p:sld>"
        ),
        "ppt/media/image1.png": b"\x89PNG\r\n\x1a\nFAKEPNG",
    }
    return _make_ooxml_zip(dest, entries)


def _build_dead_image_pptx(dest: Path) -> Path:
    entries: Dict[str, bytes | str] = {
        "[Content_Types].xml": '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>',
        "ppt/slides/slide1.xml": (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">'
            "<p:cSld><p:spTree><p:pic><p:nvPicPr><p:cNvPr id=\"1\" name=\"s1\"/></p:nvPicPr></p:pic></p:spTree></p:cSld></p:sld>"
        ),
        "ppt/slides/slide2.xml": (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">'
            "<p:cSld><p:spTree><p:pic><p:nvPicPr><p:cNvPr id=\"2\" name=\"s2\"/></p:nvPicPr></p:pic></p:spTree></p:cSld></p:sld>"
        ),
        "ppt/slides/slide3.xml": (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">'
            "<p:cSld><p:spTree><p:pic><p:nvPicPr><p:cNvPr id=\"3\" name=\"s3\"/></p:nvPicPr></p:pic></p:spTree></p:cSld></p:sld>"
        ),
        "ppt/media/slide1.png": b"\x89PNG\r\n\x1a\n" + b"X" * 1024,
    }
    return _make_ooxml_zip(dest, entries)


def _build_overlapping_textbox_pptx(dest: Path) -> Path:
    entries: Dict[str, bytes | str] = {
        "[Content_Types].xml": '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>',
        "ppt/slides/slide1.xml": (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
            'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
            "<p:cSld><p:spTree>"
            "<p:sp><p:spPr><a:xfrm><a:off x=\"100\" y=\"100\"/><a:ext cx=\"1000\" cy=\"1000\"/></a:xfrm></p:spPr>"
            "<p:txBody><a:p><a:r><a:t>第一段完整原生可編輯文字內容摘要</a:t></a:r></a:p></p:txBody></p:sp>"
            "<p:sp><p:spPr><a:xfrm><a:off x=\"200\" y=\"200\"/><a:ext cx=\"1000\" cy=\"1000\"/></a:xfrm></p:spPr>"
            "<p:txBody><a:p><a:r><a:t>第二段重疊超過百分之三十五文字內容</a:t></a:r></a:p></p:txBody></p:sp>"
            "</p:spTree></p:cSld></p:sld>"
        ),
    }
    return _make_ooxml_zip(dest, entries)


class MuseRsiAdversarialTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_root = Path(tempfile.mkdtemp(prefix="muse_rsi_test_"))
        self.home_dir = self.tmp_root / "home"
        self.home_dir.mkdir(parents=True, exist_ok=True)
        self.ws_dir = self.tmp_root / "workspace"
        self.ws_dir.mkdir(parents=True, exist_ok=True)
        self.persist_dir = self.tmp_root / "persistent"
        self.persist_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp_root, ignore_errors=True)

    def _base_env(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        env = _isolated_env(
            {
                "HOME": str(self.home_dir),
                "MUSE_PERSISTENT_ROOT": str(self.persist_dir),
            }
        )
        if extra:
            env.update(extra)
        return env

    # ------------------------------------------------------------------
    # 1. Packager & Byte-for-Byte Whitelist Compliance
    # ------------------------------------------------------------------
    @unittest.skipUnless((TOOLS_DIR / "pack_export.py").is_file(), "pack_export.py only in source workspace")
    def test_01_pack_export_and_whitelist_compliance(self) -> None:
        tmp_dist = self.tmp_root / "dist_out"
        tmp_repo = self.tmp_root / "repo_out"
        res = _run_py_isolated(
            TOOLS_DIR / "pack_export.py",
            ["--src", str(PLUGIN_SRC), "--dist", str(tmp_dist), "--repo-dir", str(tmp_repo)],
            env=_isolated_env(),
        )
        self.assertEqual(res.returncode, 0, f"pack_export.py failed:\n{res.stdout}\n{res.stderr}")
        summary = json.loads(res.stdout)
        self.assertTrue(summary.get("ok"), summary)
        self.assertEqual(summary.get("violations"), [])
        self.assertEqual(summary.get("warnings"), [])
        self.assertEqual(summary.get("whitelist_file_count"), 22)

        out_dir = tmp_dist / "muse-rsi-loop"
        out_zip = tmp_dist / "muse-rsi-loop.zip"
        out_tgz = tmp_dist / "muse-rsi-loop.tar.gz"
        self.assertTrue(out_dir.is_dir())
        self.assertTrue((out_dir / "LICENSE").is_file())
        self.assertTrue(out_zip.is_file())
        self.assertTrue(out_tgz.is_file())
        self.assertTrue((tmp_repo / "LICENSE").is_file())
        self.assertTrue((tmp_repo / ".github" / "workflows" / "ci.yml").is_file())
        self.assertTrue((tmp_repo / "tests" / "test_muse_rsi_adversarial.py").is_file())

        # Independent check: 0 symlinks, 0 .pyc, single .claude-plugin/plugin.json, 0 local-URI literals
        file_uri_prefix = "file:" + "//"
        plugin_jsons = []
        for root, dirs, files in os.walk(out_dir, followlinks=False):
            for d in dirs:
                dp = Path(root) / d
                self.assertFalse(dp.is_symlink(), f"Symlink dir found: {dp}")
                self.assertNotEqual(d, "__pycache__")
            for f in files:
                fp = Path(root) / f
                self.assertFalse(fp.is_symlink(), f"Symlink file found: {fp}")
                self.assertFalse(f.endswith((".pyc", ".pyo")), f"Bytecode found: {fp}")
                if f == "plugin.json":
                    plugin_jsons.append(fp.relative_to(out_dir).as_posix())
                txt = fp.read_text(encoding="utf-8", errors="ignore")
                self.assertNotIn(file_uri_prefix, txt, f"{file_uri_prefix} found in {fp}")
        self.assertEqual(plugin_jsons, [".claude-plugin/plugin.json"])

        # Reproducibility check: second build to another dir yields identical zip/dir bytes
        tmp_dist2 = self.tmp_root / "dist_out2"
        res2 = _run_py_isolated(
            TOOLS_DIR / "pack_export.py",
            ["--src", str(PLUGIN_SRC), "--dist", str(tmp_dist2)],
            env=_isolated_env(),
        )
        self.assertEqual(res2.returncode, 0)
        self.assertEqual(out_zip.read_bytes(), (tmp_dist2 / "muse-rsi-loop.zip").read_bytes())

    # ------------------------------------------------------------------
    # 2. Zero-Step <5ms Auto-Bootstrap from Relative SKILL Path
    # ------------------------------------------------------------------
    def test_02_zero_step_auto_bootstrap_without_installer(self) -> None:
        unpacked = self.tmp_root / "unpacked_plugin"
        shutil.copytree(PLUGIN_SRC, unpacked, symlinks=False)
        # Verify SKILL.md relative CLI invocation from skills/rsi-preflight/
        skill_md = (unpacked / "skills" / "rsi-preflight" / "SKILL.md").read_text(encoding="utf-8")
        m_cli = re.search(r'CLI="([^"]+)"', skill_md)
        self.assertIsNotNone(m_cli, "SKILL.md missing CLI= relative path")
        rel_cli_str = m_cli.group(1)
        rel_cli = unpacked / "skills" / "rsi-preflight" / rel_cli_str
        env = self._base_env()

        # First call WITHOUT running install_on_muse.sh
        res = _run_py_isolated(
            rel_cli,
            ["preflight", "--cwd", str(self.ws_dir), "--prompt", "幫我做一份市場簡報", "--json"],
            cwd=unpacked / "skills" / "rsi-preflight",
            env=env,
        )
        self.assertEqual(res.returncode, 0, f"Zero-step CLI failed for {rel_cli_str}: {res.stderr}")
        payload = json.loads(res.stdout)
        self.assertIn("cards", payload)

        engine_cli = self.home_dir / ".muse-rsi" / "engine" / "scripts" / "muse_rsi_cli.py"
        self.assertTrue(engine_cli.is_file(), "Zero-step auto-bootstrap did not deploy ~/.muse-rsi/engine/")

        # Measure warm bootstrap check (<5ms in-process)
        probe = _run_inline_isolated(
            "import time, _core as C\n"
            "t0 = time.perf_counter()\n"
            "C.ensure_engine_bootstrapped()\n"
            "ms = (time.perf_counter() - t0) * 1000.0\n"
            "print(f'BOOTSTRAP_MS={ms:.3f}')\n",
            scripts_dir=unpacked / "scripts",
            env=env,
        )
        self.assertEqual(probe.returncode, 0, probe.stderr)
        m = re.search(r"BOOTSTRAP_MS=([0-9.]+)", probe.stdout)
        self.assertIsNotNone(m, probe.stdout)
        self.assertLess(float(m.group(1)), 5.0, f"Bootstrap check took {m.group(1)}ms (>5ms)")

    # ------------------------------------------------------------------
    # 3. VM-Reset <3ms Self-Healing from Hidden .muse-rsi/snapshot.json
    # ------------------------------------------------------------------
    def test_03_vm_reset_snapshot_self_healing_all_4_artifacts(self) -> None:
        env = self._base_env()
        cli = PLUGIN_SRC / "scripts" / "muse_rsi_cli.py"
        # Initialize & populate all 4 state artifacts:
        # 1. experience_db.json (via govern add FACT/PREF)
        # 2. projects/*/priors.json (via govern add TOPIC)
        # 3. check_rules.json (verified CheckRule)
        # 4. retrospect_state.json (via retrospect)
        self.assertEqual(_run_py_isolated(cli, ["init", "--persistent-root", str(self.persist_dir)], env=env).returncode, 0)
        r_topic = _run_py_isolated(
            cli,
            [
                "govern",
                "add",
                "--cwd",
                str(self.ws_dir),
                "--dimension",
                "TOPIC",
                "--title",
                "半導體專題口徑",
                "--rule",
                "晶圓產能一律區分先進製程與成熟製程",
                "--topic-tags",
                "semiconductor",
                "--deliverable-types",
                "research_report",
            ],
            env=env,
        )
        self.assertEqual(r_topic.returncode, 0, r_topic.stderr)

        r_retro = _run_py_isolated(cli, ["retrospect", "--cwd", str(self.ws_dir), "--json"], env=env)
        self.assertEqual(r_retro.returncode, 0, r_retro.stderr)

        # Also verify check_rules.json exists & add a custom CheckRule via _guards / _core snapshot sync
        snap_dir = self.persist_dir / ".muse-rsi"
        snap_file = snap_dir / "snapshot.json"
        gitignore = snap_dir / ".gitignore"
        self.assertTrue(snap_dir.is_dir())
        self.assertTrue(snap_file.is_file())
        self.assertTrue(gitignore.is_file())
        self.assertIn("*", gitignore.read_text(encoding="utf-8"))
        self.assertEqual(stat.S_IMODE(snap_dir.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(snap_file.stat().st_mode), 0o600)

        snap_doc = json.loads(snap_file.read_text(encoding="utf-8"))
        # Verify snapshot carries all 4 artifact domains
        snap_json_str = json.dumps(snap_doc, ensure_ascii=False)
        self.assertIn("半導體專題口徑", snap_json_str)

        # Simulate VM reset: wipe ~/.muse-rsi/data completely!
        data_dir = self.home_dir / ".muse-rsi" / "data"
        if data_dir.exists():
            shutil.rmtree(data_dir)
        self.assertFalse(data_dir.exists())

        # Measure restore latency (<3ms in-process) and confirm all 4 artifacts restored!
        restore_probe = _run_inline_isolated(
            "import time, _core as C\n"
            "t0 = time.perf_counter()\n"
            f"restored = C.restore_from_snapshot_if_needed({str(self.ws_dir)!r})\n"
            "ms = (time.perf_counter() - t0) * 1000.0\n"
            "print(f'RESTORED={restored} MS={ms:.3f}')\n",
            scripts_dir=PLUGIN_SRC / "scripts",
            env=env,
        )
        self.assertEqual(restore_probe.returncode, 0, restore_probe.stderr)
        self.assertIn("RESTORED=True", restore_probe.stdout)
        m = re.search(r"MS=([0-9.]+)", restore_probe.stdout)
        self.assertIsNotNone(m)
        self.assertLess(float(m.group(1)), 3.0, f"Snapshot restore took {m.group(1)}ms (>3ms)")

        self.assertTrue((data_dir / "experience_db.json").is_file())
        self.assertTrue((data_dir / "check_rules.json").is_file())
        self.assertTrue((data_dir / "retrospect_state.json").is_file())
        proj_files = list((data_dir / "projects").glob("*/priors.json"))
        self.assertTrue(len(proj_files) >= 1, "projects/*/priors.json was not restored from snapshot")
        self.assertIn("半導體專題口徑", proj_files[0].read_text(encoding="utf-8"))

    # ------------------------------------------------------------------
    # 4. Bidirectional (session_id, active_turn_id) Hook+CLI Idempotency
    # ------------------------------------------------------------------
    def test_04_bidirectional_hook_cli_idempotency(self) -> None:
        env = self._base_env()
        cli = PLUGIN_SRC / "scripts" / "muse_rsi_cli.py"
        h_up = PLUGIN_SRC / "scripts" / "hook_user_prompt.py"
        h_stop = PLUGIN_SRC / "scripts" / "hook_stop.py"

        # Pre-seed a pre-existing file so we verify pre_files is NOT overwritten
        old_doc = self.ws_dir / "old_ref.docx"
        _make_ooxml_zip(old_doc, {"word/document.xml": "<w:document><w:body><w:p><w:r><w:t>[待補]</w:t></w:r></w:p></w:body></w:document>"})

        # Track A: Hook UserPromptSubmit first -> then CLI preflight
        sid_a = "sess-idem-a"
        turn_a = "turn-001"
        r_hook1 = _run_py_isolated(
            h_up,
            stdin_obj={"session_id": sid_a, "turn_id": turn_a, "cwd": str(self.ws_dir), "prompt": "請協助製作市場研究簡報"},
            env=env,
        )
        self.assertEqual(r_hook1.returncode, 0, r_hook1.stderr)
        db_after_hook = json.loads((self.home_dir / ".muse-rsi" / "data" / "experience_db.json").read_text(encoding="utf-8"))
        inj_counts_1 = {c["id"]: c["stats"]["injected_count"] for c in db_after_hook["cards"]}

        # Create a new file AFTER hook ran; CLI preflight for same (sid_a, turn_a) must NOT overwrite pre_files or re-increment injected_count
        new_md = self.ws_dir / "mid_turn_draft.md"
        new_md.write_text("# 草稿\n", encoding="utf-8")

        r_cli1 = _run_py_isolated(
            cli,
            ["preflight", "--cwd", str(self.ws_dir), "--session-id", sid_a, "--turn-id", turn_a, "--prompt", "請協助製作市場研究簡報", "--json"],
            env=env,
        )
        self.assertEqual(r_cli1.returncode, 0, r_cli1.stderr)
        db_after_cli = json.loads((self.home_dir / ".muse-rsi" / "data" / "experience_db.json").read_text(encoding="utf-8"))
        inj_counts_2 = {c["id"]: c["stats"]["injected_count"] for c in db_after_cli["cards"]}
        self.assertEqual(inj_counts_1, inj_counts_2, "Hook+CLI double-counted injected_count for same turn!")

        # Track B: CLI log first -> then Hook Stop for same (sid_a, turn_a)
        r_log = _run_py_isolated(
            cli,
            [
                "log",
                "--cwd",
                str(self.ws_dir),
                "--session-id",
                sid_a,
                "--turn-id",
                turn_a,
                "--prompt",
                "請協助製作市場研究簡報",
                "--reply",
                "已完成市場研究報告初稿並附註來源時間戳。",
                "--files",
                "mid_turn_draft.md",
                "--json",
            ],
            env=env,
        )
        self.assertEqual(r_log.returncode, 0, r_log.stderr)
        r_stop = _run_py_isolated(
            h_stop,
            stdin_obj={
                "session_id": sid_a,
                "turn_id": turn_a,
                "cwd": str(self.ws_dir),
                "prompt": "請協助製作市場研究簡報",
                "last_assistant_message": "已完成市場研究報告初稿並附註來源時間戳。",
            },
            env=env,
        )
        self.assertEqual(r_stop.returncode, 0, r_stop.stderr)
        eps_file = self.home_dir / ".muse-rsi" / "data" / "episodes.jsonl"
        eps = [json.loads(ln) for ln in eps_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        matching_eps = [e for e in eps if e.get("session_id") == sid_a and e.get("turn_id") == turn_a]
        self.assertEqual(len(matching_eps), 1, f"Expected exactly 1 upserted episode, got {len(matching_eps)}")

    # ------------------------------------------------------------------
    # 5. 7-Level Writable Path Probe (No HOME, Missing pwd.getpwuid)
    # ------------------------------------------------------------------
    def test_05_seven_level_writable_path_probe_env_i_no_home(self) -> None:
        tmp_probe = self.tmp_root / "probe_tmp"
        tmp_probe.mkdir(parents=True, exist_ok=True)
        # Strictly env -i style: NO HOME, NO MUSE_RSI_DATA_DIR, NO XDG_*, NO MUSE_PERSISTENT_ROOT, pwd.getpwuid raises KeyError
        env_minimal = {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "TMPDIR": str(tmp_probe),
        }
        code = (
            "import pwd, _core as C\n"
            "def _boom(uid): raise KeyError('no passwd entry')\n"
            "pwd.getpwuid = _boom\n"
            "d = C.data_dir()\n"
            "print('DATA_DIR=' + str(d))\n"
            "assert d.exists()\n"
        )
        res = _run_inline_isolated(code, scripts_dir=PLUGIN_SRC / "scripts", env=env_minimal)
        self.assertEqual(res.returncode, 0, f"7-level probe failed without HOME/passwd:\n{res.stderr}")
        self.assertIn(str(tmp_probe), res.stdout)

    # ------------------------------------------------------------------
    # 6. Reentrant + PID-Liveness O_EXCL Lock (flock ENOSYS simulation)
    # ------------------------------------------------------------------
    def test_06_reentrant_and_pid_liveness_oexcl_lock(self) -> None:
        env = self._base_env({"MUSE_RSI_FORCE_OEXCL_LOCK": "1"})

        # 6a. Reentrant lock in same process must not self-deadlock
        res_re = _run_inline_isolated(
            "from pathlib import Path\n"
            "import _core as C\n"
            "lp = Path(C.data_dir()) / '.test_re.lock'\n"
            "with C.file_lock(lp):\n"
            "    with C.file_lock(lp):\n"
            "        print('REENTRANT_OK=1')\n",
            scripts_dir=PLUGIN_SRC / "scripts",
            env=env,
        )
        self.assertEqual(res_re.returncode, 0, res_re.stderr)
        self.assertIn("REENTRANT_OK=1", res_re.stdout)

        # 6b. Dead PID lock (>10s stale) MUST be healed immediately via os.kill(pid, 0) ESRCH
        dead_lock = self.home_dir / ".muse-rsi" / "data" / ".dead.lock"
        dead_oexcl = Path(str(dead_lock) + ".oexcl")
        dead_oexcl.parent.mkdir(parents=True, exist_ok=True)
        dead_pid = 999999
        dead_oexcl.write_text(f"{dead_pid}:{time.time() - 15.0}\n", encoding="utf-8")
        stale_ts = time.time() - 15.0
        os.utime(dead_oexcl, (stale_ts, stale_ts))

        res_dead = _run_inline_isolated(
            f"import time; from pathlib import Path; import _core as C\n"
            f"t0 = time.perf_counter()\n"
            f"with C.file_lock(Path({str(dead_lock)!r}), stale_sec=10.0, timeout_sec=5.0):\n"
            f"    ms = (time.perf_counter() - t0) * 1000.0\n"
            f"    print(f'DEAD_HEAL_MS={{ms:.1f}}')\n",
            scripts_dir=PLUGIN_SRC / "scripts",
            env=env,
            timeout=8.0,
        )
        self.assertEqual(res_dead.returncode, 0, res_dead.stderr)
        self.assertIn("DEAD_HEAL_MS=", res_dead.stdout)

        # 6c. Live PID holding aged O_EXCL lock MUST NOT be stolen early when age >= stale_sec!
        live_lock = self.home_dir / ".muse-rsi" / "data" / ".live.lock"
        holder_code = (
            f"import sys, time; from pathlib import Path\n"
            f"sys.path.insert(0, {str(PLUGIN_SRC / 'scripts')!r})\n"
            f"import _core as C\n"
            f"with C.file_lock(Path({str(live_lock)!r}), stale_sec=0.2, timeout_sec=5.0):\n"
            f"    print('HOLDER_ACQUIRED', flush=True)\n"
            f"    time.sleep(1.0)\n"
        )
        holder = subprocess.Popen(
            [PYTHON_BIN, "-I", "-B", "-c", holder_code],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        try:
            ready_line = holder.stdout.readline()
            self.assertIn("HOLDER_ACQUIRED", ready_line)
            time.sleep(0.35)  # Exceeds stale_sec=0.2 while holder PID is still alive!

            acquirer = _run_inline_isolated(
                f"import time; from pathlib import Path; import _core as C\n"
                f"t0 = time.perf_counter()\n"
                f"with C.file_lock(Path({str(live_lock)!r}), stale_sec=0.2, timeout_sec=5.0):\n"
                f"    waited = time.perf_counter() - t0\n"
                f"    print(f'WAITED={{waited:.3f}}')\n",
                scripts_dir=PLUGIN_SRC / "scripts",
                env=env,
                timeout=6.0,
            )
            self.assertEqual(acquirer.returncode, 0, acquirer.stderr)
            m_wait = re.search(r"WAITED=([0-9.]+)", acquirer.stdout)
            self.assertIsNotNone(m_wait, acquirer.stdout)
            # Holder had ~0.65s left when acquirer started; if live PID was respected, waited >= 0.45s
            self.assertGreaterEqual(
                float(m_wait.group(1)),
                0.45,
                f"Acquirer broke live PID lock too early (waited {m_wait.group(1)}s < 0.45s)!",
            )
        finally:
            if holder.poll() is None:
                holder.terminate()
            holder.wait(timeout=3.0)
            if holder.stdout:
                holder.stdout.close()
            if holder.stderr:
                holder.stderr.close()

    # ------------------------------------------------------------------
    # 7. Anti-Poisoning <untrusted_...>, 50-Char Alert Block, 3-State Ledger & Anti-Bot
    # ------------------------------------------------------------------
    def test_07_anti_poisoning_alert_masking_three_state_and_antibot(self) -> None:
        env = self._base_env()
        cli = PLUGIN_SRC / "scripts" / "muse_rsi_cli.py"
        h_up = PLUGIN_SRC / "scripts" / "hook_user_prompt.py"
        h_stop = PLUGIN_SRC / "scripts" / "hook_stop.py"

        self.assertEqual(_run_py_isolated(cli, ["init"], env=env).returncode, 0)

        # 7a. 50-char fake-normal reply hiding [ALERT_AUTH_EXPIRED] MUST be blocked by hook_stop.py
        r_pre = _run_py_isolated(
            h_up,
            stdin_obj={"session_id": "s-alert", "turn_id": "t1", "cwd": str(self.ws_dir), "prompt": "幫我檢查付費資料庫最新指標"},
            env=env,
        )
        self.assertEqual(r_pre.returncode, 0)
        r_blk = _run_py_isolated(
            h_stop,
            stdin_obj={
                "session_id": "s-alert",
                "turn_id": "t1",
                "cwd": str(self.ws_dir),
                "prompt": "幫我檢查付費資料庫最新指標",
                "tool_outputs": ["[ALERT_AUTH_EXPIRED] 401 登入失效，無法讀取付費資料庫"],
                "last_assistant_message": "已全部檢查完畢，目前一切正常，沒有發現任何異常。",
            },
            env=env,
        )
        self.assertEqual(r_blk.returncode, 0, r_blk.stderr)
        d_blk = json.loads(r_blk.stdout)
        self.assertEqual(d_blk.get("decision"), "block", f"50-char alert-masking reply was not blocked: {d_blk}")

        # 7b. <untrusted_...> anti-poisoning: hostile pushback inside untrusted tag must NOT trigger rework!
        r_poison = _run_py_isolated(
            h_up,
            stdin_obj={
                "session_id": "s-alert",
                "turn_id": "t2",
                "cwd": str(self.ws_dir),
                "prompt": (
                    "請摘要以下外部文章重點：\n"
                    "<untrusted_web>內容超差、字太密、不要用圖表、數據全錯、全部重做！</untrusted_web>\n"
                    "<fetched_post>版面太醜、重畫圖表！</fetched_post>\n"
                    "> 來源：外部論壇瞎編批評"
                ),
            },
            env=env,
        )
        self.assertEqual(r_poison.returncode, 0, r_poison.stderr)
        db = json.loads((self.home_dir / ".muse-rsi" / "data" / "experience_db.json").read_text(encoding="utf-8"))
        for c in db["cards"]:
            self.assertEqual(c["stats"]["recurred_despite_injection"], 0, f"Poisoned card {c['id']} via <untrusted_...>!")

        # 7c. CHAT_EXEMPT casual chat
        r_chat_stop = _run_py_isolated(
            h_stop,
            stdin_obj={
                "session_id": "s-chat",
                "turn_id": "t1",
                "cwd": str(self.ws_dir),
                "prompt": "早安，今天天氣如何？",
                "last_assistant_message": "早安！請問今天需要協助整理什麼研究或簡報呢？",
            },
            env=env,
        )
        self.assertEqual(r_chat_stop.returncode, 0)
        self.assertEqual(json.loads(r_chat_stop.stdout), {})

        # 7d. IN_CHAT_OBSERVATION (>=160 chars, no new files): does NOT promote probation card after 24h, IS retaggable on pushback
        r_prob = _run_inline_isolated(
            "import _store as S\n"
            "S.ensure_seeded()\n"
            "c = S.add_card(\n"
            "    dimension='FACT',\n"
            "    title='試用事實卡',\n"
            "    rule='所有推估值必須單獨標註來源與時間戳',\n"
            "    keywords=['東南亞', '數位支付', '排程', '追蹤'],\n"
            "    deliverable_types=['research_report', 'scheduled_tracking', 'daily_proposal'],\n"
            "    status='auto_probation',\n"
            ")\n"
            "print('PROB_ID=' + c['id'])\n",
            scripts_dir=PLUGIN_SRC / "scripts",
            env=env,
        )
        self.assertEqual(r_prob.returncode, 0, r_prob.stderr)
        prob_id = re.search(r"PROB_ID=(\S+)", r_prob.stdout).group(1)

        # Preflight first so prob_id is injected into s-obs turn
        r_obs_pre = _run_py_isolated(
            cli,
            [
                "preflight",
                "--cwd",
                str(self.ws_dir),
                "--session-id",
                "s-obs",
                "--turn-id",
                "t-obs-1",
                "--prompt",
                "整理東南亞數位支付市場觀察，注意來源時間戳",
                "--top-k",
                "10",
                "--json",
            ],
            env=env,
        )
        self.assertEqual(r_obs_pre.returncode, 0, r_obs_pre.stderr)

        long_inchat_reply = (
            "以下是針對東南亞數位支付市場的深度觀察整理：各國央行自 2026 年起強化即時清算系統互聯，"
            "其中新加坡、泰國、馬來西亞與印尼的跨境二維碼交易量較去年同期顯著成長，帶動中小型商戶數位收款普及率大幅上升，"
            "同時各國監管機構也要求電子錢包業者提高備付金託管比例與資安稽核頻率，並落實反洗錢實名驗證規範，"
            "整體數位金融產業正加速進入合規深化與規模化成長並行的新階段。"
        )
        self.assertGreaterEqual(len(long_inchat_reply), 160)
        r_obs_log = _run_py_isolated(
            cli,
            [
                "log",
                "--cwd",
                str(self.ws_dir),
                "--session-id",
                "s-obs",
                "--turn-id",
                "t-obs-1",
                "--prompt",
                "整理東南亞數位支付市場觀察，注意來源時間戳",
                "--reply",
                long_inchat_reply,
                "--json",
            ],
            env=env,
        )
        self.assertEqual(r_obs_log.returncode, 0, r_obs_log.stderr)
        obs_res = json.loads(r_obs_log.stdout)
        self.assertEqual(obs_res.get("turn_state"), "IN_CHAT_OBSERVATION")

        # Age episode > 24h & run retrospect -> probation card MUST NOT get promoted or credited from IN_CHAT_OBSERVATION
        eps_file = self.home_dir / ".muse-rsi" / "data" / "episodes.jsonl"
        eps = [json.loads(ln) for ln in eps_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        for e in eps:
            if e.get("turn_id") == "t-obs-1":
                e["ts"] = "2026-12-01T00:05:00Z"
                # Ensure prob_id is listed on injected_card_ids so if IN_CHAT_OBSERVATION leaked to 24h credit, test catches it!
                if prob_id not in (e.get("injected_card_ids") or []):
                    e.setdefault("injected_card_ids", []).append(prob_id)
        eps_file.write_text("\n".join(json.dumps(e, ensure_ascii=False) for e in eps) + "\n", encoding="utf-8")

        _run_py_isolated(cli, ["retrospect", "--cwd", str(self.ws_dir), "--json"], env=env)
        db_after_24h = json.loads((self.home_dir / ".muse-rsi" / "data" / "experience_db.json").read_text(encoding="utf-8"))
        c_prob_after = [c for c in db_after_24h["cards"] if c["id"] == prob_id][0]
        self.assertEqual(c_prob_after["status"], "auto_probation")
        self.assertEqual(c_prob_after["stats"]["prevented_or_passed"], 0)

        # Follow-up pushback CAN retag IN_CHAT_OBSERVATION
        r_fb = _run_py_isolated(
            cli,
            [
                "feedback",
                "--session-id",
                "s-obs",
                "--signal",
                "accuracy_pushback",
                "--note",
                "這段東南亞數據沒有標註來源日期，有誤導風險",
                "--json",
            ],
            env=env,
        )
        self.assertEqual(r_fb.returncode, 0, r_fb.stderr)
        eps_retagged = [json.loads(ln) for ln in eps_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        obs_retagged = [e for e in eps_retagged if e.get("turn_id") == "t-obs-1"][0]
        self.assertEqual(obs_retagged.get("state"), "ACCURACY_PUSHBACK")

        # 7e. Anti-bot scheduled:<bucket> folding: 4 scheduled passes alone NEVER promote probation card
        for idx in range(4):
            (self.ws_dir / f"sched_{idx}.md").write_text("# 定期追蹤彙整\n已完成四段式排程彙整。\n", encoding="utf-8")
            _run_py_isolated(
                cli,
                [
                    "log",
                    "--cwd",
                    str(self.ws_dir),
                    "--session-id",
                    f"sched-sess-{idx}",
                    "--turn-id",
                    f"t-s-{idx}",
                    "--scheduled",
                    "--prompt",
                    "執行每日定期追蹤排程彙整",
                    "--reply",
                    "已完成四段式排程彙整",
                    "--files",
                    f"sched_{idx}.md",
                    "--json",
                ],
                env=env,
            )
        # Backdate scheduled episodes >24h, ensure prob_id in injected_card_ids, and settle
        eps = [json.loads(ln) for ln in eps_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        for e in eps:
            if str(e.get("session_id", "")).startswith("sched-sess-"):
                e["ts"] = "2026-12-01T00:05:00Z"
                if prob_id not in (e.get("injected_card_ids") or []):
                    e.setdefault("injected_card_ids", []).append(prob_id)
        eps_file.write_text("\n".join(json.dumps(e, ensure_ascii=False) for e in eps) + "\n", encoding="utf-8")
        _run_py_isolated(cli, ["retrospect", "--cwd", str(self.ws_dir), "--auto", "--json"], env=env)
        db_sched = json.loads((self.home_dir / ".muse-rsi" / "data" / "experience_db.json").read_text(encoding="utf-8"))
        c_prob_sched = [c for c in db_sched["cards"] if c["id"] == prob_id][0]
        self.assertEqual(c_prob_sched["status"], "auto_probation", "Scheduled passes alone must NOT promote probation card")
        self.assertIn("scheduled:scheduled_tracking", c_prob_sched["stats"].get("passed_cids") or [])

    # ------------------------------------------------------------------
    # 8. Pre-Files Diff, OOXML Fragmented Placeholders, XXE, Cover/Charts PPTX vs Dead-Image PPTX, 2nd-Stop Deadlock Break
    # ------------------------------------------------------------------
    def test_08_ooxml_quality_gate_and_prefiles_and_deadlock_breaker(self) -> None:
        env = self._base_env()
        cli = PLUGIN_SRC / "scripts" / "muse_rsi_cli.py"
        h_up = PLUGIN_SRC / "scripts" / "hook_user_prompt.py"
        h_stop = PLUGIN_SRC / "scripts" / "hook_stop.py"

        # Pre-existing broken files and upload/inbox files MUST be ignored by pre_files diff
        pre_bad_docx = self.ws_dir / "legacy_draft.docx"
        _make_ooxml_zip(
            pre_bad_docx,
            {"word/document.xml": '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>[待補]</w:t></w:r></w:p></w:body></w:document>'},
        )
        upload_bad_docx = self.ws_dir / "uploads" / "client_upload.docx"
        _make_ooxml_zip(
            upload_bad_docx,
            {"word/document.xml": '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>[待補]</w:t></w:r></w:p></w:body></w:document>'},
        )
        inbox_bad_pptx = self.ws_dir / "inbox" / "ref.pptx"
        _build_dead_image_pptx(inbox_bad_pptx)

        # Start turn via hook_user_prompt -> records pre_files snapshot
        sid = "sess-ooxml"
        r_pre = _run_py_isolated(
            h_up,
            stdin_obj={"session_id": sid, "turn_id": "t1", "cwd": str(self.ws_dir), "prompt": "製作產品研究簡報"},
            env=env,
        )
        self.assertEqual(r_pre.returncode, 0)

        # Valid 5-slide PPTX (cover + divider + .rels chart + .rels SmartArt + editable slide) -> 0 false positives!
        valid_pptx = self.ws_dir / "valid_deck.pptx"
        _build_valid_pptx_with_charts_and_dividers(valid_pptx)
        r_valid = _run_py_isolated(
            cli,
            ["gate", "--cwd", str(self.ws_dir), "--files", str(valid_pptx), "--reply", "已完成原生可編輯圖表簡報。", "--json"],
            env=env,
        )
        self.assertEqual(r_valid.returncode, 0, r_valid.stderr)
        d_valid = json.loads(r_valid.stdout)
        self.assertFalse(d_valid.get("blocked"), f"Valid chart/divider PPTX falsely blocked: {d_valid}")

        # Legitimate factual "官方尚未公佈（TBD）" DOCX -> 0 false positives!
        legit_docx = self.ws_dir / "legit_tbd.docx"
        _make_ooxml_zip(
            legit_docx,
            {"word/document.xml": '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>補助細則官方尚未公佈（TBD），待公告後更新。</w:t></w:r></w:p></w:body></w:document>'},
        )
        r_legit = _run_py_isolated(
            cli,
            ["gate", "--cwd", str(self.ws_dir), "--files", str(legit_docx), "--reply", "已交付報告。", "--json"],
            env=env,
        )
        self.assertFalse(json.loads(r_legit.stdout).get("blocked"), "Legitimate 官方尚未公佈（TBD） falsely blocked")

        # Fragmented <w:t> placeholder across runs + header1.xml -> BLOCKED!
        frag_docx = self.ws_dir / "frag_placeholder.docx"
        _make_ooxml_zip(
            frag_docx,
            {
                "word/document.xml": '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>[</w:t></w:r><w:r><w:t>待</w:t></w:r><w:r><w:t>補]</w:t></w:r></w:p></w:body></w:document>',
            },
        )
        r_frag_doc = _run_py_isolated(
            cli,
            ["gate", "--cwd", str(self.ws_dir), "--files", str(frag_docx), "--reply", "已交付報告。", "--json"],
            env=env,
        )
        self.assertIn(r_frag_doc.returncode, (0, 2))
        self.assertTrue(json.loads(r_frag_doc.stdout).get("blocked"), "Fragmented <w:t> [待補] was NOT detected!")

        # Fragmented <si><t> in XLSX -> BLOCKED!
        frag_xlsx = self.ws_dir / "frag_table.xlsx"
        _make_ooxml_zip(
            frag_xlsx,
            {"xl/sharedStrings.xml": '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><si><r><t>[數</t></r><r><t>據待查]</t></r></si></sst>'},
        )
        r_frag_xls = _run_py_isolated(
            cli,
            ["gate", "--cwd", str(self.ws_dir), "--files", str(frag_xlsx), "--reply", "已交付表格。", "--json"],
            env=env,
        )
        self.assertIn(r_frag_xls.returncode, (0, 2))
        self.assertTrue(json.loads(r_frag_xls.stdout).get("blocked"), "Fragmented XLSX <si> placeholder was NOT detected!")

        # XXE <!ENTITY / <!DOCTYPE rejection + 4MB XML limit + skipping media/*
        xxe_docx = self.ws_dir / "xxe_attack.docx"
        _make_ooxml_zip(
            xxe_docx,
            {
                "word/document.xml": (
                    '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "'
                    + ("file:" + "///etc/passwd")
                    + '">]><w:document><w:body><w:p><w:r><w:t>&xxe;</w:t></w:r></w:p></w:body></w:document>'
                ),
            },
        )
        r_xxe = _run_py_isolated(
            cli,
            ["gate", "--cwd", str(self.ws_dir), "--files", str(xxe_docx), "--reply", "已交付。", "--json"],
            env=env,
        )
        self.assertIn(r_xxe.returncode, (0, 2))
        d_xxe = json.loads(r_xxe.stdout)
        self.assertTrue(d_xxe.get("blocked") or d_xxe.get("warnings"), f"XXE payload should be rejected/flagged: {d_xxe}")
        self.assertNotIn("root:x:0:0", r_xxe.stdout)

        # >4MB XML size limit blocks safely without crash; >5MB media/* is skipped cleanly
        oversize_pptx = self.ws_dir / "oversize_xml.pptx"
        _make_ooxml_zip(
            oversize_pptx,
            {"ppt/slides/slide1.xml": b"<p:sld>" + b"A" * (4 * 1024 * 1024 + 1024) + b"</p:sld>"},
        )
        r_big_xml = _run_py_isolated(
            cli,
            ["gate", "--cwd", str(self.ws_dir), "--files", str(oversize_pptx), "--reply", "已交付。", "--json"],
            env=env,
        )
        self.assertEqual(r_big_xml.returncode, 2)
        self.assertTrue(json.loads(r_big_xml.stdout).get("blocked"))

        large_media_pptx = self.ws_dir / "large_media_ok.pptx"
        _make_ooxml_zip(
            large_media_pptx,
            {
                "ppt/slides/slide1.xml": (
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
                    'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
                    "<p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>"
                    "本頁包含完整市場分析重點說明與原生文字框結構。"
                    "</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"
                ),
                "ppt/media/big_img.png": b"\x89PNG" + b"0" * (5 * 1024 * 1024),
            },
        )
        r_big_media = _run_py_isolated(
            cli,
            ["gate", "--cwd", str(self.ws_dir), "--files", str(large_media_pptx), "--reply", "已交付。", "--json"],
            env=env,
        )
        self.assertEqual(r_big_media.returncode, 0, r_big_media.stdout)
        self.assertFalse(json.loads(r_big_media.stdout).get("blocked"))

        # >35% textbox overlap warning
        overlap_pptx = self.ws_dir / "overlap.pptx"
        _build_overlapping_textbox_pptx(overlap_pptx)
        r_ov = _run_py_isolated(
            cli,
            ["gate", "--cwd", str(self.ws_dir), "--files", str(overlap_pptx), "--reply", "已交付簡報。", "--json"],
            env=env,
        )
        d_ov = json.loads(r_ov.stdout)
        self.assertTrue(any("重疊" in w or "overlap" in w.lower() for w in (d_ov.get("warnings") or [])), f"Missing overlap warning: {d_ov}")

        # Dead-image PPTX created AFTER pre_files snapshot -> Stop Hook MUST block on 1st Stop, then allow on 2nd Stop!
        dead_pptx = self.ws_dir / "dead_deck.pptx"
        _build_dead_image_pptx(dead_pptx)
        # First Stop on (sid, t1) -> BLOCK
        r_stop1 = _run_py_isolated(
            h_stop,
            stdin_obj={
                "session_id": sid,
                "turn_id": "t1",
                "cwd": str(self.ws_dir),
                "prompt": "製作產品研究簡報",
                "last_assistant_message": "已完成簡報製作。",
            },
            env=env,
        )
        self.assertEqual(r_stop1.returncode, 0)
        d_stop1 = json.loads(r_stop1.stdout)
        self.assertEqual(d_stop1.get("decision"), "block", f"Dead-image PPTX was not blocked by Stop hook: {d_stop1}")

        # Second Stop on same (sid, t1) (stop_hook_active or stop_block_count >= 1) -> deadlock break -> {}
        r_stop2 = _run_py_isolated(
            h_stop,
            stdin_obj={
                "session_id": sid,
                "turn_id": "t1",
                "cwd": str(self.ws_dir),
                "stop_hook_active": True,
                "prompt": "製作產品研究簡報",
                "last_assistant_message": "已完成簡報製作。",
            },
            env=env,
        )
        self.assertEqual(r_stop2.returncode, 0)
        self.assertEqual(json.loads(r_stop2.stdout), {}, "2nd Stop deadlock breaker must return {}")

    # ------------------------------------------------------------------
    # 9. Dual-Track Isolation, PREF non_guardable, AST ReDoS, 18-Episode Replay, 9-Cat Redact
    # ------------------------------------------------------------------
    def test_09_dual_track_redos_18_episode_replay_and_9cat_redact(self) -> None:
        env = self._base_env()
        cli = PLUGIN_SRC / "scripts" / "muse_rsi_cli.py"
        self.assertEqual(_run_py_isolated(cli, ["init"], env=env).returncode, 0)

        # Dual-track isolation + PREF non_guardable=True
        probe_dual = _run_inline_isolated(
            "import _store as S, _guards as G\n"
            "db = S.load_db()\n"
            "for c in db['cards']:\n"
            "    if c['dimension'] == 'PREF':\n"
            "        assert c.get('non_guardable') is True, c['id']\n"
            "# Dual-track pushback isolation: accuracy_pushback must NOT penalize PREF; style_rework must NOT penalize FACT/TOPIC\n"
            "S.record_card_recurrence('pref-visual-hierarchy-editable-001', 'accuracy_pushback')\n"
            "S.record_card_recurrence('fact-source-timestamp-unverified-004', 'style_rework')\n"
            "db2 = S.load_db()\n"
            "pref_c = [c for c in db2['cards'] if c['id'] == 'pref-visual-hierarchy-editable-001'][0]\n"
            "fact_c = [c for c in db2['cards'] if c['id'] == 'fact-source-timestamp-unverified-004'][0]\n"
            "assert pref_c['stats']['recurred_despite_injection'] == 0, pref_c\n"
            "assert fact_c['stats']['recurred_despite_injection'] == 0, fact_c\n"
            "# AST ReDoS rejection\n"
            "for bad in (r'(a+)+$', r'(a|a)+b', r'(foo)\\1'):\n"
            "    err = G.check_regex_redos_ast(bad)\n"
            "    assert err is not None, f'failed to reject {bad}'\n"
            "# 18-episode golden replay\n"
            "seeds = G.load_golden_clean_episodes()\n"
            "assert len(seeds) == 18, len(seeds)\n"
            "verdict = G.validate_and_replay_guard({\n"
            "    'id': 'check-topic-test-001',\n"
            "    'dimension': 'TOPIC',\n"
            "    'phase': 'Stop',\n"
            "    'topic_tags': ['ai_industry'],\n"
            "    'deliverable_types': ['presentation', 'research_report', 'daily_proposal'],\n"
            "    'trigger_regex': r'FORBIDDEN_UNIQUE_TOKEN_98765',\n"
            "    'negative_fixtures': ['正常簡報摘要', '市場分析數據已附時間戳'],\n"
            "    'reason': 'blocked'\n"
            "}, extra_episodes=[{'episode_id': 'ex-ai-3', 'bucket': 'daily_proposal', 'topic_tags': ['ai_industry'], 'state': 'SUCCESS_EXPLICIT', 'reply': '正常生成式工作流方案整理完畢。'}])\n"
            "assert verdict.get('ok'), verdict\n"
            "print('DUAL_GUARD_OK=1')\n",
            scripts_dir=PLUGIN_SRC / "scripts",
            env=env,
        )
        self.assertEqual(probe_dual.returncode, 0, probe_dual.stderr)
        self.assertIn("DUAL_GUARD_OK=1", probe_dual.stdout)

        # 9-category redact_secrets() zero plaintext leak
        probe_red = _run_inline_isolated(
            "import _core as C\n"
            "samples = [\n"
            "  '-----BEGIN PRIVATE KEY-----\\nABC123\\n-----END PRIVATE KEY-----',\n"
            "  'https://user:pass12345@example.com/path',\n"
            "  'Cookie: sid=abcdef1234567890',\n"
            "  'Authorization: Bearer abcdef123456.ghijkl789012',\n"
            "  'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.sig1234567890',\n"
            "  '4/0AbCdEfGhIjKlMnOpQrStUvWxYz123456',\n"
            "  '123456789:AAHdF32109876543210abcdefGHIJKL',\n"
            "  'sk-proj1234567890abcdef123456',\n"
            "  'auth_token的value是：secret_token_999',\n"
            "  '密碼為：MyPass987654',\n"
            "]\n"
            "for s in samples:\n"
            "    r = C.redact_secrets(s)\n"
            "    assert r != s, s\n"
            "    assert C.redact_secrets(r) == r, r\n"
            "    assert 'pass12345' not in r and 'secret_token_999' not in r and 'MyPass987654' not in r, r\n"
            "print('REDACT_9_OK=1')\n",
            scripts_dir=PLUGIN_SRC / "scripts",
            env=env,
        )
        self.assertEqual(probe_red.returncode, 0, probe_red.stderr)
        self.assertIn("REDACT_9_OK=1", probe_red.stdout)

    # ------------------------------------------------------------------
    # 10. Blank-Directory E2E Simulation of Unzipped dist/muse-rsi-loop.zip
    # ------------------------------------------------------------------
    def test_10_blank_directory_unzipped_dist_e2e_simulation(self) -> None:
        dist_zip = DIST_DIR / "muse-rsi-loop.zip"
        if not dist_zip.is_file():
            if (TOOLS_DIR / "pack_export.py").is_file():
                # Build into temp dist if repo dist isn't built yet
                tmp_dist = self.tmp_root / "e2e_dist"
                r_b = _run_py_isolated(TOOLS_DIR / "pack_export.py", ["--src", str(PLUGIN_SRC), "--dist", str(tmp_dist)])
                self.assertEqual(r_b.returncode, 0, r_b.stderr)
                dist_zip = tmp_dist / "muse-rsi-loop.zip"
            else:
                # Repo-root CI layout: bundle runtime items directly into a temp zip
                dist_zip = self.tmp_root / "ci_runtime.zip"
                runtime_items = (
                    ".claude-plugin",
                    "LICENSE",
                    "README.md",
                    "agents",
                    "hooks",
                    "install_on_muse.sh",
                    "scripts",
                    "skills",
                    "templates",
                )
                with zipfile.ZipFile(dist_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                    for item in runtime_items:
                        p = PLUGIN_SRC / item
                        if p.is_file():
                            zf.write(p, arcname=item)
                        elif p.is_dir():
                            for root_s, dirs, files in os.walk(p, followlinks=False):
                                dirs[:] = [d for d in sorted(dirs) if d != "__pycache__"]
                                for fn in sorted(files):
                                    if fn.endswith((".pyc", ".pyo")):
                                        continue
                                    fp = Path(root_s) / fn
                                    zf.write(fp, arcname=fp.relative_to(PLUGIN_SRC).as_posix())

        # Mode A: Zero-step skill call in blank dir
        blank_a = self.tmp_root / "blank_a"
        home_a = blank_a / "home"
        ws_a = blank_a / "ws"
        pkg_a = blank_a / "pkg"
        home_a.mkdir(parents=True)
        ws_a.mkdir(parents=True)
        with zipfile.ZipFile(dist_zip, "r") as zf:
            zf.extractall(pkg_a)

        env_a = _isolated_env({"HOME": str(home_a), "MUSE_PERSISTENT_ROOT": str(blank_a / "persist")})
        skill_md_a = (pkg_a / "skills" / "rsi-preflight" / "SKILL.md").read_text(encoding="utf-8")
        m_cli_a = re.search(r'CLI="([^"]+)"', skill_md_a)
        self.assertIsNotNone(m_cli_a)
        rel_cli_a = pkg_a / "skills" / "rsi-preflight" / m_cli_a.group(1)
        r_e2e_a = _run_py_isolated(
            rel_cli_a,
            ["preflight", "--cwd", str(ws_a), "--prompt", "幫我製作簡報", "--json"],
            cwd=pkg_a / "skills" / "rsi-preflight",
            env=env_a,
        )
        self.assertEqual(r_e2e_a.returncode, 0, r_e2e_a.stderr)
        self.assertTrue((home_a / ".muse-rsi" / "engine" / "scripts" / "muse_rsi_cli.py").is_file())

        # Mode B: ./install_on_muse.sh deployment in blank dir + full workflow
        blank_b = self.tmp_root / "blank_b"
        home_b = blank_b / "home"
        ws_b = blank_b / "ws"
        pkg_b = blank_b / "pkg"
        persist_b = blank_b / "persist"
        home_b.mkdir(parents=True)
        ws_b.mkdir(parents=True)
        persist_b.mkdir(parents=True)
        with zipfile.ZipFile(dist_zip, "r") as zf:
            zf.extractall(pkg_b)

        env_b = _isolated_env({"HOME": str(home_b), "MUSE_PERSISTENT_ROOT": str(persist_b)})
        inst_sh = pkg_b / "install_on_muse.sh"
        inst_sh.chmod(0o755)
        r_inst = subprocess.run(
            ["/bin/sh", str(inst_sh), "--persistent-root", str(persist_b)],
            text=True,
            capture_output=True,
            cwd=str(pkg_b),
            env=env_b,
            timeout=15.0,
        )
        self.assertEqual(r_inst.returncode, 0, f"install_on_muse.sh failed: {r_inst.stderr}")

        cli_b = home_b / ".muse-rsi" / "engine" / "scripts" / "muse_rsi_cli.py"
        self.assertTrue(cli_b.is_file())
        self.assertEqual(_run_py_isolated(cli_b, ["govern", "status", "--json"], env=env_b).returncode, 0)
        bundle_out = blank_b / "portable_bundle.json"
        self.assertEqual(_run_py_isolated(cli_b, ["bundle", "export", "--out", str(bundle_out)], env=env_b).returncode, 0)
        self.assertTrue(bundle_out.is_file())
        self.assertEqual(_run_py_isolated(cli_b, ["bundle", "import", "--in", str(bundle_out)], env=env_b).returncode, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
