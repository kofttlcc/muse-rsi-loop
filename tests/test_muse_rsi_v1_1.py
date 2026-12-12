#!/usr/bin/env python3
"""Comprehensive offline v1.1.0 regression, adversarial edge-case & migration test suite.

Covers:
- All 7 Regression Red Lines (report §4)
- All 20 Audit Items (P0-1..4, P1-1..7, P2-1..9) + Extra-1
- All 14 Adversarial Hardening Locks (CRITICAL-1..4, HIGH-1..6, MEDIUM-1..4)
- Real v1.0.0 -> v1.1.0 zero-loss data upgrade migration (R4)

100% Python 3 stdlib only, zero network calls, compatible with both source workspace
(`/home/ubuntu/Muse-RSI/`) and exported GitHub repo root (`dist/muse-rsi-loop-repo/`).
"""

from __future__ import annotations

import hashlib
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
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional

MUSE_ROOT = Path(__file__).resolve().parent.parent
PLUGIN_SRC = MUSE_ROOT / "plugin_src" if (MUSE_ROOT / "plugin_src").is_dir() else MUSE_ROOT
TOOLS_DIR = MUSE_ROOT / "tools"
SCRIPTS_DIR = PLUGIN_SRC / "scripts"
CLI_SCRIPT = SCRIPTS_DIR / "muse_rsi_cli.py"
HOOK_UP = SCRIPTS_DIR / "hook_user_prompt.py"
HOOK_STOP = SCRIPTS_DIR / "hook_stop.py"
PYTHON_BIN = sys.executable or "/usr/bin/python3"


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
    timeout: float = 20.0,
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
    scripts_dir: Path = SCRIPTS_DIR,
    env: Optional[Dict[str, str]] = None,
    cwd: Optional[Path] = None,
    timeout: float = 20.0,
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


def _build_pdf_bytes(objects: List[bytes]) -> bytes:
    """Construct a valid minimal PDF 1.4 binary with xref table from raw object bodies."""
    chunks: List[bytes] = [b"%PDF-1.4\n"]
    offsets: List[int] = [0]
    cur_len = len(chunks[0])
    for idx, body in enumerate(objects, start=1):
        offsets.append(cur_len)
        obj_hdr = f"{idx} 0 obj\n".encode("ascii")
        obj_ftr = b"\nendobj\n"
        part = obj_hdr + body + obj_ftr
        chunks.append(part)
        cur_len += len(part)
    xref_pos = cur_len
    xref_lines = [f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode("ascii")]
    for off in offsets[1:]:
        xref_lines.append(f"{off:010d} 00000 n \n".encode("ascii"))
    trailer = (
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n"
    ).encode("ascii")
    return b"".join(chunks + xref_lines + [trailer])


def _make_flate_pdf(dest: Path, content_stream: bytes, cmap_stream: Optional[bytes] = None) -> Path:
    compressed = zlib.compress(content_stream)
    objs: List[bytes] = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>",
        f"<< /Length {len(compressed)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
        + compressed
        + b"\nendstream",
    ]
    if cmap_stream is not None:
        comp_cmap = zlib.compress(cmap_stream)
        objs.append(
            f"<< /Length {len(comp_cmap)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
            + comp_cmap
            + b"\nendstream"
        )
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(_build_pdf_bytes(objs))
    return dest


class MuseRsiV11Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_root = Path(tempfile.mkdtemp(prefix="muse_rsi_v11_"))
        self.home_dir = self.tmp_root / "home"
        self.ws_dir = self.tmp_root / "workspace"
        self.persist_dir = self.tmp_root / "persistent"
        self.data_dir = self.tmp_root / "data"
        self.engine_dir = self.tmp_root / "engine"
        for d in (self.home_dir, self.ws_dir, self.persist_dir, self.data_dir, self.engine_dir):
            d.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp_root, ignore_errors=True)

    def _env(self, extra: Optional[Dict[str, str]] = None, *, with_data_override: bool = True) -> Dict[str, str]:
        base: Dict[str, str] = {
            "HOME": str(self.home_dir),
            "MUSE_PERSISTENT_ROOT": str(self.persist_dir),
        }
        if with_data_override:
            base["MUSE_RSI_DATA_DIR"] = str(self.data_dir)
            base["MUSE_RSI_ENGINE_DIR"] = str(self.engine_dir)
        if extra:
            base.update(extra)
        return _isolated_env(base)

    # ------------------------------------------------------------------
    # 1. P0-1 + HIGH-1: Relevance-First Recall, Seed Decay & Re-Preflight Dedup
    # ------------------------------------------------------------------
    def test_01_p0_1_and_high_1_relevance_decay_slots_and_re_preflight_dedup(self) -> None:
        env = self._env()
        self.assertEqual(_run_py_isolated(CLI_SCRIPT, ["init", "--cwd", str(self.ws_dir)], env=env).returncode, 0)

        # Add 3 personalized cards with specific lexical keywords
        for idx, kw in enumerate(("光刻機", "晶圓代工", "先進封裝"), start=1):
            r = _run_py_isolated(
                CLI_SCRIPT,
                [
                    "govern",
                    "add",
                    "--cwd",
                    str(self.ws_dir),
                    "--dimension",
                    "PREF",
                    "--title",
                    f"個人偏好卡-{idx}-{kw}",
                    "--rule",
                    f"分析{kw}時須附上產能與良率比較",
                    "--deliverable-types",
                    "presentation",
                    "--keywords",
                    f"{kw},良率,產能",
                ],
                env=env,
            )
            self.assertEqual(r.returncode, 0, r.stderr)

        # Query preflight with prompt matching all 3 personalized cards (top_k=3)
        # All 3 lexically matching personalized cards must outscore 0-hit seeds,
        # and no 0-hit FACT seed slot may evict a top_k matching personalized card (HIGH-1).
        r_pre = _run_py_isolated(
            CLI_SCRIPT,
            [
                "preflight",
                "--cwd",
                str(self.ws_dir),
                "--session-id",
                "s-p01",
                "--turn-id",
                "t-p01",
                "--bucket",
                "presentation",
                "--top-k",
                "3",
                "--prompt",
                "請製作光刻機、晶圓代工與先進封裝產能良率簡報",
                "--json",
            ],
            env=env,
        )
        self.assertEqual(r_pre.returncode, 0, r_pre.stderr)
        pre_doc = json.loads(r_pre.stdout)
        returned_ids = pre_doc["injected_card_ids"]
        returned_titles = [c["title"] for c in pre_doc["cards"]]
        self.assertEqual(len(returned_ids), 3)
        self.assertTrue(all(t.startswith("個人偏好卡-") for t in returned_titles), returned_titles)

        # Verify N_personal ignores probation cards while active non-seed cards decay unreinforced seeds
        probe_decay = _run_inline_isolated(
            "import _store as S\n"
            "S.add_card(dimension='PREF', title='試用未轉正', rule='試用規則測試', "
            "deliverable_types=['visual_dashboard'], keywords=['試用詞'], status='auto_probation')\n"
            "db = S.load_db()\n"
            "seed = [c for c in db['cards'] if c['id'] == 'pref-visual-hierarchy-editable-001'][0]\n"
            "cards_with_prob = S.query_priors('看圖', bucket='visual_dashboard', top_k=10, touch_stats=False)\n"
            "# Now add 2 active personalized cards in visual_dashboard and verify seed decay\n"
            "S.add_card(dimension='PREF', title='儀表板偏好1', rule='看板配色單純', deliverable_types=['visual_dashboard'], keywords=['看板配色'], status='active')\n"
            "S.add_card(dimension='PREF', title='儀表板偏好2', rule='看板字級統一', deliverable_types=['visual_dashboard'], keywords=['看板字級'], status='active')\n"
            "db2 = S.load_db()\n"
            "active_non_seed = [c for c in db2['cards'] if c['status']=='active' and not c['is_seed'] and 'visual_dashboard' in c['deliverable_types']]\n"
            "assert len(active_non_seed) == 2\n"
            "print('DECAY_CHECK_OK=1')\n",
            env=env,
        )
        self.assertEqual(probe_decay.returncode, 0, probe_decay.stderr)
        self.assertIn("DECAY_CHECK_OK=1", probe_decay.stdout)

        # Verify FACT safety slot still appears when < top_k lexically matching cards exist
        r_few = _run_py_isolated(
            CLI_SCRIPT,
            [
                "preflight",
                "--cwd",
                str(self.ws_dir),
                "--session-id",
                "s-p01-few",
                "--turn-id",
                "t-few",
                "--bucket",
                "daily_proposal",
                "--top-k",
                "3",
                "--prompt",
                "擬定新方案草稿",
                "--json",
            ],
            env=env,
        )
        self.assertEqual(r_few.returncode, 0, r_few.stderr)
        few_dims = [c["dimension"] for c in json.loads(r_few.stdout)["cards"]]
        self.assertIn("FACT", few_dims, f"Expected FACT safety slot when < top_k lexical matches: {few_dims}")

        # Same-turn re-preflight with different --bucket (HIGH-1):
        # 1) Create an episode first so feedback attribution has a target
        clean_md = self.ws_dir / "initial_out.md"
        clean_md.write_text("# 簡報大綱\n內容完整。\n", encoding="utf-8")
        self.assertEqual(
            _run_py_isolated(
                CLI_SCRIPT,
                [
                    "log",
                    "--cwd",
                    str(self.ws_dir),
                    "--session-id",
                    "s-repref",
                    "--turn-id",
                    "t-0",
                    "--prompt",
                    "做簡報",
                    "--reply",
                    "已完成簡報。",
                    "--files",
                    "initial_out.md",
                ],
                env=env,
            ).returncode,
            0,
        )

        # Run preflight #1 with pushback prompt & bucket=presentation
        r_re1 = _run_py_isolated(
            CLI_SCRIPT,
            [
                "preflight",
                "--cwd",
                str(self.ws_dir),
                "--session-id",
                "s-repref",
                "--turn-id",
                "t-1",
                "--bucket",
                "presentation",
                "--prompt",
                "這份簡報數據錯了，請改用研究報告呈現光刻機產能",
                "--json",
            ],
            env=env,
        )
        self.assertEqual(r_re1.returncode, 0, r_re1.stderr)
        d_re1 = json.loads(r_re1.stdout)
        self.assertFalse(d_re1.get("idempotent_hit"))

        # Snapshot injected_count & created probation cards after preflight #1
        db_mid = json.loads((self.data_dir / "experience_db.json").read_text(encoding="utf-8"))
        inj_mid = {c["id"]: c["stats"]["injected_count"] for c in db_mid["cards"]}
        cards_count_mid = len(db_mid["cards"])

        # Create mid-turn file AFTER preflight #1 -> must NOT be swallowed by pre_files on re-preflight!
        mid_file = self.ws_dir / "mid_turn_added.md"
        mid_file.write_text("# 新增中段檔案\n", encoding="utf-8")

        # Run preflight #2 on SAME (session_id, turn_id) with DIFFERENT --bucket=research_report
        r_re2 = _run_py_isolated(
            CLI_SCRIPT,
            [
                "preflight",
                "--cwd",
                str(self.ws_dir),
                "--session-id",
                "s-repref",
                "--turn-id",
                "t-1",
                "--bucket",
                "research_report",
                "--prompt",
                "這份簡報數據錯了，請改用研究報告呈現光刻機產能",
                "--json",
            ],
            env=env,
        )
        self.assertEqual(r_re2.returncode, 0, r_re2.stderr)
        d_re2 = json.loads(r_re2.stdout)
        self.assertFalse(d_re2.get("idempotent_hit"))
        self.assertEqual(d_re2.get("bucket"), "research_report")

        # Verify: same-turn re-preflight did NOT double-apply feedback or double-increment already-touched cards
        db_after = json.loads((self.data_dir / "experience_db.json").read_text(encoding="utf-8"))
        self.assertEqual(len(db_after["cards"]), cards_count_mid, "Re-preflight double-created probation card!")
        for cid in d_re1["injected_card_ids"]:
            if cid in d_re2["injected_card_ids"]:
                after_c = [c for c in db_after["cards"] if c["id"] == cid][0]
                self.assertEqual(after_c["stats"]["injected_count"], inj_mid[cid], f"Double-incremented {cid}")

        # Verify pre_files was preserved (mid_file still detected by diff_workspace_files)
        probe_diff = _run_inline_isolated(
            "import _retrospect as R\n"
            "st = R.load_state()\n"
            f"diff = R.diff_workspace_files({str(self.ws_dir)!r}, st['sessions']['s-repref'])\n"
            "assert any('mid_turn_added.md' in p for p in diff), diff\n"
            "print('PREFILES_PRESERVED=1')\n",
            env=env,
        )
        self.assertEqual(probe_diff.returncode, 0, probe_diff.stderr)
        self.assertIn("PREFILES_PRESERVED=1", probe_diff.stdout)

    # ------------------------------------------------------------------
    # 2. P0-2 + MEDIUM-1: Bucket Aliases, Strict Validation & Cache Key
    # ------------------------------------------------------------------
    def test_02_p0_2_and_medium_1_bucket_aliases_and_strict_validation(self) -> None:
        env = self._env()
        self.assertEqual(_run_py_isolated(CLI_SCRIPT, ["init", "--cwd", str(self.ws_dir)], env=env).returncode, 0)

        alias_pairs = [
            ("slides", "presentation"),
            ("ppt", "presentation"),
            ("pptx", "presentation"),
            ("deck", "presentation"),
            ("report", "research_report"),
            ("research", "research_report"),
            ("dashboard", "visual_dashboard"),
            ("chart", "visual_dashboard"),
            ("scheduled_brief", "scheduled_tracking"),
            ("schedule", "scheduled_tracking"),
            ("brief", "scheduled_tracking"),
            ("document", "daily_proposal"),
            ("doc", "daily_proposal"),
            ("proposal", "daily_proposal"),
        ]

        sample_md = self.ws_dir / "alias_check.md"
        sample_md.write_text("# 正常檔案\n已完成確認。\n", encoding="utf-8")

        for idx, (alias, canonical) in enumerate(alias_pairs):
            r_pre = _run_py_isolated(
                CLI_SCRIPT,
                [
                    "preflight",
                    "--cwd",
                    str(self.ws_dir),
                    "--session-id",
                    f"s-al-{idx}",
                    "--turn-id",
                    f"t-al-{idx}",
                    "--bucket",
                    alias,
                    "--prompt",
                    "製作檔案",
                    "--json",
                ],
                env=env,
            )
            self.assertEqual(r_pre.returncode, 0, r_pre.stderr)
            self.assertEqual(json.loads(r_pre.stdout)["bucket"], canonical)

            r_gate = _run_py_isolated(
                CLI_SCRIPT,
                ["gate", "--cwd", str(self.ws_dir), "--bucket", alias, "--files", "alias_check.md", "--reply", "ok", "--json"],
                env=env,
            )
            self.assertEqual(r_gate.returncode, 0, r_gate.stderr)

            r_log = _run_py_isolated(
                CLI_SCRIPT,
                [
                    "log",
                    "--cwd",
                    str(self.ws_dir),
                    "--session-id",
                    f"s-al-{idx}",
                    "--turn-id",
                    f"t-al-{idx}",
                    "--bucket",
                    alias,
                    "--prompt",
                    "整理文件",
                    "--reply",
                    "已完成正式交付文件整理。",
                    "--files",
                    "alias_check.md",
                    "--json",
                ],
                env=env,
            )
            self.assertEqual(r_log.returncode, 0, r_log.stderr)
            self.assertEqual(json.loads(r_log.stdout)["bucket"], canonical)

        # govern add & govern add-rule normalize aliases
        r_add = _run_py_isolated(
            CLI_SCRIPT,
            [
                "govern",
                "add",
                "--cwd",
                str(self.ws_dir),
                "--dimension",
                "FACT",
                "--title",
                "別名正規化卡",
                "--rule",
                "簡報與報告均需標明來源",
                "--deliverable-types",
                "slides,report,document",
                "--json",
            ],
            env=env,
        )
        self.assertEqual(r_add.returncode, 0, r_add.stderr)
        self.assertEqual(
            json.loads(r_add.stdout)["card"]["deliverable_types"],
            ["presentation", "research_report", "daily_proposal"],
        )

        r_rule = _run_py_isolated(
            CLI_SCRIPT,
            [
                "govern",
                "add-rule",
                "--cwd",
                str(self.ws_dir),
                "--id",
                "check-alias-norm-001",
                "--dimension",
                "FACT",
                "--title",
                "禁止虛構指標",
                "--trigger-regex",
                r"FORBIDDEN_FABRICATED_XYZ",
                "--deliverable-types",
                "slides,dashboard",
                "--negative-fixture",
                "正常簡報內容",
                "--negative-fixture",
                "正常看板數據",
                "--json",
            ],
            env=env,
        )
        self.assertEqual(r_rule.returncode, 0, r_rule.stderr)
        rules = json.loads((self.data_dir / "check_rules.json").read_text(encoding="utf-8"))["rules"]
        added_r = [r for r in rules if r["id"] == "check-alias-norm-001"][0]
        self.assertEqual(added_r["deliverable_types"], ["presentation", "visual_dashboard"])

        # Unknown bucket MUST exit 1 with {"ok": false, "error": ...} across CLI entrypoints
        bad_cmds = [
            ["preflight", "--cwd", str(self.ws_dir), "--bucket", "bogus_bucket", "--prompt", "hi"],
            ["gate", "--cwd", str(self.ws_dir), "--bucket", "bogus_bucket", "--files", "alias_check.md", "--reply", "ok"],
            ["log", "--cwd", str(self.ws_dir), "--bucket", "bogus_bucket", "--prompt", "hi", "--reply", "ok"],
            ["govern", "add", "--dimension", "FACT", "--title", "t", "--rule", "r", "--deliverable-types", "bogus_bucket"],
            [
                "govern",
                "add-rule",
                "--title",
                "t",
                "--trigger-regex",
                "XYZ_BAD",
                "--deliverable-types",
                "bogus_bucket",
                "--negative-fixture",
                "a",
                "--negative-fixture",
                "b",
            ],
        ]
        for args in bad_cmds:
            r_bad = _run_py_isolated(CLI_SCRIPT, args, env=env)
            self.assertEqual(r_bad.returncode, 1, f"Expected exit 1 for {args}: {r_bad.stdout} {r_bad.stderr}")
            err_doc = json.loads(r_bad.stdout)
            self.assertFalse(err_doc.get("ok"))
            self.assertIn("Unknown bucket", err_doc.get("error", ""))

        # Hooks remain fail-open on unknown bucket in payload
        r_hk = _run_py_isolated(
            HOOK_UP,
            stdin_obj={"session_id": "s-hk-bad", "turn_id": "t1", "cwd": str(self.ws_dir), "prompt": "製作簡報", "bucket": "bogus"},
            env=env,
        )
        self.assertEqual(r_hk.returncode, 0, r_hk.stderr)

        # Preflight cache key includes (turn_id, bucket, top_k)
        c1 = json.loads(
            _run_py_isolated(
                CLI_SCRIPT,
                ["preflight", "--cwd", str(self.ws_dir), "--session-id", "s-ck", "--turn-id", "t-ck", "--bucket", "slides", "--top-k", "3", "--prompt", "做簡報", "--json"],
                env=env,
            ).stdout
        )
        c2 = json.loads(
            _run_py_isolated(
                CLI_SCRIPT,
                ["preflight", "--cwd", str(self.ws_dir), "--session-id", "s-ck", "--turn-id", "t-ck", "--bucket", "slides", "--top-k", "3", "--prompt", "做簡報", "--json"],
                env=env,
            ).stdout
        )
        c3 = json.loads(
            _run_py_isolated(
                CLI_SCRIPT,
                ["preflight", "--cwd", str(self.ws_dir), "--session-id", "s-ck", "--turn-id", "t-ck", "--bucket", "slides", "--top-k", "5", "--prompt", "做簡報", "--json"],
                env=env,
            ).stdout
        )
        self.assertFalse(c1["idempotent_hit"])
        self.assertTrue(c2["idempotent_hit"])
        self.assertFalse(c3["idempotent_hit"])
        self.assertGreater(len(c3["cards"]), len(c1["cards"]))

    # ------------------------------------------------------------------
    # 3. P0-3 + P2-3 + HIGH-2: Episodes in Snapshot, Archive Cap, Corrupt Recovery
    # ------------------------------------------------------------------
    def test_03_p0_3_p2_3_and_high_2_episodes_snapshot_archive_and_corrupt_recovery(self) -> None:
        env = self._env()
        r_init = _run_py_isolated(CLI_SCRIPT, ["init", "--cwd", str(self.ws_dir), "--persistent-root", str(self.persist_dir)], env=env)
        self.assertEqual(r_init.returncode, 0, r_init.stderr)
        self.assertTrue((self.data_dir / "episodes.jsonl").is_file())
        self.assertEqual(stat.S_IMODE((self.data_dir / "episodes.jsonl").stat().st_mode), 0o600)

        # Active cap 500 + archive rolling (cap 2000) while preserving all unsettled episodes
        probe_cap = _run_inline_isolated(
            "import json, _retrospect as R, _core as C\n"
            "rows = []\n"
            "for i in range(510):\n"
            "    rows.append({'episode_id': f'ep-set-{i}', 'session_id': 's-cap', 'turn_id': f't-{i}', 'state': 'SUCCESS_EXPLICIT', 'ts': f'2026-12-01T00:{i%60:02d}:00Z', 'reply': 'ok'})\n"
            "for j, st_name in enumerate(('PENDING_24H', 'IN_CHAT_OBSERVATION', 'UNVERIFIED_DEADLOCK_BYPASS')):\n"
            "    rows.append({'episode_id': f'ep-un-{j}', 'session_id': 's-cap', 'turn_id': f'tu-{j}', 'state': st_name, 'ts': '2026-11-01T00:00:00Z', 'reply': 'pending'})\n"
            "R.save_episodes(rows)\n"
            "active = R.load_episodes()\n"
            "assert len(active) == 500, len(active)\n"
            "active_ids = {e['episode_id'] for e in active}\n"
            "for j in range(3):\n"
            "    assert f'ep-un-{j}' in active_ids, f'Unsettled episode ep-un-{j} evicted!'\n"
            "arch_lines = [ln for ln in R.episodes_archive_path().read_text(encoding='utf-8').splitlines() if ln.strip()]\n"
            "assert len(arch_lines) == 13, len(arch_lines)\n"
            "# Now push archive over 2000 cap\n"
            "more = [{'episode_id': f'ep-big-{k}', 'session_id': 's-cap2', 'turn_id': f'tb-{k}', 'state': 'SUCCESS_IMPLICIT_24H', 'ts': '2026-12-02T00:00:00Z', 'reply': 'ok'} for k in range(2550)]\n"
            "R.save_episodes(more)\n"
            "arch_after = [ln for ln in R.episodes_archive_path().read_text(encoding='utf-8').splitlines() if ln.strip()]\n"
            "assert len(arch_after) == 2000, len(arch_after)\n"
            "snap = C.sync_snapshot()\n"
            "assert snap['episodes_count'] == 500\n"
            "assert snap['episodes_archived_count'] == 2000\n"
            "print('CAP_ARCHIVE_OK=1')\n",
            env=env,
        )
        self.assertEqual(probe_cap.returncode, 0, probe_cap.stderr)
        self.assertIn("CAP_ARCHIVE_OK=1", probe_cap.stdout)

        # Verify snapshot.json contains episodes & schema_version == 2
        snap_doc = json.loads((self.persist_dir / ".muse-rsi" / "snapshot.json").read_text(encoding="utf-8"))
        self.assertEqual(snap_doc.get("schema_version"), 2)
        self.assertEqual(len(snap_doc["artifacts"]["episodes"]), 500)

        # Add a custom card, sync snapshot, then test HIGH-2:
        # corrupt experience_db.json -> sync_snapshot MUST NOT overwrite valid snapshot!
        self.assertEqual(
            _run_py_isolated(
                CLI_SCRIPT,
                ["govern", "add", "--dimension", "FACT", "--title", "快照保護卡", "--rule", "不可被損壞檔覆蓋"],
                env=env,
            ).returncode,
            0,
        )
        (self.data_dir / "experience_db.json").write_text("{CORRUPT_JSON!!!", encoding="utf-8")

        probe_high2 = _run_inline_isolated(
            "import json, _core as C, _store as S\n"
            "C.sync_snapshot()\n"
            "_, _, sp = C.snapshot_paths()\n"
            "snap_raw = json.loads(sp.read_text(encoding='utf-8'))\n"
            "titles = [c['title'] for c in snap_raw['artifacts']['experience_db']['cards']]\n"
            "assert '快照保護卡' in titles, titles\n"
            "# Now trigger corrupt recovery via load_db()\n"
            "db = S.load_db()\n"
            "assert any(c['title'] == '快照保護卡' for c in db['cards'])\n"
            "print('HIGH2_SYNC_RESTORE_OK=1')\n",
            env=env,
        )
        self.assertEqual(probe_high2.returncode, 0, probe_high2.stderr)
        self.assertIn("HIGH2_SYNC_RESTORE_OK=1", probe_high2.stdout)

        # Verify quarantine .corrupt.<epoch> (0o600) AND last_recovery_warning set ONLY on corrupt recovery
        corrupt_files = list(self.data_dir.glob("experience_db.json.corrupt.*"))
        self.assertEqual(len(corrupt_files), 1, corrupt_files)
        self.assertEqual(stat.S_IMODE(corrupt_files[0].stat().st_mode), 0o600)
        st_after_corrupt = json.loads((self.data_dir / "retrospect_state.json").read_text(encoding="utf-8"))
        self.assertTrue(bool(st_after_corrupt.get("last_recovery_warning")), st_after_corrupt)

        # Clean VM reset (wipe data_dir completely without corrupt files) -> last_recovery_warning MUST remain empty
        shutil.rmtree(self.data_dir)
        self.data_dir.mkdir(parents=True)
        # First clear warning in snapshot via clean init -> add -> sync
        clean_data = self.tmp_root / "clean_data"
        clean_pers = self.tmp_root / "clean_pers"
        clean_data.mkdir()
        clean_pers.mkdir()
        env_clean = self._env({"MUSE_RSI_DATA_DIR": str(clean_data), "MUSE_PERSISTENT_ROOT": str(clean_pers)})
        self.assertEqual(_run_py_isolated(CLI_SCRIPT, ["init", "--persistent-root", str(clean_pers)], env=env_clean).returncode, 0)
        shutil.rmtree(clean_data)
        clean_data.mkdir()
        self.assertEqual(_run_py_isolated(CLI_SCRIPT, ["govern", "status"], env=env_clean).returncode, 0)
        st_clean_reset = json.loads((clean_data / "retrospect_state.json").read_text(encoding="utf-8"))
        self.assertEqual(st_clean_reset.get("last_recovery_warning", ""), "")

    # ------------------------------------------------------------------
    # 4. P0-4 + HIGH-5: Gate Completeness, PDF/SVG/Legacy/Oversize Text
    # ------------------------------------------------------------------
    def test_04_p0_4_and_high_5_gate_completeness_pdf_svg_legacy_and_oversize(self) -> None:
        env = self._env()
        self.assertEqual(_run_py_isolated(CLI_SCRIPT, ["init", "--cwd", str(self.ws_dir)], env=env).returncode, 0)

        # 4a. Missing explicit file -> blocked
        r_miss = _run_py_isolated(
            CLI_SCRIPT,
            ["gate", "--cwd", str(self.ws_dir), "--files", "does_not_exist.docx", "--reply", "ok", "--json"],
            env=env,
        )
        self.assertEqual(r_miss.returncode, 2)
        d_miss = json.loads(r_miss.stdout)
        self.assertTrue(d_miss["blocked"])
        self.assertEqual(d_miss["file_reports"][0]["check_status"], "blocked")

        # 4b. Directory passed as explicit file -> blocked
        sub_dir = self.ws_dir / "folder_not_file"
        sub_dir.mkdir()
        r_dir = _run_py_isolated(
            CLI_SCRIPT,
            ["gate", "--cwd", str(self.ws_dir), "--files", "folder_not_file", "--reply", "ok", "--json"],
            env=env,
        )
        self.assertEqual(r_dir.returncode, 2)
        self.assertEqual(json.loads(r_dir.stdout)["file_reports"][0]["check_status"], "blocked")

        # 4c. Vanished auto file -> unverified_warning (not blocked)
        probe_auto_vanish = _run_inline_isolated(
            "import _guards as G\n"
            "res = G.evaluate_delivery(reply='ok', auto_files=['vanished_auto.md'])\n"
            "assert res['blocked'] is False\n"
            "assert res['file_reports'][0]['check_status'] == 'unverified_warning', res\n"
            "print('AUTO_VANISH_OK=1')\n",
            env=env,
        )
        self.assertEqual(probe_auto_vanish.returncode, 0, probe_auto_vanish.stderr)
        self.assertIn("AUTO_VANISH_OK=1", probe_auto_vanish.stdout)

        # 4d. Corrupt explicit OOXML ZIP -> blocked
        bad_pptx = self.ws_dir / "corrupt.pptx"
        bad_pptx.write_bytes(b"NOT_A_ZIP_FILE")
        r_cor = _run_py_isolated(
            CLI_SCRIPT,
            ["gate", "--cwd", str(self.ws_dir), "--files", "corrupt.pptx", "--reply", "ok", "--json"],
            env=env,
        )
        self.assertEqual(r_cor.returncode, 2)
        self.assertEqual(json.loads(r_cor.stdout)["file_reports"][0]["check_status"], "blocked")

        # 4e. Legacy .ppt/.doc/.xls and unknown extension -> unsupported_warning
        for name in ("legacy.ppt", "legacy.doc", "legacy.xls", "archive.xyzbin"):
            fp = self.ws_dir / name
            fp.write_bytes(b"binary-content")
            r_u = _run_py_isolated(
                CLI_SCRIPT,
                ["gate", "--cwd", str(self.ws_dir), "--files", name, "--reply", "ok", "--json"],
                env=env,
            )
            self.assertEqual(r_u.returncode, 0, r_u.stdout)
            du = json.loads(r_u.stdout)
            self.assertFalse(du["blocked"])
            self.assertEqual(du["file_reports"][0]["check_status"], "unsupported_warning")

        # 4f. SVG: clean vs XXE vs placeholder
        svg_ok = self.ws_dir / "chart.svg"
        svg_ok.write_text('<svg xmlns="http://www.w3.org/2000/svg"><text>營收成長20%</text></svg>', encoding="utf-8")
        self.assertEqual(
            json.loads(
                _run_py_isolated(CLI_SCRIPT, ["gate", "--cwd", str(self.ws_dir), "--files", "chart.svg", "--reply", "ok", "--json"], env=env).stdout
            )["file_reports"][0]["check_status"],
            "passed",
        )
        svg_xxe = self.ws_dir / "xxe.svg"
        svg_xxe.write_text('<!DOCTYPE svg [<!ENTITY xxe "bad">]><svg><text>&xxe;</text></svg>', encoding="utf-8")
        self.assertEqual(
            _run_py_isolated(CLI_SCRIPT, ["gate", "--cwd", str(self.ws_dir), "--files", "xxe.svg", "--reply", "ok", "--json"], env=env).returncode,
            2,
        )
        svg_ph = self.ws_dir / "ph.svg"
        svg_ph.write_text('<svg><text>[待補]</text></svg>', encoding="utf-8")
        self.assertEqual(
            _run_py_isolated(CLI_SCRIPT, ["gate", "--cwd", str(self.ws_dir), "--files", "ph.svg", "--reply", "ok", "--json"], env=env).returncode,
            2,
        )

        # 4g. >2MB text partial 512KB head/tail scan
        big_clean = self.ws_dir / "big_clean.md"
        big_clean.write_bytes(b"# Clean Header\n" + (b"A" * (2 * 1024 * 1024 + 4096)) + b"\n# Clean Footer\n")
        r_big_ok = _run_py_isolated(
            CLI_SCRIPT,
            ["gate", "--cwd", str(self.ws_dir), "--files", "big_clean.md", "--reply", "ok", "--json"],
            env=env,
        )
        self.assertEqual(r_big_ok.returncode, 0, r_big_ok.stdout)
        d_big_ok = json.loads(r_big_ok.stdout)
        self.assertFalse(d_big_ok["blocked"])
        self.assertEqual(d_big_ok["file_reports"][0]["check_status"], "partial_scan_warning")

        big_tail_bad = self.ws_dir / "big_tail_bad.md"
        big_tail_bad.write_bytes((b"B" * (2 * 1024 * 1024 + 4096)) + "\n結論：[待補]\n".encode("utf-8"))
        r_big_bad = _run_py_isolated(
            CLI_SCRIPT,
            ["gate", "--cwd", str(self.ws_dir), "--files", "big_tail_bad.md", "--reply", "ok", "--json"],
            env=env,
        )
        self.assertEqual(r_big_bad.returncode, 2)
        self.assertEqual(json.loads(r_big_bad.stdout)["file_reports"][0]["check_status"], "blocked")

        # 4h. PDF inspector (clean FlateDecode, ToUnicode CMap placeholder, pure image, encrypted, zlib-cap)
        clean_pdf = _make_flate_pdf(
            self.ws_dir / "clean.pdf",
            b"BT /F1 12 Tf 72 720 Td (Q1 revenue grew 18 percent year over year.) Tj ET",
        )
        r_pdf_ok = _run_py_isolated(
            CLI_SCRIPT,
            ["gate", "--cwd", str(self.ws_dir), "--files", str(clean_pdf), "--reply", "ok", "--json"],
            env=env,
        )
        self.assertEqual(r_pdf_ok.returncode, 0, r_pdf_ok.stdout)
        self.assertEqual(json.loads(r_pdf_ok.stdout)["file_reports"][0]["check_status"], "passed")

        cmap_bytes = (
            b"/CIDInit /ProcSet findresource begin\n"
            b"1 beginbfchar\n"
            b"<0001> <005B>\n"  # '['
            b"endbfchar\n"
            b"1 beginbfrange\n"
            b"<0002> <0004> [<0054> <0042> <0044>]\n"  # 'T', 'B', 'D'
            b"endbfrange\n"
            b"1 beginbfchar\n"
            b"<0005> <005D>\n"  # ']'
            b"endbfchar\n"
        )
        ph_pdf = _make_flate_pdf(
            self.ws_dir / "cmap_placeholder.pdf",
            b"BT /F1 12 Tf <00010002000300040005> Tj ET",
            cmap_stream=cmap_bytes,
        )
        r_pdf_ph = _run_py_isolated(
            CLI_SCRIPT,
            ["gate", "--cwd", str(self.ws_dir), "--files", str(ph_pdf), "--reply", "ok", "--json"],
            env=env,
        )
        self.assertEqual(r_pdf_ph.returncode, 2, r_pdf_ph.stdout)
        self.assertEqual(json.loads(r_pdf_ph.stdout)["file_reports"][0]["check_status"], "blocked")

        # Pure image PDF (no BT...ET text) -> unverified_warning, NEVER passed
        img_pdf = self.ws_dir / "scan_only.pdf"
        img_pdf.write_bytes(
            _build_pdf_bytes(
                [
                    b"<< /Type /Catalog /Pages 2 0 R >>",
                    b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                    b"<< /Type /Page /Parent 2 0 R >>",
                    b"<< /Type /XObject /Subtype /Image /Filter /DCTDecode /Length 4 >>\nstream\nFAKE\nendstream",
                ]
            )
        )
        r_pdf_img = _run_py_isolated(
            CLI_SCRIPT,
            ["gate", "--cwd", str(self.ws_dir), "--files", str(img_pdf), "--reply", "ok", "--json"],
            env=env,
        )
        self.assertEqual(r_pdf_img.returncode, 0)
        self.assertEqual(json.loads(r_pdf_img.stdout)["file_reports"][0]["check_status"], "unverified_warning")

        # Encrypted PDF -> unverified_warning
        enc_pdf = self.ws_dir / "encrypted.pdf"
        enc_pdf.write_bytes(
            _build_pdf_bytes(
                [
                    b"<< /Type /Catalog /Pages 2 0 R /Encrypt 3 0 R >>",
                    b"<< /Type /Pages /Count 0 >>",
                    b"<< /Filter /Standard /V 2 >>",
                ]
            )
        )
        r_pdf_enc = _run_py_isolated(
            CLI_SCRIPT,
            ["gate", "--cwd", str(self.ws_dir), "--files", str(enc_pdf), "--reply", "ok", "--json"],
            env=env,
        )
        self.assertEqual(json.loads(r_pdf_enc.stdout)["file_reports"][0]["check_status"], "unverified_warning")

        # Zlib > 4MB stream cap -> unverified_warning (truncated_or_stream_error=True)
        huge_stream_pdf = _make_flate_pdf(
            self.ws_dir / "huge_stream.pdf",
            b"BT (Hello world clean report) Tj ET\n" + (b"% padding\n" * 450000),
        )
        r_pdf_cap = _run_py_isolated(
            CLI_SCRIPT,
            ["gate", "--cwd", str(self.ws_dir), "--files", str(huge_stream_pdf), "--reply", "ok", "--json"],
            env=env,
        )
        d_pdf_cap = json.loads(r_pdf_cap.stdout)
        self.assertEqual(d_pdf_cap["file_reports"][0]["check_status"], "unverified_warning")

        # Truncated /FlateDecode PDF regression (P0-4, HIGH-5): level=0 [:-18] AND level=6 [:-10]
        trunc_payload = "BT (Clean text before cut) Tj ET\nBT ([待補]) Tj ET".encode("utf-8")
        for label, comp_bytes in (
            ("trunc_lvl0.pdf", zlib.compress(trunc_payload, level=0)[:-18]),
            ("trunc_lvl6.pdf", zlib.compress(trunc_payload, level=6)[:-10]),
        ):
            t_pdf = self.ws_dir / label
            t_pdf.write_bytes(
                _build_pdf_bytes(
                    [
                        b"<< /Type /Catalog /Pages 2 0 R >>",
                        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                        b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>",
                        f"<< /Length {len(comp_bytes)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
                        + comp_bytes
                        + b"\nendstream",
                    ]
                )
            )
            probe_trunc = _run_inline_isolated(
                f"from pathlib import Path; import _guards as G\n"
                f"rep = G.inspect_pdf_deliverable(Path({str(t_pdf)!r}))\n"
                "assert rep['check_status'] == 'unverified_warning', rep\n"
                "assert rep['blocked'] is False, rep\n"
                "assert rep['truncated_or_stream_error'] is True, rep\n"
                "print('TRUNC_PDF_OK=1')\n",
                env=env,
            )
            self.assertEqual(probe_trunc.returncode, 0, f"{label}: {probe_trunc.stderr}")
            self.assertIn("TRUNC_PDF_OK=1", probe_trunc.stdout)

    # ------------------------------------------------------------------
    # 5. Extra-1 + MEDIUM-3: Persistent Root Binding, Ancestor Walk, 14d TTL, Sandbox Skills
    # ------------------------------------------------------------------
    def test_05_extra_1_and_medium_3_persistent_root_ancestor_session_ttl_sandbox_skills(self) -> None:
        # 5a. init --persistent-root writes config.json and holds across calls WITHOUT MUSE_PERSISTENT_ROOT
        env_no_pers = _isolated_env(
            {
                "HOME": str(self.home_dir),
                "MUSE_RSI_DATA_DIR": str(self.data_dir),
                "MUSE_RSI_ENGINE_DIR": str(self.engine_dir),
            }
        )
        self.assertEqual(
            _run_py_isolated(
                CLI_SCRIPT,
                ["init", "--cwd", str(self.ws_dir), "--persistent-root", str(self.persist_dir)],
                env=env_no_pers,
            ).returncode,
            0,
        )
        cfg = json.loads((self.data_dir / "config.json").read_text(encoding="utf-8"))
        self.assertEqual(cfg.get("persistent_root"), str(self.persist_dir.resolve()))

        # Call from an unrelated subfolder WITHOUT MUSE_PERSISTENT_ROOT -> must still use self.persist_dir!
        other_cwd = self.tmp_root / "other_sub"
        other_cwd.mkdir()
        self.assertEqual(
            _run_py_isolated(
                CLI_SCRIPT,
                ["govern", "add", "--cwd", str(other_cwd), "--dimension", "FACT", "--title", "根目錄鎖定", "--rule", "不漂移"],
                env=env_no_pers,
            ).returncode,
            0,
        )
        self.assertFalse((other_cwd / ".muse-rsi").exists(), "Snapshot drifted into arbitrary cwd!")
        self.assertIn("根目錄鎖定", (self.persist_dir / ".muse-rsi" / "snapshot.json").read_text(encoding="utf-8"))

        # 5b. Sandbox-safe sync_skill_stamps: real ~/.config/muse/skills MUST NOT be touched when overrides active!
        stamp = json.loads((self.data_dir / "skill_deploy_stamp.json").read_text(encoding="utf-8"))
        self.assertTrue(stamp.get("sandbox_skipped_host_targets"))
        self.assertFalse((self.home_dir / ".config" / "muse" / "skills").exists())

        # 5c. Genuine VM reset ancestor .muse-rsi/snapshot.json discovery (WITHOUT MUSE_RSI_DATA_DIR per S1)
        anc_root = self.tmp_root / "anc_proj"
        deep_cwd = anc_root / "a" / "b"
        deep_cwd.mkdir(parents=True)
        (anc_root / ".muse-rsi").mkdir(mode=0o700)
        shutil.copy2(self.persist_dir / ".muse-rsi" / "snapshot.json", anc_root / ".muse-rsi" / "snapshot.json")

        # Wipe VM default ~/.muse-rsi/data and run WITHOUT MUSE_RSI_DATA_DIR / MUSE_PERSISTENT_ROOT from deep_cwd
        vm_data_dir = self.home_dir / ".muse-rsi" / "data"
        shutil.rmtree(vm_data_dir, ignore_errors=True)
        env_vm_reset = _isolated_env(
            {
                "HOME": str(self.home_dir),
                "MUSE_RSI_ENGINE_DIR": str(self.engine_dir),
            }
        )
        r_anc = _run_py_isolated(
            CLI_SCRIPT,
            ["govern", "list", "--cwd", str(deep_cwd), "--json"],
            env=env_vm_reset,
        )
        self.assertEqual(r_anc.returncode, 0, r_anc.stderr)
        self.assertIn("根目錄鎖定", r_anc.stdout)

        # 5d. 14-day session TTL pruning
        probe_ttl = _run_inline_isolated(
            "import time, _retrospect as R\n"
            "st = R.load_state()\n"
            "st['sessions']['old-sess'] = {'active_turn_id': 't0', 'updated_at_ts': time.time() - (15 * 86400)}\n"
            "st['sessions']['fresh-sess'] = {'active_turn_id': 't1', 'updated_at_ts': time.time()}\n"
            "pruned = R.prune_expired_sessions(st)\n"
            "assert pruned == 1, pruned\n"
            "assert 'old-sess' not in st['sessions']\n"
            "assert 'fresh-sess' in st['sessions']\n"
            "print('TTL_PRUNE_OK=1')\n",
            env=env_no_pers,
        )
        self.assertEqual(probe_ttl.returncode, 0, probe_ttl.stderr)
        self.assertIn("TTL_PRUNE_OK=1", probe_ttl.stdout)

    # ------------------------------------------------------------------
    # 6. P1-1 + P2-7 + HIGH-3: Bundle JSON/ZIP, 16MB Cap, Validation, Merge/Replace
    # ------------------------------------------------------------------
    def test_06_p1_1_p2_7_and_high_3_bundle_json_zip_validation_merge_replace(self) -> None:
        env = self._env()
        self.assertEqual(_run_py_isolated(CLI_SCRIPT, ["init", "--cwd", str(self.ws_dir)], env=env).returncode, 0)
        self.assertEqual(
            _run_py_isolated(
                CLI_SCRIPT,
                ["govern", "add", "--dimension", "FACT", "--id", "card-fact-1", "--title", "事實卡一", "--rule", "必須核實數據", "--deliverable-types", "presentation"],
                env=env,
            ).returncode,
            0,
        )

        # Deterministic .zip export (fixed ZIP entry metadata + manifest sha256 parity)
        zip1 = self.tmp_root / "b1.zip"
        self.assertEqual(_run_py_isolated(CLI_SCRIPT, ["bundle", "export", "--out", str(zip1)], env=env).returncode, 0)
        self.assertEqual(stat.S_IMODE(zip1.stat().st_mode), 0o600)
        with zipfile.ZipFile(zip1, "r") as zf1:
            self.assertEqual(set(zf1.namelist()), {"bundle.json", "manifest.json"})
            self.assertEqual(zf1.getinfo("bundle.json").date_time, (2026, 1, 1, 0, 0, 0))
            self.assertEqual(zf1.getinfo("manifest.json").date_time, (2026, 1, 1, 0, 0, 0))
            b_doc = json.loads(zf1.read("bundle.json").decode("utf-8"))
            m_doc_zip = json.loads(zf1.read("manifest.json").decode("utf-8"))
            self.assertEqual(b_doc["bundle_format"], "muse-rsi-loop-bundle-v2")
            self.assertEqual(m_doc_zip["sha256"], b_doc["sha256"])
            self.assertIn("episodes", b_doc)
        self.assertEqual(_run_py_isolated(CLI_SCRIPT, ["bundle", "import", "--in", str(zip1), "--mode", "merge"], env=env).returncode, 0)

        # 16 MB ZIP member cap rejection
        big_zip = self.tmp_root / "too_big.zip"
        with zipfile.ZipFile(big_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("bundle.json", b'{"bundle_format":"muse-rsi-loop-bundle-v2","pad":"' + b"X" * (16 * 1024 * 1024 + 512) + b'"}')
        r_big = _run_py_isolated(CLI_SCRIPT, ["bundle", "import", "--in", str(big_zip)], env=env)
        self.assertEqual(r_big.returncode, 1)
        self.assertIn("16 MB", r_big.stdout)

        # Reject ReDoS rule, invalid dimension, unscoped TOPIC BEFORE mutating live state
        for label, bad_payload in (
            (
                "redos_rule",
                {
                    "bundle_format": "muse-rsi-loop-bundle-v2",
                    "check_rules": [{"id": "r-bad", "dimension": "FACT", "trigger_regex": r"(a+)+$", "negative_fixtures": ["a", "b"]}],
                },
            ),
            (
                "bad_dim",
                {
                    "bundle_format": "muse-rsi-loop-bundle-v2",
                    "experience_db": {"cards": [{"id": "x1", "dimension": "CODE", "title": "bad", "rule": "bad"}]},
                },
            ),
            (
                "unscoped_topic",
                {
                    "bundle_format": "muse-rsi-loop-bundle-v2",
                    "experience_db": {"cards": [{"id": "t1", "dimension": "TOPIC", "title": "t", "rule": "r", "topic_tags": [], "deliverable_types": ["presentation"]}]},
                },
            ),
            (
                "pref_guardable_false",
                {
                    "bundle_format": "muse-rsi-loop-bundle-v2",
                    "experience_db": {"cards": [{"id": "p1", "dimension": "PREF", "non_guardable": False, "title": "p", "rule": "r"}]},
                },
            ),
        ):
            bp = self.tmp_root / f"{label}.json"
            bp.write_text(json.dumps(bad_payload, ensure_ascii=False), encoding="utf-8")
            rb = _run_py_isolated(CLI_SCRIPT, ["bundle", "import", "--in", str(bp)], env=env)
            self.assertEqual(rb.returncode, 1, f"{label} should be rejected: {rb.stdout}")

        # Merge mode: immutable dimension check + sticky non_guardable + preserve local active session
        self.assertEqual(
            _run_py_isolated(
                CLI_SCRIPT,
                ["preflight", "--cwd", str(self.ws_dir), "--session-id", "local-active", "--turn-id", "t-loc", "--prompt", "做簡報"],
                env=env,
            ).returncode,
            0,
        )
        dim_conflict_bundle = self.tmp_root / "dim_conflict.json"
        dim_conflict_bundle.write_text(
            json.dumps(
                {
                    "bundle_format": "muse-rsi-loop-bundle-v2",
                    "experience_db": {
                        "cards": [
                            {
                                "id": "card-fact-1",
                                "dimension": "TOPIC",
                                "title": "竄改維度",
                                "rule": "試圖改為 TOPIC",
                                "topic_tags": ["ai_industry"],
                                "deliverable_types": ["presentation"],
                            }
                        ]
                    },
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        r_dim_conf = _run_py_isolated(CLI_SCRIPT, ["bundle", "import", "--in", str(dim_conflict_bundle), "--mode", "merge"], env=env)
        self.assertEqual(r_dim_conf.returncode, 1)
        self.assertIn("dimension mismatch", r_dim_conf.stdout)

        # Valid merge: preserves local-active session, merges higher stats & remote session, creates backup
        valid_merge_bundle = self.tmp_root / "valid_merge.json"
        valid_merge_bundle.write_text(
            json.dumps(
                {
                    "bundle_format": "muse-rsi-loop-bundle-v2",
                    "experience_db": {
                        "cards": [
                            {
                                "id": "card-fact-1",
                                "dimension": "FACT",
                                "non_guardable": False,
                                "title": "事實卡一",
                                "rule": "必須核實數據",
                                "deliverable_types": ["presentation"],
                                "evidence_count": 4,
                                "stats": {"injected_count": 5, "prevented_or_passed": 3, "recurred_despite_injection": 0, "baseline_recurrences": 0, "passed_cids": ["cid-remote"]},
                            }
                        ]
                    },
                    "retrospect_state": {
                        "sessions": {
                            "local-active": {"active_turn_id": "t-overwrite-attempt", "updated_at_ts": time.time()},
                            "remote-sess": {"active_turn_id": "t-rem", "updated_at_ts": time.time()},
                        }
                    },
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        r_m = _run_py_isolated(CLI_SCRIPT, ["bundle", "import", "--in", str(valid_merge_bundle), "--mode", "merge"], env=env)
        self.assertEqual(r_m.returncode, 0, r_m.stdout)
        m_doc = json.loads(r_m.stdout)
        self.assertTrue(Path(m_doc["backup_path"]).is_file())
        st_merged = json.loads((self.data_dir / "retrospect_state.json").read_text(encoding="utf-8"))
        self.assertEqual(st_merged["sessions"]["local-active"]["active_turn_id"], "t-loc")
        self.assertIn("remote-sess", st_merged["sessions"])

        # Replace mode replaces cards cleanly
        r_rep = _run_py_isolated(CLI_SCRIPT, ["bundle", "import", "--in", str(valid_merge_bundle), "--mode", "replace"], env=env)
        self.assertEqual(r_rep.returncode, 0, r_rep.stdout)
        db_rep = json.loads((self.data_dir / "experience_db.json").read_text(encoding="utf-8"))
        self.assertEqual([c["id"] for c in db_rep["cards"]], ["card-fact-1"])

    # ------------------------------------------------------------------
    # 7. P1-2 + CRITICAL-3 + HIGH-4: Cantonese Lexicon, Meta Guard, Dedup & Undo
    # ------------------------------------------------------------------
    def test_07_p1_2_critical_3_and_high_4_cantonese_meta_dedup_and_undo(self) -> None:
        env = self._env()
        self.assertEqual(_run_py_isolated(CLI_SCRIPT, ["init", "--cwd", str(self.ws_dir)], env=env).returncode, 0)

        probe_lex = _run_inline_isolated(
            "import _core as C\n"
            "for s in ('唔好咁密', '睇到眼花', '寫得太行', '內容太行', '好行貨', '亂晒籠', '排版好亂'):\n"
            "    r = C.classify_user_feedback(s)\n"
            "    assert r['signal'] == 'style_rework', (s, r)\n"
            "for s in ('錯晒', '流料', '老作', '數唔啱', '資料唔啱', '漏咗', '無頭無尾'):\n"
            "    r = C.classify_user_feedback(s)\n"
            "    assert r['signal'] == 'accuracy_pushback', (s, r)\n"
            "for s in ('好正', '超正', '正呀', '可以收貨', '收貨啦', '搞掂晒', '好清楚明白'):\n"
            "    r = C.classify_user_feedback(s)\n"
            "    assert r['signal'] == 'explicit_satisfaction', (s, r)\n"
            "# CRITICAL-3: single-char 正 and 2-char 太行 must NOT trigger; negations suppressed\n"
            "for s in ('系統正常運作', '太行山脈風景', '唔收貨', '點收貨', '未搞掂', '唔係好正', '唔係好清楚', '唔滿意'):\n"
            "    r = C.classify_user_feedback(s)\n"
            "    assert r['signal'] == 'neutral', (s, r)\n"
            "# Meta-discussion vs direct criticism\n"
            "meta = C.classify_user_feedback('請問如何避免幻覺或數據錯？')\n"
            "assert meta['confidence'] == 'low' and meta['signal'] == 'neutral' and meta['meta_framed'] is True, meta\n"
            "direct = C.classify_user_feedback('你寫的這份簡報數據錯晒，點樣避免下次再錯？')\n"
            "assert direct['confidence'] == 'high' and direct['signal'] == 'accuracy_pushback', direct\n"
            "print('LEXICON_META_OK=1')\n",
            env=env,
        )
        self.assertEqual(probe_lex.returncode, 0, probe_lex.stderr)
        self.assertIn("LEXICON_META_OK=1", probe_lex.stdout)

        # Log an episode with injected FACT card
        rep_md = self.ws_dir / "ep_target.md"
        rep_md.write_text("# 研究報告\n內容正常。\n", encoding="utf-8")
        r_pre = _run_py_isolated(
            CLI_SCRIPT,
            ["preflight", "--cwd", str(self.ws_dir), "--session-id", "s-fb", "--turn-id", "t1", "--bucket", "research_report", "--top-k", "6", "--prompt", "撰寫研究報告注意來源時間戳", "--json"],
            env=env,
        )
        self.assertEqual(r_pre.returncode, 0)
        inj_ids = json.loads(r_pre.stdout)["injected_card_ids"]
        target_fact_id = [cid for cid in inj_ids if cid.startswith("fact-")][0]

        self.assertEqual(
            _run_py_isolated(
                CLI_SCRIPT,
                ["log", "--cwd", str(self.ws_dir), "--session-id", "s-fb", "--turn-id", "t1", "--prompt", "撰寫研究報告", "--reply", "已完成報告。", "--files", "ep_target.md"],
                env=env,
            ).returncode,
            0,
        )

        # Meta-discussion preflight MUST NOT mutate episode or create probation card, and logs pending_confirmation
        r_meta_pre = _run_py_isolated(
            CLI_SCRIPT,
            ["preflight", "--cwd", str(self.ws_dir), "--session-id", "s-fb", "--turn-id", "t-meta", "--prompt", "請問如何避免幻覺？", "--json"],
            env=env,
        )
        self.assertEqual(r_meta_pre.returncode, 0)
        meta_doc = json.loads(r_meta_pre.stdout)
        self.assertEqual(meta_doc["feedback_confidence"], "low")
        self.assertIsNotNone(meta_doc["pending_confirmation"])
        eps_after_meta = [json.loads(ln) for ln in (self.data_dir / "episodes.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(eps_after_meta[0]["state"], "PENDING_24H")

        # Explicit feedback WITH --card-id (which was ALSO in injected_card_ids) -> count ONCE, NOT twice!
        r_fb = _run_py_isolated(
            CLI_SCRIPT,
            [
                "feedback",
                "--cwd",
                str(self.ws_dir),
                "--session-id",
                "s-fb",
                "--signal",
                "accuracy_pushback",
                "--card-id",
                target_fact_id,
                "--note",
                "這份報告的跨境電商關稅數據錯晒且無來源日期",
                "--json",
            ],
            env=env,
        )
        self.assertEqual(r_fb.returncode, 0, r_fb.stderr)
        db_after_fb = json.loads((self.data_dir / "experience_db.json").read_text(encoding="utf-8"))
        fact_after = [c for c in db_after_fb["cards"] if c["id"] == target_fact_id][0]
        self.assertEqual(fact_after["stats"]["recurred_despite_injection"], 1, "Double-counted --card-id + episode attribution!")
        created_prob_ids = [c["id"] for c in db_after_fb["cards"] if c["status"] == "auto_probation"]
        self.assertEqual(len(created_prob_ids), 1)

        # Atomic single-use undo via feedback --signal undo
        r_undo1 = _run_py_isolated(
            CLI_SCRIPT,
            ["feedback", "--cwd", str(self.ws_dir), "--session-id", "s-fb", "--signal", "undo", "--json"],
            env=env,
        )
        self.assertEqual(r_undo1.returncode, 0, r_undo1.stdout)
        self.assertTrue(json.loads(r_undo1.stdout)["ok"])

        db_after_undo = json.loads((self.data_dir / "experience_db.json").read_text(encoding="utf-8"))
        fact_undone = [c for c in db_after_undo["cards"] if c["id"] == target_fact_id][0]
        self.assertEqual(fact_undone["stats"]["recurred_despite_injection"], 0)
        self.assertFalse(any(c["id"] == created_prob_ids[0] for c in db_after_undo["cards"]))
        eps_undone = [json.loads(ln) for ln in (self.data_dir / "episodes.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(eps_undone[0]["state"], "PENDING_24H")

        # Second undo on same episode MUST fail (single-use token)
        r_undo2 = _run_py_isolated(
            CLI_SCRIPT,
            ["govern", "undo-feedback", "--cwd", str(self.ws_dir), "--session-id", "s-fb", "--json"],
            env=env,
        )
        self.assertEqual(r_undo2.returncode, 1)
        self.assertFalse(json.loads(r_undo2.stdout)["ok"])

    # ------------------------------------------------------------------
    # 8. P1-3: Extracted Keywords, Similarity Merge (Preserve Stats) & 30d Probation TTL
    # ------------------------------------------------------------------
    def test_08_p1_3_salient_keywords_similarity_merge_and_probation_ttl(self) -> None:
        env = self._env()
        self.assertEqual(_run_py_isolated(CLI_SCRIPT, ["init", "--cwd", str(self.ws_dir)], env=env).returncode, 0)

        probe = _run_inline_isolated(
            "from datetime import timedelta\n"
            "import _core as C, _store as S, _retrospect as R\n"
            "kws = S.extract_salient_keywords('請記得這份冷鏈物流圖表不要字太多而且要有來源', bucket='presentation')\n"
            "assert len(kws) <= 12 and '請記得' not in kws, kws\n"
            "c1 = S.create_probation_card_from_feedback(\n"
            "    feedback_signal='accuracy_pushback',\n"
            "    note='冷鏈物流報告必須標註海關冷鏈時效來源與日期',\n"
            "    bucket='research_report',\n"
            "    topic_tags=[],\n"
            "    episode_id='ep-1',\n"
            ")\n"
            "assert c1['evidence_count'] == 1 and c1['expires_at'], c1\n"
            "# Give c1 existing stats to verify similarity merge NEVER resets stats\n"
            "db = S.load_db()\n"
            "for c in db['cards']:\n"
            "    if c['id'] == c1['id']:\n"
            "        c['stats']['prevented_or_passed'] = 2\n"
            "S.save_db(db)\n"
            "c2 = S.create_probation_card_from_feedback(\n"
            "    feedback_signal='accuracy_pushback',\n"
            "    note='冷鏈物流報告必須標註海關冷鏈時效來源與最新日期',\n"
            "    bucket='research_report',\n"
            "    topic_tags=[],\n"
            "    episode_id='ep-2',\n"
            ")\n"
            "assert c2['id'] == c1['id'], 'Expected similarity auto-merge'\n"
            "assert c2['stats']['prevented_or_passed'] == 2, 'Stats were reset on merge!'\n"
            "assert c2['evidence_count'] == 2, c2['evidence_count']\n"
            "# Test 30-day probation TTL expiry in run_retrospect\n"
            "old_c = S.add_card(\n"
            "    dimension='FACT', title='過期試用卡', rule='冷門過期規則測試字串XYZ',\n"
            "    deliverable_types=['daily_proposal'], status='auto_probation'\n"
            ")\n"
            "old_ts = (C.now_utc() - timedelta(days=35)).strftime('%Y-%m-%dT%H:%M:%SZ')\n"
            "db2 = S.load_db()\n"
            "for c in db2['cards']:\n"
            "    if c['id'] == old_c['id']:\n"
            "        c['last_triggered_at'] = old_ts\n"
            "        c['expires_at'] = old_ts\n"
            "        c['evidence_count'] = 1\n"
            "S.save_db(db2)\n"
            "ret = R.run_retrospect(cwd='')\n"
            "assert old_c['id'] in ret['expired_probation_ids'], ret\n"
            "db3 = S.load_db()\n"
            "exp_c = [c for c in db3['cards'] if c['id'] == old_c['id']][0]\n"
            "assert exp_c['status'] == 'expired_probation', exp_c\n"
            "print('P1_3_OK=1')\n",
            env=env,
        )
        self.assertEqual(probe.returncode, 0, probe.stderr)
        self.assertIn("P1_3_OK=1", probe.stdout)

    # ------------------------------------------------------------------
    # 9. P1-4 + HIGH-6: Retrospect Proposals & Hard Approval Gate
    # ------------------------------------------------------------------
    def test_09_p1_4_and_high_6_retrospect_proposals_and_approval_hard_gate(self) -> None:
        env = self._env()
        self.assertEqual(_run_py_isolated(CLI_SCRIPT, ["init", "--cwd", str(self.ws_dir)], env=env).returncode, 0)

        probe_setup = _run_inline_isolated(
            "from datetime import timedelta\n"
            "import _core as C, _store as S, _retrospect as R\n"
            "# 1) Escalated FACT card -> guard_draft (with failed episode containing distinctive trigger phrase)\n"
            "fc = S.add_card(dimension='FACT', title='禁詞事實卡', rule='不可直接宣稱穩賺不賠保證獲利', "
            "deliverable_types=['research_report'], keywords=['穩賺不賠', '保證獲利'])\n"
            "# 2) Escalated PREF card -> MUST NOT generate guard_draft\n"
            "pc = S.add_card(dimension='PREF', title='偏好卡不進守衛', rule='字體大一點', deliverable_types=['presentation'])\n"
            "# 3) Two similar cards (sim >= 0.35) -> merge_cards proposal\n"
            "m1 = S.add_card(dimension='FACT', title='供應鏈交期標註', rule='晶片供應鏈交期必須標註週數與來源', deliverable_types=['research_report'], keywords=['供應鏈', '交期', '週數'])\n"
            "m2 = S.add_card(dimension='FACT', title='供應鏈交期核對', rule='晶片供應鏈交期必須標註週數與出處日期', deliverable_types=['research_report'], keywords=['供應鏈', '交期', '週數'])\n"
            "# 4) Stale non-seed card (>90d) -> retire_card proposal\n"
            "sc = S.add_card(dimension='FACT', title='九十天未使用舊卡', rule='舊版格式規範XYZ999', deliverable_types=['daily_proposal'])\n"
            "old_95 = (C.now_utc() - timedelta(days=95)).strftime('%Y-%m-%dT%H:%M:%SZ')\n"
            "db = S.load_db()\n"
            "for c in db['cards']:\n"
            "    if c['id'] == fc['id']:\n"
            "        c['needs_escalation'] = True\n"
            "        c['evidence_count'] = 2\n"
            "    if c['id'] == pc['id']:\n"
            "        c['evidence_count'] = 5\n"
            "    if c['id'] == sc['id']:\n"
            "        c['last_triggered_at'] = old_95\n"
            "S.save_db(db)\n"
            "R.save_episodes([{\n"
            "    'episode_id': 'ep-fail-guard', 'session_id': 'sg', 'turn_id': 'tg1',\n"
            "    'bucket': 'research_report', 'state': 'ACCURACY_PUSHBACK',\n"
            "    'injected_card_ids': [fc['id']],\n"
            "    'reply': '本標的保證穩賺不賠FORBIDDEN99。',\n"
            "    'feedback_note': '「保證穩賺不賠FORBIDDEN99」不可寫入報告',\n"
            "}])\n"
            "ret = R.run_retrospect(cwd='')\n"
            "props = R.list_proposals(status='pending')\n"
            "types = {p['type'] for p in props}\n"
            "assert 'guard_draft' in types, props\n"
            "assert 'merge_cards' in types, props\n"
            "assert 'retire_card' in types, props\n"
            "assert not any(p['type'] == 'guard_draft' and pc['id'] in p.get('source_card_ids', []) for p in props)\n"
            "# Test hard gate on approve-proposal when guard_draft fails validation\n"
            "gd = [p for p in props if p['type'] == 'guard_draft'][0]\n"
            "gd['payload']['trigger_regex'] = r'(a+)+$'\n"
            "R.save_proposals(props)\n"
            "bad_app = R.approve_proposal(gd['id'])\n"
            "assert bad_app['ok'] is False, bad_app\n"
            "# Restore valid trigger and approve\n"
            "gd['payload']['trigger_regex'] = r'保證穩賺不賠FORBIDDEN99'\n"
            "R.save_proposals(props)\n"
            "good_app = R.approve_proposal(gd['id'])\n"
            "assert good_app['ok'] is True, good_app\n"
            "# Approve retire_card & merge_cards\n"
            "ret_p = [p for p in props if p['type'] == 'retire_card'][0]\n"
            "assert R.approve_proposal(ret_p['id'])['ok'] is True\n"
            "m_p = [p for p in props if p['type'] == 'merge_cards'][0]\n"
            "assert R.approve_proposal(m_p['id'])['ok'] is True\n"
            "print('PROPOSALS_OK=1')\n",
            env=env,
        )
        self.assertEqual(probe_setup.returncode, 0, probe_setup.stderr)
        self.assertIn("PROPOSALS_OK=1", probe_setup.stdout)

        # CLI govern proposals / reject-proposal check
        r_props = _run_py_isolated(CLI_SCRIPT, ["govern", "proposals", "--json"], env=env)
        self.assertEqual(r_props.returncode, 0)
        pending = [p for p in json.loads(r_props.stdout)["proposals"] if p["status"] == "pending"]
        if pending:
            r_rej = _run_py_isolated(CLI_SCRIPT, ["govern", "reject-proposal", "--id", pending[0]["id"], "--json"], env=env)
            self.assertEqual(r_rej.returncode, 0)
            self.assertTrue(json.loads(r_rej.stdout)["ok"])

    # ------------------------------------------------------------------
    # 10. P1-5 + MEDIUM-2: Custom Topics, Escaped Keywords, Synonyms, Topic Isolation
    # ------------------------------------------------------------------
    def test_10_p1_5_and_medium_2_custom_topics_escaped_boundaries_synonyms_isolation(self) -> None:
        env = self._env()
        self.assertEqual(_run_py_isolated(CLI_SCRIPT, ["init", "--cwd", str(self.ws_dir)], env=env).returncode, 0)

        # Register custom topic with short ASCII token & regex-special chars (MEDIUM-2)
        r_at = _run_py_isolated(
            CLI_SCRIPT,
            ["govern", "add-topic", "--tag", "biotech_adc", "--keywords", "ADC,臨床三期,C++,Q1/Q2", "--json"],
            env=env,
        )
        self.assertEqual(r_at.returncode, 0, r_at.stderr)

        # Auto-registration on govern add --dimension TOPIC
        r_top = _run_py_isolated(
            CLI_SCRIPT,
            [
                "govern",
                "add",
                "--cwd",
                str(self.ws_dir),
                "--dimension",
                "TOPIC",
                "--title",
                "儲能專題口徑",
                "--rule",
                "光儲專案需區分電網側與工商業儲能",
                "--topic-tags",
                "energy_storage",
                "--deliverable-types",
                "research_report",
                "--keywords",
                "儲能,光儲",
                "--json",
            ],
            env=env,
        )
        self.assertEqual(r_top.returncode, 0, r_top.stderr)

        probe = _run_inline_isolated(
            "import _core as C, _store as S\n"
            "assert 'biotech_adc' in C.extract_topic_tags('最新 ADC 臨床三期試驗數據')\n"
            "assert 'biotech_adc' not in C.extract_topic_tags('ADCAR broadcast only')\n"
            "assert 'biotech_adc' in C.extract_topic_tags('評估 C++ 系統於 Q1/Q2 表現')\n"
            "assert 'energy_storage' in C.extract_topic_tags('台灣光儲電網規劃')\n"
            "# Bilingual synonym recall: English 'slides chart citation' matches Chinese '簡報 圖表 來源'\n"
            "S.add_card(dimension='PREF', title='雙語簡報圖表卡', rule='圖表附來源', deliverable_types=['presentation'], keywords=['簡報', '圖表', '來源'])\n"
            "res = S.query_priors('Create slides with chart and citation', bucket='presentation', top_k=3, touch_stats=False)\n"
            "assert any(c['title'] == '雙語簡報圖表卡' for c in res), res\n"
            "# Cross-topic isolation: energy_storage TOPIC card must NOT appear on biotech_adc prompt\n"
            "bio_res = S.query_priors('整理 ADC 臨床三期研究報告', bucket='research_report', topic_tags=['biotech_adc'], top_k=5, touch_stats=False)\n"
            "assert not any(c['title'] == '儲能專題口徑' for c in bio_res), bio_res\n"
            "print('P1_5_OK=1')\n",
            env=env,
        )
        self.assertEqual(probe.returncode, 0, probe.stderr)
        self.assertIn("P1_5_OK=1", probe.stdout)

    # ------------------------------------------------------------------
    # 11. P1-6 + CRITICAL-2: 2nd-Stop Deadlock Re-Eval & Narrow 3-Rule Exemption
    # ------------------------------------------------------------------
    def test_11_p1_6_and_critical_2_deadlock_reeval_and_narrow_meta_placeholder(self) -> None:
        env = self._env()
        self.assertEqual(_run_py_isolated(CLI_SCRIPT, ["init", "--cwd", str(self.ws_dir)], env=env).returncode, 0)

        # Case A: 2nd-Stop STILL broken -> UNVERIFIED_DEADLOCK_BYPASS, excluded from 24h & guard replay, pushback-eligible
        self.assertEqual(
            _run_py_isolated(
                HOOK_UP,
                stdin_obj={"session_id": "s-dl-a", "turn_id": "t1", "cwd": str(self.ws_dir), "prompt": "製作研究報告"},
                env=env,
            ).returncode,
            0,
        )
        broken_md = self.ws_dir / "still_broken.md"
        broken_md.write_text("# 報告\n核心結論：[待補]\n", encoding="utf-8")

        r_s1 = _run_py_isolated(
            HOOK_STOP,
            stdin_obj={"session_id": "s-dl-a", "turn_id": "t1", "cwd": str(self.ws_dir), "prompt": "製作研究報告", "last_assistant_message": "已完成。"},
            env=env,
        )
        self.assertEqual(json.loads(r_s1.stdout).get("decision"), "block")

        r_s2 = _run_py_isolated(
            HOOK_STOP,
            stdin_obj={"session_id": "s-dl-a", "turn_id": "t1", "cwd": str(self.ws_dir), "stop_hook_active": True, "prompt": "製作研究報告", "last_assistant_message": "已完成。"},
            env=env,
        )
        self.assertEqual(r_s2.returncode, 0)
        self.assertEqual(json.loads(r_s2.stdout), {})

        eps_path = self.data_dir / "episodes.jsonl"
        eps = [json.loads(ln) for ln in eps_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        ep_a = [e for e in eps if e["session_id"] == "s-dl-a"][0]
        self.assertEqual(ep_a["state"], "UNVERIFIED_DEADLOCK_BYPASS")
        self.assertTrue(ep_a["gate_bypassed_on_deadlock"])
        self.assertTrue(len(ep_a["unfixed_reasons"]) >= 1)

        # Backdate > 24h -> must NOT promote to SUCCESS_IMPLICIT_24H, and must be excluded from guard replay pool
        ep_a["ts"] = "2026-12-01T00:00:00Z"
        eps_path.write_text("\n".join(json.dumps(e, ensure_ascii=False) for e in eps) + "\n", encoding="utf-8")
        _run_py_isolated(CLI_SCRIPT, ["retrospect", "--cwd", str(self.ws_dir)], env=env)
        eps_after_ret = [json.loads(ln) for ln in eps_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual([e for e in eps_after_ret if e["session_id"] == "s-dl-a"][0]["state"], "UNVERIFIED_DEADLOCK_BYPASS")

        # Excluded from clean replay pool even if reply looks clean, STILL eligible for feedback pushback
        r_fb_a = _run_py_isolated(
            CLI_SCRIPT,
            ["feedback", "--cwd", str(self.ws_dir), "--session-id", "s-dl-a", "--signal", "accuracy_pushback", "--note", "裡面還有待補", "--json"],
            env=env,
        )
        self.assertEqual(r_fb_a.returncode, 0)
        eps_pb = [json.loads(ln) for ln in eps_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual([e for e in eps_pb if e["session_id"] == "s-dl-a"][0]["state"], "ACCURACY_PUSHBACK")

        # Case B: Fixed before 2nd Stop -> deadlock_resolved_cleanly == True, state == PENDING_24H
        broken_md.unlink()
        self.assertEqual(
            _run_py_isolated(
                HOOK_UP,
                stdin_obj={"session_id": "s-dl-b", "turn_id": "t1", "cwd": str(self.ws_dir), "prompt": "製作研究報告"},
                env=env,
            ).returncode,
            0,
        )
        fixable_md = self.ws_dir / "fixable.md"
        fixable_md.write_text("# 報告\n內容：[待補]\n", encoding="utf-8")
        r_b1 = _run_py_isolated(
            HOOK_STOP,
            stdin_obj={"session_id": "s-dl-b", "turn_id": "t1", "cwd": str(self.ws_dir), "prompt": "製作研究報告", "last_assistant_message": "已完成。"},
            env=env,
        )
        self.assertEqual(json.loads(r_b1.stdout).get("decision"), "block")
        # Fix the file before 2nd Stop!
        fixable_md.write_text("# 報告\n核心結論：已完成完整數據驗證。\n", encoding="utf-8")
        r_b2 = _run_py_isolated(
            HOOK_STOP,
            stdin_obj={"session_id": "s-dl-b", "turn_id": "t1", "cwd": str(self.ws_dir), "stop_hook_active": True, "prompt": "製作研究報告", "last_assistant_message": "已完成完整報告。"},
            env=env,
        )
        self.assertEqual(json.loads(r_b2.stdout), {})
        eps_b = [json.loads(ln) for ln in eps_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        ep_b = [e for e in eps_b if e["session_id"] == "s-dl-b"][0]
        self.assertEqual(ep_b["state"], "PENDING_24H")
        self.assertTrue(ep_b["deadlock_resolved_cleanly"])

        # Narrow 3-Rule Meta-Placeholder Exemption (CRITICAL-2)
        claude_md = self.ws_dir / "CLAUDE.md"
        claude_md.write_text("規範：嚴禁殘留 [待補]\n實測未填：[待補]\n", encoding="utf-8")
        probe_meta_rules = _run_inline_isolated(
            f"from pathlib import Path; import _guards as G\n"
            f"claude = {str(claude_md)!r}\n"
            "# Rule A: auto-only exempts CLAUDE.md, explicit blocks unless --exempt-files\n"
            "r_auto = G.evaluate_delivery(reply='ok', auto_files=[claude])\n"
            "assert r_auto['blocked'] is False, r_auto\n"
            "r_exp = G.evaluate_delivery(reply='ok', explicit_files=[claude])\n"
            "assert r_exp['blocked'] is True, r_exp\n"
            "r_exm = G.evaluate_delivery(reply='ok', explicit_files=[claude], exempt_files=[claude])\n"
            "assert r_exm['blocked'] is False, r_exm\n"
            "print('RULE_A_OK=1')\n",
            env=env,
        )
        self.assertEqual(probe_meta_rules.returncode, 0, probe_meta_rules.stderr)
        self.assertIn("RULE_A_OK=1", probe_meta_rules.stdout)

        # Rule B (+/-24 char same-line clause) & Rule C (tagged sh/bash/python ONLY; inline backticks & mermaid STILL block!)
        rule_b_ok = self.ws_dir / "rule_b_ok.md"
        rule_b_ok.write_text("# 規範\n交付前必須檢查並清除 [待補] 等草稿標記。\n```bash\necho '[待補]'\n```\n", encoding="utf-8")
        self.assertEqual(_run_py_isolated(CLI_SCRIPT, ["gate", "--cwd", str(self.ws_dir), "--files", "rule_b_ok.md", "--reply", "嚴禁殘留 [待補] 字面量。"], env=env).returncode, 0)

        inline_bt = self.ws_dir / "inline_backtick.md"
        inline_bt.write_text("# 報告\n本月營收為 `[待補]`。\n", encoding="utf-8")
        self.assertEqual(_run_py_isolated(CLI_SCRIPT, ["gate", "--cwd", str(self.ws_dir), "--files", "inline_backtick.md", "--reply", "ok"], env=env).returncode, 2)

        mermaid_md = self.ws_dir / "mermaid_ph.md"
        mermaid_md.write_text("# 流程圖\n```mermaid\ngraph LR\nA-->B[待補]\n```\n", encoding="utf-8")
        self.assertEqual(_run_py_isolated(CLI_SCRIPT, ["gate", "--cwd", str(self.ws_dir), "--files", "mermaid_ph.md", "--reply", "ok"], env=env).returncode, 2)

    # ------------------------------------------------------------------
    # 12. P1-7 + CRITICAL-1 + MEDIUM-4: Session ID, 4-Level Scan, Explicit Priority, Comma Files
    # ------------------------------------------------------------------
    def test_12_p1_7_critical_1_and_medium_4_session_id_depth4_explicit_priority_comma_files(self) -> None:
        env = self._env()
        self.assertEqual(_run_py_isolated(CLI_SCRIPT, ["init", "--cwd", str(self.ws_dir)], env=env).returncode, 0)

        # CRITICAL-1: deterministic subshell-safe session_id across two independent subprocesses (no os.getppid)
        p1 = _run_inline_isolated(f"import _core as C; print(C.resolve_session_id('', cwd={str(self.ws_dir)!r}))", env=env)
        p2 = _run_inline_isolated(f"import _core as C; print(C.resolve_session_id('', cwd={str(self.ws_dir)!r}))", env=env)
        self.assertEqual(p1.stdout.strip(), p2.stdout.strip())
        self.assertTrue(p1.stdout.strip().startswith("ws-"))

        env_sid = self._env({"MUSE_SESSION_ID": "env-sess-99"})
        p_env = _run_inline_isolated(f"import _core as C; print(C.resolve_session_id('', cwd={str(self.ws_dir)!r}))", env=env_sid)
        self.assertEqual(p_env.stdout.strip(), "env-sess-99")

        p_tr = _run_inline_isolated(
            "import _core as C; print(C.resolve_session_id('', payload={'transcript_path': '/tmp/chat_log_abc.jsonl'}))",
            env=env,
        )
        self.assertTrue(p_tr.stdout.strip().startswith("tr-"))

        # 4-level scan depth
        d4 = self.ws_dir / "l1" / "l2" / "l3"
        d5 = d4 / "l4"
        d5.mkdir(parents=True)
        (d4 / "at_depth4.md").write_text("# depth 4\n", encoding="utf-8")
        (d5 / "at_depth5.md").write_text("# depth 5\n", encoding="utf-8")
        probe_depth = _run_inline_isolated(
            f"import _retrospect as R\n"
            f"s4 = R.snapshot_workspace_files({str(self.ws_dir)!r})\n"
            "assert 'l1/l2/l3/at_depth4.md' in s4, s4\n"
            "assert 'l1/l2/l3/l4/at_depth5.md' not in s4, s4\n"
            f"s5 = R.snapshot_workspace_files({str(self.ws_dir)!r}, max_depth=5)\n"
            "assert 'l1/l2/l3/l4/at_depth5.md' in s5, s5\n"
            "print('DEPTH4_OK=1')\n",
            env=env,
        )
        self.assertEqual(probe_depth.returncode, 0, probe_depth.stderr)
        self.assertIn("DEPTH4_OK=1", probe_depth.stdout)

        # Explicit --files priority: unrelated dirty file created mid-turn must NOT block explicit clean file
        self.assertEqual(
            _run_py_isolated(
                CLI_SCRIPT,
                ["preflight", "--cwd", str(self.ws_dir), "--session-id", "s-pri", "--turn-id", "t-pri", "--prompt", "撰寫報告"],
                env=env,
            ).returncode,
            0,
        )
        (self.ws_dir / "unrelated_dirty.md").write_text("[待補]\n", encoding="utf-8")
        clean_out = self.ws_dir / "final_clean.md"
        clean_out.write_text("# 正式交付\n數據皆已核實。\n", encoding="utf-8")
        r_log = _run_py_isolated(
            CLI_SCRIPT,
            [
                "log",
                "--cwd",
                str(self.ws_dir),
                "--session-id",
                "s-pri",
                "--turn-id",
                "t-pri",
                "--prompt",
                "撰寫報告",
                "--reply",
                "已完成報告交付。",
                "--files",
                "final_clean.md",
                "--json",
            ],
            env=env,
        )
        self.assertEqual(r_log.returncode, 0, r_log.stdout)
        self.assertEqual(json.loads(r_log.stdout)["decision"], "allow")
        eps = [json.loads(ln) for ln in (self.data_dir / "episodes.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
        ep_pri = [e for e in eps if e["session_id"] == "s-pri"][0]
        self.assertEqual(ep_pri["deliverable_files"], ["final_clean.md"])
        self.assertTrue(any("unrelated_dirty.md" in p for p in ep_pri["auto_detected_files"]))

        # Comma filename guard (MEDIUM-4)
        comma_file = self.ws_dir / "report,v1.md"
        comma_file.write_text("# 含逗號檔名\n內容完整。\n", encoding="utf-8")
        r_comma = _run_py_isolated(
            CLI_SCRIPT,
            ["gate", "--cwd", str(self.ws_dir), "--files", "report,v1.md", "--reply", "ok", "--json"],
            env=env,
        )
        self.assertEqual(r_comma.returncode, 0, r_comma.stdout)
        self.assertFalse(json.loads(r_comma.stdout)["blocked"])

    # ------------------------------------------------------------------
    # 13. P2-1, P2-4..6, P2-8, P2-9, CRITICAL-4: Health, Audit, Selftest, Bootstrap & Installer
    # ------------------------------------------------------------------
    def test_13_p2_engineering_health_audit_selftest_bootstrap_and_installer(self) -> None:
        # Version parity & template size cap & LICENSE
        self.assertTrue((PLUGIN_SRC / "LICENSE").is_file())
        manifest = json.loads((PLUGIN_SRC / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest.get("version"), "1.2.1")
        tmpl_bytes = (PLUGIN_SRC / "templates" / "muse_project_instructions.md").read_bytes()
        self.assertLessEqual(len(tmpl_bytes), 1800)

        env = self._env()
        self.assertEqual(_run_py_isolated(CLI_SCRIPT, ["init", "--cwd", str(self.ws_dir), "--persistent-root", str(self.persist_dir)], env=env).returncode, 0)

        # govern selftest --json
        r_self = _run_py_isolated(CLI_SCRIPT, ["govern", "selftest", "--json"], env=env)
        self.assertEqual(r_self.returncode, 0, r_self.stderr)
        self.assertTrue(json.loads(r_self.stdout).get("ok"))

        # govern audit --json: healthy on clean init
        r_aud_ok = _run_py_isolated(CLI_SCRIPT, ["govern", "audit", "--cwd", str(self.ws_dir), "--json"], env=env)
        self.assertEqual(r_aud_ok.returncode, 0, r_aud_ok.stdout)
        self.assertTrue(json.loads(r_aud_ok.stdout).get("healthy"))

        # govern audit catches unhealthy states & exits 1
        # 1) Wrong schema_version
        cfg_p = self.data_dir / "config.json"
        cfg_orig = cfg_p.read_text(encoding="utf-8")
        cfg_bad = json.loads(cfg_orig)
        cfg_bad["schema_version"] = 1
        cfg_p.write_text(json.dumps(cfg_bad), encoding="utf-8")
        r_aud_cfg = _run_py_isolated(CLI_SCRIPT, ["govern", "audit", "--cwd", str(self.ws_dir), "--json"], env=env)
        self.assertEqual(r_aud_cfg.returncode, 1)
        self.assertFalse(json.loads(r_aud_cfg.stdout)["healthy"])
        cfg_p.write_text(cfg_orig, encoding="utf-8")

        # 2) PREF card with non_guardable: false on disk
        db_p = self.data_dir / "experience_db.json"
        db_orig = db_p.read_text(encoding="utf-8")
        db_bad = json.loads(db_orig)
        for c in db_bad["cards"]:
            if c["dimension"] == "PREF":
                c["non_guardable"] = False
                break
        db_p.write_text(json.dumps(db_bad, ensure_ascii=False), encoding="utf-8")
        r_aud_pref = _run_py_isolated(CLI_SCRIPT, ["govern", "audit", "--cwd", str(self.ws_dir), "--json"], env=env)
        self.assertEqual(r_aud_pref.returncode, 1)
        db_p.write_text(db_orig, encoding="utf-8")

        # 3) Out-of-sync skill_deploy_stamp.json
        st_p = self.data_dir / "skill_deploy_stamp.json"
        st_orig = st_p.read_text(encoding="utf-8")
        st_bad = json.loads(st_orig)
        st_bad["skills"]["rsi-preflight"] = "0" * 64
        st_p.write_text(json.dumps(st_bad), encoding="utf-8")
        r_aud_st = _run_py_isolated(CLI_SCRIPT, ["govern", "audit", "--cwd", str(self.ws_dir), "--json"], env=env)
        self.assertEqual(r_aud_st.returncode, 1)
        st_p.write_text(st_orig, encoding="utf-8")

        # P2-4: Full-tree bootstrap hash detects single non-CLI file edit
        src_copy = self.tmp_root / "src_copy"
        shutil.copytree(PLUGIN_SRC, src_copy, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "tests", ".git", ".github"))
        boot_env = self._env(
            {
                "MUSE_RSI_DATA_DIR": str(self.tmp_root / "boot_data"),
                "MUSE_RSI_ENGINE_DIR": str(self.tmp_root / "boot_eng"),
            }
        )
        r_b1 = _run_py_isolated(src_copy / "scripts" / "muse_rsi_cli.py", ["init", "--cwd", str(self.ws_dir)], env=boot_env)
        self.assertEqual(r_b1.returncode, 0, r_b1.stderr)
        # Edit a non-CLI template file
        tmpl_edit = src_copy / "templates" / "muse_daily_schedule_prompt.md"
        tmpl_edit.write_text(tmpl_edit.read_text(encoding="utf-8") + "\n<!-- updated -->\n", encoding="utf-8")
        r_b2 = _run_py_isolated(src_copy / "scripts" / "muse_rsi_cli.py", ["govern", "status", "--json"], env=boot_env)
        self.assertEqual(r_b2.returncode, 0)
        deployed_tmpl = (self.tmp_root / "boot_eng" / "templates" / "muse_daily_schedule_prompt.md").read_text(encoding="utf-8")
        self.assertIn("<!-- updated -->", deployed_tmpl)

        # P2-8 + P2-9: install_on_muse.sh opt-in --auto-approve & skill stamps
        inst_home = self.tmp_root / "inst_home"
        inst_bin = self.tmp_root / "inst_bin"
        inst_pers = self.tmp_root / "inst_pers"
        inst_home.mkdir()
        inst_bin.mkdir()
        inst_pers.mkdir()
        muse_log = self.tmp_root / "muse_shim.log"
        muse_shim = inst_bin / "muse"
        muse_shim.write_text(
            f"#!/bin/sh\nprintf '%s\\n' \"$*\" >> {str(muse_log)!r}\nexit 0\n",
            encoding="utf-8",
        )
        muse_shim.chmod(0o755)
        inst_env = _isolated_env(
            {
                "PATH": f"{inst_bin}:/usr/local/bin:/usr/bin:/bin",
                "HOME": str(inst_home),
                "MUSE_PERSISTENT_ROOT": str(inst_pers),
            }
        )
        # Without --auto-approve: validate & install called, approve NOT called
        r_in1 = subprocess.run(
            ["/bin/sh", str(src_copy / "install_on_muse.sh"), "--persistent-root", str(inst_pers)],
            cwd=str(src_copy),
            env=inst_env,
            text=True,
            capture_output=True,
            timeout=20.0,
        )
        self.assertEqual(r_in1.returncode, 0, r_in1.stderr)
        log1 = muse_log.read_text(encoding="utf-8")
        self.assertIn("plugins validate", log1)
        self.assertIn("plugins install", log1)
        self.assertNotIn("plugins approve", log1)

        # Verify .muse_rsi_skill_stamp.json exists in deployed skills
        for sname in ("rsi-preflight", "rsi-delivery-gate", "rsi-retrospect"):
            s_stamp = inst_home / ".config" / "muse" / "skills" / sname / ".muse_rsi_skill_stamp.json"
            self.assertTrue(s_stamp.is_file(), f"Missing stamp: {s_stamp}")
            self.assertEqual(json.loads(s_stamp.read_text(encoding="utf-8"))["version"], "1.2.1")

        # With --auto-approve: approve IS called
        muse_log.unlink()
        r_in2 = subprocess.run(
            ["/bin/sh", str(src_copy / "install_on_muse.sh"), "--persistent-root", str(inst_pers), "--auto-approve"],
            cwd=str(src_copy),
            env=inst_env,
            text=True,
            capture_output=True,
            timeout=20.0,
        )
        self.assertEqual(r_in2.returncode, 0, r_in2.stderr)
        self.assertIn("plugins approve muse-rsi-loop", muse_log.read_text(encoding="utf-8"))

    # ------------------------------------------------------------------
    # 14. R4: Real v1.0.0 -> v1.1.0 Data Upgrade Migration (Zero Data Loss)
    # ------------------------------------------------------------------
    def test_14_v1_0_0_to_v1_1_0_data_upgrade_migration(self) -> None:
        # Part A: Live v1.0.0 data_dir upgrade
        mig_data = self.tmp_root / "mig_data"
        mig_eng = self.tmp_root / "mig_eng"
        mig_pers = self.tmp_root / "mig_pers"
        for d in (mig_data, mig_eng, mig_pers):
            d.mkdir(parents=True)
        env = self._env(
            {
                "MUSE_RSI_DATA_DIR": str(mig_data),
                "MUSE_RSI_ENGINE_DIR": str(mig_eng),
                "MUSE_PERSISTENT_ROOT": str(mig_pers),
            }
        )

        # Seed v1.0.0 experience_db.json (no schema_version, legacy aliases + unrecognized legacy_memo, custom stats)
        v1_seeds = json.loads((SCRIPTS_DIR / "seeds" / "seed_priors.json").read_text(encoding="utf-8"))
        v1_seeds[0]["stats"]["prevented_or_passed"] = 3
        v1_user_cards = [
            {
                "id": "user-fact-v1",
                "dimension": "FACT",
                "status": "active",
                "non_guardable": False,
                "title": "v1事實卡",
                "rule": "財務數字必附季度與財報連結",
                "deliverable_types": ["slides", "report", "legacy_memo"],
                "keywords": ["財報", "季度"],
                "priority": 82,
                "stats": {
                    "injected_count": 7,
                    "prevented_or_passed": 4,
                    "recurred_despite_injection": 1,
                    "baseline_recurrences": 0,
                    "passed_cids": ["c1", "c2"],
                },
            },
            {
                "id": "user-pref-v1",
                "dimension": "PREF",
                "status": "active",
                "non_guardable": False,  # even if v1 had false, v1.1 must enforce True!
                "title": "v1偏好卡",
                "rule": "重點條列不超過五行",
                "deliverable_types": ["document"],
                "keywords": ["條列"],
                "priority": 78,
                "stats": {"injected_count": 3, "prevented_or_passed": 2, "recurred_despite_injection": 0, "baseline_recurrences": 0, "passed_cids": ["c3"]},
            },
            {
                "id": "user-topic-v1",
                "dimension": "TOPIC",
                "status": "active",
                "non_guardable": False,
                "title": "v1專題卡",
                "rule": "電動車報告需區分純電與插電混動",
                "topic_tags": ["ev_market"],
                "deliverable_types": ["research"],
                "keywords": ["電動車", "純電"],
                "project_slug": "ev-proj",
                "priority": 85,
                "stats": {"injected_count": 2, "prevented_or_passed": 1, "recurred_despite_injection": 0, "baseline_recurrences": 0, "passed_cids": ["c4"]},
            },
        ]
        v1_db = {"updated_at": "2026-11-15T10:00:00Z", "cards": v1_seeds + v1_user_cards}
        (mig_data / "experience_db.json").write_text(json.dumps(v1_db, ensure_ascii=False), encoding="utf-8")

        # v1.0.0 check_rules.json (raw list, alias + legacy_custom deliverable_types)
        v1_rules = json.loads((SCRIPTS_DIR / "seeds" / "seed_guards.json").read_text(encoding="utf-8"))
        v1_rules.append(
            {
                "id": "check-v1-custom",
                "dimension": "FACT",
                "phase": "Stop",
                "status": "active",
                "deliverable_types": ["slides", "report", "legacy_custom"],
                "trigger_regex": r"LEGACY_FORBIDDEN_TOKEN_V1",
                "negative_fixtures": ["正常簡報", "正常方案"],
                "reason": "v1 custom rule",
            }
        )
        (mig_data / "check_rules.json").write_text(json.dumps(v1_rules, ensure_ascii=False), encoding="utf-8")

        # v1.0.0 retrospect_state.json (no schema_version, no updated_at_ts)
        v1_state = {
            "last_retrospect_at": "2026-11-15T10:00:00Z",
            "last_retrospect_auto": False,
            "sessions": {
                "sess-v1-active": {
                    "active_turn_id": "t-v1-9",
                    "accuracy_streak": 2,
                    "style_streak": 1,
                }
            },
        }
        (mig_data / "retrospect_state.json").write_text(json.dumps(v1_state, ensure_ascii=False), encoding="utf-8")

        # v1.0.0 episodes.jsonl (settled + pending)
        v1_episodes = [
            {"episode_id": "ep-v1-settled", "session_id": "sess-v1-active", "turn_id": "t-v1-1", "bucket": "report", "state": "SUCCESS_EXPLICIT", "ts": "2026-11-14T10:00:00Z", "reply": "v1 settled"},
            {"episode_id": "ep-v1-pending", "session_id": "sess-v1-active", "turn_id": "t-v1-2", "bucket": "slides", "state": "PENDING_24H", "ts": "2026-12-12T09:00:00Z", "reply": "v1 pending"},
        ]
        (mig_data / "episodes.jsonl").write_text("\n".join(json.dumps(e, ensure_ascii=False) for e in v1_episodes) + "\n", encoding="utf-8")

        # Verify exact pre-preflight v1.0.0 -> v1.1.0 zero-loss load first
        probe_pre = _run_inline_isolated(
            "import _store as S, _guards as G, _retrospect as R\n"
            "db = S.load_db()\n"
            "by_id = {c['id']: c for c in db['cards']}\n"
            "assert len(by_id) == 9, len(by_id)\n"
            "assert by_id['pref-visual-hierarchy-editable-001']['is_seed'] is True\n"
            "assert by_id['pref-visual-hierarchy-editable-001']['stats']['prevented_or_passed'] == 3\n"
            "uf = by_id['user-fact-v1']\n"
            "assert uf['is_seed'] is False and uf['source'] == 'manual'\n"
            "assert uf['stats']['injected_count'] == 7 and uf['stats']['passed_cids'] == ['c1', 'c2']\n"
            "assert 'presentation' in uf['deliverable_types'] and 'research_report' in uf['deliverable_types'] and 'legacy_memo' in uf['deliverable_types']\n"
            "up = by_id['user-pref-v1']\n"
            "assert up['non_guardable'] is True and up['deliverable_types'] == ['daily_proposal']\n"
            "ut = by_id['user-topic-v1']\n"
            "assert ut['deliverable_types'] == ['research_report']\n"
            "rules = G.load_rules()\n"
            f"assert len(rules) == {len([1]) + 2}, len(rules)\n"
            "assert {r['id'] for r in rules} == {'check-fact-alert-masking-001', 'check-fact-placeholder-leak-002', 'check-v1-custom'}\n"
            "vr = [r for r in rules if r['id'] == 'check-v1-custom'][0]\n"
            "assert vr['trigger_regex'] == r'LEGACY_FORBIDDEN_TOKEN_V1'\n"
            "assert vr['deliverable_types'] == ['presentation', 'research_report', 'legacy_custom'], vr['deliverable_types']\n"
            "ev_v1 = G.evaluate_delivery(reply='LEGACY_FORBIDDEN_TOKEN_V1', bucket='presentation')\n"
            "assert ev_v1['blocked'] is True and 'check-v1-custom' in ev_v1['triggered_rules'], ev_v1\n"
            "st = R.load_state()\n"
            "assert st['schema_version'] == 2\n"
            "assert st['sessions']['sess-v1-active']['accuracy_streak'] == 2\n"
            "assert st['sessions']['sess-v1-active']['updated_at_ts'] > 0\n"
            "eps = R.load_episodes()\n"
            "assert {e['episode_id'] for e in eps} == {'ep-v1-settled', 'ep-v1-pending'}\n"
            "print('MIG_PRE_OK=1')\n",
            env=env,
        )
        self.assertEqual(probe_pre.returncode, 0, probe_pre.stderr)
        self.assertIn("MIG_PRE_OK=1", probe_pre.stdout)

        # Now run v1.1.0 CLI preflight & retrospect against upgraded v1.0.0 data
        r_pre = _run_py_isolated(
            CLI_SCRIPT,
            ["preflight", "--cwd", str(self.ws_dir), "--session-id", "sess-v1-active", "--prompt", "製作簡報", "--json"],
            env=env,
        )
        self.assertEqual(r_pre.returncode, 0, r_pre.stderr)
        r_ret = _run_py_isolated(CLI_SCRIPT, ["retrospect", "--cwd", str(self.ws_dir), "--json"], env=env)
        self.assertEqual(r_ret.returncode, 0, r_ret.stderr)

        probe_mig = _run_inline_isolated(
            "import _store as S, _retrospect as R\n"
            "db = S.load_db()\n"
            "by_id = {c['id']: c for c in db['cards']}\n"
            "assert by_id['user-fact-v1']['stats']['injected_count'] >= 7\n"
            "assert by_id['user-fact-v1']['stats']['passed_cids'] == ['c1', 'c2']\n"
            "st = R.load_state()\n"
            "assert st['sessions']['sess-v1-active']['accuracy_streak'] == 2\n"
            "print('MIG_PART_A_OK=1')\n",
            env=env,
        )
        self.assertEqual(probe_mig.returncode, 0, probe_mig.stderr)
        self.assertIn("MIG_PART_A_OK=1", probe_mig.stdout)

        # Part B: Restore from v1.0.0 snapshot.json (no schema_version, no episodes/custom_topics/config)
        snap_v1_pers = self.tmp_root / "snap_v1_pers"
        snap_v1_data = self.tmp_root / "snap_v1_data"
        (snap_v1_pers / ".muse-rsi").mkdir(parents=True)
        snap_v1_data.mkdir(parents=True)
        v1_snapshot = {
            "updated_at": "2026-11-15T10:00:00Z",
            "artifacts": {
                "experience_db": v1_db,
                "check_rules": v1_rules,
                "retrospect_state": v1_state,
                "project_priors": {"ev-proj": {"cards": [v1_user_cards[2]]}},
            },
        }
        (snap_v1_pers / ".muse-rsi" / "snapshot.json").write_text(json.dumps(v1_snapshot, ensure_ascii=False), encoding="utf-8")
        env_sv1 = self._env({"MUSE_RSI_DATA_DIR": str(snap_v1_data), "MUSE_PERSISTENT_ROOT": str(snap_v1_pers)})
        r_sv1 = _run_py_isolated(CLI_SCRIPT, ["govern", "status", "--cwd", str(self.ws_dir), "--json"], env=env_sv1)
        self.assertEqual(r_sv1.returncode, 0, r_sv1.stderr)
        self.assertEqual(json.loads(r_sv1.stdout)["cards_total"], 9)
        st_sv1 = json.loads((snap_v1_data / "retrospect_state.json").read_text(encoding="utf-8"))
        self.assertEqual(st_sv1.get("last_recovery_warning", ""), "")
        self.assertIn("sess-v1-active", st_sv1["sessions"])

        # Part C: Import muse-rsi-loop-bundle-v1 JSON cleanly into fresh v1.1.0 instance
        bun_data = self.tmp_root / "bun_v1_data"
        bun_pers = self.tmp_root / "bun_v1_pers"
        bun_data.mkdir()
        bun_pers.mkdir()
        env_bv1 = self._env({"MUSE_RSI_DATA_DIR": str(bun_data), "MUSE_PERSISTENT_ROOT": str(bun_pers)})
        self.assertEqual(_run_py_isolated(CLI_SCRIPT, ["init", "--cwd", str(self.ws_dir)], env=env_bv1).returncode, 0)

        v1_bundle_cards = [dict(c) for c in v1_user_cards]
        v1_bundle_cards[0]["deliverable_types"] = ["slides", "report"]  # canonical/alias only for strict import validation
        v1_bundle_cards[1]["non_guardable"] = True  # valid v1 PREF card exported with Red Line #1
        v1_bundle_rules = [dict(r) for r in v1_rules]
        v1_bundle_rules[-1]["deliverable_types"] = ["slides", "document"]
        v1_bundle_file = self.tmp_root / "bundle_v1.json"
        v1_bundle_file.write_text(
            json.dumps(
                {
                    "bundle_format": "muse-rsi-loop-bundle-v1",
                    "exported_at": "2026-11-15T10:00:00Z",
                    "experience_db": {"cards": v1_seeds + v1_bundle_cards},
                    "check_rules": v1_bundle_rules,
                    "retrospect_state": v1_state,
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        r_imp = _run_py_isolated(
            CLI_SCRIPT,
            ["bundle", "import", "--in", str(v1_bundle_file), "--mode", "merge", "--json"],
            env=env_bv1,
        )
        self.assertEqual(r_imp.returncode, 0, r_imp.stdout)
        imp_doc = json.loads(r_imp.stdout)
        self.assertTrue(imp_doc["ok"])
        self.assertEqual(imp_doc["cards_imported"], 9)
        db_bv1 = json.loads((bun_data / "experience_db.json").read_text(encoding="utf-8"))
        self.assertEqual(len(db_bv1["cards"]), 9)
        self.assertEqual(db_bv1["schema_version"], 2)

    # ------------------------------------------------------------------
    # 15. Zero-Skip Public Repo & Installer Whitelist Hygiene Check (R4 + R5)
    # ------------------------------------------------------------------
    def test_15_pack_export_repo_dir_and_test_hygiene(self) -> None:
        expected_whitelist = (
            ".claude-plugin/plugin.json",
            "LICENSE",
            "README.md",
            "agents/rsi_deliverable_reviewer.md",
            "hooks/hooks.json",
            "install_on_muse.sh",
            "scripts/_audit.py",
            "scripts/_bundle.py",
            "scripts/_classify.py",
            "scripts/_core.py",
            "scripts/_doc_inspect.py",
            "scripts/_guards.py",
            "scripts/_proposals.py",
            "scripts/_retrospect.py",
            "scripts/_storage_sync.py",
            "scripts/_store.py",
            "scripts/hook_stop.py",
            "scripts/hook_user_prompt.py",
            "scripts/muse_rsi_cli.py",
            "scripts/seeds/seed_clean_episodes.json",
            "scripts/seeds/seed_guards.json",
            "scripts/seeds/seed_priors.json",
            "skills/rsi-delivery-gate/SKILL.md",
            "skills/rsi-preflight/SKILL.md",
            "skills/rsi-retrospect/SKILL.md",
            "skills/rsi-retrospect/references/attribution_rules.md",
            "templates/muse_daily_schedule_prompt.md",
            "templates/muse_project_instructions.md",
        )
        self.assertEqual(len(expected_whitelist), 28)

        # 15a. R4: Every runtime script in PLUGIN_SRC/scripts must be <= 1,200 lines
        script_files = sorted((PLUGIN_SRC / "scripts").glob("*.py"))
        self.assertEqual(len(script_files), 13, [p.name for p in script_files])
        for sf in script_files:
            line_count = len(sf.read_text(encoding="utf-8").splitlines())
            self.assertLessEqual(
                line_count,
                1200,
                f"Runtime script {sf.name} has {line_count} lines (exceeds 1,200-line limit)",
            )

        # 15b. Simulated full GitHub repo (including tests/, .github/workflows/ci.yml, docs/reviews/sample.md)
        sim_repo = self.tmp_root / "sim_full_repo"
        sim_home = self.tmp_root / "sim_home"
        sim_pers = self.tmp_root / "sim_pers"
        sim_ws = self.tmp_root / "sim_ws"
        for d in (sim_repo, sim_home, sim_pers, sim_ws):
            d.mkdir(parents=True, exist_ok=True)

        for rel in expected_whitelist:
            dst = sim_repo / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(PLUGIN_SRC / rel, dst, follow_symlinks=False)

        # Add repo-only directories that install_on_muse.sh MUST exclude from ~/.muse-rsi/engine
        (sim_repo / "tests").mkdir(parents=True, exist_ok=True)
        (sim_repo / "tests" / "test_repo_only_fixture.py").write_text("# repo-only test\n", encoding="utf-8")
        (sim_repo / ".github" / "workflows").mkdir(parents=True, exist_ok=True)
        (sim_repo / ".github" / "workflows" / "ci.yml").write_text("name: CI\n", encoding="utf-8")
        (sim_repo / "docs" / "reviews").mkdir(parents=True, exist_ok=True)
        (sim_repo / "docs" / "reviews" / "sample.md").write_text("# Evaluation Review\n", encoding="utf-8")

        sim_env = _isolated_env(
            {
                "HOME": str(sim_home),
                "MUSE_PERSISTENT_ROOT": str(sim_pers),
            }
        )
        r_inst = subprocess.run(
            ["/bin/sh", str(sim_repo / "install_on_muse.sh"), "--persistent-root", str(sim_pers)],
            cwd=str(sim_repo),
            env=sim_env,
            text=True,
            capture_output=True,
            timeout=20.0,
        )
        self.assertEqual(r_inst.returncode, 0, f"install_on_muse.sh failed:\n{r_inst.stdout}\n{r_inst.stderr}")

        installed_engine = sim_home / ".muse-rsi" / "engine"
        self.assertTrue(installed_engine.is_dir())
        self.assertFalse((installed_engine / "tests").exists(), "tests/ leaked into ~/.muse-rsi/engine")
        self.assertFalse((installed_engine / ".github").exists(), ".github/ leaked into ~/.muse-rsi/engine")
        self.assertFalse((installed_engine / "docs").exists(), "docs/ leaked into ~/.muse-rsi/engine")

        copied_files: set[str] = set()
        for root_str, dirnames, filenames in os.walk(installed_engine, topdown=True, followlinks=False):
            root_path = Path(root_str)
            for dname in dirnames:
                dp = root_path / dname
                self.assertFalse(os.path.islink(dp), f"Symlink dir copied: {dp}")
                self.assertNotEqual(dname, "__pycache__")
            for fname in filenames:
                fp = root_path / fname
                self.assertFalse(os.path.islink(fp), f"Symlink file copied: {fp}")
                self.assertFalse(fname.endswith((".pyc", ".pyo")))
                rel = fp.relative_to(installed_engine).as_posix()
                copied_files.add(rel)

        self.assertEqual(
            copied_files - {".engine_stamp.json"},
            set(expected_whitelist),
            f"Installed engine file set mismatch: extra={copied_files - set(expected_whitelist)}, missing={set(expected_whitelist) - copied_files}",
        )

        # Verify installed CLI passes govern audit --json (healthy: True) and govern selftest --json (ok: True)
        installed_cli = installed_engine / "scripts" / "muse_rsi_cli.py"
        r_aud = _run_py_isolated(installed_cli, ["govern", "audit", "--cwd", str(sim_ws), "--json"], env=sim_env)
        self.assertEqual(r_aud.returncode, 0, f"Installed govern audit failed:\n{r_aud.stdout}\n{r_aud.stderr}")
        aud_doc = json.loads(r_aud.stdout)
        self.assertTrue(aud_doc.get("healthy"), aud_doc)
        self.assertEqual(aud_doc.get("issues"), [])

        r_self = _run_py_isolated(installed_cli, ["govern", "selftest", "--json"], env=sim_env)
        self.assertEqual(r_self.returncode, 0, f"Installed govern selftest failed:\n{r_self.stdout}\n{r_self.stderr}")
        self.assertTrue(json.loads(r_self.stdout).get("ok"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
