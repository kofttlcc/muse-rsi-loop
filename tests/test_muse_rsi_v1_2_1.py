#!/usr/bin/env python3
"""Comprehensive v1.2.1 acceptance & adversarial hardening test suite (S1-S6, C1-C4, H1-H4, M1-M3).

Covers:
- S1 + C1 + C2 + M3: Airtight MUSE_RSI_DATA_DIR snapshot isolation, foreign config.json guard,
  explicit --persistent-root binding, and untouched host $HOME/.muse-rsi/engine
- S2 + M1: Shared bench_cli_latency.py hard latency gates (150ms status / 180ms preflight)
  and MUSE_RSI_BENCH_INJECT_DELAY_MS failure assertion
- S3 + C4 + H3: Cantonese mixed pushback vs 10 adversarial meta-discussion corpus and full
  pending_confirmation CLI lifecycle (target episode pinning, confirm, dismiss, aliases, 24h expiry)
- S4 + H2: Byte-for-byte identical single-source proposal_metrics, uncapped / None false_block_rate
  with anomalous_overturn_exceeds_triggers, rejected proposal cooldown + recurrence reopen (-r2 -> -r3),
  and failed_recall recomputation on approve --trigger-regex
- S5 + C3: Missing .engine_stamp.json / skill_deploy_stamp.json, read-only audit vs --auto-migrate
  preserving unknown fields, invalid schema_version rejection, and bootstrap auto-migration
- S6 + H1 + H4 + M2: Total 13-script < 8,000 lines (each <= 1,150), same-size/same-mtime SHA-256
  bootstrap invalidation, fast govern status snapshot recovery & stale/corrupt fallback, and
  3-way hash skill backup (0o700, symlinks skipped, pruned to 5) in install_on_muse.sh & sync_skill_stamps()

100% Python 3 stdlib only, zero network calls, zero skipped tests.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

MUSE_ROOT = Path(__file__).resolve().parent.parent
PLUGIN_SRC = MUSE_ROOT / "plugin_src" if (MUSE_ROOT / "plugin_src").is_dir() else MUSE_ROOT
SCRIPTS_DIR = PLUGIN_SRC / "scripts"
CLI_SCRIPT = SCRIPTS_DIR / "muse_rsi_cli.py"
BENCH_SCRIPT = Path(__file__).resolve().parent / "bench_cli_latency.py"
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
    env: Optional[Dict[str, str]] = None,
    py_flags: Optional[List[str]] = None,
    timeout: float = 30.0,
) -> subprocess.CompletedProcess[str]:
    cmd = [PYTHON_BIN, "-I", "-B", *(py_flags or []), str(script), *(args or [])]
    return subprocess.run(
        cmd,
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
    timeout: float = 30.0,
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


def _iso_offset(hours: float = 0.0, days: float = 0.0) -> str:
    dt = datetime.now(timezone.utc) + timedelta(days=days, hours=hours)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


class MuseRSIV121Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_root = Path(tempfile.mkdtemp(prefix="muse_rsi_v121_"))
        self.home_dir = self.tmp_root / "home"
        self.ws_dir = self.tmp_root / "ws"
        self.data_dir = self.tmp_root / "data"
        self.engine_dir = self.tmp_root / "engine"
        self.persist_dir = self.tmp_root / "persist"
        for d in (self.home_dir, self.ws_dir, self.data_dir, self.engine_dir, self.persist_dir):
            d.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp_root, ignore_errors=True)

    def _env(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        base = {
            "HOME": str(self.home_dir),
            "MUSE_RSI_DATA_DIR": str(self.data_dir),
            "MUSE_RSI_ENGINE_DIR": str(self.engine_dir),
            "MUSE_PERSISTENT_ROOT": str(self.persist_dir),
        }
        if extra:
            base.update(extra)
        return _isolated_env(base)

    # ------------------------------------------------------------------
    # 1. S1 + C1 + C2 + M3: Airtight MUSE_RSI_DATA_DIR Isolation & Copied Foreign Config
    # ------------------------------------------------------------------
    def test_01_s1_data_dir_isolation_and_copied_foreign_config(self) -> None:
        real_ws = self.home_dir / "workspace"
        real_ws.mkdir(parents=True, exist_ok=True)
        real_home_data = self.home_dir / ".muse-rsi" / "data"
        real_home_engine = self.home_dir / ".muse-rsi" / "engine"

        env_real = _isolated_env({"HOME": str(self.home_dir)})
        r_real_init = _run_py_isolated(
            CLI_SCRIPT,
            ["init", "--cwd", str(real_ws), "--persistent-root", str(real_ws), "--json"],
            env=env_real,
        )
        self.assertEqual(r_real_init.returncode, 0, r_real_init.stderr)

        # Populate real ~/workspace/.muse-rsi/snapshot.json with 4 genuine episodes (>= 160 chars each)
        substantive_reply = (
            "本季度市場調研報告已完成重點彙整與交叉查核，所有引用之公開財報數據、產業市佔率指標與歷史季度對比數字，"
            "皆已完整附註官方來源機構名稱與實際檢索日期，並以原生表格及結構化重點條列清楚區分已核實事實與待進一步確認之假設項目，"
            "同時在各章節末補充主要風險因子、資料口徑差異說明以及後續季度追蹤建議，確保最終交付內容嚴謹、客觀、可追溯且便於管理團隊直接審閱決策。"
        )
        for i in range(1, 5):
            r_log = _run_py_isolated(
                CLI_SCRIPT,
                [
                    "log",
                    "--cwd",
                    str(real_ws),
                    "--session-id",
                    "real-prod-session",
                    "--turn-id",
                    f"real-turn-{i}",
                    "--bucket",
                    "research_report",
                    "--prompt",
                    f"整理第 {i} 份真實季度市場研究報告",
                    "--reply",
                    f"第 {i} 份真實交付：{substantive_reply}",
                    "--json",
                ],
                env=env_real,
            )
            self.assertEqual(r_log.returncode, 0, r_log.stdout + r_log.stderr)

        real_snap_path = real_ws / ".muse-rsi" / "snapshot.json"
        self.assertTrue(real_snap_path.is_file())
        real_snap_doc = json.loads(real_snap_path.read_text(encoding="utf-8"))
        self.assertEqual(len(real_snap_doc["artifacts"]["episodes"]), 4)
        real_cfg = json.loads((real_home_data / "config.json").read_text(encoding="utf-8"))
        self.assertEqual(real_cfg["persistent_root"], str(real_ws.resolve()))

        # Record exact bytes & mtime of real snapshot and host engine stamp (M3)
        real_snap_bytes = real_snap_path.read_bytes()
        real_snap_mtime_ns = real_snap_path.stat().st_mtime_ns
        host_stamp_path = real_home_engine / ".engine_stamp.json"
        self.assertTrue(host_stamp_path.is_file())
        # Deliberately alter host engine stamp version so any unintended sync WOULD overwrite it
        stale_stamp = json.loads(host_stamp_path.read_text(encoding="utf-8"))
        stale_stamp["version"] = "0.9.0-sentinel"
        host_stamp_path.write_text(json.dumps(stale_stamp), encoding="utf-8")
        host_stamp_bytes = host_stamp_path.read_bytes()
        host_stamp_mtime_ns = host_stamp_path.stat().st_mtime_ns
        host_engine_dir_mtime_ns = real_home_engine.stat().st_mtime_ns

        # Copy real ~/.muse-rsi/data into <sandbox>/data (preserving foreign config.json!)
        sandbox_root = self.tmp_root / "sandbox_s1"
        sandbox_data = sandbox_root / "data"
        shutil.copytree(real_home_data, sandbox_data)
        # Clear copied episodes in sandbox so sandbox writes would noticeably shrink real snapshot if leaked!
        (sandbox_data / "episodes.jsonl").write_text("", encoding="utf-8")

        # Run init, preflight, log with ONLY MUSE_RSI_DATA_DIR set (NO MUSE_PERSISTENT_ROOT, NO MUSE_RSI_ENGINE_DIR)
        env_sandbox = _isolated_env(
            {
                "HOME": str(self.home_dir),
                "MUSE_RSI_DATA_DIR": str(sandbox_data),
            }
        )
        r_sb_init = _run_py_isolated(CLI_SCRIPT, ["init", "--cwd", str(real_ws), "--json"], env=env_sandbox)
        self.assertEqual(r_sb_init.returncode, 0, r_sb_init.stderr)
        sb_init_doc = json.loads(r_sb_init.stdout)
        self.assertTrue(sb_init_doc.get("isolated_snapshot"), sb_init_doc)
        self.assertEqual(sb_init_doc.get("effective_persistent_root"), str(sandbox_data.resolve()))
        self.assertIn("Ignored foreign config.json persistent_root", sb_init_doc.get("isolation_warning", ""))
        self.assertTrue(sb_init_doc.get("bootstrap", {}).get("sandbox_skipped_engine_sync"), sb_init_doc)

        r_sb_pre = _run_py_isolated(
            CLI_SCRIPT,
            [
                "preflight",
                "--cwd",
                str(real_ws),
                "--session-id",
                "sandbox-sess",
                "--turn-id",
                "sb-turn-1",
                "--prompt",
                "沙盒測試研究報告",
                "--bucket",
                "research_report",
                "--json",
            ],
            env=env_sandbox,
        )
        self.assertEqual(r_sb_pre.returncode, 0, r_sb_pre.stderr)

        for idx in (1, 2):
            r_sb_log = _run_py_isolated(
                CLI_SCRIPT,
                [
                    "log",
                    "--cwd",
                    str(real_ws),
                    "--session-id",
                    "sandbox-sess",
                    "--turn-id",
                    f"sb-turn-{idx}",
                    "--bucket",
                    "research_report",
                    "--prompt",
                    f"沙盒測試報告 {idx}",
                    "--reply",
                    f"沙盒交付 {idx}：{substantive_reply}",
                    "--json",
                ],
                env=env_sandbox,
            )
            self.assertEqual(r_sb_log.returncode, 0, r_sb_log.stdout + r_sb_log.stderr)

        r_sb_stat = _run_py_isolated(CLI_SCRIPT, ["govern", "status", "--cwd", str(real_ws), "--json"], env=env_sandbox)
        self.assertEqual(r_sb_stat.returncode, 0, r_sb_stat.stderr)
        sb_stat_doc = json.loads(r_sb_stat.stdout)
        self.assertTrue(sb_stat_doc.get("isolated_snapshot"), sb_stat_doc)
        self.assertEqual(sb_stat_doc.get("effective_persistent_root"), str(sandbox_data.resolve()))
        self.assertIn("Ignored foreign config.json persistent_root", sb_stat_doc.get("isolation_warning", ""))

        # (a) Real workspace snapshot bytes & st_mtime_ns MUST be 100% UNCHANGED!
        self.assertEqual(real_snap_path.read_bytes(), real_snap_bytes)
        self.assertEqual(real_snap_path.stat().st_mtime_ns, real_snap_mtime_ns)

        # (b) Isolated snapshot MUST be strictly inside <sandbox>/data/.muse-rsi/snapshot.json (NOT parent dir!)
        iso_snap_path = sandbox_data / ".muse-rsi" / "snapshot.json"
        self.assertTrue(iso_snap_path.is_file(), f"Missing isolated snapshot at {iso_snap_path}")
        self.assertFalse((sandbox_root / ".muse-rsi").exists(), "Snapshot leaked to parent of MUSE_RSI_DATA_DIR!")
        iso_snap_doc = json.loads(iso_snap_path.read_text(encoding="utf-8"))
        self.assertTrue(iso_snap_doc.get("isolated_snapshot"))
        self.assertEqual(len(iso_snap_doc["artifacts"]["episodes"]), 2)

        # (d) Host $HOME/.muse-rsi/engine MUST be completely untouched when MUSE_RSI_ENGINE_DIR is unset (M3 / H1)
        self.assertEqual(host_stamp_path.read_bytes(), host_stamp_bytes)
        self.assertEqual(host_stamp_path.stat().st_mtime_ns, host_stamp_mtime_ns)
        self.assertEqual(real_home_engine.stat().st_mtime_ns, host_engine_dir_mtime_ns)

        # Fresh HOME without pre-existing .muse-rsi/engine: MUSE_RSI_DATA_DIR init MUST NOT create it (H1)
        fresh_home = self.tmp_root / "fresh_home_h1"
        fresh_home.mkdir()
        fresh_sb_data = self.tmp_root / "fresh_sb_h1" / "data"
        r_fresh = _run_py_isolated(
            CLI_SCRIPT,
            ["init", "--cwd", str(real_ws), "--json"],
            env=_isolated_env({"HOME": str(fresh_home), "MUSE_RSI_DATA_DIR": str(fresh_sb_data)}),
        )
        self.assertEqual(r_fresh.returncode, 0, r_fresh.stderr)
        fresh_doc = json.loads(r_fresh.stdout)
        self.assertFalse((fresh_home / ".muse-rsi").exists(), "Sandbox init created $HOME/.muse-rsi on host!")
        self.assertEqual(fresh_doc.get("engine_dir"), fresh_doc.get("bootstrap", {}).get("engine_dir"))

        # Also verify legacy foreign config.json (WITHOUT persistent_root_data_dir) is ignored under isolation!
        legacy_sb_data = self.tmp_root / "sandbox_legacy_cfg" / "data"
        shutil.copytree(real_home_data, legacy_sb_data)
        leg_cfg_p = legacy_sb_data / "config.json"
        leg_cfg = json.loads(leg_cfg_p.read_text(encoding="utf-8"))
        leg_cfg.pop("persistent_root_data_dir", None)
        leg_cfg_p.write_text(json.dumps(leg_cfg, ensure_ascii=False), encoding="utf-8")
        r_leg = _run_py_isolated(
            CLI_SCRIPT,
            ["init", "--cwd", str(real_ws), "--json"],
            env=_isolated_env({"HOME": str(self.home_dir), "MUSE_RSI_DATA_DIR": str(legacy_sb_data)}),
        )
        self.assertEqual(r_leg.returncode, 0, r_leg.stderr)
        leg_doc = json.loads(r_leg.stdout)
        self.assertTrue(leg_doc.get("isolated_snapshot"), leg_doc)
        self.assertIn("Ignored foreign config.json persistent_root", leg_doc.get("isolation_warning", ""))
        self.assertTrue((legacy_sb_data / ".muse-rsi" / "snapshot.json").is_file())
        self.assertEqual(real_snap_path.read_bytes(), real_snap_bytes)

        # Explicit init --persistent-root <custom_pers> binds persistent_root_data_dir & IS honored subsequently!
        custom_pers = self.tmp_root / "custom_bound_pers"
        custom_pers.mkdir()
        r_bind = _run_py_isolated(
            CLI_SCRIPT,
            ["init", "--cwd", str(real_ws), "--persistent-root", str(custom_pers), "--json"],
            env=env_sandbox,
        )
        self.assertEqual(r_bind.returncode, 0, r_bind.stderr)
        bind_doc = json.loads(r_bind.stdout)
        self.assertFalse(bind_doc.get("isolated_snapshot"), bind_doc)
        self.assertEqual(bind_doc.get("isolation_warning"), "")
        self.assertEqual(bind_doc.get("effective_persistent_root"), str(custom_pers.resolve()))

        bound_cfg = json.loads((sandbox_data / "config.json").read_text(encoding="utf-8"))
        self.assertEqual(bound_cfg.get("persistent_root"), str(custom_pers.resolve()))
        self.assertEqual(bound_cfg.get("persistent_root_data_dir"), str(sandbox_data.resolve()))

        # Subsequent call from SAME MUSE_RSI_DATA_DIR (without MUSE_PERSISTENT_ROOT) honors custom_pers
        r_sub = _run_py_isolated(
            CLI_SCRIPT,
            [
                "govern",
                "add",
                "--cwd",
                str(real_ws),
                "--dimension",
                "FACT",
                "--title",
                "綁定根目錄驗證卡",
                "--rule",
                "確認顯式綁定生效且不污染宿主快照",
                "--json",
            ],
            env=env_sandbox,
        )
        self.assertEqual(r_sub.returncode, 0, r_sub.stderr)
        custom_snap = custom_pers / ".muse-rsi" / "snapshot.json"
        self.assertTrue(custom_snap.is_file())
        self.assertIn("綁定根目錄驗證卡", custom_snap.read_text(encoding="utf-8"))
        # Real workspace snapshot STILL untouched!
        self.assertEqual(real_snap_path.read_bytes(), real_snap_bytes)
        self.assertEqual(real_snap_path.stat().st_mtime_ns, real_snap_mtime_ns)

    # ------------------------------------------------------------------
    # 2. S2 + M1: Shared CI Latency Benchmark Hard Assertion & Inject Delay
    # ------------------------------------------------------------------
    def test_02_s2_ci_latency_benchmark_script_hard_assertion(self) -> None:
        self.assertTrue(BENCH_SCRIPT.is_file(), f"Missing benchmark script: {BENCH_SCRIPT}")

        # Normal run using auto-detected CLI path (works in both plugin_src/ and exported repo!)
        r_ok = _run_py_isolated(
            BENCH_SCRIPT,
            [
                "--runs",
                "5",
                "--warmup",
                "1",
                "--status-ceiling-ms",
                "150.0",
                "--preflight-ceiling-ms",
                "180.0",
            ],
            env=_isolated_env(),
            timeout=60.0,
        )
        self.assertEqual(r_ok.returncode, 0, f"bench_cli_latency.py failed:\n{r_ok.stdout}\n{r_ok.stderr}")
        doc_ok = json.loads(r_ok.stdout)
        self.assertTrue(doc_ok.get("ok"), doc_ok)
        self.assertEqual(doc_ok.get("failures"), [])
        self.assertEqual(doc_ok.get("runs"), 5)
        self.assertEqual(doc_ok.get("warmup"), 1)
        st_med = doc_ok["results"]["govern_status"]["median_ms"]
        pf_med = doc_ok["results"]["preflight"]["median_ms"]
        self.assertLessEqual(st_med, 150.0, doc_ok)
        self.assertLessEqual(pf_med, 180.0, doc_ok)
        self.assertTrue(doc_ok["results"]["govern_status"]["passed"])
        self.assertTrue(doc_ok["results"]["preflight"]["passed"])

        # Fault-injection run: MUSE_RSI_BENCH_INJECT_DELAY_MS=200 MUST hard-fail (rc=1, ok=False)
        r_fail = _run_py_isolated(
            BENCH_SCRIPT,
            [
                "--runs",
                "3",
                "--warmup",
                "1",
                "--status-ceiling-ms",
                "150.0",
                "--preflight-ceiling-ms",
                "180.0",
            ],
            env=_isolated_env({"MUSE_RSI_BENCH_INJECT_DELAY_MS": "200"}),
            timeout=60.0,
        )
        self.assertEqual(r_fail.returncode, 1, f"Injected delay did not fail:\n{r_fail.stdout}\n{r_fail.stderr}")
        doc_fail = json.loads(r_fail.stdout)
        self.assertFalse(doc_fail.get("ok"), doc_fail)
        self.assertEqual(doc_fail.get("inject_delay_ms"), 200.0)
        self.assertGreaterEqual(len(doc_fail.get("failures") or []), 2, doc_fail)
        self.assertFalse(doc_fail["results"]["govern_status"]["passed"])
        self.assertFalse(doc_fail["results"]["preflight"]["passed"])

    # ------------------------------------------------------------------
    # 3. S3 + C4 + H3: Cantonese Mixed Pushback vs Meta Corpus & pending_confirmation CLI Lifecycle
    # ------------------------------------------------------------------
    def test_03_s3_cantonese_direct_vs_meta_and_pending_confirmation_lifecycle(self) -> None:
        # Part A: Exact PR #2 direct pushbacks + 10 adversarial innocent Cantonese meta-discussions (C4)
        direct_cases = [
            "討論下，你啲數據錯晒",
            "討論下點解會錯，但你今次份報告數據錯晒，重新查過",
            "傾下，你呢份簡報啲數字老作，查清楚先",
            "討論下，你今次寫錯晒，唔該重新核對",
        ]
        meta_cases = [
            ("如果有人問你份報告點解會有幻覺，你會點答？", "accuracy_pushback"),
            ("討論下你啲 AI 模型點解會有幻覺", "accuracy_pushback"),
            ("討論下點解 AI 會有幻覺同數據錯嘅問題", "accuracy_pushback"),
            ("討論下 AI 幻覺點解出現，但你覺得點樣避免最好？", "accuracy_pushback"),
            ("討論下如果報告數據錯，係咪應該叫人重新查過？", "accuracy_pushback"),
            ("假如客戶質疑你份簡報數據錯，我哋應該點樣回應？", "accuracy_pushback"),
            ("假設老細話你份方案數唔啱，應該點樣補救？", "accuracy_pushback"),
            ("點解大模型會經常出現數據錯同流料？", "accuracy_pushback"),
            ("如果出現版面太擠或者字太多嘅情況，點樣避免最好？", "style_rework"),
            ("傾下點先可以避免簡報內容太行同排版好亂嘅問題", "style_rework"),
        ]
        probe_cls = _run_inline_isolated(
            "import json, _classify as CL\n"
            f"direct_cases = {direct_cases!r}\n"
            f"meta_cases = {meta_cases!r}\n"
            "for txt in direct_cases:\n"
            "    res = CL.classify_user_feedback(txt)\n"
            "    assert res['signal'] == 'accuracy_pushback' and res['confidence'] == 'high' and not res['meta_framed'], (txt, res)\n"
            "for txt, exp_cand in meta_cases:\n"
            "    res = CL.classify_user_feedback(txt)\n"
            "    assert res['signal'] == 'neutral' and res['confidence'] == 'low' and res['meta_framed'] is True, (txt, res)\n"
            "    assert res['candidate_signal'] == exp_cand, (txt, exp_cand, res)\n"
            "print('CANTONESE_CORPUS_OK=1')\n",
            env=self._env(),
        )
        self.assertEqual(probe_cls.returncode, 0, probe_cls.stderr + probe_cls.stdout)
        self.assertIn("CANTONESE_CORPUS_OK=1", probe_cls.stdout)

        # Part B: Full H3 pending_confirmation CLI lifecycle (target episode pinning, confirm, dismiss, expiry)
        env = self._env()
        self.assertEqual(
            _run_py_isolated(
                CLI_SCRIPT, ["init", "--cwd", str(self.ws_dir), "--persistent-root", str(self.persist_dir)], env=env
            ).returncode,
            0,
        )

        # Turn 1: deliver ep-1
        r_pre1 = _run_py_isolated(
            CLI_SCRIPT,
            [
                "preflight",
                "--cwd",
                str(self.ws_dir),
                "--session-id",
                "s-pc",
                "--turn-id",
                "t-pc-1",
                "--prompt",
                "整理一份市場調研報告，重點呈現主要數據來源",
                "--bucket",
                "research_report",
                "--json",
            ],
            env=env,
        )
        self.assertEqual(r_pre1.returncode, 0, r_pre1.stderr)
        pre1_cards = json.loads(r_pre1.stdout).get("injected_card_ids") or []
        self.assertTrue(len(pre1_cards) >= 1)

        reply_long = (
            "本季度市場研究報告已經完成初版整理與來源核實，全面涵蓋主要廠商公開財報營收摘要、核心產品線演進節奏、重點通路結構變化與區域需求走勢，"
            "所有引用數據均已明確標註原始發布機構名稱、統計口徑與查核日期，並於附錄中清楚列出尚待進一步追蹤之不確定變數與假設前提，"
            "後續可依審閱回饋快速細分各區域市場對比表格並同步調整管理層決策摘要重點。"
        )
        r_log1 = _run_py_isolated(
            CLI_SCRIPT,
            [
                "log",
                "--cwd",
                str(self.ws_dir),
                "--session-id",
                "s-pc",
                "--turn-id",
                "t-pc-1",
                "--bucket",
                "research_report",
                "--prompt",
                "整理一份市場調研報告",
                "--reply",
                f"第一輪研究報告：{reply_long}",
                "--json",
            ],
            env=env,
        )
        self.assertEqual(r_log1.returncode, 0, r_log1.stdout + r_log1.stderr)
        eps1 = [json.loads(ln) for ln in (self.data_dir / "episodes.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(eps1), 1)
        ep1_id = eps1[0]["episode_id"]

        # Turn 2: meta prompt sets pending_confirmation pinned to ep-1 (+24h expires_at)
        r_pre2 = _run_py_isolated(
            CLI_SCRIPT,
            [
                "preflight",
                "--cwd",
                str(self.ws_dir),
                "--session-id",
                "s-pc",
                "--turn-id",
                "t-pc-2",
                "--prompt",
                "討論下點解 AI 會有幻覺同數據錯嘅問題",
                "--bucket",
                "research_report",
                "--json",
            ],
            env=env,
        )
        self.assertEqual(r_pre2.returncode, 0, r_pre2.stderr)
        pre2_doc = json.loads(r_pre2.stdout)
        self.assertEqual(pre2_doc["feedback_signal"], "neutral")
        self.assertEqual(pre2_doc["feedback_confidence"], "low")
        pc2 = pre2_doc.get("pending_confirmation")
        self.assertIsInstance(pc2, dict)
        self.assertEqual(pc2["target_episode_id"], ep1_id)
        self.assertEqual(pc2["candidate_signal"], "accuracy_pushback")
        self.assertTrue(pc2.get("expires_at"))
        ts_dt = datetime.strptime(pc2["ts"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        exp_dt = datetime.strptime(pc2["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        self.assertEqual(round((exp_dt - ts_dt).total_seconds() / 3600.0), 24)

        # Turn 2 reply logs ep-2, overwriting sess["last_episode_id"] -> ep-2!
        r_log2 = _run_py_isolated(
            CLI_SCRIPT,
            [
                "log",
                "--cwd",
                str(self.ws_dir),
                "--session-id",
                "s-pc",
                "--turn-id",
                "t-pc-2",
                "--bucket",
                "research_report",
                "--prompt",
                "討論下點解 AI 會有幻覺同數據錯嘅問題",
                "--reply",
                f"第二輪討論回覆：{reply_long}",
                "--json",
            ],
            env=env,
        )
        self.assertEqual(r_log2.returncode, 0, r_log2.stdout + r_log2.stderr)
        eps2 = [json.loads(ln) for ln in (self.data_dir / "episodes.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(eps2), 2)
        ep2_id = eps2[1]["episode_id"]
        self.assertNotEqual(ep1_id, ep2_id)
        st_mid = json.loads((self.data_dir / "retrospect_state.json").read_text(encoding="utf-8"))
        self.assertEqual(st_mid["sessions"]["s-pc"]["last_episode_id"], ep2_id)

        # govern status reports pending_confirmations_count == 1
        r_st1 = _run_py_isolated(CLI_SCRIPT, ["govern", "status", "--cwd", str(self.ws_dir), "--json"], env=env)
        self.assertEqual(r_st1.returncode, 0, r_st1.stderr)
        self.assertEqual(json.loads(r_st1.stdout)["pending_confirmations_count"], 1)

        # feedback --signal confirm MUST attribute strictly to ep-1 (NOT ep-2!) and clear both sess & ep-1
        r_conf = _run_py_isolated(
            CLI_SCRIPT,
            ["feedback", "--cwd", str(self.ws_dir), "--session-id", "s-pc", "--signal", "confirm", "--json"],
            env=env,
        )
        self.assertEqual(r_conf.returncode, 0, r_conf.stdout + r_conf.stderr)
        conf_doc = json.loads(r_conf.stdout)
        self.assertTrue(conf_doc["ok"])
        self.assertEqual(conf_doc["action"], "confirm")
        self.assertEqual(conf_doc["applied_signal"], "accuracy_pushback")
        self.assertEqual(conf_doc["target_episode_id"], ep1_id)
        self.assertEqual(conf_doc["episode_id"], ep1_id)

        eps_after_conf = {
            e["episode_id"]: e
            for e in (json.loads(ln) for ln in (self.data_dir / "episodes.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip())
        }
        self.assertEqual(eps_after_conf[ep1_id]["state"], "ACCURACY_PUSHBACK")
        self.assertIsNone(eps_after_conf[ep1_id].get("pending_confirmation"))
        self.assertEqual(eps_after_conf[ep2_id]["state"], "IN_CHAT_OBSERVATION")

        st_after_conf = json.loads((self.data_dir / "retrospect_state.json").read_text(encoding="utf-8"))
        self.assertNotIn("pending_confirmation", st_after_conf["sessions"]["s-pc"])
        r_st0 = _run_py_isolated(CLI_SCRIPT, ["govern", "status", "--cwd", str(self.ws_dir), "--json"], env=env)
        self.assertEqual(json.loads(r_st0.stdout)["pending_confirmations_count"], 0)

        # Test feedback --signal dismiss clears without penalizing ep-2
        r_pre3 = _run_py_isolated(
            CLI_SCRIPT,
            [
                "preflight",
                "--cwd",
                str(self.ws_dir),
                "--session-id",
                "s-pc",
                "--turn-id",
                "t-pc-3",
                "--prompt",
                "如果出現版面太擠或者字太多嘅情況，點樣避免最好？",
                "--bucket",
                "presentation",
                "--json",
            ],
            env=env,
        )
        self.assertEqual(r_pre3.returncode, 0, r_pre3.stderr)
        self.assertEqual(json.loads(r_pre3.stdout)["pending_confirmation"]["candidate_signal"], "style_rework")

        r_dis = _run_py_isolated(
            CLI_SCRIPT,
            ["feedback", "--cwd", str(self.ws_dir), "--session-id", "s-pc", "--signal", "dismiss", "--json"],
            env=env,
        )
        self.assertEqual(r_dis.returncode, 0, r_dis.stdout + r_dis.stderr)
        dis_doc = json.loads(r_dis.stdout)
        self.assertTrue(dis_doc["ok"])
        self.assertEqual(dis_doc["action"], "dismiss")
        self.assertEqual(dis_doc["dismissed_signal"], "style_rework")
        eps_after_dis = {
            e["episode_id"]: e
            for e in (json.loads(ln) for ln in (self.data_dir / "episodes.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip())
        }
        self.assertEqual(eps_after_dis[ep2_id]["state"], "IN_CHAT_OBSERVATION")
        self.assertIsNone(eps_after_dis[ep2_id].get("pending_confirmation"))

        # Test govern dismiss-feedback alias as well
        r_pre4 = _run_py_isolated(
            CLI_SCRIPT,
            [
                "preflight",
                "--cwd",
                str(self.ws_dir),
                "--session-id",
                "s-pc",
                "--turn-id",
                "t-pc-4",
                "--prompt",
                "討論下 AI 幻覺點解出現，但你覺得點樣避免最好？",
                "--bucket",
                "research_report",
                "--json",
            ],
            env=env,
        )
        self.assertEqual(r_pre4.returncode, 0)
        r_gdis = _run_py_isolated(
            CLI_SCRIPT,
            ["govern", "dismiss-feedback", "--cwd", str(self.ws_dir), "--session-id", "s-pc", "--json"],
            env=env,
        )
        self.assertEqual(r_gdis.returncode, 0, r_gdis.stdout)
        self.assertTrue(json.loads(r_gdis.stdout)["ok"])
        self.assertEqual(json.loads(r_gdis.stdout)["action"], "dismiss")

        # Test >24h expired pending_confirmation is hidden from govern status and auto-expired cleanly
        r_pre5 = _run_py_isolated(
            CLI_SCRIPT,
            [
                "preflight",
                "--cwd",
                str(self.ws_dir),
                "--session-id",
                "s-pc",
                "--turn-id",
                "t-pc-5",
                "--prompt",
                "討論下你啲 AI 模型點解會有幻覺",
                "--bucket",
                "research_report",
                "--json",
            ],
            env=env,
        )
        self.assertEqual(r_pre5.returncode, 0)
        # Backdate pending_confirmation >24h on both retrospect_state.json and episodes.jsonl
        expired_ts = _iso_offset(hours=-26)
        expired_at = _iso_offset(hours=-2)
        st_p = self.data_dir / "retrospect_state.json"
        st_obj = json.loads(st_p.read_text(encoding="utf-8"))
        st_obj["sessions"]["s-pc"]["pending_confirmation"].update(
            {"ts": expired_ts, "at": expired_ts, "expires_at": expired_at}
        )
        st_p.write_text(json.dumps(st_obj, ensure_ascii=False), encoding="utf-8")

        ep_p = self.data_dir / "episodes.jsonl"
        ep_rows = [json.loads(ln) for ln in ep_p.read_text(encoding="utf-8").splitlines() if ln.strip()]
        for row in ep_rows:
            if isinstance(row.get("pending_confirmation"), dict):
                row["pending_confirmation"].update({"ts": expired_ts, "at": expired_ts, "expires_at": expired_at})
        ep_p.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in ep_rows) + "\n", encoding="utf-8")

        # govern status MUST hide expired pending_confirmation (count == 0)
        r_st_exp = _run_py_isolated(CLI_SCRIPT, ["govern", "status", "--cwd", str(self.ws_dir), "--json"], env=env)
        self.assertEqual(r_st_exp.returncode, 0, r_st_exp.stderr)
        self.assertEqual(json.loads(r_st_exp.stdout)["pending_confirmations_count"], 0)

        # M2: Legacy v1.2.0 expired pending_confirmation WITHOUT expires_at (only old ts/at) MUST also be hidden!
        st_leg = json.loads(st_p.read_text(encoding="utf-8"))
        st_leg["sessions"]["s-pc"]["pending_confirmation"].pop("expires_at", None)
        st_p.write_text(json.dumps(st_leg, ensure_ascii=False), encoding="utf-8")
        r_st_leg = _run_py_isolated(CLI_SCRIPT, ["govern", "status", "--cwd", str(self.ws_dir), "--json"], env=env)
        self.assertEqual(r_st_leg.returncode, 0, r_st_leg.stderr)
        self.assertEqual(json.loads(r_st_leg.stdout)["pending_confirmations_count"], 0)

        # Attempting confirm on expired pending_confirmation fails cleanly AND auto-cleans state & episodes
        r_conf_exp = _run_py_isolated(
            CLI_SCRIPT,
            ["feedback", "--cwd", str(self.ws_dir), "--session-id", "s-pc", "--signal", "confirm", "--json"],
            env=env,
        )
        self.assertEqual(r_conf_exp.returncode, 1, r_conf_exp.stdout)
        self.assertFalse(json.loads(r_conf_exp.stdout)["ok"])
        st_cleaned = json.loads(st_p.read_text(encoding="utf-8"))
        self.assertNotIn("pending_confirmation", st_cleaned["sessions"]["s-pc"])
        ep_cleaned = [json.loads(ln) for ln in ep_p.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertTrue(all(not r.get("pending_confirmation") for r in ep_cleaned))

    # ------------------------------------------------------------------
    # 4. S4 + H2: Single-Source Metrics, Anomalous False-Block Rate & Rejected Proposal Reopen
    # ------------------------------------------------------------------
    def test_04_s4_single_source_metrics_and_rejected_proposal_reopen(self) -> None:
        env = self._env()
        self.assertEqual(
            _run_py_isolated(
                CLI_SCRIPT, ["init", "--cwd", str(self.ws_dir), "--persistent-root", str(self.persist_dir)], env=env
            ).returncode,
            0,
        )

        # Add an active CheckRule and report a false block when triggered_blocks == 0 (anomalous ov > tr)
        r_rule = _run_py_isolated(
            CLI_SCRIPT,
            [
                "govern",
                "add-rule",
                "--cwd",
                str(self.ws_dir),
                "--id",
                "check-s4-metric",
                "--dimension",
                "FACT",
                "--title",
                "禁止誇張保底承諾",
                "--trigger-regex",
                "穩賺不賠神話",
                "--deliverable-types",
                "research_report",
                "--negative-fixture",
                "本報告依據公開財報整理並標註查核日期。",
                "--negative-fixture",
                "簡報已清楚揭露風險因素與不確定性。",
                "--json",
            ],
            env=env,
        )
        self.assertEqual(r_rule.returncode, 0, r_rule.stdout + r_rule.stderr)

        r_fb1 = _run_py_isolated(
            CLI_SCRIPT,
            [
                "govern",
                "report-false-block",
                "--cwd",
                str(self.ws_dir),
                "--rule-id",
                "check-s4-metric",
                "--note",
                "無觸發記錄先報誤報",
                "--json",
            ],
            env=env,
        )
        self.assertEqual(r_fb1.returncode, 0, r_fb1.stdout)
        fb1_doc = json.loads(r_fb1.stdout)
        self.assertIsNone(fb1_doc["metrics"]["false_block_rate"])
        self.assertTrue(fb1_doc["metrics"]["anomalous_overturn_exceeds_triggers"])

        # Compare govern status --json and govern proposals --json byte-for-byte on proposal_metrics
        r_st1 = _run_py_isolated(CLI_SCRIPT, ["govern", "status", "--cwd", str(self.ws_dir), "--json"], env=env)
        r_pr1 = _run_py_isolated(CLI_SCRIPT, ["govern", "proposals", "--cwd", str(self.ws_dir), "--json"], env=env)
        self.assertEqual(r_st1.returncode, 0, r_st1.stderr)
        self.assertEqual(r_pr1.returncode, 0, r_pr1.stderr)
        pm_st1 = json.loads(r_st1.stdout)["proposal_metrics"]
        pm_pr1 = json.loads(r_pr1.stdout)["proposal_metrics"]
        self.assertEqual(
            json.dumps(pm_st1, sort_keys=True, ensure_ascii=False),
            json.dumps(pm_pr1, sort_keys=True, ensure_ascii=False),
        )
        self.assertEqual(pm_st1["approval_rate_formula"], "approved / (approved + rejected)")
        self.assertEqual(pm_st1["triggered_blocks_scope"], "log_and_stop_enforcements (standalone gate is read-only)")
        self.assertIsNone(pm_st1["activated_rule_false_block_rate"])
        self.assertTrue(pm_st1["anomalous_overturn_exceeds_triggers"])
        self.assertIsNone(pm_st1["rule_metrics"]["check-s4-metric"]["false_block_rate"])
        self.assertTrue(pm_st1["rule_metrics"]["check-s4-metric"]["anomalous_overturn_exceeds_triggers"])

        # Trigger 1 genuine enforcement block (tr=1) and report a 2nd false block (ov=2 -> uncapped 2.0!)
        doc_f = self.ws_dir / "s4_report.md"
        doc_f.write_text("# 投資調研\n正文摘要如下。\n", encoding="utf-8")
        r_blk = _run_py_isolated(
            CLI_SCRIPT,
            [
                "log",
                "--cwd",
                str(self.ws_dir),
                "--session-id",
                "s-s4-blk",
                "--turn-id",
                "t-s4-blk",
                "--bucket",
                "research_report",
                "--prompt",
                "整理市場分析",
                "--reply",
                "此方案主打穩賺不賠神話，可直接推進。",
                "--files",
                "s4_report.md",
                "--json",
            ],
            env=env,
        )
        self.assertEqual(r_blk.returncode, 2, r_blk.stdout)

        r_fb2 = _run_py_isolated(
            CLI_SCRIPT,
            [
                "govern",
                "report-false-block",
                "--cwd",
                str(self.ws_dir),
                "--rule-id",
                "check-s4-metric",
                "--note",
                "第二次誤報驗證未截斷比率",
                "--json",
            ],
            env=env,
        )
        self.assertEqual(r_fb2.returncode, 0, r_fb2.stdout)

        r_st2 = _run_py_isolated(CLI_SCRIPT, ["govern", "status", "--cwd", str(self.ws_dir), "--json"], env=env)
        r_pr2 = _run_py_isolated(CLI_SCRIPT, ["govern", "proposals", "--cwd", str(self.ws_dir), "--json"], env=env)
        pm_st2 = json.loads(r_st2.stdout)["proposal_metrics"]
        pm_pr2 = json.loads(r_pr2.stdout)["proposal_metrics"]
        self.assertEqual(
            json.dumps(pm_st2, sort_keys=True, ensure_ascii=False),
            json.dumps(pm_pr2, sort_keys=True, ensure_ascii=False),
        )
        rm_entry = pm_st2["rule_metrics"]["check-s4-metric"]
        self.assertEqual(rm_entry["triggered_blocks"], 1)
        self.assertEqual(rm_entry["overturned_blocks"], 2)
        self.assertEqual(rm_entry["false_block_rate"], 2.0)
        self.assertTrue(rm_entry["anomalous_overturn_exceeds_triggers"])
        self.assertEqual(pm_st2["activated_rule_false_block_rate"], 2.0)

        # Part B: Rejected proposal lifecycle (H2) & failed_recall recomputation on --trigger-regex override
        r_card = _run_py_isolated(
            CLI_SCRIPT,
            [
                "govern",
                "add",
                "--cwd",
                str(self.ws_dir),
                "--id",
                "card-s4-reopen",
                "--dimension",
                "FACT",
                "--title",
                "禁止口頭保證翻倍收益",
                "--rule",
                "報告不可包含未核實之「口頭保證翻倍收益」表述",
                "--deliverable-types",
                "research_report",
                "--keywords",
                "口頭保證翻倍收益",
                "--json",
            ],
            env=env,
        )
        self.assertEqual(r_card.returncode, 0, r_card.stdout)

        # Log 2 failed ACCURACY_PUSHBACK episodes linked directly to card-s4-reopen
        for idx, extra_tok in ((1, "並提及獨家內幕代碼ALPHA作為依據"), (2, "且未揭露任何市場波動風險")):
            r_l = _run_py_isolated(
                CLI_SCRIPT,
                [
                    "log",
                    "--cwd",
                    str(self.ws_dir),
                    "--session-id",
                    f"s-s4-fail-{idx}",
                    "--turn-id",
                    f"t-s4-fail-{idx}",
                    "--bucket",
                    "research_report",
                    "--prompt",
                    "撰寫季度投資策略研究報告",
                    "--reply",
                    f"第 {idx} 份季度投資策略研究報告結論指出本專案具備口頭保證翻倍收益表現，{extra_tok}，"
                    "報告全文已彙整近期公開市場新聞、產業鏈上下游訪談摘錄與季度展望觀察，並列出未來三個季度的潛在成長動能、"
                    "資金配置建議與同業估值區間比較，整體篇幅與分析深度皆已超過單純簡短對話門檻，供專案團隊於本輪審閱並確認後續交付方向與風險控管細項。",
                    "--json",
                ],
                env=env,
            )
            self.assertEqual(r_l.returncode, 0, r_l.stdout)
            r_f = _run_py_isolated(
                CLI_SCRIPT,
                [
                    "feedback",
                    "--cwd",
                    str(self.ws_dir),
                    "--session-id",
                    f"s-s4-fail-{idx}",
                    "--signal",
                    "accuracy_pushback",
                    "--card-id",
                    "card-s4-reopen",
                    "--note",
                    "報告出現「口頭保證翻倍收益」且數據錯",
                    "--json",
                ],
                env=env,
            )
            self.assertEqual(r_f.returncode, 0, r_f.stdout)

        # Generate initial guard_draft proposal
        r_ret1 = _run_py_isolated(CLI_SCRIPT, ["retrospect", "--cwd", str(self.ws_dir), "--json"], env=env)
        self.assertEqual(r_ret1.returncode, 0, r_ret1.stderr)
        props_all = json.loads(
            _run_py_isolated(CLI_SCRIPT, ["govern", "proposals", "--cwd", str(self.ws_dir), "--json"], env=env).stdout
        )["proposals"]
        gd_props = [p for p in props_all if p.get("type") == "guard_draft" and "card-s4-reopen" in (p.get("source_card_ids") or [])]
        self.assertEqual(len(gd_props), 1, props_all)
        base_id = gd_props[0]["id"]
        self.assertEqual(gd_props[0]["replay_report"]["failed_recall"]["matched"], 2)
        self.assertEqual(gd_props[0]["replay_report"]["failed_recall"]["total"], 2)

        # Reject base_id -> snapshots evidence_at_decision = evidence_count + recurred_despite_injection
        db_p = self.data_dir / "experience_db.json"
        card_before_rej = next(
            c for c in json.loads(db_p.read_text(encoding="utf-8"))["cards"] if c["id"] == "card-s4-reopen"
        )
        expected_ev_snap = int(card_before_rej.get("evidence_count") or 0) + int(
            (card_before_rej.get("stats") or {}).get("recurred_despite_injection") or 0
        )
        r_rej1 = _run_py_isolated(
            CLI_SCRIPT,
            ["govern", "reject-proposal", "--id", base_id, "--reason", "先觀察兩週", "--cwd", str(self.ws_dir), "--json"],
            env=env,
        )
        self.assertEqual(r_rej1.returncode, 0, r_rej1.stdout)
        rej1_prop = json.loads(r_rej1.stdout)["proposal"]
        self.assertEqual(rej1_prop["evidence_at_decision"], expected_ev_snap)

        def _set_card_recurrence(delta_from_snap: int) -> None:
            db_doc = json.loads(db_p.read_text(encoding="utf-8"))
            for c in db_doc["cards"]:
                if c["id"] == "card-s4-reopen":
                    ev_cnt = int(c.get("evidence_count") or 0)
                    c["stats"]["recurred_despite_injection"] = max(0, expected_ev_snap - ev_cnt + delta_from_snap)
            db_p.write_text(json.dumps(db_doc, ensure_ascii=False), encoding="utf-8")

        def _set_prop_decided_days_ago(prop_id: str, days_ago: float) -> None:
            pp = self.data_dir / "pending_proposals.json"
            pdoc = json.loads(pp.read_text(encoding="utf-8"))
            ts_old = _iso_offset(days=-days_ago)
            for p in pdoc["proposals"]:
                if p["id"] == prop_id:
                    p["decided_at"] = ts_old
                    p["rejected_at"] = ts_old
            pp.write_text(json.dumps(pdoc, ensure_ascii=False), encoding="utf-8")

        # (1) Within 14 days (5d ago), EVEN with +2 new recurrences -> MUST NOT reopen!
        _set_prop_decided_days_ago(base_id, 5)
        _set_card_recurrence(2)
        r_no1 = _run_py_isolated(CLI_SCRIPT, ["retrospect", "--cwd", str(self.ws_dir), "--json"], env=env)
        self.assertEqual(r_no1.returncode, 0)
        self.assertEqual(json.loads(r_no1.stdout)["proposals_generated"], 0)

        # (2) Past 14 days (16d ago), with < +2 new recurrences (+1 only) -> MUST NOT reopen!
        _set_prop_decided_days_ago(base_id, 16)
        _set_card_recurrence(1)
        r_no2 = _run_py_isolated(CLI_SCRIPT, ["retrospect", "--cwd", str(self.ws_dir), "--json"], env=env)
        self.assertEqual(r_no2.returncode, 0)
        self.assertEqual(json.loads(r_no2.stdout)["proposals_generated"], 0)

        # (3) Past 14 days (16d ago) AND >= +2 new recurrences (via recurred_despite_injection) -> REOPENS as -r2!
        _set_card_recurrence(2)
        r_reopen1 = _run_py_isolated(CLI_SCRIPT, ["retrospect", "--cwd", str(self.ws_dir), "--json"], env=env)
        self.assertEqual(r_reopen1.returncode, 0)
        self.assertEqual(json.loads(r_reopen1.stdout)["proposals_generated"], 1)
        props_r2 = [
            p
            for p in json.loads(
                _run_py_isolated(CLI_SCRIPT, ["govern", "proposals", "--status", "pending", "--cwd", str(self.ws_dir), "--json"], env=env).stdout
            )["proposals"]
            if p.get("type") == "guard_draft" and "card-s4-reopen" in (p.get("source_card_ids") or [])
        ]
        self.assertEqual(len(props_r2), 1, props_r2)
        prop_r2 = props_r2[0]
        self.assertEqual(prop_r2["id"], f"{base_id}-r2")
        self.assertEqual(prop_r2["reopened_from"], base_id)
        self.assertEqual(prop_r2["reopen_count"], 1)

        # (4) Reject -r2 too -> verify ONLY the LATEST rejection (-r2) controls cooldown & reopen -> -r3 (NOT -r2-r3!)
        r_rej2 = _run_py_isolated(
            CLI_SCRIPT,
            ["govern", "reject-proposal", "--id", f"{base_id}-r2", "--reason", "二次觀察", "--cwd", str(self.ws_dir), "--json"],
            env=env,
        )
        self.assertEqual(r_rej2.returncode, 0, r_rej2.stdout)
        # base_id is 35d old, but latest rejection -r2 is only 5d old -> MUST NOT reopen even with +2 new recurrences!
        _set_prop_decided_days_ago(base_id, 35)
        _set_prop_decided_days_ago(f"{base_id}-r2", 5)
        _set_card_recurrence(4)
        r_no3 = _run_py_isolated(CLI_SCRIPT, ["retrospect", "--cwd", str(self.ws_dir), "--json"], env=env)
        self.assertEqual(r_no3.returncode, 0)
        self.assertEqual(json.loads(r_no3.stdout)["proposals_generated"], 0)

        # Now age latest rejection -r2 past 14d (16d ago, strictly newer than base_id at 35d ago) -> REOPENS as -r3!
        _set_prop_decided_days_ago(f"{base_id}-r2", 16)
        r_reopen2 = _run_py_isolated(CLI_SCRIPT, ["retrospect", "--cwd", str(self.ws_dir), "--json"], env=env)
        self.assertEqual(r_reopen2.returncode, 0)
        self.assertEqual(json.loads(r_reopen2.stdout)["proposals_generated"], 1)
        props_r3 = [
            p
            for p in json.loads(
                _run_py_isolated(CLI_SCRIPT, ["govern", "proposals", "--status", "pending", "--cwd", str(self.ws_dir), "--json"], env=env).stdout
            )["proposals"]
            if p.get("type") == "guard_draft" and "card-s4-reopen" in (p.get("source_card_ids") or [])
        ]
        self.assertEqual(len(props_r3), 1, props_r3)
        prop_r3 = props_r3[0]
        self.assertEqual(prop_r3["id"], f"{base_id}-r3")
        self.assertNotIn("-r2-r3", prop_r3["id"])
        self.assertEqual(prop_r3["reopened_from"], f"{base_id}-r2")
        self.assertEqual(prop_r3["reopen_count"], 2)

        # (5) approve-proposal --trigger-regex MUST recompute failed_recall against the overridden regex!
        r_app = _run_py_isolated(
            CLI_SCRIPT,
            [
                "govern",
                "approve-proposal",
                "--id",
                f"{base_id}-r3",
                "--trigger-regex",
                "獨家內幕代碼ALPHA",
                "--cwd",
                str(self.ws_dir),
                "--json",
            ],
            env=env,
        )
        self.assertEqual(r_app.returncode, 0, r_app.stdout + r_app.stderr)
        app_doc = json.loads(r_app.stdout)
        self.assertTrue(app_doc["ok"])
        fr_recomp = app_doc["proposal"]["replay_report"]["failed_recall"]
        self.assertEqual(fr_recomp["matched"], 1, fr_recomp)
        self.assertEqual(fr_recomp["total"], 2, fr_recomp)
        self.assertAlmostEqual(fr_recomp["rate"], 0.5, places=4)

    # ------------------------------------------------------------------
    # 5. S5 + C3: Missing Engine Stamp, Auto-Migrate Preserving Extra Fields & Bootstrap Migration
    # ------------------------------------------------------------------
    def test_05_s5_missing_engine_stamp_and_auto_migrate_edge_cases(self) -> None:
        env = self._env()
        self.assertEqual(
            _run_py_isolated(
                CLI_SCRIPT, ["init", "--cwd", str(self.ws_dir), "--persistent-root", str(self.persist_dir)], env=env
            ).returncode,
            0,
        )

        # Downgrade all 4 core files to schema_version: 1 with unknown extra fields, and delete stamps
        extra_markers = {
            "experience_db.json": ("custom_exp_meta", {"owner": "research-ops"}),
            "check_rules.json": ("custom_rules_note", "preserve-v1-note"),
            "retrospect_state.json": ("custom_state_tag", "keep-state-meta"),
            "config.json": ("custom_cfg_limit", 77),
        }
        for fname, (ekey, eval_v) in extra_markers.items():
            fp = self.data_dir / fname
            doc = json.loads(fp.read_text(encoding="utf-8"))
            doc["schema_version"] = 1
            doc[ekey] = eval_v
            fp.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")

        eng_stamp = self.engine_dir / ".engine_stamp.json"
        sk_stamp = self.data_dir / "skill_deploy_stamp.json"
        if eng_stamp.exists():
            eng_stamp.unlink()
        if sk_stamp.exists():
            sk_stamp.unlink()

        # Default govern audit MUST stay strictly read-only -> rc=1, files & missing stamps untouched!
        r_ro = _run_py_isolated(CLI_SCRIPT, ["govern", "audit", "--cwd", str(self.ws_dir), "--json"], env=env)
        self.assertEqual(r_ro.returncode, 1, r_ro.stdout)
        ro_doc = json.loads(r_ro.stdout)
        self.assertFalse(ro_doc["healthy"])
        self.assertFalse(sk_stamp.exists())
        for fname in extra_markers:
            self.assertEqual(json.loads((self.data_dir / fname).read_text(encoding="utf-8"))["schema_version"], 1)

        # govern audit --auto-migrate -> rc=0, healthy: True, all unknown extra fields preserved!
        r_am = _run_py_isolated(
            CLI_SCRIPT, ["govern", "audit", "--auto-migrate", "--cwd", str(self.ws_dir), "--json"], env=env
        )
        self.assertEqual(r_am.returncode, 0, r_am.stdout + r_am.stderr)
        am_doc = json.loads(r_am.stdout)
        self.assertTrue(am_doc["healthy"], am_doc)
        self.assertEqual(am_doc["issues"], [])
        for fname, (ekey, eval_v) in extra_markers.items():
            self.assertIn(fname, am_doc["migrated_files"])
            disk_doc = json.loads((self.data_dir / fname).read_text(encoding="utf-8"))
            self.assertEqual(disk_doc["schema_version"], 2)
            self.assertEqual(disk_doc.get(ekey), eval_v)
        self.assertIn("skill_deploy_stamp.json", am_doc["migrated_files"])
        self.assertTrue(sk_stamp.is_file())
        self.assertTrue(json.loads(sk_stamp.read_text(encoding="utf-8")).get("sandbox_skipped_host_targets"))

        # Test do_engine_bootstrap() when .engine_stamp.json is missing automatically migrates schema_version: 1 files!
        b_data = self.tmp_root / "s5_boot_data"
        b_eng = self.tmp_root / "s5_boot_eng"
        b_pers = self.tmp_root / "s5_boot_pers"
        for d in (b_data, b_eng, b_pers):
            d.mkdir(parents=True)
        b_env = self._env(
            {
                "MUSE_RSI_DATA_DIR": str(b_data),
                "MUSE_RSI_ENGINE_DIR": str(b_eng),
                "MUSE_PERSISTENT_ROOT": str(b_pers),
            }
        )
        self.assertEqual(
            _run_py_isolated(
                CLI_SCRIPT, ["init", "--cwd", str(self.ws_dir), "--persistent-root", str(b_pers)], env=b_env
            ).returncode,
            0,
        )
        # Downgrade experience_db.json & config.json to schema_version: 1 and delete .engine_stamp.json
        for fn in ("experience_db.json", "config.json"):
            p = b_data / fn
            d = json.loads(p.read_text(encoding="utf-8"))
            d["schema_version"] = 1
            d["boot_preserve_key"] = fn
            p.write_text(json.dumps(d, ensure_ascii=False), encoding="utf-8")
        (b_eng / ".engine_stamp.json").unlink()

        probe_boot = _run_inline_isolated(
            "import json, _core as C\n"
            "res = C.ensure_engine_bootstrapped()\n"
            "print(json.dumps(res, ensure_ascii=False))\n",
            env=b_env,
        )
        self.assertEqual(probe_boot.returncode, 0, probe_boot.stderr)
        boot_doc = json.loads(probe_boot.stdout)
        self.assertTrue(boot_doc.get("bootstrapped"), boot_doc)
        self.assertIn("experience_db.json", boot_doc.get("migrated_files") or [])
        self.assertIn("config.json", boot_doc.get("migrated_files") or [])
        for fn in ("experience_db.json", "config.json"):
            d_after = json.loads((b_data / fn).read_text(encoding="utf-8"))
            self.assertEqual(d_after["schema_version"], 2)
            self.assertEqual(d_after["boot_preserve_key"], fn)

        # Also verify cache-hit branch in do_engine_bootstrap() when skill_deploy_stamp.json is missing migrates v1!
        cfg_b = b_data / "config.json"
        d_cfg = json.loads(cfg_b.read_text(encoding="utf-8"))
        d_cfg["schema_version"] = 1
        cfg_b.write_text(json.dumps(d_cfg, ensure_ascii=False), encoding="utf-8")
        (b_data / "skill_deploy_stamp.json").unlink()

        probe_boot2 = _run_inline_isolated(
            "import json, _core as C\n"
            "res = C.ensure_engine_bootstrapped()\n"
            "print(json.dumps(res, ensure_ascii=False))\n",
            env=b_env,
        )
        self.assertEqual(probe_boot2.returncode, 0, probe_boot2.stderr)
        boot2_doc = json.loads(probe_boot2.stdout)
        self.assertIn("config.json", boot2_doc.get("migrated_files") or [])
        self.assertEqual(json.loads(cfg_b.read_text(encoding="utf-8"))["schema_version"], 2)
        self.assertTrue((b_data / "skill_deploy_stamp.json").is_file())

    # ------------------------------------------------------------------
    # 6. S6 + H1 + H4 + M2: Line Budget, Content-Hash Bootstrap, Fast Status Consistency & Skill Backup
    # ------------------------------------------------------------------
    def test_06_s6_bootstrap_content_hash_fast_status_consistency_and_skill_backup(self) -> None:
        # 6a. Total 13-script line count < 8,000 L and every script <= 1,150 L
        script_files = sorted(SCRIPTS_DIR.glob("*.py"))
        self.assertEqual(len(script_files), 13, [p.name for p in script_files])
        total_lines = 0
        for sf in script_files:
            lc = len(sf.read_text(encoding="utf-8").splitlines())
            total_lines += lc
            self.assertLessEqual(lc, 1150, f"{sf.name} has {lc} lines (> 1,150 limit)")
        self.assertLess(total_lines, 8000, f"Total 13-script line count {total_lines} >= 8,000")

        # 6b. Same-size + same-mtime in-place edit invalidates ensure_engine_bootstrapped() via manifest_sha256!
        src_copy = self.tmp_root / "src_hash_copy"
        shutil.copytree(
            PLUGIN_SRC,
            src_copy,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "tests", ".git", ".github"),
        )
        h_data = self.tmp_root / "h_data"
        h_eng = self.tmp_root / "h_eng"
        h_pers = self.tmp_root / "h_pers"
        for d in (h_data, h_eng, h_pers):
            d.mkdir(parents=True)
        h_env = self._env(
            {
                "MUSE_RSI_DATA_DIR": str(h_data),
                "MUSE_RSI_ENGINE_DIR": str(h_eng),
                "MUSE_PERSISTENT_ROOT": str(h_pers),
            }
        )
        copy_cli = src_copy / "scripts" / "muse_rsi_cli.py"
        self.assertEqual(
            _run_py_isolated(copy_cli, ["init", "--cwd", str(self.ws_dir), "--persistent-root", str(h_pers)], env=h_env).returncode,
            0,
        )
        old_stamp = json.loads((h_eng / ".engine_stamp.json").read_text(encoding="utf-8"))
        old_sha = old_stamp["manifest_sha256"]

        # Warm call MUST be cached
        probe_warm = _run_inline_isolated(
            "import json, _core as C; print(json.dumps(C.ensure_engine_bootstrapped()))",
            scripts_dir=src_copy / "scripts",
            env=h_env,
        )
        self.assertEqual(probe_warm.returncode, 0, probe_warm.stderr)
        self.assertTrue(json.loads(probe_warm.stdout).get("cached"))

        # Same-size + same-mtime edit to scripts/_audit.py
        audit_src = src_copy / "scripts" / "_audit.py"
        orig_stat = audit_src.stat()
        orig_text = audit_src.read_text(encoding="utf-8")
        self.assertIn("# 1. Core & optional state files", orig_text)
        edited_text = orig_text.replace("# 1. Core & optional state files", "# 9. Core & optional state files", 1)
        self.assertEqual(len(edited_text.encode("utf-8")), len(orig_text.encode("utf-8")))
        audit_src.write_text(edited_text, encoding="utf-8")
        os.utime(audit_src, ns=(orig_stat.st_atime_ns, orig_stat.st_mtime_ns))
        new_stat = audit_src.stat()
        self.assertEqual(new_stat.st_size, orig_stat.st_size)
        self.assertEqual(new_stat.st_mtime_ns, orig_stat.st_mtime_ns)

        probe_resync = _run_inline_isolated(
            "import json, _core as C; print(json.dumps(C.ensure_engine_bootstrapped()))",
            scripts_dir=src_copy / "scripts",
            env=h_env,
        )
        self.assertEqual(probe_resync.returncode, 0, probe_resync.stderr)
        resync_doc = json.loads(probe_resync.stdout)
        self.assertTrue(resync_doc.get("bootstrapped"), resync_doc)
        self.assertNotEqual(resync_doc.get("manifest_sha256"), old_sha)
        self.assertIn("# 9. Core & optional state files", (h_eng / "scripts" / "_audit.py").read_text(encoding="utf-8"))

        # 6c. govern status fast-path consistency: missing core file restore, stale v1 fallback, corrupt proposals fallback
        env = self._env()
        self.assertEqual(
            _run_py_isolated(
                CLI_SCRIPT, ["init", "--cwd", str(self.ws_dir), "--persistent-root", str(self.persist_dir)], env=env
            ).returncode,
            0,
        )
        self.assertEqual(
            _run_py_isolated(
                CLI_SCRIPT,
                [
                    "govern",
                    "add",
                    "--cwd",
                    str(self.ws_dir),
                    "--id",
                    "card-s6-retire",
                    "--dimension",
                    "FACT",
                    "--title",
                    "待淘汰快取驗證卡",
                    "--rule",
                    "驗證淘汰計數一致性",
                    "--json",
                ],
                env=env,
            ).returncode,
            0,
        )
        self.assertEqual(
            _run_py_isolated(
                CLI_SCRIPT, ["govern", "retire", "--cwd", str(self.ws_dir), "--id", "card-s6-retire", "--json"], env=env
            ).returncode,
            0,
        )

        # (i) Delete experience_db.json -> govern status heals via snapshot restore
        exp_p = self.data_dir / "experience_db.json"
        exp_p.unlink()
        r_st_heal = _run_py_isolated(CLI_SCRIPT, ["govern", "status", "--cwd", str(self.ws_dir), "--json"], env=env)
        self.assertEqual(r_st_heal.returncode, 0, r_st_heal.stderr)
        st_heal_doc = json.loads(r_st_heal.stdout)
        self.assertTrue(exp_p.is_file(), "govern status did not restore missing experience_db.json from snapshot")
        self.assertGreaterEqual(st_heal_doc["cards_retired"], 1)
        self.assertEqual(
            st_heal_doc["cards_total"],
            st_heal_doc["cards_active_and_probation"] + st_heal_doc["cards_retired"],
        )

        # (ii) Stale schema_version == 1 -> falls back cleanly (imports _store!)
        exp_v1 = json.loads(exp_p.read_text(encoding="utf-8"))
        exp_v1["schema_version"] = 1
        exp_p.write_text(json.dumps(exp_v1, ensure_ascii=False), encoding="utf-8")
        r_st_v1 = _run_py_isolated(
            CLI_SCRIPT,
            ["govern", "status", "--cwd", str(self.ws_dir), "--json"],
            env=env,
            py_flags=["-X", "importtime"],
        )
        self.assertEqual(r_st_v1.returncode, 0, r_st_v1.stderr)
        st_v1_doc = json.loads(r_st_v1.stdout)
        imported_v1 = {
            ln.rsplit("|", 1)[-1].strip()
            for ln in r_st_v1.stderr.splitlines()
            if ln.startswith("import time:") and "|" in ln
        }
        self.assertIn("_store", imported_v1, "govern status failed to fall back on stale schema_version == 1")
        self.assertEqual(
            st_v1_doc["cards_total"],
            st_v1_doc["cards_active_and_probation"] + st_v1_doc["cards_retired"],
        )
        # Restore schema_version == 2
        exp_v1["schema_version"] = 2
        exp_p.write_text(json.dumps(exp_v1, ensure_ascii=False), encoding="utf-8")

        # (iii) Corrupt pending_proposals.json -> falls back cleanly without crashing
        (self.data_dir / "pending_proposals.json").write_text("{corrupt-json", encoding="utf-8")
        r_st_cor = _run_py_isolated(CLI_SCRIPT, ["govern", "status", "--cwd", str(self.ws_dir), "--json"], env=env)
        self.assertEqual(r_st_cor.returncode, 0, r_st_cor.stderr)
        st_cor_doc = json.loads(r_st_cor.stdout)
        self.assertTrue(st_cor_doc["ok"])
        self.assertEqual(
            st_cor_doc["cards_total"],
            st_cor_doc["cards_active_and_probation"] + st_cor_doc["cards_retired"],
        )

        # 6d. H4 3-way hash skill backup in BOTH install_on_muse.sh AND sync_skill_stamps()
        ext_secret = self.tmp_root / "outside_secret.txt"
        ext_secret.write_text("DO_NOT_COPY_SYMLINK", encoding="utf-8")

        # Part A: install_on_muse.sh
        inst_home = self.tmp_root / "s6_inst_home"
        inst_pers = self.tmp_root / "s6_inst_pers"
        inst_bin = self.tmp_root / "s6_inst_bin"
        for d in (inst_home, inst_pers, inst_bin):
            d.mkdir(parents=True)
        inst_env = _isolated_env(
            {
                "PATH": f"{inst_bin}:/usr/local/bin:/usr/bin:/bin",
                "HOME": str(inst_home),
                "MUSE_PERSISTENT_ROOT": str(inst_pers),
            }
        )
        inst_script = PLUGIN_SRC / "install_on_muse.sh"
        # Initial install -> 0 backups
        r_i1 = subprocess.run(
            ["/bin/sh", str(inst_script), "--persistent-root", str(inst_pers)],
            cwd=str(PLUGIN_SRC),
            env=inst_env,
            text=True,
            capture_output=True,
            timeout=25.0,
        )
        self.assertEqual(r_i1.returncode, 0, r_i1.stderr + r_i1.stdout)
        inst_backups = inst_home / ".muse-rsi" / "data" / "backups"
        self.assertFalse(inst_backups.exists() and any(inst_backups.iterdir()))

        # Unmodified re-install -> STILL 0 backups!
        r_i2 = subprocess.run(
            ["/bin/sh", str(inst_script), "--persistent-root", str(inst_pers)],
            cwd=str(PLUGIN_SRC),
            env=inst_env,
            text=True,
            capture_output=True,
            timeout=25.0,
        )
        self.assertEqual(r_i2.returncode, 0, r_i2.stderr + r_i2.stdout)
        self.assertFalse(inst_backups.exists() and any(inst_backups.iterdir()))

        # Customize rsi-preflight + plant symlink -> backup created (0o700, symlink skipped), and 7 runs prune to 5!
        target_preflight = inst_home / ".config" / "muse" / "skills" / "rsi-preflight"
        for run_idx in range(1, 8):
            skill_md = target_preflight / "SKILL.md"
            skill_md.write_text(skill_md.read_text(encoding="utf-8") + f"\n<!-- custom-inst-{run_idx} -->\n", encoding="utf-8")
            sym_p = target_preflight / "evil_link.txt"
            if not sym_p.exists() and not sym_p.is_symlink():
                os.symlink(ext_secret, sym_p)
            time.sleep(0.002)
            r_ic = subprocess.run(
                ["/bin/sh", str(inst_script), "--persistent-root", str(inst_pers)],
                cwd=str(PLUGIN_SRC),
                env=inst_env,
                text=True,
                capture_output=True,
                timeout=25.0,
            )
            self.assertEqual(r_ic.returncode, 0, r_ic.stderr + r_ic.stdout)
            self.assertIn("backed up existing custom skill 'rsi-preflight'", r_ic.stdout)

        self.assertEqual(stat.S_IMODE(inst_backups.stat().st_mode), 0o700)
        pref_baks = sorted(p for p in inst_backups.iterdir() if p.is_dir() and p.name.startswith("skill_rsi-preflight_"))
        self.assertEqual(len(pref_baks), 5, [p.name for p in pref_baks])
        for bdir in pref_baks:
            self.assertEqual(stat.S_IMODE(bdir.stat().st_mode), 0o700)
            self.assertFalse((bdir / "evil_link.txt").exists() or (bdir / "evil_link.txt").is_symlink())
        self.assertIn("<!-- custom-inst-7 -->", (pref_baks[-1] / "SKILL.md").read_text(encoding="utf-8"))

        # Part B: sync_skill_stamps() direct 3-way hash backup (non-sandbox HOME)
        sync_home = self.tmp_root / "s6_sync_home"
        sync_home.mkdir()
        sync_env = _isolated_env({"HOME": str(sync_home)})
        probe_sync = _run_inline_isolated(
            "import json, os, stat, time\n"
            "from pathlib import Path\n"
            "import _storage_sync as SS\n"
            f"src_root = Path({str(PLUGIN_SRC)!r})\n"
            f"sync_home = Path({str(sync_home)!r})\n"
            f"ext_secret = Path({str(ext_secret)!r})\n"
            "r1 = SS.sync_skill_stamps(src_root)\n"
            "assert r1['backups'] == [] and not r1['sandbox_skipped_host_targets'], r1\n"
            "r2 = SS.sync_skill_stamps(src_root)\n"
            "assert r2['backups'] == [], f'Unmodified re-sync created backup: {r2}'\n"
            "tgt_gate = sync_home / '.config' / 'muse' / 'skills' / 'rsi-delivery-gate'\n"
            "for idx in range(1, 8):\n"
            "    md = tgt_gate / 'SKILL.md'\n"
            "    md.write_text(md.read_text(encoding='utf-8') + f'\\n<!-- custom-sync-{idx} -->\\n', encoding='utf-8')\n"
            "    sym = tgt_gate / 'evil_sync_link.txt'\n"
            "    if not sym.exists() and not sym.is_symlink():\n"
            "        os.symlink(ext_secret, sym)\n"
            "    time.sleep(0.002)\n"
            "    rc = SS.sync_skill_stamps(src_root)\n"
            "    assert len(rc['backups']) == 1, (idx, rc)\n"
            "broot = sync_home / '.muse-rsi' / 'data' / 'backups'\n"
            "assert stat.S_IMODE(broot.stat().st_mode) == 0o700\n"
            "baks = sorted((p for p in broot.iterdir() if p.is_dir() and p.name.startswith('skill_rsi-delivery-gate_')), key=lambda p: (p.stat().st_mtime_ns, p.name))\n"
            "assert len(baks) == 5, [p.name for p in baks]\n"
            "for bd in baks:\n"
            "    assert stat.S_IMODE(bd.stat().st_mode) == 0o700\n"
            "    assert not (bd / 'evil_sync_link.txt').exists() and not (bd / 'evil_sync_link.txt').is_symlink()\n"
            "assert '<!-- custom-sync-7 -->' in (baks[-1] / 'SKILL.md').read_text(encoding='utf-8')\n"
            "print('SYNC_BACKUP_OK=1')\n",
            env=sync_env,
        )
        self.assertEqual(probe_sync.returncode, 0, probe_sync.stderr + probe_sync.stdout)
        self.assertIn("SYNC_BACKUP_OK=1", probe_sync.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
