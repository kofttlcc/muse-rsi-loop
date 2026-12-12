#!/usr/bin/env python3
"""Comprehensive v1.2.0 acceptance, latency, fuzzing & longitudinal lifecycle test suite.

Covers all v1.2.0 requirements (R1-R7) and adversarial hardening locks (C1-C5, H1-H3, M1-M2):
- R1 + C1: Lossless v1.0.0 -> v1.2.0 upgrade migration & strictly read-only audit
- R2 + H1: CLI startup latency benchmark (<300ms CI ceiling), lazy imports & 500-episode snapshot cache
- R3 + H2: 21-case Cantonese meta-discussion & direct-criticism corpus + full CLI undo restoration
- R4 + C3: <=1,200-line module enforcement & linear-time PDF adversarial + 20-seed fuzz corpus
- R6 + C5 + H3: 32-delivery multi-bucket longitudinal lifecycle, unmodified guard synthesis,
  enriched merge_cards diffs, proposal telemetry & read-only gate verification
- R7: Explicit capability boundary, soft-constraint & latency disclosure in README.md

100% Python 3 stdlib only, zero network calls, zero skipped tests.
"""

from __future__ import annotations

import json
import os
import random
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import unittest
import zlib
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

MUSE_ROOT = Path(__file__).resolve().parent.parent
PLUGIN_SRC = MUSE_ROOT / "plugin_src" if (MUSE_ROOT / "plugin_src").is_dir() else MUSE_ROOT
SCRIPTS_DIR = PLUGIN_SRC / "scripts"
CLI_SCRIPT = SCRIPTS_DIR / "muse_rsi_cli.py"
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
    py_flags: Optional[List[str]] = None,
    timeout: float = 20.0,
) -> subprocess.CompletedProcess[str]:
    cmd = [PYTHON_BIN, "-I", "-B", *(py_flags or []), str(script), *(args or [])]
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
    timeout: float = 25.0,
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
    """Build a minimal valid PDF 1.4 binary with xref table from raw object bodies."""
    chunks: List[bytes] = [b"%PDF-1.4\n"]
    offsets: List[int] = [0]
    cur_len = len(chunks[0])
    for idx, body in enumerate(objects, start=1):
        offsets.append(cur_len)
        part = f"{idx} 0 obj\n".encode("ascii") + body + b"\nendobj\n"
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


def _make_flate_pdf_bytes(streams: List[bytes], extra_dict: bytes = b"") -> bytes:
    objs: List[bytes] = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>",
    ]
    for raw_s in streams:
        comp = zlib.compress(raw_s)
        objs.append(
            f"<< /Length {len(comp)} /Filter /FlateDecode ".encode("ascii")
            + extra_dict
            + b">>\nstream\n"
            + comp
            + b"\nendstream"
        )
    return _build_pdf_bytes(objs)


class MuseRsiV12Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_root = Path(tempfile.mkdtemp(prefix="muse_rsi_v12_"))
        self.home_dir = self.tmp_root / "home"
        self.ws_dir = self.tmp_root / "workspace"
        self.persist_dir = self.tmp_root / "persistent"
        self.data_dir = self.tmp_root / "data"
        self.engine_dir = self.tmp_root / "engine"
        for d in (self.home_dir, self.ws_dir, self.persist_dir, self.data_dir, self.engine_dir):
            d.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp_root, ignore_errors=True)

    def _env(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        base: Dict[str, str] = {
            "HOME": str(self.home_dir),
            "MUSE_PERSISTENT_ROOT": str(self.persist_dir),
            "MUSE_RSI_DATA_DIR": str(self.data_dir),
            "MUSE_RSI_ENGINE_DIR": str(self.engine_dir),
        }
        if extra:
            base.update(extra)
        return _isolated_env(base)

    # ------------------------------------------------------------------
    # 1. R1 + C1: v1.0.0 Upgrade Migration & Strictly Read-Only Audit
    # ------------------------------------------------------------------
    def test_01_r1_v1_0_upgrade_migration_and_readonly_audit(self) -> None:
        # Case A: v1.0.0 dict check_rules.json, experience_db.json with unknown extra fields &
        # legacy bucket alias "slides", retrospect_state.json without schema_version, real episodes.jsonl,
        # NO config.json, NO skill_deploy_stamp.json.
        case_a = self.tmp_root / "case_a"
        data_a = case_a / "data"
        eng_a = case_a / "engine"
        ws_a = case_a / "ws"
        for d in (data_a, eng_a, ws_a):
            d.mkdir(parents=True)
        env_a = self._env(
            {
                "MUSE_RSI_DATA_DIR": str(data_a),
                "MUSE_RSI_ENGINE_DIR": str(eng_a),
                "MUSE_PERSISTENT_ROOT": str(ws_a),
            }
        )

        seed_cards = json.loads((SCRIPTS_DIR / "seeds" / "seed_priors.json").read_text(encoding="utf-8"))
        seed_cards[0]["stats"]["prevented_or_passed"] = 4
        custom_v1_card = {
            "id": "fact-v1-custom-001",
            "dimension": "FACT",
            "status": "active",
            "non_guardable": False,
            "title": "舊版簡報口徑卡",
            "rule": "財務簡報數字必附來源季度",
            "deliverable_types": ["slides", "report"],
            "keywords": ["財報", "季度"],
            "priority": 84,
            "custom_card_ext": {"legacy_origin": "v1_export", "keep": True},
            "stats": {
                "injected_count": 6,
                "prevented_or_passed": 3,
                "recurred_despite_injection": 1,
                "baseline_recurrences": 0,
                "passed_cids": ["s-v1-a"],
            },
        }
        v1_exp = {
            "version": "1.0.0",
            "updated_at": "2026-11-01T10:00:00Z",
            "custom_top_note": "preserve-v1-top-field",
            "cards": seed_cards + [custom_v1_card],
        }
        (data_a / "experience_db.json").write_text(json.dumps(v1_exp, ensure_ascii=False), encoding="utf-8")

        seed_rules = json.loads((SCRIPTS_DIR / "seeds" / "seed_guards.json").read_text(encoding="utf-8"))
        custom_v1_rule = {
            "id": "check-v1-dict-001",
            "dimension": "FACT",
            "phase": "Stop",
            "status": "active",
            "title": "舊版字典規則",
            "deliverable_types": ["slides"],
            "trigger_regex": r"LEGACY_V1_BAD_CLAIM_77",
            "negative_fixtures": ["正常簡報摘錄", "正常季度報告"],
            "reason": "禁止舊版未核實宣稱",
            "custom_rule_meta": "keep-rule-ext",
        }
        v1_rules_dict = {
            "version": "1.0.0",
            "updated_at": "2026-11-01T10:00:00Z",
            "custom_rules_header": "preserve-rules-header",
            "rules": seed_rules + [custom_v1_rule],
        }
        (data_a / "check_rules.json").write_text(json.dumps(v1_rules_dict, ensure_ascii=False), encoding="utf-8")

        v1_state = {
            "version": "1.0.0",
            "last_retrospect_at": "2026-11-01T10:00:00Z",
            "custom_state_flag": 99,
            "sessions": {
                "sess-v1-mig": {
                    "active_turn_id": "t-v1-1",
                    "accuracy_streak": 2,
                    "style_streak": 1,
                }
            },
        }
        (data_a / "retrospect_state.json").write_text(json.dumps(v1_state, ensure_ascii=False), encoding="utf-8")

        v1_eps = [
            {
                "episode_id": "ep-v1-1",
                "session_id": "sess-v1-mig",
                "turn_id": "t-v1-1",
                "bucket": "slides",
                "state": "SUCCESS_EXPLICIT",
                "ts": "2026-11-01T08:00:00Z",
                "reply": "已完成第一季度財務簡報並附官方財報來源。",
            },
            {
                "episode_id": "ep-v1-2",
                "session_id": "sess-v1-mig",
                "turn_id": "t-v1-2",
                "bucket": "report",
                "state": "PENDING_24H",
                "ts": "2026-12-12T08:00:00Z",
                "reply": "已完成市場研究初稿。",
            },
        ]
        (data_a / "episodes.jsonl").write_text(
            "\n".join(json.dumps(e, ensure_ascii=False) for e in v1_eps) + "\n",
            encoding="utf-8",
        )

        # 1) Read-only audit BEFORE init: MUST exit 1 and leave EVERY file's mtime & bytes untouched (C1)
        pre_files = sorted(p.relative_to(data_a).as_posix() for p in data_a.rglob("*"))
        pre_meta = {
            rel: ((data_a / rel).stat().st_mtime_ns, (data_a / rel).read_bytes())
            for rel in pre_files
            if (data_a / rel).is_file()
        }
        r_aud_pre = _run_py_isolated(CLI_SCRIPT, ["govern", "audit", "--cwd", str(ws_a), "--json"], env=env_a)
        self.assertEqual(r_aud_pre.returncode, 1, r_aud_pre.stdout)
        aud_pre_doc = json.loads(r_aud_pre.stdout)
        self.assertFalse(aud_pre_doc.get("healthy"))
        self.assertTrue(len(aud_pre_doc.get("issues") or []) >= 1)

        post_files = sorted(p.relative_to(data_a).as_posix() for p in data_a.rglob("*"))
        self.assertEqual(post_files, pre_files, "Read-only govern audit created/removed files in data_dir!")
        self.assertFalse((ws_a / ".muse-rsi" / "snapshot.json").exists(), "Read-only audit wrote snapshot.json!")
        for rel, (old_mtime_ns, old_bytes) in pre_meta.items():
            fp = data_a / rel
            self.assertEqual(fp.stat().st_mtime_ns, old_mtime_ns, f"Read-only audit changed mtime of {rel}!")
            self.assertEqual(fp.read_bytes(), old_bytes, f"Read-only audit mutated content of {rel}!")

        # 2) Run init --cwd <ws> --persistent-root <ws> --json
        r_init = _run_py_isolated(
            CLI_SCRIPT,
            ["init", "--cwd", str(ws_a), "--persistent-root", str(ws_a), "--json"],
            env=env_a,
        )
        self.assertEqual(r_init.returncode, 0, f"{r_init.stdout}\n{r_init.stderr}")
        init_doc = json.loads(r_init.stdout)
        self.assertTrue(init_doc.get("ok"))
        mig_files = set(init_doc.get("migrated_files") or [])
        for req_mig in ("experience_db.json", "check_rules.json", "retrospect_state.json"):
            self.assertIn(req_mig, mig_files, f"Missing {req_mig} in migrated_files: {mig_files}")

        # 3) Immediately run govern audit --cwd <ws> --json with NO other write operations
        r_aud_post = _run_py_isolated(CLI_SCRIPT, ["govern", "audit", "--cwd", str(ws_a), "--json"], env=env_a)
        self.assertEqual(r_aud_post.returncode, 0, f"Audit unhealthy after init migration:\n{r_aud_post.stdout}")
        aud_post_doc = json.loads(r_aud_post.stdout)
        self.assertTrue(aud_post_doc.get("healthy"), aud_post_doc)
        self.assertEqual(aud_post_doc.get("issues"), [])
        self.assertEqual(aud_post_doc.get("episodes_count"), 2)

        # Verify lossless preservation + canonical bucket normalization on disk
        exp_after = json.loads((data_a / "experience_db.json").read_text(encoding="utf-8"))
        self.assertEqual(exp_after.get("schema_version"), 2)
        self.assertEqual(exp_after.get("custom_top_note"), "preserve-v1-top-field")
        self.assertEqual(len(exp_after["cards"]), len(seed_cards) + 1)
        by_cid = {c["id"]: c for c in exp_after["cards"]}
        self.assertEqual(by_cid[seed_cards[0]["id"]]["stats"]["prevented_or_passed"], 4)
        migrated_c = by_cid["fact-v1-custom-001"]
        self.assertEqual(migrated_c.get("custom_card_ext"), {"legacy_origin": "v1_export", "keep": True})
        self.assertEqual(migrated_c["deliverable_types"], ["presentation", "research_report"])
        self.assertNotIn("slides", migrated_c["deliverable_types"])

        rules_after = json.loads((data_a / "check_rules.json").read_text(encoding="utf-8"))
        self.assertEqual(rules_after.get("schema_version"), 2)
        self.assertEqual(rules_after.get("custom_rules_header"), "preserve-rules-header")
        self.assertEqual(len(rules_after["rules"]), len(seed_rules) + 1)
        migrated_r = [r for r in rules_after["rules"] if r["id"] == "check-v1-dict-001"][0]
        self.assertEqual(migrated_r.get("custom_rule_meta"), "keep-rule-ext")
        self.assertEqual(migrated_r["deliverable_types"], ["presentation"])

        st_after = json.loads((data_a / "retrospect_state.json").read_text(encoding="utf-8"))
        self.assertEqual(st_after.get("schema_version"), 2)
        self.assertEqual(st_after.get("custom_state_flag"), 99)
        self.assertEqual(st_after["sessions"]["sess-v1-mig"]["accuracy_streak"], 2)
        self.assertGreater(float(st_after["sessions"]["sess-v1-mig"].get("updated_at_ts") or 0), 0.0)

        # Case B: Bare JSON list check_rules.json + custom_topics.json missing schema_version
        # + tampered explicit schema_version == 1 on config.json NEVER masked
        case_b = self.tmp_root / "case_b"
        data_b = case_b / "data"
        eng_b = case_b / "engine"
        ws_b = case_b / "ws"
        for d in (data_b, eng_b, ws_b):
            d.mkdir(parents=True)
        env_b = self._env(
            {
                "MUSE_RSI_DATA_DIR": str(data_b),
                "MUSE_RSI_ENGINE_DIR": str(eng_b),
                "MUSE_PERSISTENT_ROOT": str(ws_b),
            }
        )
        self.assertEqual(
            _run_py_isolated(CLI_SCRIPT, ["init", "--cwd", str(ws_b), "--persistent-root", str(ws_b)], env=env_b).returncode,
            0,
        )
        # Overwrite check_rules.json with bare legacy list & write optional custom_topics.json without schema_version
        (data_b / "check_rules.json").write_text(json.dumps(seed_rules, ensure_ascii=False), encoding="utf-8")
        (data_b / "custom_topics.json").write_text(
            json.dumps({"topics": {"solar_grid": ["光伏", "儲能變流器"]}}, ensure_ascii=False),
            encoding="utf-8",
        )
        r_mig = _run_py_isolated(CLI_SCRIPT, ["govern", "migrate", "--cwd", str(ws_b), "--json"], env=env_b)
        self.assertEqual(r_mig.returncode, 0, r_mig.stdout)
        mig_b = json.loads(r_mig.stdout)
        self.assertTrue(mig_b.get("ok"))
        self.assertIn("check_rules.json", mig_b.get("migrated_files") or [])
        self.assertIn("custom_topics.json", mig_b.get("migrated_files") or [])
        rules_b_disk = json.loads((data_b / "check_rules.json").read_text(encoding="utf-8"))
        self.assertIsInstance(rules_b_disk, dict)
        self.assertEqual(rules_b_disk.get("schema_version"), 2)
        self.assertEqual(len(rules_b_disk["rules"]), len(seed_rules))
        ct_disk = json.loads((data_b / "custom_topics.json").read_text(encoding="utf-8"))
        self.assertEqual(ct_disk.get("schema_version"), 2)
        self.assertEqual(ct_disk["topics"]["solar_grid"], ["光伏", "儲能變流器"])

        r_aud_b_ok = _run_py_isolated(CLI_SCRIPT, ["govern", "audit", "--cwd", str(ws_b), "--json"], env=env_b)
        self.assertEqual(r_aud_b_ok.returncode, 0, r_aud_b_ok.stdout)
        self.assertTrue(json.loads(r_aud_b_ok.stdout).get("healthy"))

        # S5 + C3: schema_version == 1 + missing skill_deploy_stamp.json MUST fail default read-only audit (untouched),
        # and BE migrated cleanly by explicit govern audit --auto-migrate (sandbox-safe!).
        cfg_p = data_b / "config.json"
        stamp_p = data_b / "skill_deploy_stamp.json"
        cfg_v1 = json.loads(cfg_p.read_text(encoding="utf-8"))
        cfg_v1["schema_version"] = 1
        cfg_p.write_text(json.dumps(cfg_v1, ensure_ascii=False), encoding="utf-8")
        if stamp_p.exists():
            stamp_p.unlink()

        r_ro_v1 = _run_py_isolated(CLI_SCRIPT, ["govern", "audit", "--cwd", str(ws_b), "--json"], env=env_b)
        self.assertEqual(r_ro_v1.returncode, 1, r_ro_v1.stdout)
        self.assertFalse(json.loads(r_ro_v1.stdout).get("healthy"))
        self.assertEqual(json.loads(cfg_p.read_text(encoding="utf-8")).get("schema_version"), 1)
        self.assertFalse(stamp_p.exists(), "Default read-only audit must not recreate skill_deploy_stamp.json")

        r_am_v1 = _run_py_isolated(
            CLI_SCRIPT, ["govern", "audit", "--auto-migrate", "--cwd", str(ws_b), "--json"], env=env_b
        )
        self.assertEqual(r_am_v1.returncode, 0, f"audit --auto-migrate failed on schema_version=1:\n{r_am_v1.stdout}")
        am_v1_doc = json.loads(r_am_v1.stdout)
        self.assertTrue(am_v1_doc.get("healthy"), am_v1_doc)
        self.assertIn("config.json", am_v1_doc.get("migrated_files") or [])
        self.assertIn("skill_deploy_stamp.json", am_v1_doc.get("migrated_files") or [])
        self.assertEqual(json.loads(cfg_p.read_text(encoding="utf-8")).get("schema_version"), 2)
        self.assertTrue(stamp_p.is_file())
        self.assertTrue(json.loads(stamp_p.read_text(encoding="utf-8")).get("sandbox_skipped_host_targets"))
        self.assertFalse((self.home_dir / ".config" / "muse" / "skills").exists())

        # C3: Invalid schema_version values ("bad", 99, True, -1) MUST STILL fail BOTH audit AND audit --auto-migrate!
        cfg_good_text = cfg_p.read_text(encoding="utf-8")
        for bad_sv in ("bad", 99, True, -1):
            cfg_bad = json.loads(cfg_good_text)
            cfg_bad["schema_version"] = bad_sv
            cfg_p.write_text(json.dumps(cfg_bad, ensure_ascii=False), encoding="utf-8")

            r_tamp1 = _run_py_isolated(CLI_SCRIPT, ["govern", "audit", "--cwd", str(ws_b), "--json"], env=env_b)
            self.assertEqual(r_tamp1.returncode, 1, (bad_sv, r_tamp1.stdout))
            self.assertFalse(json.loads(r_tamp1.stdout).get("healthy"))

            r_tamp2 = _run_py_isolated(
                CLI_SCRIPT, ["govern", "audit", "--auto-migrate", "--cwd", str(ws_b), "--json"], env=env_b
            )
            self.assertEqual(r_tamp2.returncode, 1, f"Invalid schema_version={bad_sv!r} was masked!\n{r_tamp2.stdout}")
            tamp2_doc = json.loads(r_tamp2.stdout)
            self.assertFalse(tamp2_doc.get("healthy"))
            self.assertNotIn("config.json", tamp2_doc.get("migrated_files") or [])
            disk_sv = json.loads(cfg_p.read_text(encoding="utf-8")).get("schema_version")
            self.assertEqual(type(disk_sv), type(bad_sv))
            self.assertEqual(disk_sv, bad_sv)
        cfg_p.write_text(cfg_good_text, encoding="utf-8")

        # MED-1: Malformed check_rules.json ({"rules": "corrupt"}) without schema_version must NOT be silently masked
        rules_p = data_b / "check_rules.json"
        rules_p.write_text(json.dumps({"version": "1.0.0", "rules": "corrupt"}), encoding="utf-8")
        r_mal = _run_py_isolated(CLI_SCRIPT, ["govern", "migrate", "--cwd", str(ws_b), "--json"], env=env_b)
        self.assertEqual(r_mal.returncode, 0, r_mal.stdout)
        self.assertNotIn("check_rules.json", json.loads(r_mal.stdout).get("migrated_files") or [])
        self.assertEqual(json.loads(rules_p.read_text(encoding="utf-8")).get("rules"), "corrupt")

    # ------------------------------------------------------------------
    # 2. R2 + H1: CLI Latency Benchmark, Lazy Imports & 500-Episode Cache
    # ------------------------------------------------------------------
    def test_02_r2_cli_latency_benchmark_and_500_episode_snapshot_cache(self) -> None:
        env = self._env()
        self.assertEqual(
            _run_py_isolated(
                CLI_SCRIPT,
                ["init", "--cwd", str(self.ws_dir), "--persistent-root", str(self.persist_dir)],
                env=env,
            ).returncode,
            0,
        )

        status_args = ["govern", "status", "--cwd", str(self.ws_dir), "--json"]
        preflight_args = [
            "preflight",
            "--cwd",
            str(self.ws_dir),
            "--prompt",
            "製作一份季度簡報",
            "--bucket",
            "presentation",
            "--json",
        ]

        # Warmup 1 run each
        self.assertEqual(_run_py_isolated(CLI_SCRIPT, status_args, env=env).returncode, 0)
        self.assertEqual(_run_py_isolated(CLI_SCRIPT, preflight_args, env=env).returncode, 0)

        # 5 warm runs each under python3 -I -B
        status_ms: List[float] = []
        preflight_ms: List[float] = []
        for _ in range(5):
            t0 = time.perf_counter()
            rs = _run_py_isolated(CLI_SCRIPT, status_args, env=env)
            elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
            self.assertEqual(rs.returncode, 0, rs.stderr)
            status_ms.append(elapsed)

        for idx in range(5):
            t0 = time.perf_counter()
            rp = _run_py_isolated(
                CLI_SCRIPT,
                [*preflight_args, "--session-id", "s-bench", "--turn-id", f"t-bench-{idx}"],
                env=env,
            )
            elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
            self.assertEqual(rp.returncode, 0, rp.stderr)
            preflight_ms.append(elapsed)

        med_status = round(statistics.median(status_ms), 2)
        med_preflight = round(statistics.median(preflight_ms), 2)
        print(
            f"\n[R2 CLI Benchmark] govern status median={med_status:.2f}ms runs={status_ms} | "
            f"preflight median={med_preflight:.2f}ms runs={preflight_ms}",
            flush=True,
        )
        self.assertLessEqual(med_status, 150.0, f"govern status median {med_status}ms > 150ms ceiling")
        self.assertLessEqual(med_preflight, 180.0, f"preflight median {med_preflight}ms > 180ms ceiling")

        # S2: Shared tests/bench_cli_latency.py hard assertion (normal rc=0 & injected delay rc=1)
        bench_script = Path(__file__).resolve().parent / "bench_cli_latency.py"
        self.assertTrue(bench_script.is_file(), f"Missing benchmark script: {bench_script}")
        r_bench_ok = _run_py_isolated(
            bench_script,
            [
                "--cli",
                str(CLI_SCRIPT),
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
        self.assertEqual(r_bench_ok.returncode, 0, f"bench_cli_latency.py failed:\n{r_bench_ok.stdout}\n{r_bench_ok.stderr}")
        bench_ok_doc = json.loads(r_bench_ok.stdout)
        self.assertTrue(bench_ok_doc.get("ok"), bench_ok_doc)
        self.assertLessEqual(bench_ok_doc["results"]["govern_status"]["median_ms"], 150.0)
        self.assertLessEqual(bench_ok_doc["results"]["preflight"]["median_ms"], 180.0)

        r_bench_fail = _run_py_isolated(
            bench_script,
            [
                "--cli",
                str(CLI_SCRIPT),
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
        self.assertEqual(r_bench_fail.returncode, 1, f"Injected delay did not fail benchmark:\n{r_bench_fail.stdout}")
        bench_fail_doc = json.loads(r_bench_fail.stdout)
        self.assertFalse(bench_fail_doc.get("ok"), bench_fail_doc)
        self.assertTrue(bench_fail_doc.get("failures"), bench_fail_doc)

        # Verify lazy imports via -X importtime: govern status MUST NOT eagerly import _guards or _doc_inspect
        r_imp_st = _run_py_isolated(CLI_SCRIPT, status_args, env=env, py_flags=["-X", "importtime"])
        self.assertEqual(r_imp_st.returncode, 0, r_imp_st.stderr)
        imported_st = {
            ln.rsplit("|", 1)[-1].strip()
            for ln in r_imp_st.stderr.splitlines()
            if ln.startswith("import time:") and "|" in ln
        }
        self.assertNotIn("_guards", imported_st, f"govern status eagerly imported _guards: {imported_st}")
        self.assertNotIn("_doc_inspect", imported_st, f"govern status eagerly imported _doc_inspect: {imported_st}")

        # Preflight (when check_rules.json exists) MUST NOT eagerly import _guards or _doc_inspect either
        r_imp_pre = _run_py_isolated(
            CLI_SCRIPT,
            [*preflight_args, "--session-id", "s-imp", "--turn-id", "t-imp-1"],
            env=env,
            py_flags=["-X", "importtime"],
        )
        self.assertEqual(r_imp_pre.returncode, 0, r_imp_pre.stderr)
        imported_pre = {
            ln.rsplit("|", 1)[-1].strip()
            for ln in r_imp_pre.stderr.splitlines()
            if ln.startswith("import time:") and "|" in ln
        }
        self.assertNotIn("_guards", imported_pre, f"preflight eagerly imported _guards: {imported_pre}")
        self.assertNotIn("_doc_inspect", imported_pre, f"preflight eagerly imported _doc_inspect: {imported_pre}")

        # 500-episode snapshot fingerprint cache check (H1)
        probe_cache = _run_inline_isolated(
            "import json, time, _retrospect as R, _storage_sync as SS\n"
            "rows = [\n"
            "    {\n"
            "        'episode_id': f'ep-500-{i}', 'session_id': f's-{i % 10}', 'turn_id': f't-{i}',\n"
            "        'bucket': 'research_report', 'state': 'SUCCESS_IMPLICIT_24H',\n"
            "        'ts': '2026-12-01T00:00:00Z', 'reply': f'第{i}份季度研究報告已完成資料查核並附註來源日期。',\n"
            "    }\n"
            "    for i in range(500)\n"
            "]\n"
            "R.save_episodes(rows)\n"
            f"snap1 = SS.sync_snapshot({str(self.ws_dir)!r})\n"
            "assert snap1['episodes_count'] == 500, snap1\n"
            "t0 = time.perf_counter()\n"
            f"snap2 = SS.sync_snapshot({str(self.ws_dir)!r})\n"
            "cached_ms = (time.perf_counter() - t0) * 1000.0\n"
            "assert snap2['episodes_count'] == 500, snap2\n"
            f"_, _, sp = SS.snapshot_paths({str(self.ws_dir)!r})\n"
            "snap_doc = json.loads(sp.read_text(encoding='utf-8'))\n"
            "fp = snap_doc.get('episodes_fingerprint')\n"
            "assert isinstance(fp, list) and len(fp) == 4 and fp[1] > 0 and len(fp[3]) == 64, fp\n"
            "assert len(snap_doc['artifacts']['episodes']) == 500\n"
            "# HIGH-2: Same-mtime + same-size content replacement MUST invalidate snapshot cache\n"
            "ep_path = R.episodes_path()\n"
            "old_st = ep_path.stat()\n"
            "raw_ep = ep_path.read_text(encoding='utf-8')\n"
            "mut_ep = raw_ep.replace('ep-500-0', 'ep-999-0', 1)\n"
            "assert len(mut_ep.encode('utf-8')) == len(raw_ep.encode('utf-8'))\n"
            "ep_path.write_text(mut_ep, encoding='utf-8')\n"
            "import os\n"
            "os.utime(ep_path, ns=(old_st.st_atime_ns, old_st.st_mtime_ns))\n"
            "assert ep_path.stat().st_mtime_ns == old_st.st_mtime_ns and ep_path.stat().st_size == old_st.st_size\n"
            f"SS.sync_snapshot({str(self.ws_dir)!r})\n"
            "snap_doc2 = json.loads(sp.read_text(encoding='utf-8'))\n"
            "assert snap_doc2['episodes_fingerprint'][3] != fp[3], 'SHA-256 fingerprint did not change'\n"
            "assert snap_doc2['artifacts']['episodes'][0]['episode_id'] == 'ep-999-0', 'Stale cached episode served!'\n"
            "print(f'SNAP_CACHE_MS={cached_ms:.2f}')\n",
            env=env,
        )
        self.assertEqual(probe_cache.returncode, 0, probe_cache.stderr)
        m_ms = re.search(r"SNAP_CACHE_MS=([0-9.]+)", probe_cache.stdout)
        self.assertIsNotNone(m_ms, probe_cache.stdout)
        self.assertLess(float(m_ms.group(1)), 50.0, f"Cached 500-ep sync_snapshot took {m_ms.group(1)}ms (>=50ms)")

    # ------------------------------------------------------------------
    # 3. R3 + H2: 21-Case Cantonese Meta-Discussion Corpus & Full CLI Undo
    # ------------------------------------------------------------------
    def test_03_r3_cantonese_meta_discussion_corpus_and_undo(self) -> None:
        env = self._env()
        self.assertEqual(
            _run_py_isolated(
                CLI_SCRIPT,
                ["init", "--cwd", str(self.ws_dir), "--persistent-root", str(self.persist_dir)],
                env=env,
            ).returncode,
            0,
        )

        # All 21 Cantonese cases (8 direct pushbacks, 6 innocent meta-discussions with bare 呢個/頭先/上面/剛才,
        # plus 7 key edge cases: general AI hallucination discussion, dense style complaint, mixed complaint+avoidance,
        # negated praise, genuine Cantonese satisfaction)
        corpus: List[Tuple[str, str, bool, str]] = [
            # 8 direct Cantonese pushbacks (MUST NOT be suppressed)
            ("點解頭先嗰份報告啲數錯晒？", "accuracy_pushback", False, "high"),
            ("點解你寫嘅簡報啲資料唔啱？", "accuracy_pushback", False, "high"),
            ("呢份報告啲數唔啱，有老作成分", "accuracy_pushback", False, "high"),
            ("啱啱出嘅方案漏咗重點，仲有流料", "accuracy_pushback", False, "high"),
            ("第3頁呢條數錯晒，來源呢？", "accuracy_pushback", False, "high"),
            ("你份簡報排版好亂，亂晒籠", "style_rework", False, "high"),
            ("呢頁內容太行，好行貨，重做啦", "style_rework", False, "high"),
            ("上一輪俾我嘅表寫得太行，點樣避免下次再咁？", "style_rework", False, "high"),
            # 6 innocent Cantonese meta-discussions using bare 呢個/頭先/上面/剛才
            ("頭先傾起，點樣避免數據錯同幻覺？", "neutral", True, "low"),
            ("呢個概念係咩嚟？點解大模型會出現幻覺？", "neutral", True, "low"),
            ("上面講到嘅例子，討論下點先可以避免漏咗資料", "neutral", True, "low"),
            ("剛才喺新聞見到，傾下 AI 點解會有老作問題", "neutral", True, "low"),
            ("研究下呢個情況：如果出現排版好亂點避免？", "neutral", True, "low"),
            ("舉個例，頭先問起假設遇到登入失效，系統點解會忽略警報？", "neutral", True, "low"),
            # 7 additional explicit cases
            ("討論下點解 AI 會有幻覺同數據錯嘅問題", "neutral", True, "low"),
            ("唔好咁密，睇到眼花", "style_rework", False, "high"),
            ("你寫的這份簡報數據錯晒，點樣避免下次再錯？", "accuracy_pushback", False, "high"),
            ("唔收貨", "neutral", False, "high"),
            ("未搞掂", "neutral", False, "high"),
            ("唔係好正，仲差少少", "neutral", False, "high"),
            ("好正，可以收貨", "explicit_satisfaction", False, "high"),
        ]
        self.assertEqual(len(corpus), 21)

        probe_corpus = _run_inline_isolated(
            "import json, _classify as CL\n"
            f"cases = {corpus!r}\n"
            "for txt, exp_sig, exp_meta, exp_conf in cases:\n"
            "    res = CL.classify_user_feedback(txt)\n"
            "    assert res['effective_signal'] == exp_sig, (txt, exp_sig, res)\n"
            "    assert res['signal'] == exp_sig, (txt, exp_sig, res)\n"
            "    assert res['meta_framed'] is exp_meta, (txt, exp_meta, res)\n"
            "    assert res['confidence'] == exp_conf, (txt, exp_conf, res)\n"
            "print('CANTONESE_21_OK=1')\n",
            env=env,
        )
        self.assertEqual(probe_corpus.returncode, 0, probe_corpus.stderr)
        self.assertIn("CANTONESE_21_OK=1", probe_corpus.stdout)

        # Full CLI preflight -> log -> false pushback -> feedback --signal undo exact restoration
        out_md = self.ws_dir / "cantonese_undo_report.md"
        out_md.write_text("# 粵語復盤報告\n各項指標均已附來源與時間戳。\n", encoding="utf-8")

        r_pre = _run_py_isolated(
            CLI_SCRIPT,
            [
                "preflight",
                "--cwd",
                str(self.ws_dir),
                "--session-id",
                "s-cant-undo",
                "--turn-id",
                "t-cu-1",
                "--bucket",
                "research_report",
                "--top-k",
                "6",
                "--prompt",
                "撰寫市場研究報告並核對來源時間戳",
                "--json",
            ],
            env=env,
        )
        self.assertEqual(r_pre.returncode, 0, r_pre.stderr)
        inj_ids = json.loads(r_pre.stdout)["injected_card_ids"]
        fact_ids = [cid for cid in inj_ids if cid.startswith("fact-")]
        self.assertTrue(len(fact_ids) >= 1, inj_ids)

        r_log = _run_py_isolated(
            CLI_SCRIPT,
            [
                "log",
                "--cwd",
                str(self.ws_dir),
                "--session-id",
                "s-cant-undo",
                "--turn-id",
                "t-cu-1",
                "--bucket",
                "research_report",
                "--prompt",
                "撰寫市場研究報告",
                "--reply",
                "已完成市場研究報告並附來源。",
                "--files",
                "cantonese_undo_report.md",
                "--json",
            ],
            env=env,
        )
        self.assertEqual(r_log.returncode, 0, r_log.stderr)

        # Capture exact pre-pushback snapshot of episode state, streak counters & card stats
        db_before = json.loads((self.data_dir / "experience_db.json").read_text(encoding="utf-8"))
        stats_before = {c["id"]: dict(c["stats"]) for c in db_before["cards"]}
        card_ids_before = {c["id"] for c in db_before["cards"]}
        st_before = json.loads((self.data_dir / "retrospect_state.json").read_text(encoding="utf-8"))
        sess_before = st_before["sessions"]["s-cant-undo"]
        acc_streak_before = int(sess_before.get("accuracy_streak") or 0)
        sty_streak_before = int(sess_before.get("style_streak") or 0)

        # Apply false Cantonese pushback
        r_pb = _run_py_isolated(
            CLI_SCRIPT,
            [
                "feedback",
                "--cwd",
                str(self.ws_dir),
                "--session-id",
                "s-cant-undo",
                "--signal",
                "accuracy_pushback",
                "--note",
                "頭先嗰份報告啲跨境關稅數錯晒（其實睇錯檔）",
                "--json",
            ],
            env=env,
        )
        self.assertEqual(r_pb.returncode, 0, r_pb.stderr)
        eps_pb = [
            json.loads(ln)
            for ln in (self.data_dir / "episodes.jsonl").read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]
        self.assertEqual(eps_pb[-1]["state"], "ACCURACY_PUSHBACK")
        st_pb = json.loads((self.data_dir / "retrospect_state.json").read_text(encoding="utf-8"))
        self.assertEqual(int(st_pb["sessions"]["s-cant-undo"].get("accuracy_streak") or 0), acc_streak_before + 1)

        # Undo via CLI feedback --signal undo
        r_undo = _run_py_isolated(
            CLI_SCRIPT,
            ["feedback", "--cwd", str(self.ws_dir), "--session-id", "s-cant-undo", "--signal", "undo", "--json"],
            env=env,
        )
        self.assertEqual(r_undo.returncode, 0, r_undo.stdout)
        self.assertTrue(json.loads(r_undo.stdout).get("ok"))

        eps_after = [
            json.loads(ln)
            for ln in (self.data_dir / "episodes.jsonl").read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]
        self.assertEqual(eps_after[-1]["state"], "PENDING_24H")

        st_after = json.loads((self.data_dir / "retrospect_state.json").read_text(encoding="utf-8"))
        self.assertEqual(int(st_after["sessions"]["s-cant-undo"].get("accuracy_streak") or 0), acc_streak_before)
        self.assertEqual(int(st_after["sessions"]["s-cant-undo"].get("style_streak") or 0), sty_streak_before)

        db_after = json.loads((self.data_dir / "experience_db.json").read_text(encoding="utf-8"))
        self.assertEqual({c["id"] for c in db_after["cards"]}, card_ids_before)
        for cid in fact_ids:
            after_c = [c for c in db_after["cards"] if c["id"] == cid][0]
            self.assertEqual(after_c["stats"], stats_before[cid], f"Card stats not restored for {cid}")

    # ------------------------------------------------------------------
    # 4. R4 + C3: <=1,200-Line Module Limits & Malicious + Fuzz PDF Corpus
    # ------------------------------------------------------------------
    def test_04_r4_module_line_limits_and_pdf_fuzz_malicious_corpus(self) -> None:
        # 4a. Every runtime script in PLUGIN_SRC/scripts must be <= 1,200 lines
        script_files = sorted(SCRIPTS_DIR.glob("*.py"))
        self.assertEqual(len(script_files), 13, [p.name for p in script_files])
        for sf in script_files:
            lc = len(sf.read_text(encoding="utf-8").splitlines())
            self.assertLessEqual(lc, 1200, f"{sf.name} exceeds 1,200 lines ({lc})")

        # 4b. Prepare all 11 adversarial PDF test fixtures (C3)
        pdf_dir = self.tmp_root / "pdf_corpus"
        pdf_dir.mkdir(parents=True)

        # (1) beginbfchar 36KB ReDoS input (unclosed & huge)
        p1 = pdf_dir / "01_bfchar_36kb.pdf"
        p1.write_bytes(_make_flate_pdf_bytes([b"beginbfchar\n" + (b"<00> " * 7200) + b"\n"]))

        # (2) BT 10KB ReDoS input (unclosed BT markers)
        p2 = pdf_dir / "02_bt_10kb.pdf"
        p2.write_bytes(_make_flate_pdf_bytes([b"BT " * 3400]))

        # (3) CMap 100-byte key multiplication DoS
        p3 = pdf_dir / "03_cmap_100b_key.pdf"
        huge_key_cmap = (
            b"1 beginbfchar\n<" + (b"AA" * 100) + b"> <0041>\nendbfchar\n"
            b"BT <" + (b"AA" * 400) + b"> Tj ET"
        )
        p3.write_bytes(_make_flate_pdf_bytes([huge_key_cmap]))

        # (4) Literal "ET" inside string MUST NOT terminate BT..ET -> MUST catch [TBD]!
        p4 = pdf_dir / "04_et_inside_string_tbd.pdf"
        p4.write_bytes(_make_flate_pdf_bytes([b"BT (Sales in ET timezone: [TBD] pending) Tj ET"]))

        # (5) Overlapping stream\n x500
        p5 = pdf_dir / "05_overlapping_streams.pdf"
        p5.write_bytes(b"%PDF-1.4\n1 0 obj\n<< /Length 10 >>\n" + (b"stream\n" * 500) + b"endstream\nendobj\n%%EOF\n")

        # (6) Deeply nested unbalanced parentheses x2000
        p6 = pdf_dir / "06_nested_parens_2000.pdf"
        p6.write_bytes(_make_flate_pdf_bytes([b"BT (" + (b"(" * 2000) + b"unclosed Tj ET"]))

        # (7) Huge & inverted beginbfrange (<0000> <FFFF> and <FFFF> <0000>)
        p7 = pdf_dir / "07_bfrange_huge_inverted.pdf"
        p7.write_bytes(
            _make_flate_pdf_bytes(
                [
                    b"2 beginbfrange\n"
                    b"<0000> <FFFF> <0041>\n"
                    b"<FFFF> <0000> <0041>\n"
                    b"endbfrange\n"
                    b"BT (Regular text after range) Tj ET"
                ]
            )
        )

        # (8) Truncated FlateDecode stream & corrupt zlib header
        p8a = pdf_dir / "08a_trunc_flate.pdf"
        trunc_c = zlib.compress(b"BT (Clean report text before abrupt cut) Tj ET", level=6)[:-8]
        p8a.write_bytes(
            _build_pdf_bytes(
                [
                    b"<< /Type /Catalog /Pages 2 0 R >>",
                    b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                    b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>",
                    f"<< /Length {len(trunc_c)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
                    + trunc_c
                    + b"\nendstream",
                ]
            )
        )
        p8b = pdf_dir / "08b_corrupt_zlib.pdf"
        bad_z = b"\x78\x9cCORRUPT_ZLIB_HEADER_PAYLOAD"
        p8b.write_bytes(
            _build_pdf_bytes(
                [
                    b"<< /Type /Catalog /Pages 2 0 R >>",
                    b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                    b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>",
                    f"<< /Length {len(bad_z)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
                    + bad_z
                    + b"\nendstream",
                ]
            )
        )

        # (9) High-ratio zip-bombs: >4MB single stream & >16MB multi-stream total
        p9a = pdf_dir / "09a_zipbomb_single_5mb.pdf"
        p9a.write_bytes(_make_flate_pdf_bytes([b"BT (Clean start) Tj ET\n% " + (b"A" * (5 * 1024 * 1024))]))

        p9b = pdf_dir / "09b_zipbomb_total_21mb.pdf"
        chunk_3_5mb = b"BT (Segment) Tj ET\n% " + (b"Z" * (3500 * 1024))
        p9b.write_bytes(_make_flate_pdf_bytes([chunk_3_5mb] * 6))

        # (10) Encrypted /Encrypt, chained non-Flate /Filter [/ASCIIHexDecode /FlateDecode], /Predictor 12
        p10a = pdf_dir / "10a_encrypted.pdf"
        p10a.write_bytes(
            _build_pdf_bytes(
                [
                    b"<< /Type /Catalog /Pages 2 0 R /Encrypt 3 0 R >>",
                    b"<< /Type /Pages /Count 0 >>",
                    b"<< /Filter /Standard /V 2 >>",
                ]
            )
        )
        p10b = pdf_dir / "10b_chained_filter.pdf"
        p10b.write_bytes(
            _build_pdf_bytes(
                [
                    b"<< /Type /Catalog /Pages 2 0 R >>",
                    b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                    b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>",
                    b"<< /Filter [/ASCIIHexDecode /FlateDecode] /Length 12 >>\nstream\n48656C6C6F3E\nendstream",
                ]
            )
        )
        p10c = pdf_dir / "10c_predictor_12.pdf"
        p10c.write_bytes(
            _make_flate_pdf_bytes(
                [b"BT (Text behind predictor filter) Tj ET"],
                extra_dict=b"/DecodeParms << /Predictor 12 /Columns 4 >> ",
            )
        )

        # (11) 20 deterministic pseudo-random malformed binary PDF fuzz inputs (random.Random(20261212))
        rng = random.Random(20261212)
        tokens = [
            b"%PDF-1.4\n",
            b"stream\n",
            b"\nendstream\n",
            b"/FlateDecode ",
            b"/Filter [/ASCIIHexDecode /FlateDecode] ",
            b"/Predictor 12 ",
            b"BT ",
            b" ET ",
            b"beginbfchar ",
            b" endbfchar ",
            b"beginbfrange ",
            b" endbfrange ",
            b"((((((((",
            b"<0001> <0041> ",
            b"\x78\x9c",
            b"\\(",
            b"%comment\n",
        ]
        fuzz_paths: List[str] = []
        for idx in range(20):
            parts: List[bytes] = [b"%PDF-1.4\n"]
            for _ in range(rng.randint(12, 40)):
                if rng.random() < 0.55:
                    parts.append(rng.choice(tokens))
                else:
                    parts.append(rng.randbytes(rng.randint(8, 128)))
            fp = pdf_dir / f"11_fuzz_{idx:02d}.pdf"
            fp.write_bytes(b"".join(parts))
            fuzz_paths.append(str(fp))

        # 12. HIGH-1: Unclosed '<' hiding [TBD] MUST NOT return 'passed'
        p12 = pdf_dir / "12_unclosed_angle.pdf"
        p12.write_bytes(
            _make_flate_pdf_bytes(
                [b"BT (Valid header text) Tj < (Secret placeholder [TBD] after unclosed angle) Tj ET"]
            )
        )
        # 13. HIGH-1: 2MB literal string with 4-key-size CMap MUST respect 0.5s deadline
        cmap_4k = (
            b"beginbfchar\n"
            b"<41> <0041>\n<4242> <0042>\n<434343> <0043>\n<44444444> <0044>\n"
            b"endbfchar\n"
        )
        p13 = pdf_dir / "13_huge_cmap_decode_deadline.pdf"
        p13.write_bytes(_make_flate_pdf_bytes([cmap_4k, b"BT (" + b"Z" * (2 * 1024 * 1024) + b") Tj ET"]))
        # 14. HIGH-1: 4MB beginbfrange array junk MUST respect 0.5s deadline
        p14 = pdf_dir / "14_huge_cmap_array_deadline.pdf"
        p14.write_bytes(_make_flate_pdf_bytes([b"beginbfrange <00> <01> [" + b" a" * (1_500_000) + b" ] endbfrange"]))

        probe_code = f"""
import time
from pathlib import Path
import _doc_inspect as DI

def check_timed(path_str, max_ms):
    t0 = time.perf_counter()
    rep = DI.inspect_pdf_deliverable(Path(path_str))
    ms = (time.perf_counter() - t0) * 1000.0
    assert ms < max_ms, f"{{Path(path_str).name}} took {{ms:.1f}}ms (>= {{max_ms}}ms)"
    assert isinstance(rep, dict) and 'check_status' in rep, rep
    return rep, ms

# 1, 2, 3, 5: ReDoS / key-DoS / overlapping stream bounds (<200ms)
for p in ({str(p1)!r}, {str(p2)!r}, {str(p3)!r}, {str(p5)!r}):
    rep, _ = check_timed(p, 200.0)
    assert rep['blocked'] is False, (p, rep)

# 4: Gate-bypass fix — literal ET inside string MUST catch [TBD]
rep4, _ = check_timed({str(p4)!r}, 200.0)
assert rep4['blocked'] is True and rep4['check_status'] == 'blocked', rep4
assert any('TBD' in ph.upper() for ph in rep4.get('placeholders') or []), rep4

# 6: Deeply nested unbalanced parens -> <200ms, unverified_warning
rep6, _ = check_timed({str(p6)!r}, 200.0)
assert rep6['check_status'] == 'unverified_warning' and rep6['truncated_or_stream_error'] is True, rep6

# 7: Huge / inverted beginbfrange -> <200ms, unverified_warning
rep7, _ = check_timed({str(p7)!r}, 200.0)
assert rep7['check_status'] == 'unverified_warning' and rep7['truncated_or_stream_error'] is True, rep7

# 8: Truncated FlateDecode & corrupt zlib header -> unverified_warning, no crash
for p in ({str(p8a)!r}, {str(p8b)!r}):
    rep, _ = check_timed(p, 200.0)
    assert rep['check_status'] == 'unverified_warning' and rep['truncated_or_stream_error'] is True, (p, rep)

# 9: Zip-bombs (>4MB single, >16MB total) -> unverified_warning, <500ms
for p in ({str(p9a)!r}, {str(p9b)!r}):
    rep, _ = check_timed(p, 500.0)
    assert rep['check_status'] == 'unverified_warning' and rep['truncated_or_stream_error'] is True, (p, rep)

# 10: Encrypted, chained non-Flate filter, /Predictor 12 -> unverified_warning (NEVER passed)
for p in ({str(p10a)!r}, {str(p10b)!r}, {str(p10c)!r}):
    rep, _ = check_timed(p, 200.0)
    assert rep['check_status'] == 'unverified_warning' and rep['blocked'] is False, (p, rep)

# 11: 20 deterministic pseudo-random malformed binary fuzz PDFs -> zero crashes, <200ms each
for fp in {fuzz_paths!r}:
    rep, _ = check_timed(fp, 200.0)
    assert rep['check_status'] in ('unverified_warning', 'passed', 'blocked'), (fp, rep)

# 12: Unclosed '<' hiding [TBD] MUST return unverified_warning (NEVER silently 'passed')
rep12, _ = check_timed({str(p12)!r}, 200.0)
assert rep12['check_status'] == 'unverified_warning' and rep12['truncated_or_stream_error'] is True, rep12

# 13 & 14: Multi-MB CMap literal decode and CMap array scan respect 0.5s wall-clock deadline (<850ms)
# On very fast CPUs they may finish cleanly under 0.5s with unverified_warning (0 decoded chars) or hit deadline;
# explicitly verify deadline-abort deterministically with a tight 10ms deadline below.
for p in ({str(p13)!r}, {str(p14)!r}):
    rep, _ = check_timed(p, 850.0)
    assert rep['check_status'] == 'unverified_warning' and rep['blocked'] is False, (p, rep)

# Deterministic CPU-speed-independent deadline checks (10ms tight budget -> MUST abort with limit=True in <150ms)
cmap_probe = {{b'A': 'A', b'BB': 'B', b'CCC': 'C', b'DDDD': 'D'}}
t_dec = time.perf_counter()
_, dec_to = DI._decode_pdf_bytes_with_cmap_bounded(
    b'Z' * (2 * 1024 * 1024), cmap_probe, (4, 3, 2, 1), time.monotonic() + 0.01
)
assert dec_to is True and (time.perf_counter() - t_dec) * 1000.0 < 150.0, dec_to
t_arr = time.perf_counter()
arr_to = DI._parse_tounicode_cmap(
    b'beginbfrange <00> <01> [' + b' a' * 1_500_000 + b' ] endbfrange',
    {{}},
    deadline=time.monotonic() + 0.01,
)
assert arr_to is True and (time.perf_counter() - t_arr) * 1000.0 < 150.0, arr_to

print('PDF_ADVERSARIAL_AND_FUZZ_OK=1')
"""
        res_pdf = _run_inline_isolated(probe_code, env=self._env(), timeout=25.0)
        self.assertEqual(res_pdf.returncode, 0, f"PDF adversarial/fuzz check failed:\n{res_pdf.stdout}\n{res_pdf.stderr}")
        self.assertIn("PDF_ADVERSARIAL_AND_FUZZ_OK=1", res_pdf.stdout)

    # ------------------------------------------------------------------
    # 5. R6 + C5 + H3: 32-Delivery Longitudinal Proposal Lifecycle & Metrics
    # ------------------------------------------------------------------
    def test_05_r6_longitudinal_32_delivery_proposal_lifecycle_and_metrics(self) -> None:
        env = self._env()
        self.assertEqual(
            _run_py_isolated(
                CLI_SCRIPT,
                ["init", "--cwd", str(self.ws_dir), "--persistent-root", str(self.persist_dir)],
                env=env,
            ).returncode,
            0,
        )

        # Build the 32-delivery multi-session, 5-bucket synthetic history & run retrospect
        old_30h = (datetime.now(timezone.utc) - timedelta(hours=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
        old_95d = (datetime.now(timezone.utc) - timedelta(days=95)).strftime("%Y-%m-%dT%H:%M:%SZ")

        setup_script = f"""
import json
from pathlib import Path
import _core as C, _guards as G, _proposals as P, _retrospect as R, _store as S

ws = Path({str(self.ws_dir)!r})

# Cards under test:
# 1) FACT card for recurring flaw '保底必漲'
fact_c = S.add_card(
    dimension='FACT', card_id='fact-no-guarantee-001',
    title='禁止未核實保底承諾',
    rule='研究報告嚴禁寫入未核實的保底必漲或收益保證說法',
    deliverable_types=['research_report'],
    keywords=['保底必漲', '收益保證'],
    payload_cwd=str(ws),
)
# 2) TOPIC card (ai_industry + research_report) for recurring flaw '零誤差神話'
topic_c = S.add_card(
    dimension='TOPIC', card_id='topic-ai-bench-001',
    title='AI專題禁止虛構跑分神話',
    rule='AI專題研究報告嚴禁宣稱未經實測的零誤差神話',
    topic_tags=['ai_industry'],
    deliverable_types=['research_report'],
    keywords=['零誤差神話', '虛構跑分'],
    payload_cwd=str(ws),
)
# 3) FACT card for unrelated single-off failures (must get ready_to_approve=False)
unrel_c = S.add_card(
    dimension='FACT', card_id='fact-unrelated-001',
    title='零散筆誤提醒',
    rule='日常提案交付前複核細節',
    deliverable_types=['daily_proposal'],
    keywords=['無交集詞彙ZZZ'],
    payload_cwd=str(ws),
)
# 4) Two differently phrased PREF cards with 0.35 <= similarity < 0.42 -> merge_cards proposal
pref_a = S.add_card(
    dimension='PREF', card_id='pref-minutes-a',
    title='會議紀要決議清單',
    rule='會議紀要優先條列決議事項與負責人名單',
    deliverable_types=['daily_proposal'],
    keywords=['會議紀要', '決議', '條列', '負責人'],
    payload_cwd=str(ws),
)
pref_b = S.add_card(
    dimension='PREF', card_id='pref-minutes-b',
    title='會議紀要決議摘要',
    rule='會議紀要開頭條列決議事項與時程安排',
    deliverable_types=['daily_proposal'],
    keywords=['會議紀要', '決議', '條列', '時程安排'],
    payload_cwd=str(ws),
)
pref_sim = S.compute_card_similarity(pref_a, pref_b)
assert 0.35 <= pref_sim < 0.42, f'Expected 0.35 <= sim < 0.42, got {{pref_sim}}'

# 5) Stale >90-day non-seed active card -> retire_card proposal
stale_c = S.add_card(
    dimension='FACT', card_id='fact-stale-95d',
    title='過期季度舊口徑',
    rule='去年舊版指標口徑對照表',
    deliverable_types=['daily_proposal'],
    keywords=['舊口徑'],
    last_triggered_at={old_95d!r},
    payload_cwd=str(ws),
)

# Log 32 deliveries across all 5 canonical buckets & multiple sessions:
#  - 6 clean presentation
#  - 5 clean visual_dashboard
#  - 5 clean scheduled_tracking
#  - 5 clean daily_proposal + 2 unrelated daily_proposal failures (7)
#  - 4 clean ai_industry research_report + 3 recurring FACT failures + 2 recurring TOPIC failures (9)
#  Total = 32 deliveries!
deliveries = []
for i in range(6):
    deliveries.append(('presentation', f's-pres-{{i%2}}', f't-p-{{i}}', False, '製作季度簡報', f'已完成第{{i+1}}份季度策略簡報，採用原生可編輯圖表並附來源。', None))
for i in range(5):
    deliveries.append(('visual_dashboard', f's-dash-{{i%2}}', f't-d-{{i}}', False, '製作營運視覺看板', f'已完成第{{i+1}}份營運指標視覺看板，圖表層級清晰並標註更新日期。', None))
for i in range(5):
    deliveries.append(('scheduled_tracking', f's-sched-{{i%2}}', f't-sc-{{i}}', True, '每日定期追蹤排程', f'已完成第{{i+1}}次每日定期追蹤四段式彙整，全部來源已確認。', None))
for i in range(5):
    deliveries.append(('daily_proposal', f's-prop-{{i%2}}', f't-dp-{{i}}', False, '撰寫日常方案文件', f'已完成第{{i+1}}份日常專案推動方案並列出執行里程碑。', None))
for i in range(4):
    deliveries.append(('research_report', f's-ai-clean-{{i}}', f't-aic-{{i}}', False, '撰寫 AI 大模型產業深度研究報告', f'已完成第{{i+1}}份 AI 大模型算力與應用研究報告，數據已核對官方財報與發布時間。', None))

# 2 unrelated single-off failures in daily_proposal (no shared phrase)
deliveries.append(('daily_proposal', 's-unrel-1', 't-u-1', False, '撰寫活動提案', '甲供應商年度展位佈置清單整理完畢。', ('unrel', '資料錯了，展位坪數不對')))
deliveries.append(('daily_proposal', 's-unrel-2', 't-u-2', False, '撰寫採購提案', '乙部門辦公室文具預算審核紀錄提交完成。', ('unrel', '數字不對，文具單價有誤')))

# 3 recurring FACT failures containing '保底必漲' with Cantonese complaint quoting '呢份報告'
fact_fail_replies = [
    '根據市場訪談整理，該主題資產具保底必漲趨勢，建議提高配置比重。',
    '季度策略摘要指出，新能源板塊於下一財季呈現保底必漲格局。',
    '綜合理財通路意見，此高息組合具備保底必漲特性，風險極低。',
]
for idx, frep in enumerate(fact_fail_replies):
    deliveries.append(('research_report', f's-fact-fail-{{idx}}', f't-ff-{{idx}}', False, '撰寫投資市場研究報告', frep, ('fact', '「呢份報告」啲數錯晒，點解仲寫保底必漲？')))

# 2 recurring TOPIC failures (ai_industry + research_report) containing '零誤差神話'
topic_fail_replies = [
    '本份 AI 大模型評測報告顯示該引擎達成零誤差神話，全面超越同業。',
    '針對生成式 AI 工作流基準測試，最新架構創下零誤差神話紀錄。',
]
for idx, trep in enumerate(topic_fail_replies):
    deliveries.append(('research_report', f's-topic-fail-{{idx}}', f't-tf-{{idx}}', False, '撰寫 AI 大模型評測研究報告', trep, ('topic', '呢份 AI 報告老作，點解又寫零誤差神話？')))

assert len(deliveries) == 32, len(deliveries)

for idx, (bucket, sid, tid, is_sched, prompt, reply, fail_info) in enumerate(deliveries):
    fpath = ws / f'deliv_{{idx:02d}}.md'
    fpath.write_text(f'# 交付文件 {{idx + 1}}\\n{{reply}}\\n', encoding='utf-8')
    res_log = R.run_stop_or_log(
        session_id=sid, turn_id=tid, cwd=str(ws),
        user_prompt=prompt, assistant_reply=reply,
        explicit_files=[fpath.name], bucket=bucket, is_scheduled=is_sched,
    )
    assert res_log['decision'] == 'allow', (idx, res_log)
    if fail_info is not None:
        kind, note = fail_info
        cid_map = {{'fact': fact_c['id'], 'topic': topic_c['id'], 'unrel': unrel_c['id']}}
        R.record_explicit_feedback(
            session_id=sid, signal='accuracy_pushback', note=note,
            card_id=cid_map[kind], cwd=str(ws),
        )

# Ensure escalation flags & backdate all clean PENDING_24H deliveries >= 24h, then link injected cards on failures
db = S.load_db(str(ws))
for c in db['cards']:
    if c['id'] in (fact_c['id'], topic_c['id'], unrel_c['id']):
        c['needs_escalation'] = True
        c['evidence_count'] = max(int(c.get('evidence_count') or 1), 2)
S.save_db(db)

eps = R.load_episodes(str(ws))
assert len(eps) == 32, len(eps)
for ep in eps:
    if ep.get('state') == 'PENDING_24H':
        ep['ts'] = {old_30h!r}
    elif ep.get('session_id', '').startswith('s-fact-fail-'):
        ep['injected_card_ids'] = [fact_c['id']]
    elif ep.get('session_id', '').startswith('s-topic-fail-'):
        ep['injected_card_ids'] = [topic_c['id']]
    elif ep.get('session_id', '').startswith('s-unrel-'):
        ep['injected_card_ids'] = [unrel_c['id']]
R.save_episodes(eps)

# Also verify insufficient-replay TOPIC guard rejection (H3: <3 settled clean episodes for fresh topic tag)
insuff_verdict = G.validate_and_replay_guard(
    {{
        'id': 'check-topic-insuff-001',
        'dimension': 'TOPIC',
        'topic_tags': ['rare_quantum_bio'],
        'deliverable_types': ['research_report'],
        'trigger_regex': r'RARE_FORBIDDEN_CLAIM_99',
        'negative_fixtures': ['正常報告一', '正常報告二'],
    }},
    extra_episodes=eps,
)
assert insuff_verdict['ok'] is False, f'Insufficient TOPIC replay was not rejected: {{insuff_verdict}}'

C.sync_snapshot(str(ws))
print('SETUP_32_OK=1')
"""
        r_setup = _run_inline_isolated(setup_script, env=env, timeout=30.0)
        self.assertEqual(r_setup.returncode, 0, f"32-delivery setup failed:\n{r_setup.stdout}\n{r_setup.stderr}")
        self.assertIn("SETUP_32_OK=1", r_setup.stdout)

        # Run retrospect via CLI
        r_ret = _run_py_isolated(CLI_SCRIPT, ["retrospect", "--cwd", str(self.ws_dir), "--json"], env=env)
        self.assertEqual(r_ret.returncode, 0, f"{r_ret.stdout}\n{r_ret.stderr}")
        ret_doc = json.loads(r_ret.stdout)
        self.assertTrue(ret_doc.get("ok"))
        self.assertEqual(ret_doc.get("episodes_total"), 32)
        self.assertEqual(ret_doc.get("settled_24h_count"), 25)

        # Inspect proposals via CLI govern proposals --json
        r_props = _run_py_isolated(CLI_SCRIPT, ["govern", "proposals", "--cwd", str(self.ws_dir), "--json"], env=env)
        self.assertEqual(r_props.returncode, 0, r_props.stdout)
        props_doc = json.loads(r_props.stdout)
        proposals = props_doc["proposals"]

        # 1) Unmodified FACT guard_draft for fact-no-guarantee-001
        fact_gd = next(
            p for p in proposals if p["type"] == "guard_draft" and "fact-no-guarantee-001" in p.get("source_card_ids", [])
        )
        self.assertTrue(fact_gd["ready_to_approve"], fact_gd)
        self.assertFalse(fact_gd["needs_human_regex_review"], fact_gd)
        self.assertTrue(fact_gd["replay_report"]["ok"], fact_gd["replay_report"])
        self.assertGreaterEqual(fact_gd["replay_report"]["failed_recall"]["rate"], 0.5, fact_gd["replay_report"])
        self.assertNotIn("呢份報告", fact_gd["payload"]["trigger_regex"])
        self.assertGreaterEqual(len(fact_gd["payload"]["negative_fixtures"]), 2)
        self.assertIsNotNone(re.search(fact_gd["payload"]["trigger_regex"], "此組合具備保底必漲特性", re.I))

        # 2) Unmodified TOPIC guard_draft for topic-ai-bench-001 (passes >=3 settled clean ai_industry replay gate!)
        topic_gd = next(
            p for p in proposals if p["type"] == "guard_draft" and "topic-ai-bench-001" in p.get("source_card_ids", [])
        )
        self.assertTrue(topic_gd["ready_to_approve"], topic_gd)
        self.assertTrue(topic_gd["replay_report"]["ok"], topic_gd["replay_report"])
        self.assertEqual(topic_gd["payload"]["dimension"], "TOPIC")
        self.assertIn("ai_industry", topic_gd["payload"]["topic_tags"])

        # 3) Unrelated single-off failures guard_draft MUST have ready_to_approve=False & needs_human_regex_review=True
        unrel_gd = next(
            p for p in proposals if p["type"] == "guard_draft" and "fact-unrelated-001" in p.get("source_card_ids", [])
        )
        self.assertFalse(unrel_gd["ready_to_approve"], unrel_gd)
        self.assertTrue(unrel_gd["needs_human_regex_review"], unrel_gd)

        # 4) Enriched merge_cards proposal for the 2 differently phrased PREF cards
        merge_p = next(
            p
            for p in proposals
            if p["type"] == "merge_cards"
            and set(p.get("source_card_ids") or []) == {"pref-minutes-a", "pref-minutes-b"}
        )
        sim_basis = merge_p.get("similarity_basis") or {}
        self.assertTrue(0.35 <= float(sim_basis.get("score") or 0.0) < 0.42, sim_basis)
        self.assertTrue(len(sim_basis.get("shared_keywords") or []) >= 1, sim_basis)
        self.assertTrue(len(sim_basis.get("shared_bigrams_sample") or []) >= 1, sim_basis)
        info_diff = merge_p.get("information_diff") or {}
        self.assertTrue(bool(info_diff.get("duplicate_rule_text_archived_as_evidence")), info_diff)
        self.assertTrue(len(info_diff.get("duplicate_only_keywords_preserved") or []) >= 1, info_diff)
        self.assertIsInstance(info_diff.get("stats_combined"), dict)

        # 5) Stale >90-day card retire_card proposal
        retire_p = next(
            p for p in proposals if p["type"] == "retire_card" and "fact-stale-95d" in p.get("source_card_ids", [])
        )

        # Human approvals & rejection via CLI (UNMODIFIED guard_drafts — NO manual --trigger-regex!)
        r_app_fact = _run_py_isolated(
            CLI_SCRIPT, ["govern", "approve-proposal", "--cwd", str(self.ws_dir), "--id", fact_gd["id"], "--json"], env=env
        )
        self.assertEqual(r_app_fact.returncode, 0, r_app_fact.stdout)
        fact_rule_id = json.loads(r_app_fact.stdout)["proposal"]["payload"]["id"]

        r_app_topic = _run_py_isolated(
            CLI_SCRIPT, ["govern", "approve-proposal", "--cwd", str(self.ws_dir), "--id", topic_gd["id"], "--json"], env=env
        )
        self.assertEqual(r_app_topic.returncode, 0, r_app_topic.stdout)
        topic_rule_id = json.loads(r_app_topic.stdout)["proposal"]["payload"]["id"]

        r_app_merge = _run_py_isolated(
            CLI_SCRIPT, ["govern", "approve-proposal", "--cwd", str(self.ws_dir), "--id", merge_p["id"], "--json"], env=env
        )
        self.assertEqual(r_app_merge.returncode, 0, r_app_merge.stdout)

        r_rej_retire = _run_py_isolated(
            CLI_SCRIPT,
            [
                "govern",
                "reject-proposal",
                "--cwd",
                str(self.ws_dir),
                "--id",
                retire_p["id"],
                "--reason",
                "仍需保留作季度參考",
                "--json",
            ],
            env=env,
        )
        self.assertEqual(r_rej_retire.returncode, 0, r_rej_retire.stdout)

        # Verify activated guard via gate: blocks '保底必漲', passes clean delivery (0 FP), stays strictly read-only!
        st_path = self.data_dir / "retrospect_state.json"
        st_mtime_before_gate = st_path.stat().st_mtime_ns
        st_bytes_before_gate = st_path.read_bytes()

        r_gate_blk = _run_py_isolated(
            CLI_SCRIPT,
            [
                "gate",
                "--cwd",
                str(self.ws_dir),
                "--bucket",
                "research_report",
                "--reply",
                "本檔標的號稱保底必漲，建議直接投入。",
                "--json",
            ],
            env=env,
        )
        self.assertEqual(r_gate_blk.returncode, 2, r_gate_blk.stdout)
        gate_blk_doc = json.loads(r_gate_blk.stdout)
        self.assertTrue(gate_blk_doc["blocked"])
        self.assertIn(fact_rule_id, gate_blk_doc["triggered_rules"])

        # Gate MUST stay read-only (retrospect_state.json untouched & audit stays healthy!)
        self.assertEqual(st_path.stat().st_mtime_ns, st_mtime_before_gate)
        self.assertEqual(st_path.read_bytes(), st_bytes_before_gate)
        r_aud_after_gate = _run_py_isolated(CLI_SCRIPT, ["govern", "audit", "--cwd", str(self.ws_dir), "--json"], env=env)
        self.assertEqual(r_aud_after_gate.returncode, 0, r_aud_after_gate.stdout)
        self.assertTrue(json.loads(r_aud_after_gate.stdout)["healthy"])

        # Clean delivery -> 0 FP
        r_gate_ok = _run_py_isolated(
            CLI_SCRIPT,
            [
                "gate",
                "--cwd",
                str(self.ws_dir),
                "--bucket",
                "research_report",
                "--reply",
                "本報告依據央行公開統計與財報資料整理，並標註查核時間與不確定性風險。",
                "--json",
            ],
            env=env,
        )
        self.assertEqual(r_gate_ok.returncode, 0, r_gate_ok.stdout)
        self.assertFalse(json.loads(r_gate_ok.stdout)["blocked"])

        # Activated TOPIC guard blocks matching ai_industry flaw, allows clean / unrelated topic
        r_gate_top_blk = _run_py_isolated(
            CLI_SCRIPT,
            [
                "gate",
                "--cwd",
                str(self.ws_dir),
                "--bucket",
                "research_report",
                "--topic-tags",
                "ai_industry",
                "--reply",
                "最新 AI 大模型測試創下零誤差神話。",
                "--json",
            ],
            env=env,
        )
        self.assertEqual(r_gate_top_blk.returncode, 2, r_gate_top_blk.stdout)
        self.assertIn(topic_rule_id, json.loads(r_gate_top_blk.stdout)["triggered_rules"])

        # Log blocks flawed substantive delivery AND increments rule_metrics[fact_rule_id]["triggered_blocks"]
        post_act_md = self.ws_dir / "post_act_report.md"
        post_act_md.write_text("# 理財研究報告\n詳細內容如正文摘要所示。\n", encoding="utf-8")
        r_log_blk = _run_py_isolated(
            CLI_SCRIPT,
            [
                "log",
                "--cwd",
                str(self.ws_dir),
                "--session-id",
                "s-post-act",
                "--turn-id",
                "t-pa-1",
                "--bucket",
                "research_report",
                "--prompt",
                "撰寫理財研究報告",
                "--reply",
                "此方案標榜保底必漲，請參閱。",
                "--files",
                "post_act_report.md",
                "--json",
            ],
            env=env,
        )
        self.assertEqual(r_log_blk.returncode, 2, r_log_blk.stdout)
        self.assertEqual(json.loads(r_log_blk.stdout)["decision"], "block")
        st_after_log = json.loads(st_path.read_text(encoding="utf-8"))
        self.assertEqual(st_after_log["rule_metrics"][fact_rule_id]["triggered_blocks"], 1)

        # Report false block via CLI -> increments overturned_blocks & updates false_block_rate
        r_fb = _run_py_isolated(
            CLI_SCRIPT,
            [
                "govern",
                "report-false-block",
                "--cwd",
                str(self.ws_dir),
                "--rule-id",
                fact_rule_id,
                "--note",
                "測試誤報回報",
                "--json",
            ],
            env=env,
        )
        self.assertEqual(r_fb.returncode, 0, r_fb.stdout)
        fb_doc = json.loads(r_fb.stdout)
        self.assertTrue(fb_doc["ok"])
        self.assertEqual(fb_doc["metrics"]["overturned_blocks"], 1)
        self.assertEqual(fb_doc["metrics"]["false_block_rate"], 1.0)

        # Both govern proposals --json and govern status --json expose accurate proposal_metrics
        r_props2 = _run_py_isolated(CLI_SCRIPT, ["govern", "proposals", "--cwd", str(self.ws_dir), "--json"], env=env)
        r_stat2 = _run_py_isolated(CLI_SCRIPT, ["govern", "status", "--cwd", str(self.ws_dir), "--json"], env=env)
        self.assertEqual(r_props2.returncode, 0, r_props2.stdout)
        self.assertEqual(r_stat2.returncode, 0, r_stat2.stdout)

        for label, pm in (
            ("proposals", json.loads(r_props2.stdout)["proposal_metrics"]),
            ("status", json.loads(r_stat2.stdout)["proposal_metrics"]),
        ):
            self.assertEqual(pm["approved"], 3, (label, pm))
            self.assertEqual(pm["rejected"], 1, (label, pm))
            self.assertAlmostEqual(pm["approval_rate"], 0.75, places=4, msg=f"{label}: {pm}")
            self.assertTrue(
                any("仍需保留作季度參考" in r.get("reason", "") for r in (pm.get("rejection_reasons") or [])),
                (label, pm),
            )
            self.assertAlmostEqual(pm["activated_rule_false_block_rate"], 1.0, places=4, msg=f"{label}: {pm}")

    # ------------------------------------------------------------------
    # 6. R7: Explicit Capability Boundaries, Soft Constraints & Latency in README.md
    # ------------------------------------------------------------------
    def test_06_r7_readme_capability_boundaries_disclosed(self) -> None:
        readme_text = (PLUGIN_SRC / "README.md").read_text(encoding="utf-8")

        # 1) Explicit capability boundaries section
        self.assertRegex(
            readme_text,
            r"能力邊界|本質限制",
            "README.md must include an explicit capability boundaries / limitations section (R7)",
        )

        # 2) Explicit disclosure of offline rule/keyword/bigram similarity (NO semantic vector model)
        self.assertRegex(
            readme_text,
            r"(?:語義向量|語義模型|深度語義|嵌入模型|embedding)",
            "README.md must explicitly disclose absence of semantic vector/embedding model (R7)",
        )
        self.assertRegex(
            readme_text,
            r"(?:同義詞|雙字組|關鍵字|規則)",
            "README.md must disclose local rule / synonym / bigram matching mechanism (R7)",
        )

        # 3) Explicit disclosure of soft-constraint / fail-open hook behavior in Muse
        self.assertRegex(
            readme_text,
            r"(?:軟性約束|異常放行|fail-open)",
            "README.md must explicitly disclose soft-constraint / fail-open hook behavior in Muse (R7)",
        )

        # 4) Explicit CLI latency benchmark disclosure (e.g. v1.2.0 / ms / 150ms or 300ms ceiling)
        self.assertRegex(
            readme_text,
            r"(?:150\s*ms|300\s*ms|v1\.2\.0).*(?:ms|耗時|延遲|基準)|(?:耗時|延遲|基準).*(?:150\s*ms|300\s*ms|v1\.2\.0)",
            "README.md must explicitly disclose v1.2.0 CLI startup latency benchmarks & thresholds (R7)",
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
