#!/usr/bin/env python3
"""Offline CLI latency benchmark with hard median-latency assertions for muse-rsi-loop."""

from __future__ import annotations

import argparse
import json
import math
import os
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.dont_write_bytecode = True

DEFAULT_PROMPT = "請整理一份本季產品策略簡報"


def _detect_default_cli() -> Path:
    repo_root = Path(__file__).resolve().parent.parent
    candidates = (
        repo_root / "plugin_src" / "scripts" / "muse_rsi_cli.py",
        repo_root / "scripts" / "muse_rsi_cli.py",
    )
    for cand in candidates:
        if cand.is_file():
            return cand
    return candidates[0]


def _parse_inject_delay_ms() -> Tuple[float, Optional[str]]:
    raw = os.environ.get("MUSE_RSI_BENCH_INJECT_DELAY_MS", "").strip()
    if not raw:
        return 0.0, None
    try:
        val = float(raw)
    except ValueError:
        return 0.0, f"Invalid MUSE_RSI_BENCH_INJECT_DELAY_MS value: {raw!r}"
    if not math.isfinite(val) or val < 0.0:
        return 0.0, f"Invalid MUSE_RSI_BENCH_INJECT_DELAY_MS value (must be finite >= 0): {raw!r}"
    return val, None


def run_benchmarks(
    cli_path: Path,
    *,
    runs: int = 5,
    warmup: int = 1,
    status_ceiling_ms: float = 150.0,
    preflight_ceiling_ms: float = 180.0,
    local_target_ms: float = 150.0,
    inject_delay_ms: Optional[float] = None,
) -> Dict[str, Any]:
    ceilings_ms: Dict[str, float] = {
        "govern_status": float(status_ceiling_ms),
        "preflight": float(preflight_ceiling_ms),
    }
    failures: List[str] = []
    results: Dict[str, Dict[str, Any]] = {}

    if inject_delay_ms is None:
        delay_ms, delay_err = _parse_inject_delay_ms()
        if delay_err:
            failures.append(delay_err)
    else:
        delay_ms = float(inject_delay_ms)
        if not math.isfinite(delay_ms) or delay_ms < 0.0:
            failures.append(f"Invalid inject_delay_ms value (must be finite >= 0): {inject_delay_ms!r}")
            delay_ms = 0.0

    if runs < 1:
        failures.append(f"--runs must be >= 1, got {runs}")
    if warmup < 0:
        failures.append(f"--warmup must be >= 0, got {warmup}")
    if status_ceiling_ms <= 0.0:
        failures.append(f"--status-ceiling-ms must be > 0, got {status_ceiling_ms}")
    if preflight_ceiling_ms <= 0.0:
        failures.append(f"--preflight-ceiling-ms must be > 0, got {preflight_ceiling_ms}")

    resolved_cli = cli_path.resolve()
    if not resolved_cli.is_file():
        failures.append(f"CLI script not found: {resolved_cli}")

    if failures:
        return {
            "runs": runs,
            "warmup": warmup,
            "local_target_ms": float(local_target_ms),
            "ceilings_ms": ceilings_ms,
            "inject_delay_ms": delay_ms,
            "results": results,
            "ok": False,
            "failures": failures,
        }

    with tempfile.TemporaryDirectory(prefix="muse_rsi_bench_") as tmpdir:
        base = Path(tmpdir)
        home_dir = base / "home"
        persist_dir = base / "persist"
        data_dir = base / "data"
        engine_dir = base / "engine"
        work_dir = base / "work"
        for d in (home_dir, persist_dir, data_dir, engine_dir, work_dir):
            d.mkdir(parents=True, exist_ok=True)

        child_env = {
            "PATH": os.environ.get("PATH") or "/usr/local/bin:/usr/bin:/bin",
            "LC_ALL": "C.UTF-8",
            "LANG": "C.UTF-8",
            "HOME": str(home_dir),
            "MUSE_PERSISTENT_ROOT": str(persist_dir),
            "MUSE_RSI_DATA_DIR": str(data_dir),
            "MUSE_RSI_ENGINE_DIR": str(engine_dir),
        }

        init_cmd = [
            sys.executable,
            "-I",
            "-B",
            str(resolved_cli),
            "init",
            "--cwd",
            str(work_dir),
            "--persistent-root",
            str(persist_dir),
            "--json",
        ]
        init_proc = subprocess.run(
            init_cmd,
            env=child_env,
            cwd=str(work_dir),
            capture_output=True,
            text=True,
        )
        if init_proc.returncode != 0:
            detail = (init_proc.stderr or init_proc.stdout or "").strip()
            failures.append(f"init failed (rc={init_proc.returncode}): {detail}")
            return {
                "runs": runs,
                "warmup": warmup,
                "local_target_ms": float(local_target_ms),
                "ceilings_ms": ceilings_ms,
                "inject_delay_ms": delay_ms,
                "results": results,
                "ok": False,
                "failures": failures,
            }

        benchmarks = (
            (
                "govern_status",
                [
                    sys.executable,
                    "-I",
                    "-B",
                    str(resolved_cli),
                    "govern",
                    "status",
                    "--cwd",
                    str(work_dir),
                    "--json",
                ],
                ceilings_ms["govern_status"],
            ),
            (
                "preflight",
                [
                    sys.executable,
                    "-I",
                    "-B",
                    str(resolved_cli),
                    "preflight",
                    "--cwd",
                    str(work_dir),
                    "--prompt",
                    DEFAULT_PROMPT,
                    "--json",
                ],
                ceilings_ms["preflight"],
            ),
        )

        for name, cmd, ceiling_ms in benchmarks:
            cmd_ok = True
            for w_idx in range(warmup):
                w_cmd = list(cmd)
                if name == "preflight":
                    w_cmd.extend(["--session-id", "bench-sess", "--turn-id", f"bench-warmup-{w_idx}"])
                w_proc = subprocess.run(
                    w_cmd,
                    env=child_env,
                    cwd=str(work_dir),
                    capture_output=True,
                    text=True,
                )
                if w_proc.returncode != 0:
                    cmd_ok = False
                    detail = (w_proc.stderr or w_proc.stdout or "").strip()
                    failures.append(
                        f"{name} warmup #{w_idx + 1} failed (rc={w_proc.returncode}): {detail}"
                    )
                    break

            samples: List[float] = []
            if cmd_ok:
                for r_idx in range(runs):
                    r_cmd = list(cmd)
                    if name == "preflight":
                        r_cmd.extend(["--session-id", "bench-sess", "--turn-id", f"bench-run-{r_idx}"])
                    t0 = time.perf_counter()
                    proc = subprocess.run(
                        r_cmd,
                        env=child_env,
                        cwd=str(work_dir),
                        capture_output=True,
                        text=True,
                    )
                    if delay_ms > 0.0:
                        time.sleep(delay_ms / 1000.0)
                    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                    if proc.returncode != 0:
                        cmd_ok = False
                        detail = (proc.stderr or proc.stdout or "").strip()
                        failures.append(
                            f"{name} run #{r_idx + 1} failed (rc={proc.returncode}): {detail}"
                        )
                        break
                    if name == "preflight":
                        try:
                            p_doc = json.loads(proc.stdout)
                        except Exception as exc:
                            cmd_ok = False
                            failures.append(f"preflight run #{r_idx + 1} invalid JSON output: {exc}")
                            break
                        if p_doc.get("idempotent_hit") is True:
                            cmd_ok = False
                            failures.append(
                                f"preflight run #{r_idx + 1} hit idempotent cache (must benchmark uncached preflight)"
                            )
                            break
                    samples.append(elapsed_ms)

            if samples:
                median_ms = round(statistics.median(samples), 2)
                min_ms = min(samples)
                max_ms = max(samples)
            else:
                median_ms = None
                min_ms = None
                max_ms = None

            passed = bool(cmd_ok and median_ms is not None and median_ms <= ceiling_ms)
            if cmd_ok and median_ms is not None and median_ms > ceiling_ms:
                failures.append(
                    f"{name} median_ms={median_ms} exceeded ceiling_ms={ceiling_ms}"
                )

            results[name] = {
                "samples_ms": samples,
                "median_ms": median_ms,
                "min_ms": min_ms,
                "max_ms": max_ms,
                "ceiling_ms": ceiling_ms,
                "passed": passed,
            }

    ok = (
        len(failures) == 0
        and len(results) == 2
        and all(entry.get("passed") is True for entry in results.values())
    )
    return {
        "runs": runs,
        "warmup": warmup,
        "local_target_ms": float(local_target_ms),
        "ceilings_ms": ceilings_ms,
        "inject_delay_ms": delay_ms,
        "results": results,
        "ok": ok,
        "failures": failures,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run isolated muse-rsi-loop CLI latency benchmarks with hard ceiling assertions."
    )
    parser.add_argument(
        "--cli",
        type=Path,
        default=_detect_default_cli(),
        help="Path to muse_rsi_cli.py (auto-detects plugin_src/scripts or scripts)",
    )
    parser.add_argument("--runs", type=int, default=5, help="Number of timed runs per benchmark")
    parser.add_argument("--warmup", type=int, default=1, help="Number of untimed warmup runs per benchmark")
    parser.add_argument(
        "--status-ceiling-ms",
        type=float,
        default=150.0,
        help="Maximum allowed median latency (ms) for govern status",
    )
    parser.add_argument(
        "--preflight-ceiling-ms",
        type=float,
        default=180.0,
        help="Maximum allowed median latency (ms) for preflight",
    )
    parser.add_argument(
        "--local-target-ms",
        type=float,
        default=150.0,
        help="Documented local target latency (ms) reported in JSON output",
    )
    args = parser.parse_args(argv)

    report = run_benchmarks(
        args.cli,
        runs=args.runs,
        warmup=args.warmup,
        status_ceiling_ms=args.status_ceiling_ms,
        preflight_ceiling_ms=args.preflight_ceiling_ms,
        local_target_ms=args.local_target_ms,
    )
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
