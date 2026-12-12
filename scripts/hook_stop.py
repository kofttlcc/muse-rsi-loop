#!/usr/bin/env python3
"""Stop hook entrypoint for muse-rsi-loop v1.2.0 (2nd-Stop deadlock breaker, fail-open)."""

from __future__ import annotations

import json
import os
import sys

sys.dont_write_bytecode = True

_SCRIPTS_DIR = os.path.dirname(os.path.realpath(__file__))
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

import _classify as CL
import _retrospect as R


def main() -> int:
    try:
        raw_stdin = sys.stdin.read() if not sys.stdin.isatty() else ""
        payload = CL.extract_hook_payload(raw_stdin)
        res = R.run_stop_or_log(
            session_id=payload["session_id"],
            turn_id=payload["turn_id"],
            cwd=payload["cwd"],
            user_prompt=payload["user_prompt"],
            assistant_reply=payload["assistant_reply"],
            tool_outputs=payload["tool_outputs"],
            explicit_files=payload["files"],
            bucket=payload.get("bucket", ""),
            is_scheduled=payload["is_scheduled"],
            is_auto_retrospect=payload["is_auto_retrospect"],
            stop_hook_active=payload["stop_hook_active"],
            enforce_gate=True,
        )
        if res.get("decision") == "block":
            print(
                json.dumps(
                    {
                        "decision": "block",
                        "reason": str(res.get("reason") or "交付品質檢查未通過，請修正後再回覆。"),
                    },
                    ensure_ascii=False,
                )
            )
            return 0
        print("{}")
        return 0
    except Exception:
        print("{}")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
