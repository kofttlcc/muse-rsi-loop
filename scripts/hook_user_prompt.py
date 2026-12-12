#!/usr/bin/env python3
"""UserPromptSubmit hook entrypoint for muse-rsi-loop (fail-open, offline stdlib)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import json
from pathlib import Path
from typing import List

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import _core as C
import _retrospect as R


def _format_context(res: dict) -> str:
    lines: List[str] = []
    cards = res.get("cards") or []
    if cards:
        lines.append(f"[Muse-RSI 先驗交付提醒 | 任務分類: {res.get('bucket', 'daily_proposal')}]")
        for c in cards:
            lines.append(f"- [{c['id']} | {c['dimension']}] {c['title']} -> {c['rule']}")
    if res.get("pending_confirmation"):
        lines.append("[待確認] 偵測到疑似討論／假設性問題，尚未自動記錄為退件；若需針對上一份成品返工，請明確指正。")
    if res.get("streak_strategy"):
        lines.append(str(res["streak_strategy"]))
    return "\n".join(lines)


def main() -> int:
    try:
        raw_stdin = sys.stdin.read() if not sys.stdin.isatty() else ""
        payload = C.extract_hook_payload(raw_stdin)
        if payload.get("is_auto_retrospect"):
            print("{}")
            return 0

        res = R.run_preflight(
            session_id=payload["session_id"],
            turn_id=payload["turn_id"],
            cwd=payload["cwd"],
            prompt=payload["user_prompt"],
            bucket=payload.get("bucket", ""),
            top_k=3,
        )
        ctx = _format_context(res)
        if not ctx:
            print("{}")
            return 0
        print(
            json.dumps(
                {
                    "hookSpecificOutput": {
                        "hookEventName": "UserPromptSubmit",
                        "additionalContext": ctx,
                    }
                },
                ensure_ascii=False,
            )
        )
        return 0
    except Exception:
        print("{}")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
