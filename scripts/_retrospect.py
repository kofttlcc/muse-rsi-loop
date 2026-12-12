"""3-State Turn Ledger, Pre-Files Diff, Dual-Track Idempotency, Deadlock Breaker & Retrospect."""

from __future__ import annotations

import json
import os
import time
from datetime import timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import _core as C
import _guards as G
import _store as S

PRE_FILES_TTL_SECONDS = 4 * 3600


def state_path() -> Path:
    return C.data_dir() / "retrospect_state.json"


def episodes_path() -> Path:
    return C.data_dir() / "episodes.jsonl"


def _default_state() -> Dict[str, Any]:
    return {
        "version": C.VERSION,
        "updated_at": C.now_iso(),
        "last_retrospect_at": "",
        "sessions": {},
    }


def load_state(payload_cwd: str = "") -> Dict[str, Any]:
    C.restore_from_snapshot_if_needed(payload_cwd)
    st = C.load_json(state_path(), None)
    if not isinstance(st, dict) or not isinstance(st.get("sessions"), dict):
        return _default_state()
    return st


def save_state(st: Dict[str, Any]) -> None:
    st["updated_at"] = C.now_iso()
    C.atomic_write_json(state_path(), st, mode=0o600)


def load_episodes(payload_cwd: str = "") -> List[Dict[str, Any]]:
    C.restore_from_snapshot_if_needed(payload_cwd)
    p = episodes_path()
    if not p.exists():
        return []
    rows: List[Dict[str, Any]] = []
    try:
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    rows.append(obj)
            except Exception:
                continue
    except OSError:
        return []
    return rows


def save_episodes(rows: List[Dict[str, Any]]) -> None:
    redacted_lines = [
        json.dumps(C.redact_json_leaves(r), ensure_ascii=False)
        for r in rows
    ]
    content = ("\n".join(redacted_lines) + "\n") if redacted_lines else ""
    C.atomic_write_text(episodes_path(), content, mode=0o600)


# ---------------------------------------------------------------------------
# 2-Level Pre-Files Fingerprint Snapshot & Diff (4h TTL)
# ---------------------------------------------------------------------------

def snapshot_workspace_files(cwd: str) -> Dict[str, List[int]]:
    """Scan up to 2 directory levels excluding uploads/.user_uploaded/inbox/.muse-rsi."""
    if not cwd:
        return {}
    base = Path(cwd).expanduser()
    if not base.is_dir():
        return {}
    out: Dict[str, List[int]] = {}
    try:
        entries = list(base.iterdir())
    except OSError:
        return {}

    for entry in entries:
        name = entry.name
        if name.startswith(".") or name in C.EXCLUDED_SCAN_DIRS or entry.is_symlink():
            continue
        try:
            if entry.is_file():
                if entry.suffix.lower() in C.DELIVERABLE_EXTENSIONS:
                    st = entry.stat()
                    out[name] = [int(st.st_mtime_ns), int(st.st_size)]
            elif entry.is_dir():
                for sub in entry.iterdir():
                    sname = sub.name
                    if sname.startswith(".") or sname in C.EXCLUDED_SCAN_DIRS or sub.is_symlink():
                        continue
                    if sub.is_file() and sub.suffix.lower() in C.DELIVERABLE_EXTENSIONS:
                        st = sub.stat()
                        rel = f"{name}/{sname}"
                        out[rel] = [int(st.st_mtime_ns), int(st.st_size)]
        except OSError:
            continue
    return out


def diff_workspace_files(cwd: str, sess: Dict[str, Any], now_epoch: Optional[float] = None) -> List[str]:
    """Return changed/new files strictly within valid 4h same-session snapshot."""
    if not cwd:
        return []
    now_ts = now_epoch if now_epoch is not None else time.time()
    snap_ts = float(sess.get("pre_files_ts") or 0.0)
    snap_cwd = str(sess.get("pre_files_cwd") or "")
    try:
        resolved_cwd = str(Path(cwd).expanduser().resolve())
    except Exception:
        resolved_cwd = str(cwd)

    if not snap_ts or (now_ts - snap_ts) > PRE_FILES_TTL_SECONDS or snap_cwd != resolved_cwd:
        return []

    pre_files = sess.get("pre_files") if isinstance(sess.get("pre_files"), dict) else {}
    cur_files = snapshot_workspace_files(resolved_cwd)
    changed: List[str] = []
    for rel, fp in cur_files.items():
        if rel not in pre_files or pre_files[rel] != fp:
            changed.append(str(Path(resolved_cwd) / rel))
    return sorted(changed)


# ---------------------------------------------------------------------------
# 3-State Turn Classifier
# ---------------------------------------------------------------------------

def classify_turn_state(
    *,
    user_prompt: str,
    assistant_reply: str,
    tool_outputs: str,
    changed_files: List[str],
    is_scheduled: bool,
    is_auto_retrospect: bool,
) -> Tuple[str, str]:
    """Classify turn into CHAT_EXEMPT / IN_CHAT_OBSERVATION / PENDING_24H."""
    if is_auto_retrospect:
        return "CHAT_EXEMPT", "auto_retrospect"

    if changed_files or is_scheduled:
        return "PENDING_24H", "deliverable_or_scheduled"

    alert_hit = C.has_external_alert(tool_outputs) or C.has_external_alert(assistant_reply)
    claim_hit = C.has_completeness_claim(assistant_reply)
    if alert_hit or claim_hit:
        return "IN_CHAT_OBSERVATION", "mandatory_non_exempt_alert_or_claim"

    if len((assistant_reply or "").strip()) >= 160:
        return "IN_CHAT_OBSERVATION", "substantive_in_chat_analysis"

    return "CHAT_EXEMPT", "brief_chat"


# ---------------------------------------------------------------------------
# Feedback Attribution & Retagging
# ---------------------------------------------------------------------------

def _apply_feedback_to_latest_episode(
    *,
    session_id: str,
    signal: str,
    note: str,
    sess: Dict[str, Any],
    episodes: List[Dict[str, Any]],
    payload_cwd: str = "",
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    if signal not in ("accuracy_pushback", "style_rework", "explicit_satisfaction"):
        return None, None

    target_ep: Optional[Dict[str, Any]] = None
    last_eid = str(sess.get("last_episode_id") or "")
    for ep in reversed(episodes):
        if last_eid and ep.get("episode_id") == last_eid:
            target_ep = ep
            break
        if ep.get("session_id") == session_id and ep.get("state") in (
            "PENDING_24H",
            "IN_CHAT_OBSERVATION",
            "SUCCESS_IMPLICIT_24H",
        ):
            target_ep = ep
            break

    streak_strategy: Optional[str] = None
    if signal == "accuracy_pushback":
        sess["accuracy_streak"] = int(sess.get("accuracy_streak") or 0) + 1
        sess["style_streak"] = 0
        if target_ep is not None:
            target_ep["state"] = "ACCURACY_PUSHBACK"
            target_ep["feedback_note"] = C.redact_secrets(note[:300])
            for cid in target_ep.get("injected_card_ids") or []:
                S.record_card_recurrence(cid, "accuracy_pushback", payload_cwd=payload_cwd)
            S.create_probation_card_from_feedback(
                feedback_signal="accuracy_pushback",
                note=note,
                bucket=str(target_ep.get("bucket") or "research_report"),
                topic_tags=list(target_ep.get("topic_tags") or []),
                project_slug=str(target_ep.get("project_slug") or ""),
                payload_cwd=payload_cwd,
            )
        if sess["accuracy_streak"] >= 2:
            streak_strategy = (
                "【連續準確度退件破局策略】請先重新核對一手原始來源與時間戳，"
                "明確拆列「已核實事實」與「未核實／無法取得清單」，確認無誤後再產出正文。"
            )
    elif signal == "style_rework":
        sess["style_streak"] = int(sess.get("style_streak") or 0) + 1
        sess["accuracy_streak"] = 0
        if target_ep is not None:
            target_ep["state"] = "STYLE_REWORK"
            target_ep["feedback_note"] = C.redact_secrets(note[:300])
            for cid in target_ep.get("injected_card_ids") or []:
                S.record_card_recurrence(cid, "style_rework", payload_cwd=payload_cwd)
            S.create_probation_card_from_feedback(
                feedback_signal="style_rework",
                note=note,
                bucket=str(target_ep.get("bucket") or "presentation"),
                topic_tags=[],
                project_slug=str(target_ep.get("project_slug") or ""),
                payload_cwd=payload_cwd,
            )
        if sess["style_streak"] >= 2:
            streak_strategy = (
                "【連續版式風格退件破局策略】請先輸出精簡結構大綱或單頁版式草稿與視覺層級確認，"
                "待確認滿意後再展開全份成品。"
            )
    elif signal == "explicit_satisfaction":
        sess["accuracy_streak"] = 0
        sess["style_streak"] = 0
        if target_ep is not None and not target_ep.get("credited"):
            target_ep["state"] = "SUCCESS_EXPLICIT"
            target_ep["credited"] = True
            for cid in target_ep.get("injected_card_ids") or []:
                S.record_card_pass_and_maybe_promote(
                    cid,
                    session_id,
                    explicit=True,
                    session_role=str(target_ep.get("session_role") or "user"),
                    bucket=str(target_ep.get("bucket") or "daily_proposal"),
                    payload_cwd=payload_cwd,
                )

    return target_ep, streak_strategy


# ---------------------------------------------------------------------------
# Idempotent Preflight & Stop/Log Entrypoints
# ---------------------------------------------------------------------------

def run_preflight(
    *,
    session_id: str = "default",
    turn_id: str = "",
    cwd: str = "",
    prompt: str = "",
    bucket: str = "",
    top_k: int = 3,
) -> Dict[str, Any]:
    """Run idempotent preflight: settle due 24h episodes, snapshot pre_files, recall Top-K cards."""
    C.ensure_engine_bootstrapped()
    restored = C.restore_from_snapshot_if_needed(cwd)
    S.ensure_seeded(cwd)
    G.load_rules(cwd)

    settle_pending_episodes(cwd)

    eff_cwd = cwd or os.getcwd()
    try:
        resolved_cwd = str(Path(eff_cwd).expanduser().resolve())
    except Exception:
        resolved_cwd = str(eff_cwd)

    prompt_sig = C.short_hash((prompt or "").strip()[:400])

    with C.file_lock():
        st = load_state(resolved_cwd)
        sessions = st["sessions"]
        sess = sessions.setdefault(session_id, {})

        if turn_id:
            eff_turn_id = turn_id
        elif (
            sess.get("active_turn_id")
            and sess.get("active_turn_prompt_sig") == prompt_sig
            and sess.get("logged_turn_id") != sess.get("active_turn_id")
        ):
            eff_turn_id = str(sess["active_turn_id"])
        else:
            eff_turn_id = f"turn-{C.short_hash(f'{session_id}:{time.monotonic_ns()}:{prompt_sig}')}"

        # Idempotent cache hit for same (session_id, active_turn_id)
        if sess.get("preflight_done_turn_id") == eff_turn_id and isinstance(sess.get("preflight_cached_result"), dict):
            cached = dict(sess["preflight_cached_result"])
            cached["idempotent_hit"] = True
            return cached

        # New turn: reset stop deadlock breaker and capture pre_files snapshot
        sess["active_turn_id"] = eff_turn_id
        sess["active_turn_prompt_sig"] = prompt_sig
        sess["stop_block_count"] = 0
        sess["pre_files"] = snapshot_workspace_files(resolved_cwd)
        sess["pre_files_ts"] = time.time()
        sess["pre_files_cwd"] = resolved_cwd

        fb = C.classify_user_feedback(prompt)
        episodes = load_episodes(resolved_cwd)
        streak_strategy: Optional[str] = None
        if fb["signal"] != "neutral" and not fb["is_auto_retrospect"]:
            retagged, streak_strategy = _apply_feedback_to_latest_episode(
                session_id=session_id,
                signal=fb["signal"],
                note=fb["clean_text"],
                sess=sess,
                episodes=episodes,
                payload_cwd=resolved_cwd,
            )
            if retagged is not None:
                save_episodes(episodes)

        eff_bucket = bucket or C.classify_deliverable_bucket(fb["clean_text"] or prompt)
        topic_tags = C.extract_topic_tags(fb["clean_text"] or prompt)
        proj_slug = C.project_slug_from_cwd(resolved_cwd)

        cards = S.query_priors(
            fb["clean_text"] or prompt,
            bucket=eff_bucket,
            topic_tags=topic_tags,
            project_slug=proj_slug,
            top_k=top_k,
            touch_stats=not fb["is_auto_retrospect"],
            payload_cwd=resolved_cwd,
        )

        result = {
            "session_id": session_id,
            "active_turn_id": eff_turn_id,
            "bucket": eff_bucket,
            "topic_tags": topic_tags,
            "project_slug": proj_slug,
            "restored_from_snapshot": restored,
            "pre_files_count": len(sess["pre_files"]),
            "feedback_signal": fb["signal"],
            "streak_strategy": streak_strategy,
            "cards": [
                {
                    "id": c["id"],
                    "dimension": c["dimension"],
                    "title": c["title"],
                    "rule": c["rule"],
                }
                for c in cards
            ],
            "injected_card_ids": [c["id"] for c in cards],
            "idempotent_hit": False,
        }
        sess["preflight_done_turn_id"] = eff_turn_id
        sess["preflight_cached_result"] = result
        save_state(st)

    C.sync_snapshot(resolved_cwd)
    return result


def run_stop_or_log(
    *,
    session_id: str = "default",
    turn_id: str = "",
    cwd: str = "",
    user_prompt: str = "",
    assistant_reply: str = "",
    tool_outputs: str = "",
    explicit_files: Optional[List[str]] = None,
    is_scheduled: bool = False,
    is_auto_retrospect: bool = False,
    stop_hook_active: bool = False,
    enforce_gate: bool = True,
) -> Dict[str, Any]:
    """Run delivery gate checks and idempotently upsert the turn episode."""
    C.ensure_engine_bootstrapped()
    C.restore_from_snapshot_if_needed(cwd)
    S.ensure_seeded(cwd)
    G.load_rules(cwd)

    eff_cwd = cwd or os.getcwd()
    try:
        resolved_cwd = str(Path(eff_cwd).expanduser().resolve())
    except Exception:
        resolved_cwd = str(eff_cwd)

    with C.file_lock():
        st = load_state(resolved_cwd)
        sessions = st["sessions"]
        sess = sessions.setdefault(session_id, {})

        eff_turn_id = turn_id or str(sess.get("active_turn_id") or "")
        if not eff_turn_id:
            eff_turn_id = f"turn-{C.short_hash(f'{session_id}:{time.monotonic_ns()}')}"
            sess["active_turn_id"] = eff_turn_id

        # Collect changed files from 4h workspace diff + explicit CLI/payload files
        diff_files = diff_workspace_files(resolved_cwd, sess)
        combined_files = list(dict.fromkeys(list(explicit_files or []) + diff_files))

        eff_auto = is_auto_retrospect or (C.AUTO_RETROSPECT_MARKER in (user_prompt or ""))
        bucket = C.classify_deliverable_bucket(
            (user_prompt or "") + "\n" + (assistant_reply or ""),
            combined_files,
            is_scheduled=is_scheduled,
        )
        topic_tags = C.extract_topic_tags((user_prompt or "") + "\n" + (assistant_reply or ""))
        proj_slug = C.project_slug_from_cwd(resolved_cwd)

        turn_state, state_reason = classify_turn_state(
            user_prompt=user_prompt,
            assistant_reply=assistant_reply,
            tool_outputs=tool_outputs,
            changed_files=combined_files,
            is_scheduled=is_scheduled,
            is_auto_retrospect=eff_auto,
        )

        cached_pref = sess.get("preflight_cached_result") if isinstance(sess.get("preflight_cached_result"), dict) else {}
        injected_ids = list(cached_pref.get("injected_card_ids") or []) if sess.get("preflight_done_turn_id") == eff_turn_id else []

        # 2nd-Stop deadlock breaker
        deadlock_broken = bool(stop_hook_active or int(sess.get("stop_block_count") or 0) >= 1)

        gate_result: Dict[str, Any] = {"blocked": False, "reasons": [], "warnings": [], "triggered_rules": []}
        if enforce_gate and not deadlock_broken and not eff_auto:
            # Skip delivery rules only on pure CHAT_EXEMPT without files/alerts/claims
            if turn_state != "CHAT_EXEMPT" or combined_files:
                gate_result = G.evaluate_delivery(
                    reply=assistant_reply,
                    tool_outputs=tool_outputs,
                    files=combined_files,
                    bucket=bucket,
                    topic_tags=topic_tags,
                    cwd=resolved_cwd,
                )

        if gate_result.get("blocked"):
            sess["stop_block_count"] = int(sess.get("stop_block_count") or 0) + 1
            save_state(st)
            C.sync_snapshot(resolved_cwd)
            return {
                "decision": "block",
                "reason": "\n".join(gate_result["reasons"]),
                "warnings": gate_result.get("warnings") or [],
                "session_id": session_id,
                "active_turn_id": eff_turn_id,
                "turn_state": turn_state,
                "deadlock_broken": False,
            }

        # Upsert episode cleanly (skip polluting ledger for CHAT_EXEMPT)
        episodes = load_episodes(resolved_cwd)
        already_logged_same_turn = (sess.get("logged_turn_id") == eff_turn_id)
        ep_id = f"ep-{C.short_hash(f'{session_id}:{eff_turn_id}')}"

        if turn_state != "CHAT_EXEMPT":
            ep_record = {
                "episode_id": ep_id,
                "session_id": session_id,
                "turn_id": eff_turn_id,
                "ts": C.now_iso(),
                "session_role": "scheduled_task" if is_scheduled else "user",
                "project_slug": proj_slug,
                "bucket": bucket,
                "topic_tags": topic_tags,
                "state": turn_state,
                "state_reason": state_reason,
                "files": combined_files,
                "prompt": C.redact_secrets((user_prompt or "")[:500]),
                "reply": C.redact_secrets((assistant_reply or "")[:1200]),
                "tool_outputs": C.redact_secrets((tool_outputs or "")[:600]),
                "injected_card_ids": injected_ids,
                "credited": False,
                "warnings": gate_result.get("warnings") or [],
            }
            replaced = False
            for idx, existing in enumerate(episodes):
                if (
                    existing.get("session_id") == session_id
                    and existing.get("turn_id") == eff_turn_id
                ):
                    # Preserve credited flag & explicit retagged state if already set
                    if existing.get("credited"):
                        ep_record["credited"] = True
                    episodes[idx] = ep_record
                    replaced = True
                    break
            if not replaced:
                episodes.append(ep_record)
            save_episodes(episodes)
            sess["last_episode_id"] = ep_id
            sess["logged_turn_id"] = eff_turn_id
        else:
            sess["logged_turn_id"] = eff_turn_id

        save_state(st)

    C.sync_snapshot(resolved_cwd)
    return {
        "decision": "allow",
        "deadlock_broken": deadlock_broken,
        "idempotent_upsert": already_logged_same_turn,
        "session_id": session_id,
        "active_turn_id": eff_turn_id,
        "turn_state": turn_state,
        "state_reason": state_reason,
        "bucket": bucket,
        "files_checked": combined_files,
        "warnings": gate_result.get("warnings") or [],
    }


def record_explicit_feedback(
    *,
    session_id: str = "default",
    signal: str,
    note: str = "",
    card_id: str = "",
    cwd: str = "",
) -> Dict[str, Any]:
    C.ensure_engine_bootstrapped()
    C.restore_from_snapshot_if_needed(cwd)
    S.ensure_seeded(cwd)

    with C.file_lock():
        st = load_state(cwd)
        sess = st["sessions"].setdefault(session_id, {})
        episodes = load_episodes(cwd)

        if card_id:
            if signal in ("accuracy_pushback", "style_rework"):
                S.record_card_recurrence(card_id, signal, payload_cwd=cwd)
            elif signal == "explicit_satisfaction":
                S.record_card_pass_and_maybe_promote(card_id, session_id, explicit=True, payload_cwd=cwd)

        ep, strategy = _apply_feedback_to_latest_episode(
            session_id=session_id,
            signal=signal,
            note=note,
            sess=sess,
            episodes=episodes,
            payload_cwd=cwd,
        )
        if ep is not None:
            save_episodes(episodes)
        save_state(st)

    C.sync_snapshot(cwd)
    return {
        "ok": True,
        "signal": signal,
        "episode_id": ep.get("episode_id") if ep else None,
        "streak_strategy": strategy,
    }


# ---------------------------------------------------------------------------
# 24h Settlement & Retrospect Evolution
# ---------------------------------------------------------------------------

def settle_pending_episodes(cwd: str = "") -> int:
    """Promote >=24h PENDING_24H episodes to SUCCESS_IMPLICIT_24H (never IN_CHAT_OBSERVATION)."""
    now_dt = C.now_utc()
    settled_count = 0
    with C.file_lock():
        episodes = load_episodes(cwd)
        changed = False
        for ep in episodes:
            if ep.get("state") != "PENDING_24H":
                continue
            ep_dt = C.parse_iso(str(ep.get("ts") or ""))
            if ep_dt is None:
                continue
            if (now_dt - ep_dt) >= timedelta(hours=24):
                ep["state"] = "SUCCESS_IMPLICIT_24H"
                ep["settled_at"] = C.now_iso()
                if not ep.get("credited"):
                    ep["credited"] = True
                    for cid in ep.get("injected_card_ids") or []:
                        S.record_card_pass_and_maybe_promote(
                            cid,
                            str(ep.get("session_id") or "default"),
                            explicit=False,
                            session_role=str(ep.get("session_role") or "user"),
                            bucket=str(ep.get("bucket") or "daily_proposal"),
                            payload_cwd=cwd,
                        )
                settled_count += 1
                changed = True
        if changed:
            save_episodes(episodes)
    return settled_count


def run_retrospect(*, auto: bool = False, cwd: str = "") -> Dict[str, Any]:
    C.ensure_engine_bootstrapped()
    C.restore_from_snapshot_if_needed(cwd)
    S.ensure_seeded(cwd)
    G.load_rules(cwd)

    settled = settle_pending_episodes(cwd)
    cards = S.list_cards(payload_cwd=cwd)
    rules = G.load_rules(cwd)
    episodes = load_episodes(cwd)

    escalation_candidates = [
        {"id": c["id"], "dimension": c["dimension"], "title": c["title"]}
        for c in cards
        if c.get("needs_escalation") and not c.get("non_guardable") and c.get("dimension") in ("FACT", "TOPIC")
    ]

    with C.file_lock():
        st = load_state(cwd)
        st["last_retrospect_at"] = C.now_iso()
        st["last_retrospect_auto"] = bool(auto)
        save_state(st)

    snap = C.sync_snapshot(cwd)
    return {
        "ok": True,
        "auto": bool(auto),
        "settled_24h_count": settled,
        "active_cards": {
            "PREF": sum(1 for c in cards if c["dimension"] == "PREF" and c["status"] == "active"),
            "FACT": sum(1 for c in cards if c["dimension"] == "FACT" and c["status"] == "active"),
            "TOPIC": sum(1 for c in cards if c["dimension"] == "TOPIC" and c["status"] == "active"),
            "probation": sum(1 for c in cards if c["status"] == "auto_probation"),
        },
        "active_rules": sum(1 for r in rules if r.get("status") == "active"),
        "episodes_total": len(episodes),
        "escalation_candidates": escalation_candidates,
        "snapshot": snap,
    }


# ---------------------------------------------------------------------------
# Portable Redacted Memory Bundle Export / Import
# ---------------------------------------------------------------------------

def export_bundle(out_path: str, cwd: str = "") -> Dict[str, Any]:
    C.ensure_engine_bootstrapped()
    C.restore_from_snapshot_if_needed(cwd)
    db = S.load_db(cwd)
    rules = G.load_rules(cwd)
    st = load_state(cwd)
    episodes = load_episodes(cwd)

    bundle = C.redact_json_leaves({
        "bundle_format": "muse-rsi-loop-bundle-v1",
        "exported_at": C.now_iso(),
        "experience_db": db,
        "check_rules": rules,
        "retrospect_state": st,
        "episodes_count": len(episodes),
    })
    dest = Path(out_path).expanduser().resolve()
    C.atomic_write_json(dest, bundle, mode=0o600)
    return {"ok": True, "bundle_path": str(dest), "cards": len(db.get("cards") or []), "rules": len(rules)}


def import_bundle(in_path: str, cwd: str = "") -> Dict[str, Any]:
    C.ensure_engine_bootstrapped()
    src = Path(in_path).expanduser().resolve()
    bundle = C.load_json(src, None)
    if not isinstance(bundle, dict) or bundle.get("bundle_format") != "muse-rsi-loop-bundle-v1":
        return {"ok": False, "error": "Invalid or unsupported bundle format."}

    clean_bundle = C.redact_json_leaves(bundle)
    with C.file_lock():
        db = clean_bundle.get("experience_db")
        if isinstance(db, dict) and isinstance(db.get("cards"), list):
            S.save_db(db)
        rules = clean_bundle.get("check_rules")
        if isinstance(rules, list):
            G.save_rules(rules)
        st = clean_bundle.get("retrospect_state")
        if isinstance(st, dict) and isinstance(st.get("sessions"), dict):
            save_state(st)

    snap = C.sync_snapshot(cwd)
    return {"ok": True, "imported_from": str(src), "snapshot": snap}
