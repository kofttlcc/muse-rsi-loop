#!/usr/bin/env python3
"""Unified ultra-fast lazy-importing CLI entrypoint for muse-rsi-loop v1.2.0 (100% offline stdlib)."""

from __future__ import annotations

import json
import os
import sys

sys.dont_write_bytecode = True

_SCRIPTS_DIR = os.path.dirname(os.path.realpath(__file__))
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

TYPE_CHECKING = False
if TYPE_CHECKING:
    import argparse
    from typing import Any, Dict, List, Optional, Sequence


def _print_out(data: Any, as_json: bool = True) -> None:
    print(json.dumps(data, ensure_ascii=False, indent=2) if as_json else json.dumps(data, ensure_ascii=False))


def _split_csv(val: str) -> List[str]:
    return [x.strip() for x in val.split(",") if x.strip()] if val else []


def _split_csv_paths(val: str, cwd: str = "") -> List[str]:
    """Preserve real filenames containing commas before splitting comma-separated lists."""
    s = (val or "").strip()
    if not s:
        return []
    base = os.path.expanduser(cwd) if cwd else os.getcwd()
    try:
        if os.path.exists(os.path.join(base, s)) or os.path.exists(s):
            return [s]
    except OSError:
        pass
    return [x.strip() for x in s.split(",") if x.strip()]


def _parse_negative_fixtures(raw_csv_or_json: str, repeated: Optional[Sequence[str]] = None) -> List[str]:
    out: List[str] = []
    raw = (raw_csv_or_json or "").strip()
    if raw:
        if raw.startswith("["):
            try:
                loaded = json.loads(raw)
                if isinstance(loaded, list):
                    out.extend(str(x).strip() for x in loaded if str(x).strip())
                    raw = ""
            except Exception:
                pass
        if raw:
            out.extend(x.strip() for x in raw.split("|" if "|" in raw else ",") if x.strip())
    out.extend(str(item).strip() for item in (repeated or ()) if str(item or "").strip())
    return list(dict.fromkeys(out))


def _lightweight_proposal_metrics(proposals: Sequence[Any], state: Any) -> Dict[str, Any]:
    plist = [p for p in (proposals or ()) if isinstance(p, dict)]
    pending = sum(1 for p in plist if p.get("status") == "pending")
    approved = sum(1 for p in plist if p.get("status") == "approved")
    rejected = sum(1 for p in plist if p.get("status") == "rejected")
    decided = approved + rejected
    rej_reasons = [
        {
            "proposal_id": str(p.get("id") or ""), "type": str(p.get("type") or ""),
            "reason": str(p.get("rejected_reason") or ""),
            "decided_at": str(p.get("decided_at") or p.get("rejected_at") or ""),
        }
        for p in plist if p.get("status") == "rejected" and str(p.get("rejected_reason") or "").strip()
    ]
    raw_rm = state.get("rule_metrics") if isinstance(state, dict) and isinstance(state.get("rule_metrics"), dict) else {}
    rule_metrics: Dict[str, Any] = {}
    tot_trig = tot_over = 0
    for rid, m in raw_rm.items():
        if not isinstance(m, dict):
            continue
        tr, ov = int(m.get("triggered_blocks") or 0), int(m.get("overturned_blocks") or 0)
        tot_trig += tr
        tot_over += ov
        cp = dict(m)
        cp.update({"triggered_blocks": tr, "overturned_blocks": ov, "false_block_rate": round(ov / max(tr, ov, 1), 4) if (tr or ov) else 0.0})
        rule_metrics[str(rid)] = cp

    return {
        "total_generated": len(plist), "pending": pending, "approved": approved, "rejected": rejected,
        "approval_rate": round(approved / decided, 4) if decided > 0 else 0.0,
        "rejection_reasons": rej_reasons, "rule_metrics": rule_metrics,
        "activated_rule_false_block_rate": round(tot_over / max(tot_trig, tot_over, 1), 4) if (tot_trig or tot_over) else 0.0,
    }


def _run_govern_status(cwd: str) -> int:
    """Ultra-fast status path: imports only _core when all core files exist on disk."""
    import _core as C

    eff_cwd = cwd or os.getcwd()
    C.ensure_engine_bootstrapped()
    dd_str = os.fspath(C.data_dir())

    exp_doc, exp_st = C.load_json_strict(os.path.join(dd_str, "experience_db.json"), None)
    rules_doc, rules_st = C.load_json_strict(os.path.join(dd_str, "check_rules.json"), None)
    st_doc, st_st = C.load_json_strict(os.path.join(dd_str, "retrospect_state.json"), None)

    exp_ok = exp_st == "ok" and isinstance(exp_doc, dict) and isinstance(exp_doc.get("cards"), list)
    rules_ok = rules_st == "ok" and (isinstance(rules_doc, list) or (isinstance(rules_doc, dict) and isinstance(rules_doc.get("rules"), list)))
    st_ok = st_st == "ok" and isinstance(st_doc, dict) and isinstance(st_doc.get("sessions"), dict)

    if exp_ok and rules_ok and st_ok:
        cards = [c for c in exp_doc["cards"] if isinstance(c, dict)]
        rules = [r for r in (rules_doc if isinstance(rules_doc, list) else rules_doc["rules"]) if isinstance(r, dict)]
        st = st_doc
        cfg_doc, cfg_st = C.load_json_strict(os.path.join(dd_str, "config.json"), None)
        persistent_root = str(cfg_doc.get("persistent_root") or "").strip() if (cfg_st == "ok" and isinstance(cfg_doc, dict)) else ""
        props_doc, props_st = C.load_json_strict(os.path.join(dd_str, "pending_proposals.json"), None)
        props = props_doc["proposals"] if (props_st == "ok" and isinstance(props_doc, dict) and isinstance(props_doc.get("proposals"), list)) else []
        ep_file = os.path.join(dd_str, "episodes.jsonl")
        eps_count = 0
        if os.path.isfile(ep_file):
            try:
                with open(ep_file, "r", encoding="utf-8", errors="replace") as fh:
                    eps_count = sum(1 for ln in fh if ln.strip())
            except OSError:
                eps_count = 0
    else:
        C.restore_from_snapshot_if_needed(eff_cwd)
        import _guards as G
        import _proposals as P
        import _retrospect as R
        import _store as S

        cards, rules, st = S.list_cards(payload_cwd=eff_cwd), G.load_rules(eff_cwd), R.load_state(eff_cwd)
        eps_count, props = len(R.load_episodes(eff_cwd)), P.load_proposals(eff_cwd)
        persistent_root = str(C.load_config().get("persistent_root") or "").strip()

    dims = ("PREF", "FACT", "TOPIC")
    by_dim = {d: sum(1 for c in cards if str(c.get("dimension") or "").strip().upper() == d and c.get("status") != "retired") for d in dims}
    act_dim = {d: sum(1 for c in cards if str(c.get("dimension") or "").strip().upper() == d and c.get("status") == "active") for d in dims}
    pm = _lightweight_proposal_metrics(props, st)

    _print_out({
        "ok": True, "version": C.VERSION, "schema_version": C.SCHEMA_VERSION,
        "data_dir": dd_str, "persistent_root": persistent_root,
        "cards_total": len(cards), "cards_count": len(cards),
        "by_dimension": by_dim, "active_by_dimension": act_dim,
        "rules_active": sum(1 for r in rules if r.get("status") == "active"), "rules_count": len(rules),
        "episodes_total": eps_count, "episodes_count": eps_count,
        "pending_proposals_count": pm["pending"], "proposal_metrics": pm,
        "last_retrospect_at": str(st.get("last_retrospect_at") or ""),
    })
    return 0


def _run_preflight_direct(*, session_id: str, turn_id: str, cwd: str, prompt: str, bucket: str, top_k: int) -> int:
    import _core as C
    import _retrospect as R

    eff_cwd = cwd or os.getcwd()
    res = R.run_preflight(
        session_id=C.resolve_session_id(session_id, cwd=eff_cwd),
        turn_id=turn_id, cwd=eff_cwd, prompt=prompt, bucket=bucket, top_k=top_k,
    )
    _print_out(res)
    return 0


def _try_fast_dispatch(argv: Sequence[str]) -> Optional[int]:
    """Bypass argparse import on the two hottest CLI paths (govern status & preflight)."""
    if not argv:
        return None
    cmd = argv[0]

    if cmd == "govern" and len(argv) >= 2 and argv[1] == "status":
        cwd, idx, n = "", 2, len(argv)
        while idx < n:
            tok = argv[idx]
            if tok == "--json":
                idx += 1
            elif tok == "--cwd" and idx + 1 < n:
                cwd, idx = argv[idx + 1], idx + 2
            elif tok.startswith("--cwd="):
                cwd, idx = tok[6:], idx + 1
            else:
                return None
        return _run_govern_status(cwd)

    if cmd == "preflight":
        opts: Dict[str, Any] = {"session_id": "", "turn_id": "", "cwd": "", "prompt": "", "bucket": "", "top_k": 3}
        flag_map = {"--session-id": "session_id", "--turn-id": "turn_id", "--cwd": "cwd", "--prompt": "prompt", "--bucket": "bucket", "--top-k": "top_k"}
        idx, n = 1, len(argv)
        while idx < n:
            tok = argv[idx]
            if tok == "--json":
                idx += 1
                continue
            if tok in flag_map and idx + 1 < n:
                key, val, idx = flag_map[tok], argv[idx + 1], idx + 2
            elif "=" in tok and (fl := tok.split("=", 1)[0]) in flag_map:
                key, val, idx = flag_map[fl], tok.split("=", 1)[1], idx + 1
            else:
                return None
            if key == "top_k":
                try:
                    opts["top_k"] = int(val)
                except ValueError:
                    return None
            else:
                opts[key] = val
        return _run_preflight_direct(**opts)
    return None


def cmd_init(args: argparse.Namespace) -> int:
    import _core as C
    import _guards as G
    import _retrospect as R
    import _storage_sync as SS
    import _store as S

    cwd = args.cwd or os.getcwd()
    pers = (getattr(args, "persistent_root", "") or "").strip()
    if pers:
        os.environ["MUSE_PERSISTENT_ROOT"] = pers
        C.invalidate_probe_cache()

    boot = C.ensure_engine_bootstrapped()
    restored = SS.restore_from_snapshot_if_needed(cwd)
    cfg = C.load_config()
    if pers:
        try:
            cfg["persistent_root"] = os.path.realpath(os.path.expanduser(pers))
        except Exception:
            cfg["persistent_root"] = pers
    if pers or not C.config_path().exists():
        C.save_config(cfg)

    mig = SS.migrate_state_files(cwd, sync_snap=False, legacy_only=False)
    db, rules = S.ensure_seeded(cwd), G.load_rules(cwd)
    with C.file_lock():
        st = R.load_state(cwd)
        if not R.state_path().exists():
            R.save_state(st)
        if not R.episodes_path().exists():
            C.atomic_write_text(R.episodes_path(), "", mode=0o600)

    SS.sync_skill_stamps()
    snap = SS.sync_snapshot(cwd)
    _print_out({
        "ok": True, "version": C.VERSION, "schema_version": C.SCHEMA_VERSION,
        "data_dir": str(C.data_dir()), "engine_dir": str(C.engine_dir()),
        "persistent_root": cfg.get("persistent_root", ""), "bootstrap": boot,
        "restored_from_snapshot": restored, "migrated_files": mig.get("migrated_files") or [],
        "cards_count": len(db.get("cards") or []), "rules_count": len(rules), "snapshot": snap,
    })
    return 0


def cmd_preflight(args: argparse.Namespace) -> int:
    return _run_preflight_direct(
        session_id=args.session_id, turn_id=args.turn_id, cwd=args.cwd,
        prompt=args.prompt, bucket=args.bucket, top_k=args.top_k,
    )


def cmd_gate(args: argparse.Namespace) -> int:
    import _classify as CL
    import _core as C
    import _guards as G

    cwd = args.cwd or os.getcwd()
    C.ensure_engine_bootstrapped()
    C.restore_from_snapshot_if_needed(cwd)
    files, exempt_files = _split_csv_paths(args.files, cwd), _split_csv_paths(args.exempt_files, cwd)
    bucket = C.normalize_bucket(args.bucket, allow_empty=True) or CL.classify_deliverable_bucket(args.reply, files)
    tags = _split_csv(args.topic_tags) or CL.extract_topic_tags(args.reply)
    res = G.evaluate_delivery(
        reply=args.reply, tool_outputs=args.tool_outputs, explicit_files=files,
        exempt_files=exempt_files, bucket=bucket, topic_tags=tags, cwd=cwd,
    )
    _print_out(res)
    return 2 if res.get("blocked") else 0


def cmd_log(args: argparse.Namespace) -> int:
    import _core as C
    import _retrospect as R

    cwd = args.cwd or os.getcwd()
    res = R.run_stop_or_log(
        session_id=C.resolve_session_id(args.session_id, cwd=cwd), turn_id=args.turn_id, cwd=cwd,
        user_prompt=args.prompt, assistant_reply=args.reply, tool_outputs=args.tool_outputs,
        explicit_files=_split_csv_paths(args.files, cwd), bucket=args.bucket,
        exempt_files=_split_csv_paths(args.exempt_files, cwd), is_scheduled=args.scheduled,
        is_auto_retrospect=(C.AUTO_RETROSPECT_MARKER in (args.prompt or "")), enforce_gate=not args.skip_gate,
    )
    _print_out(res)
    return 2 if res.get("decision") == "block" else 0


def cmd_feedback(args: argparse.Namespace) -> int:
    import _core as C
    import _retrospect as R

    cwd = args.cwd or os.getcwd()
    res = R.record_explicit_feedback(
        session_id=C.resolve_session_id(args.session_id, cwd=cwd), signal=args.signal,
        note=args.note, card_id=args.card_id, episode_id=args.episode_id, cwd=cwd,
    )
    _print_out(res)
    return 0 if res.get("ok", True) else 1


def cmd_retrospect(args: argparse.Namespace) -> int:
    import _proposals as P

    _print_out(P.run_retrospect(auto=args.auto, cwd=args.cwd or os.getcwd()))
    return 0


def cmd_govern(args: argparse.Namespace) -> int:
    action = args.govern_action
    if action == "selftest":
        import _audit as A
        res = A.run_selftest()
        _print_out(res)
        return 0 if res.get("ok") else 1

    cwd = args.cwd or os.getcwd()

    # C1 Lock: audit is strictly read-only unless --auto-migrate is explicitly passed
    if action == "audit":
        import _audit as A
        res = A.audit_system(cwd=cwd, auto_migrate=bool(getattr(args, "auto_migrate", False)))
        _print_out(res)
        return 0 if res.get("healthy") else 1

    if action == "status":
        return _run_govern_status(cwd)

    if action == "migrate":
        import _storage_sync as SS
        res = SS.migrate_state_files(cwd, sync_snap=True, legacy_only=False)
        _print_out(res)
        return 0 if res.get("ok") else 1

    import _core as C
    C.ensure_engine_bootstrapped()
    C.restore_from_snapshot_if_needed(cwd)

    if action == "list":
        import _store as S
        _print_out({"ok": True, "cards": S.list_cards(dimension=args.dimension, status=args.status, payload_cwd=cwd)})
        return 0
    if action == "rules":
        import _guards as G
        _print_out({"ok": True, "rules": G.load_rules(cwd)})
        return 0
    if action == "add":
        import _store as S
        card = S.add_card(
            dimension=args.dimension, title=args.title, rule=args.rule, card_id=args.id,
            topic_tags=_split_csv(args.topic_tags), deliverable_types=_split_csv(args.deliverable_types),
            keywords=_split_csv(args.keywords), non_guardable=args.non_guardable,
            project_slug=C.project_slug_from_cwd(cwd), payload_cwd=cwd,
        )
        C.sync_snapshot(cwd)
        _print_out({"ok": True, "card": card})
        return 0
    if action == "retire":
        import _store as S
        ok = S.retire_card(args.id, payload_cwd=cwd)
        if ok:
            C.sync_snapshot(cwd)
        _print_out({"ok": ok, "id": args.id})
        return 0 if ok else 1
    if action == "add-rule":
        import _guards as G
        import _retrospect as R
        rule_obj = {
            "id": args.id or "", "dimension": args.dimension or "FACT", "title": args.title,
            "trigger_regex": args.trigger_regex, "unless_regex": args.unless_regex,
            "alert_regex": args.alert_regex, "topic_tags": _split_csv(args.topic_tags),
            "deliverable_types": _split_csv(args.deliverable_types),
            "negative_fixtures": args.negative_fixture or [], "reason": args.reason or args.title,
        }
        res = G.add_verified_rule(rule_obj, extra_episodes=R.load_episodes(cwd), payload_cwd=cwd)
        if res.get("ok"):
            C.sync_snapshot(cwd)
        _print_out(res)
        return 0 if res.get("ok") else 1
    if action == "add-topic":
        import _classify as CL
        res = CL.register_custom_topic(args.tag, _split_csv(args.keywords))
        C.sync_snapshot(cwd)
        _print_out(res)
        return 0
    if action == "proposals":
        import _proposals as P
        _print_out(P.proposals_report(cwd=cwd, status=args.status))
        return 0
    if action == "approve-proposal":
        import _proposals as P
        nf = _parse_negative_fixtures(getattr(args, "negative_fixtures", ""), getattr(args, "negative_fixture", None))
        res = P.approve_proposal(
            args.id, cwd=cwd, trigger_regex=getattr(args, "trigger_regex", ""),
            unless_regex=getattr(args, "unless_regex", ""), alert_regex=getattr(args, "alert_regex", ""),
            negative_fixtures=nf or None,
        )
        _print_out(res)
        return 0 if res.get("ok") else 1
    if action == "reject-proposal":
        import _proposals as P
        res = P.reject_proposal(args.id, cwd=cwd, reason=getattr(args, "reason", ""))
        _print_out(res)
        return 0 if res.get("ok") else 1
    if action == "report-false-block":
        import _proposals as P
        res = P.record_false_block(args.rule_id, cwd=cwd, note=getattr(args, "note", ""))
        _print_out(res)
        return 0 if res.get("ok") else 1
    if action == "undo-feedback":
        import _retrospect as R
        eff_sid = C.resolve_session_id(args.session_id, cwd=cwd) if args.session_id else ""
        res = R.undo_feedback(session_id=eff_sid, episode_id=args.episode_id, cwd=cwd)
        _print_out(res)
        return 0 if res.get("ok") else 1
    return 1


def cmd_bundle(args: argparse.Namespace) -> int:
    import _bundle as B

    cwd = args.cwd or os.getcwd()
    if args.bundle_action == "export":
        _print_out(B.export_bundle(args.out, cwd=cwd))
        return 0
    if args.bundle_action == "import":
        res = B.import_bundle(args.inp, cwd=cwd, mode=args.mode, skip_invalid_rules=args.skip_invalid_rules)
        _print_out(res)
        return 0 if res.get("ok") else 1
    return 1


def build_parser() -> argparse.ArgumentParser:
    import argparse

    def _finish(sp: argparse.ArgumentParser, func: Any, *, with_cwd: bool = True) -> argparse.ArgumentParser:
        if with_cwd:
            sp.add_argument("--cwd", default="")
        sp.add_argument("--json", action="store_true")
        sp.set_defaults(func=func)
        return sp

    p = argparse.ArgumentParser(prog="muse_rsi_cli.py", description="Muse-RSI offline personal assistant CLI")
    sub = p.add_subparsers(dest="command", required=True)

    sp = _finish(sub.add_parser("init"), cmd_init)
    sp.add_argument("--persistent-root", default="")

    sp = _finish(sub.add_parser("preflight"), cmd_preflight)
    for fl in ("--session-id", "--turn-id", "--prompt", "--bucket"):
        sp.add_argument(fl, default="")
    sp.add_argument("--top-k", type=int, default=3)

    sp = _finish(sub.add_parser("gate"), cmd_gate)
    for fl in ("--files", "--exempt-files", "--reply", "--tool-outputs", "--bucket", "--topic-tags"):
        sp.add_argument(fl, default="")

    sp = _finish(sub.add_parser("log"), cmd_log)
    for fl in ("--session-id", "--turn-id", "--prompt", "--reply", "--tool-outputs", "--files", "--bucket", "--exempt-files"):
        sp.add_argument(fl, default="")
    sp.add_argument("--scheduled", action="store_true")
    sp.add_argument("--skip-gate", action="store_true")

    sp = _finish(sub.add_parser("feedback"), cmd_feedback)
    sp.add_argument("--signal", required=True, choices=["accuracy_pushback", "style_rework", "explicit_satisfaction", "undo"])
    for fl in ("--session-id", "--note", "--card-id", "--episode-id"):
        sp.add_argument(fl, default="")

    sp = _finish(sub.add_parser("retrospect"), cmd_retrospect)
    sp.add_argument("--auto", action="store_true")

    gov_sub = sub.add_parser("govern").add_subparsers(dest="govern_action", required=True)
    for act in ("status", "rules", "migrate"):
        _finish(gov_sub.add_parser(act), cmd_govern)
    _finish(gov_sub.add_parser("audit"), cmd_govern).add_argument("--auto-migrate", action="store_true")
    _finish(gov_sub.add_parser("selftest"), cmd_govern, with_cwd=False)

    sp = _finish(gov_sub.add_parser("list"), cmd_govern)
    sp.add_argument("--dimension", default="")
    sp.add_argument("--status", default="")

    sp = _finish(gov_sub.add_parser("add"), cmd_govern)
    sp.add_argument("--dimension", required=True, choices=["PREF", "FACT", "TOPIC"])
    sp.add_argument("--title", required=True)
    sp.add_argument("--rule", required=True)
    for fl in ("--id", "--topic-tags", "--deliverable-types", "--keywords"):
        sp.add_argument(fl, default="")
    sp.add_argument("--non-guardable", action="store_true")

    _finish(gov_sub.add_parser("retire"), cmd_govern).add_argument("--id", required=True)

    sp = _finish(gov_sub.add_parser("add-rule"), cmd_govern)
    sp.add_argument("--dimension", default="FACT", choices=["FACT", "TOPIC"])
    sp.add_argument("--title", required=True)
    sp.add_argument("--trigger-regex", required=True)
    for fl in ("--id", "--unless-regex", "--alert-regex", "--topic-tags", "--deliverable-types", "--reason"):
        sp.add_argument(fl, default="")
    sp.add_argument("--negative-fixture", action="append", default=[])

    sp = _finish(gov_sub.add_parser("add-topic"), cmd_govern)
    sp.add_argument("--tag", required=True)
    sp.add_argument("--keywords", required=True)

    _finish(gov_sub.add_parser("proposals"), cmd_govern).add_argument("--status", default="")

    sp = _finish(gov_sub.add_parser("approve-proposal"), cmd_govern)
    sp.add_argument("--id", required=True)
    for fl in ("--trigger-regex", "--unless-regex", "--alert-regex", "--negative-fixtures"):
        sp.add_argument(fl, default="")
    sp.add_argument("--negative-fixture", action="append", default=[])

    sp = _finish(gov_sub.add_parser("reject-proposal"), cmd_govern)
    sp.add_argument("--id", required=True)
    sp.add_argument("--reason", default="")

    sp = _finish(gov_sub.add_parser("report-false-block"), cmd_govern)
    sp.add_argument("--rule-id", required=True)
    sp.add_argument("--note", default="")

    sp = _finish(gov_sub.add_parser("undo-feedback"), cmd_govern)
    sp.add_argument("--session-id", default="")
    sp.add_argument("--episode-id", default="")

    bun_sub = sub.add_parser("bundle").add_subparsers(dest="bundle_action", required=True)
    _finish(bun_sub.add_parser("export"), cmd_bundle).add_argument("--out", required=True)
    sp = _finish(bun_sub.add_parser("import"), cmd_bundle)
    sp.add_argument("--in", dest="inp", required=True)
    sp.add_argument("--mode", default="merge", choices=["merge", "replace"])
    sp.add_argument("--skip-invalid-rules", action="store_true")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    try:
        fast_rc = _try_fast_dispatch(raw_argv)
        if fast_rc is not None:
            return fast_rc
        args = build_parser().parse_args(raw_argv)
        return int(args.func(args))
    except ValueError as exc:
        _print_out({"ok": False, "error": str(exc)})
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
