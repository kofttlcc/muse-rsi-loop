#!/usr/bin/env python3
"""Unified ultra-fast lazy-importing CLI entrypoint for muse-rsi-loop v1.2.1 (100% offline stdlib)."""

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


def _run_govern_status(cwd: str) -> int:
    """Ultra-fast strict status path: imports only _core when all v2 core files exist cleanly on disk."""
    import _core as C

    eff_cwd = cwd or os.getcwd()
    C.ensure_engine_bootstrapped()
    C.restore_from_snapshot_if_needed(eff_cwd)
    dd_str = C._data_dir_str()

    exp_doc, exp_st = C.load_json_strict(os.path.join(dd_str, "experience_db.json"), None)
    rules_doc, rules_st = C.load_json_strict(os.path.join(dd_str, "check_rules.json"), None)
    st_doc, st_st = C.load_json_strict(os.path.join(dd_str, "retrospect_state.json"), None)
    props_doc, props_st = C.load_json_strict(os.path.join(dd_str, "pending_proposals.json"), None)

    exp_ok = exp_st == "ok" and isinstance(exp_doc, dict) and isinstance(exp_doc.get("cards"), list) and exp_doc.get("schema_version") == C.SCHEMA_VERSION
    rules_ok = rules_st == "ok" and isinstance(rules_doc, dict) and isinstance(rules_doc.get("rules"), list) and rules_doc.get("schema_version") == C.SCHEMA_VERSION
    st_ok = st_st == "ok" and isinstance(st_doc, dict) and isinstance(st_doc.get("sessions"), dict) and st_doc.get("schema_version") == C.SCHEMA_VERSION
    props_ok = props_st != "corrupt" and (props_st == "missing" or (isinstance(props_doc, dict) and isinstance(props_doc.get("proposals"), list)))

    if exp_ok and rules_ok and st_ok and props_ok:
        cards = [c for c in exp_doc["cards"] if isinstance(c, dict)]
        rules = [r for r in rules_doc["rules"] if isinstance(r, dict)]
        st = st_doc
        props = props_doc["proposals"] if (props_st == "ok" and isinstance(props_doc, dict)) else []
        ep_file, eps_count = os.path.join(dd_str, "episodes.jsonl"), 0
        if os.path.isfile(ep_file):
            try:
                with open(ep_file, "r", encoding="utf-8", errors="replace") as fh:
                    eps_count = sum(1 for ln in fh if ln.strip())
            except OSError:
                eps_count = 0
    else:
        import _guards as G
        import _proposals as P
        import _retrospect as R
        import _store as S

        cards, rules, st = S.list_cards(payload_cwd=eff_cwd), G.load_rules(eff_cwd), R.load_state(eff_cwd)
        eps_count, props = len(R.load_episodes(eff_cwd)), P.load_proposals(eff_cwd)

    dims = ("PREF", "FACT", "TOPIC")
    by_dim = {d: sum(1 for c in cards if str(c.get("dimension") or "").strip().upper() == d and c.get("status") != "retired") for d in dims}
    act_dim = {d: sum(1 for c in cards if str(c.get("dimension") or "").strip().upper() == d and c.get("status") == "active") for d in dims}
    cards_retired = sum(1 for c in cards if c.get("status") == "retired")

    pending_conf, now_dt = 0, None
    sessions_map = st.get("sessions") if isinstance(st, dict) and isinstance(st.get("sessions"), dict) else {}
    for sdata in sessions_map.values():
        if not isinstance(sdata, dict) or not isinstance(pc := sdata.get("pending_confirmation"), dict):
            continue
        if now_dt is None:
            now_dt = C.now_utc()
        if exp_s := str(pc.get("expires_at") or "").strip():
            if (exp_dt := C.parse_iso(exp_s)) is None or exp_dt > now_dt:
                pending_conf += 1
        elif ref_s := str(pc.get("ts") or pc.get("at") or "").strip():
            if (ref_dt := C.parse_iso(ref_s)) is None or (now_dt - ref_dt).total_seconds() < 86400:
                pending_conf += 1
        else:
            pending_conf += 1

    pinfo = C.resolve_persistent_root_info(eff_cwd)
    pm = C.compute_proposal_metrics(props, st)
    out: Dict[str, Any] = {
        "ok": True, "version": C.VERSION, "schema_version": C.SCHEMA_VERSION, "data_dir": dd_str,
        "persistent_root": pinfo["root"], "effective_persistent_root": pinfo["root"],
        "isolated_snapshot": bool(pinfo["isolated_snapshot"]),
        "cards_total": len(cards), "cards_count": len(cards),
        "cards_retired": cards_retired, "cards_active_and_probation": len(cards) - cards_retired,
        "by_dimension": by_dim, "active_by_dimension": act_dim,
        "rules_active": sum(1 for r in rules if r.get("status") == "active"), "rules_count": len(rules),
        "episodes_total": eps_count, "episodes_count": eps_count,
        "pending_confirmations_count": pending_conf, "pending_proposals_count": pm["pending"],
        "proposal_metrics": pm, "last_retrospect_at": str(st.get("last_retrospect_at") or ""),
    }
    if pinfo["isolation_warning"]:
        out["isolation_warning"] = pinfo["isolation_warning"]
    _print_out(out)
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

    boot = C.ensure_engine_bootstrapped(auto_migrate=False)
    restored = SS.restore_from_snapshot_if_needed(cwd)
    cfg = C.load_config()
    if pers:
        try:
            cfg["persistent_root"] = os.path.realpath(os.path.expanduser(pers))
        except Exception:
            cfg["persistent_root"] = pers
        cfg["persistent_root_data_dir"] = C._data_dir_str()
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
        "data_dir": str(C.data_dir()), "engine_dir": str(boot.get("engine_dir") or C.engine_dir()),
        "persistent_root": cfg.get("persistent_root", ""),
        "effective_persistent_root": snap.get("effective_persistent_root", ""),
        "isolated_snapshot": bool(snap.get("isolated_snapshot", False)),
        "isolation_warning": str(snap.get("isolation_warning") or ""),
        "bootstrap": boot, "restored_from_snapshot": restored,
        "migrated_files": mig.get("migrated_files") or [],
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
        res = A.run_selftest(); _print_out(res)
        return 0 if res.get("ok") else 1
    cwd = args.cwd or os.getcwd()
    if action == "audit":  # C1 Lock: strictly read-only unless --auto-migrate
        import _audit as A
        res = A.audit_system(cwd=cwd, auto_migrate=bool(getattr(args, "auto_migrate", False))); _print_out(res)
        return 0 if res.get("healthy") else 1
    if action == "status": return _run_govern_status(cwd)
    if action == "migrate":
        import _storage_sync as SS
        res = SS.migrate_state_files(cwd, sync_snap=True, legacy_only=False); _print_out(res)
        return 0 if res.get("ok") else 1

    import _core as C
    C.ensure_engine_bootstrapped(); C.restore_from_snapshot_if_needed(cwd)

    if action == "list":
        import _store as S
        _print_out({"ok": True, "cards": S.list_cards(dimension=args.dimension, status=args.status, payload_cwd=cwd)}); return 0
    if action == "rules":
        import _guards as G
        _print_out({"ok": True, "rules": G.load_rules(cwd)}); return 0
    if action == "add":
        import _store as S
        card = S.add_card(
            dimension=args.dimension, title=args.title, rule=args.rule, card_id=args.id,
            topic_tags=_split_csv(args.topic_tags), deliverable_types=_split_csv(args.deliverable_types),
            keywords=_split_csv(args.keywords), non_guardable=args.non_guardable,
            project_slug=C.project_slug_from_cwd(cwd), payload_cwd=cwd,
        )
        C.sync_snapshot(cwd); _print_out({"ok": True, "card": card}); return 0
    if action == "retire":
        import _store as S
        ok = S.retire_card(args.id, payload_cwd=cwd)
        if ok: C.sync_snapshot(cwd)
        _print_out({"ok": ok, "id": args.id}); return 0 if ok else 1
    if action == "add-rule":
        import _guards as G, _retrospect as R
        rule_obj = {
            "id": args.id or "", "dimension": args.dimension or "FACT", "title": args.title,
            "trigger_regex": args.trigger_regex, "unless_regex": args.unless_regex,
            "alert_regex": args.alert_regex, "topic_tags": _split_csv(args.topic_tags),
            "deliverable_types": _split_csv(args.deliverable_types),
            "negative_fixtures": args.negative_fixture or [], "reason": args.reason or args.title,
        }
        res = G.add_verified_rule(rule_obj, extra_episodes=R.load_episodes(cwd), payload_cwd=cwd)
        if res.get("ok"): C.sync_snapshot(cwd)
        _print_out(res); return 0 if res.get("ok") else 1
    if action == "add-topic":
        import _classify as CL
        res = CL.register_custom_topic(args.tag, _split_csv(args.keywords))
        C.sync_snapshot(cwd); _print_out(res); return 0
    if action == "proposals":
        import _proposals as P
        _print_out(P.proposals_report(cwd=cwd, status=args.status)); return 0
    if action == "approve-proposal":
        import _proposals as P
        nf = _parse_negative_fixtures(getattr(args, "negative_fixtures", ""), getattr(args, "negative_fixture", None))
        res = P.approve_proposal(
            args.id, cwd=cwd, trigger_regex=getattr(args, "trigger_regex", ""),
            unless_regex=getattr(args, "unless_regex", ""), alert_regex=getattr(args, "alert_regex", ""),
            negative_fixtures=nf or None,
        )
        _print_out(res); return 0 if res.get("ok") else 1
    if action == "reject-proposal":
        import _proposals as P
        res = P.reject_proposal(args.id, cwd=cwd, reason=getattr(args, "reason", ""))
        _print_out(res); return 0 if res.get("ok") else 1
    if action == "report-false-block":
        import _proposals as P
        res = P.record_false_block(args.rule_id, cwd=cwd, note=getattr(args, "note", ""))
        _print_out(res); return 0 if res.get("ok") else 1
    if action == "undo-feedback":
        import _retrospect as R
        eff_sid = C.resolve_session_id(args.session_id, cwd=cwd) if args.session_id else ""
        res = R.undo_feedback(session_id=eff_sid, episode_id=args.episode_id, cwd=cwd)
        _print_out(res); return 0 if res.get("ok") else 1
    if action in ("confirm-feedback", "dismiss-feedback"):
        import _retrospect as R
        res = R.resolve_pending_confirmation(
            action="confirm" if action == "confirm-feedback" else "dismiss",
            session_id=C.resolve_session_id(args.session_id, cwd=cwd), cwd=cwd,
        )
        _print_out(res); return 0 if res.get("ok") else 1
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

    def _add(
        parent: Any, name: str, func: Any, *, strs: Sequence[str] = (),
        reqs: Sequence[str] = (), flags: Sequence[str] = (), with_cwd: bool = True,
    ) -> argparse.ArgumentParser:
        sp = parent.add_parser(name)
        for fl in strs: sp.add_argument(fl, default="")
        for fl in reqs: sp.add_argument(fl, required=True)
        for fl in flags: sp.add_argument(fl, action="store_true")
        if with_cwd: sp.add_argument("--cwd", default="")
        sp.add_argument("--json", action="store_true")
        sp.set_defaults(func=func)
        return sp

    p = argparse.ArgumentParser(prog="muse_rsi_cli.py", description="Muse-RSI offline personal assistant CLI")
    sub = p.add_subparsers(dest="command", required=True)

    _add(sub, "init", cmd_init, strs=("--persistent-root",))
    _add(sub, "preflight", cmd_preflight, strs=("--session-id", "--turn-id", "--prompt", "--bucket")).add_argument("--top-k", type=int, default=3)
    _add(sub, "gate", cmd_gate, strs=("--files", "--exempt-files", "--reply", "--tool-outputs", "--bucket", "--topic-tags"))
    _add(sub, "log", cmd_log, strs=("--session-id", "--turn-id", "--prompt", "--reply", "--tool-outputs", "--files", "--bucket", "--exempt-files"), flags=("--scheduled", "--skip-gate"))
    _add(sub, "feedback", cmd_feedback, strs=("--session-id", "--note", "--card-id", "--episode-id")).add_argument(
        "--signal", required=True, choices=["accuracy_pushback", "style_rework", "explicit_satisfaction", "undo", "confirm", "dismiss"],
    )
    _add(sub, "retrospect", cmd_retrospect, flags=("--auto",))

    gov_sub = sub.add_parser("govern").add_subparsers(dest="govern_action", required=True)
    for act in ("status", "rules", "migrate"):
        _add(gov_sub, act, cmd_govern)
    _add(gov_sub, "audit", cmd_govern, flags=("--auto-migrate",))
    _add(gov_sub, "selftest", cmd_govern, with_cwd=False)
    _add(gov_sub, "list", cmd_govern, strs=("--dimension", "--status"))
    _add(gov_sub, "add", cmd_govern, reqs=("--title", "--rule"), strs=("--id", "--topic-tags", "--deliverable-types", "--keywords"), flags=("--non-guardable",)).add_argument("--dimension", required=True, choices=["PREF", "FACT", "TOPIC"])
    _add(gov_sub, "retire", cmd_govern, reqs=("--id",))
    sp = _add(gov_sub, "add-rule", cmd_govern, reqs=("--title", "--trigger-regex"), strs=("--id", "--unless-regex", "--alert-regex", "--topic-tags", "--deliverable-types", "--reason"))
    sp.add_argument("--dimension", default="FACT", choices=["FACT", "TOPIC"])
    sp.add_argument("--negative-fixture", action="append", default=[])
    _add(gov_sub, "add-topic", cmd_govern, reqs=("--tag", "--keywords"))
    _add(gov_sub, "proposals", cmd_govern, strs=("--status",))
    _add(gov_sub, "approve-proposal", cmd_govern, reqs=("--id",), strs=("--trigger-regex", "--unless-regex", "--alert-regex", "--negative-fixtures")).add_argument("--negative-fixture", action="append", default=[])
    _add(gov_sub, "reject-proposal", cmd_govern, reqs=("--id",), strs=("--reason",))
    _add(gov_sub, "report-false-block", cmd_govern, reqs=("--rule-id",), strs=("--note",))
    _add(gov_sub, "undo-feedback", cmd_govern, strs=("--session-id", "--episode-id"))
    for act in ("confirm-feedback", "dismiss-feedback"):
        _add(gov_sub, act, cmd_govern, strs=("--session-id",))

    bun_sub = sub.add_parser("bundle").add_subparsers(dest="bundle_action", required=True)
    _add(bun_sub, "export", cmd_bundle, reqs=("--out",))
    sp = _add(bun_sub, "import", cmd_bundle, flags=("--skip-invalid-rules",))
    sp.add_argument("--in", dest="inp", required=True)
    sp.add_argument("--mode", default="merge", choices=["merge", "replace"])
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
