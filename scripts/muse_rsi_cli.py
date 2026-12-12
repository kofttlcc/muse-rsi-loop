#!/usr/bin/env python3
"""Unified CLI entrypoint for muse-rsi-loop (100% offline Python 3 stdlib)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import json
import os
from pathlib import Path
from typing import Any, List

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import _core as C
import _guards as G
import _retrospect as R
import _store as S


def _print_out(data: Any, as_json: bool = True) -> None:
    if as_json:
        print(json.dumps(data, ensure_ascii=False, indent=2))
    else:
        print(json.dumps(data, ensure_ascii=False))


def _split_csv(val: str) -> List[str]:
    if not val:
        return []
    return [x.strip() for x in val.split(",") if x.strip()]


def _split_csv_paths(val: str, cwd: str = "") -> List[str]:
    """Preserve real filenames containing commas before splitting comma-separated lists."""
    if not val:
        return []
    s = val.strip()
    if not s:
        return []
    base = Path(cwd).expanduser() if cwd else Path.cwd()
    try:
        if (base / s).exists() or Path(s).exists():
            return [s]
    except OSError:
        pass
    return [x.strip() for x in s.split(",") if x.strip()]


def cmd_init(args: argparse.Namespace) -> int:
    cwd = args.cwd or os.getcwd()
    pers = (getattr(args, "persistent_root", "") or "").strip()
    if pers:
        os.environ["MUSE_PERSISTENT_ROOT"] = pers
        C.invalidate_probe_cache()

    boot = C.ensure_engine_bootstrapped()
    restored = C.restore_from_snapshot_if_needed(cwd)

    cfg = C.load_config()
    if pers:
        try:
            cfg["persistent_root"] = str(Path(pers).expanduser().resolve())
        except Exception:
            cfg["persistent_root"] = pers
    if pers or not C.config_path().exists():
        C.save_config(cfg)

    db = S.ensure_seeded(cwd)
    rules = G.load_rules(cwd)
    with C.file_lock():
        st = R.load_state(cwd)
        if not R.state_path().exists():
            R.save_state(st)
        if not R.episodes_path().exists():
            C.atomic_write_text(R.episodes_path(), "", mode=0o600)

    C.sync_skill_stamps()
    snap = C.sync_snapshot(cwd)
    _print_out(
        {
            "ok": True,
            "version": C.VERSION,
            "schema_version": C.SCHEMA_VERSION,
            "data_dir": str(C.data_dir()),
            "engine_dir": str(C.engine_dir()),
            "persistent_root": cfg.get("persistent_root", ""),
            "bootstrap": boot,
            "restored_from_snapshot": restored,
            "cards_count": len(db.get("cards") or []),
            "rules_count": len(rules),
            "snapshot": snap,
        },
        as_json=True,
    )
    return 0


def cmd_preflight(args: argparse.Namespace) -> int:
    cwd = args.cwd or os.getcwd()
    eff_sid = C.resolve_session_id(args.session_id, cwd=cwd)
    res = R.run_preflight(
        session_id=eff_sid,
        turn_id=args.turn_id,
        cwd=cwd,
        prompt=args.prompt,
        bucket=args.bucket,
        top_k=args.top_k,
    )
    _print_out(res, as_json=True)
    return 0


def cmd_gate(args: argparse.Namespace) -> int:
    cwd = args.cwd or os.getcwd()
    C.ensure_engine_bootstrapped()
    C.restore_from_snapshot_if_needed(cwd)
    files = _split_csv_paths(args.files, cwd)
    exempt_files = _split_csv_paths(args.exempt_files, cwd)
    norm_b = C.normalize_bucket(args.bucket, allow_empty=True)
    bucket = norm_b or C.classify_deliverable_bucket(args.reply, files)
    tags = _split_csv(args.topic_tags) or C.extract_topic_tags(args.reply)
    res = G.evaluate_delivery(
        reply=args.reply,
        tool_outputs=args.tool_outputs,
        explicit_files=files,
        exempt_files=exempt_files,
        bucket=bucket,
        topic_tags=tags,
        cwd=cwd,
    )
    _print_out(res, as_json=True)
    return 2 if res.get("blocked") else 0


def cmd_log(args: argparse.Namespace) -> int:
    cwd = args.cwd or os.getcwd()
    eff_sid = C.resolve_session_id(args.session_id, cwd=cwd)
    files = _split_csv_paths(args.files, cwd)
    exempt_files = _split_csv_paths(args.exempt_files, cwd)
    res = R.run_stop_or_log(
        session_id=eff_sid,
        turn_id=args.turn_id,
        cwd=cwd,
        user_prompt=args.prompt,
        assistant_reply=args.reply,
        tool_outputs=args.tool_outputs,
        explicit_files=files,
        bucket=args.bucket,
        exempt_files=exempt_files,
        is_scheduled=args.scheduled,
        is_auto_retrospect=(C.AUTO_RETROSPECT_MARKER in (args.prompt or "")),
        enforce_gate=not args.skip_gate,
    )
    _print_out(res, as_json=True)
    return 2 if res.get("decision") == "block" else 0


def cmd_feedback(args: argparse.Namespace) -> int:
    cwd = args.cwd or os.getcwd()
    eff_sid = C.resolve_session_id(args.session_id, cwd=cwd)
    res = R.record_explicit_feedback(
        session_id=eff_sid,
        signal=args.signal,
        note=args.note,
        card_id=args.card_id,
        episode_id=args.episode_id,
        cwd=cwd,
    )
    _print_out(res, as_json=True)
    return 0 if res.get("ok", True) else 1


def cmd_retrospect(args: argparse.Namespace) -> int:
    res = R.run_retrospect(auto=args.auto, cwd=args.cwd or os.getcwd())
    _print_out(res, as_json=True)
    return 0


def cmd_govern(args: argparse.Namespace) -> int:
    action = args.govern_action
    if action == "selftest":
        res = R.run_selftest()
        _print_out(res, as_json=True)
        return 0 if res.get("ok") else 1

    cwd = args.cwd or os.getcwd()
    C.ensure_engine_bootstrapped()
    C.restore_from_snapshot_if_needed(cwd)

    if action == "status":
        cards = S.list_cards(payload_cwd=cwd)
        rules = G.load_rules(cwd)
        eps = R.load_episodes(cwd)
        _print_out(
            {
                "ok": True,
                "version": C.VERSION,
                "schema_version": C.SCHEMA_VERSION,
                "data_dir": str(C.data_dir()),
                "cards_total": len(cards),
                "by_dimension": {
                    "PREF": sum(1 for c in cards if c["dimension"] == "PREF" and c["status"] != "retired"),
                    "FACT": sum(1 for c in cards if c["dimension"] == "FACT" and c["status"] != "retired"),
                    "TOPIC": sum(1 for c in cards if c["dimension"] == "TOPIC" and c["status"] != "retired"),
                },
                "rules_active": sum(1 for r in rules if r.get("status") == "active"),
                "episodes_total": len(eps),
            },
            as_json=True,
        )
        return 0
    if action == "list":
        cards = S.list_cards(dimension=args.dimension, status=args.status, payload_cwd=cwd)
        _print_out({"ok": True, "cards": cards}, as_json=True)
        return 0
    if action == "rules":
        rules = G.load_rules(cwd)
        _print_out({"ok": True, "rules": rules}, as_json=True)
        return 0
    if action == "add":
        card = S.add_card(
            dimension=args.dimension,
            title=args.title,
            rule=args.rule,
            card_id=args.id,
            topic_tags=_split_csv(args.topic_tags),
            deliverable_types=_split_csv(args.deliverable_types),
            keywords=_split_csv(args.keywords),
            non_guardable=args.non_guardable,
            project_slug=C.project_slug_from_cwd(cwd),
            payload_cwd=cwd,
        )
        C.sync_snapshot(cwd)
        _print_out({"ok": True, "card": card}, as_json=True)
        return 0
    if action == "retire":
        ok = S.retire_card(args.id, payload_cwd=cwd)
        if ok:
            C.sync_snapshot(cwd)
        _print_out({"ok": ok, "id": args.id}, as_json=True)
        return 0 if ok else 1
    if action == "add-rule":
        rule_obj = {
            "id": args.id or "",
            "dimension": args.dimension or "FACT",
            "title": args.title,
            "trigger_regex": args.trigger_regex,
            "unless_regex": args.unless_regex,
            "alert_regex": args.alert_regex,
            "topic_tags": _split_csv(args.topic_tags),
            "deliverable_types": _split_csv(args.deliverable_types),
            "negative_fixtures": args.negative_fixture or [],
            "reason": args.reason or args.title,
        }
        res = G.add_verified_rule(rule_obj, extra_episodes=R.load_episodes(cwd), payload_cwd=cwd)
        if res.get("ok"):
            C.sync_snapshot(cwd)
        _print_out(res, as_json=True)
        return 0 if res.get("ok") else 1
    if action == "add-topic":
        res = C.register_custom_topic(args.tag, _split_csv(args.keywords))
        C.sync_snapshot(cwd)
        _print_out(res, as_json=True)
        return 0
    if action == "proposals":
        props = R.list_proposals(cwd=cwd, status=args.status)
        _print_out({"ok": True, "proposals": props}, as_json=True)
        return 0
    if action == "approve-proposal":
        res = R.approve_proposal(args.id, cwd=cwd)
        _print_out(res, as_json=True)
        return 0 if res.get("ok") else 1
    if action == "reject-proposal":
        res = R.reject_proposal(args.id, cwd=cwd)
        _print_out(res, as_json=True)
        return 0 if res.get("ok") else 1
    if action == "undo-feedback":
        eff_sid = C.resolve_session_id(args.session_id, cwd=cwd) if args.session_id else ""
        res = R.undo_feedback(session_id=eff_sid, episode_id=args.episode_id, cwd=cwd)
        _print_out(res, as_json=True)
        return 0 if res.get("ok") else 1
    if action == "audit":
        res = R.audit_system(cwd=cwd)
        _print_out(res, as_json=True)
        return 0 if res.get("healthy") else 1
    return 1


def cmd_bundle(args: argparse.Namespace) -> int:
    cwd = args.cwd or os.getcwd()
    if args.bundle_action == "export":
        res = R.export_bundle(args.out, cwd=cwd)
        _print_out(res, as_json=True)
        return 0
    if args.bundle_action == "import":
        res = R.import_bundle(
            args.inp,
            cwd=cwd,
            mode=args.mode,
            skip_invalid_rules=args.skip_invalid_rules,
        )
        _print_out(res, as_json=True)
        return 0 if res.get("ok") else 1
    return 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="muse_rsi_cli.py", description="Muse-RSI offline personal assistant CLI")
    sub = p.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init")
    p_init.add_argument("--persistent-root", default="")
    p_init.add_argument("--cwd", default="")
    p_init.add_argument("--json", action="store_true")
    p_init.set_defaults(func=cmd_init)

    p_pre = sub.add_parser("preflight")
    p_pre.add_argument("--session-id", default="")
    p_pre.add_argument("--turn-id", default="")
    p_pre.add_argument("--cwd", default="")
    p_pre.add_argument("--prompt", default="")
    p_pre.add_argument("--bucket", default="")
    p_pre.add_argument("--top-k", type=int, default=3)
    p_pre.add_argument("--json", action="store_true")
    p_pre.set_defaults(func=cmd_preflight)

    p_gate = sub.add_parser("gate")
    p_gate.add_argument("--cwd", default="")
    p_gate.add_argument("--files", default="")
    p_gate.add_argument("--exempt-files", default="")
    p_gate.add_argument("--reply", default="")
    p_gate.add_argument("--tool-outputs", default="")
    p_gate.add_argument("--bucket", default="")
    p_gate.add_argument("--topic-tags", default="")
    p_gate.add_argument("--json", action="store_true")
    p_gate.set_defaults(func=cmd_gate)

    p_log = sub.add_parser("log")
    p_log.add_argument("--session-id", default="")
    p_log.add_argument("--turn-id", default="")
    p_log.add_argument("--cwd", default="")
    p_log.add_argument("--prompt", default="")
    p_log.add_argument("--reply", default="")
    p_log.add_argument("--tool-outputs", default="")
    p_log.add_argument("--files", default="")
    p_log.add_argument("--bucket", default="")
    p_log.add_argument("--exempt-files", default="")
    p_log.add_argument("--scheduled", action="store_true")
    p_log.add_argument("--skip-gate", action="store_true")
    p_log.add_argument("--json", action="store_true")
    p_log.set_defaults(func=cmd_log)

    p_fb = sub.add_parser("feedback")
    p_fb.add_argument("--session-id", default="")
    p_fb.add_argument(
        "--signal",
        required=True,
        choices=["accuracy_pushback", "style_rework", "explicit_satisfaction", "undo"],
    )
    p_fb.add_argument("--note", default="")
    p_fb.add_argument("--card-id", default="")
    p_fb.add_argument("--episode-id", default="")
    p_fb.add_argument("--cwd", default="")
    p_fb.add_argument("--json", action="store_true")
    p_fb.set_defaults(func=cmd_feedback)

    p_ret = sub.add_parser("retrospect")
    p_ret.add_argument("--auto", action="store_true")
    p_ret.add_argument("--cwd", default="")
    p_ret.add_argument("--json", action="store_true")
    p_ret.set_defaults(func=cmd_retrospect)

    p_gov = sub.add_parser("govern")
    gov_sub = p_gov.add_subparsers(dest="govern_action", required=True)

    for act in ("status", "rules", "audit"):
        sp = gov_sub.add_parser(act)
        sp.add_argument("--cwd", default="")
        sp.add_argument("--json", action="store_true")
        sp.set_defaults(func=cmd_govern)

    sp_list = gov_sub.add_parser("list")
    sp_list.add_argument("--dimension", default="")
    sp_list.add_argument("--status", default="")
    sp_list.add_argument("--cwd", default="")
    sp_list.add_argument("--json", action="store_true")
    sp_list.set_defaults(func=cmd_govern)

    sp_add = gov_sub.add_parser("add")
    sp_add.add_argument("--dimension", required=True, choices=["PREF", "FACT", "TOPIC"])
    sp_add.add_argument("--title", required=True)
    sp_add.add_argument("--rule", required=True)
    sp_add.add_argument("--id", default="")
    sp_add.add_argument("--topic-tags", default="")
    sp_add.add_argument("--deliverable-types", default="")
    sp_add.add_argument("--keywords", default="")
    sp_add.add_argument("--non-guardable", action="store_true")
    sp_add.add_argument("--cwd", default="")
    sp_add.add_argument("--json", action="store_true")
    sp_add.set_defaults(func=cmd_govern)

    sp_ret = gov_sub.add_parser("retire")
    sp_ret.add_argument("--id", required=True)
    sp_ret.add_argument("--cwd", default="")
    sp_ret.add_argument("--json", action="store_true")
    sp_ret.set_defaults(func=cmd_govern)

    sp_rule = gov_sub.add_parser("add-rule")
    sp_rule.add_argument("--id", default="")
    sp_rule.add_argument("--dimension", default="FACT", choices=["FACT", "TOPIC"])
    sp_rule.add_argument("--title", required=True)
    sp_rule.add_argument("--trigger-regex", required=True)
    sp_rule.add_argument("--unless-regex", default="")
    sp_rule.add_argument("--alert-regex", default="")
    sp_rule.add_argument("--topic-tags", default="")
    sp_rule.add_argument("--deliverable-types", default="")
    sp_rule.add_argument("--negative-fixture", action="append", default=[])
    sp_rule.add_argument("--reason", default="")
    sp_rule.add_argument("--cwd", default="")
    sp_rule.add_argument("--json", action="store_true")
    sp_rule.set_defaults(func=cmd_govern)

    sp_topic = gov_sub.add_parser("add-topic")
    sp_topic.add_argument("--tag", required=True)
    sp_topic.add_argument("--keywords", required=True)
    sp_topic.add_argument("--cwd", default="")
    sp_topic.add_argument("--json", action="store_true")
    sp_topic.set_defaults(func=cmd_govern)

    sp_props = gov_sub.add_parser("proposals")
    sp_props.add_argument("--status", default="")
    sp_props.add_argument("--cwd", default="")
    sp_props.add_argument("--json", action="store_true")
    sp_props.set_defaults(func=cmd_govern)

    sp_app = gov_sub.add_parser("approve-proposal")
    sp_app.add_argument("--id", required=True)
    sp_app.add_argument("--cwd", default="")
    sp_app.add_argument("--json", action="store_true")
    sp_app.set_defaults(func=cmd_govern)

    sp_rej = gov_sub.add_parser("reject-proposal")
    sp_rej.add_argument("--id", required=True)
    sp_rej.add_argument("--cwd", default="")
    sp_rej.add_argument("--json", action="store_true")
    sp_rej.set_defaults(func=cmd_govern)

    sp_undo = gov_sub.add_parser("undo-feedback")
    sp_undo.add_argument("--session-id", default="")
    sp_undo.add_argument("--episode-id", default="")
    sp_undo.add_argument("--cwd", default="")
    sp_undo.add_argument("--json", action="store_true")
    sp_undo.set_defaults(func=cmd_govern)

    sp_self = gov_sub.add_parser("selftest")
    sp_self.add_argument("--json", action="store_true")
    sp_self.set_defaults(func=cmd_govern)

    p_bun = sub.add_parser("bundle")
    bun_sub = p_bun.add_subparsers(dest="bundle_action", required=True)
    sp_exp = bun_sub.add_parser("export")
    sp_exp.add_argument("--out", required=True)
    sp_exp.add_argument("--cwd", default="")
    sp_exp.add_argument("--json", action="store_true")
    sp_exp.set_defaults(func=cmd_bundle)

    sp_imp = bun_sub.add_parser("import")
    sp_imp.add_argument("--in", dest="inp", required=True)
    sp_imp.add_argument("--mode", default="merge", choices=["merge", "replace"])
    sp_imp.add_argument("--skip-invalid-rules", action="store_true")
    sp_imp.add_argument("--cwd", default="")
    sp_imp.add_argument("--json", action="store_true")
    sp_imp.set_defaults(func=cmd_bundle)

    return p


def main(argv: List[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except ValueError as exc:
        _print_out({"ok": False, "error": str(exc)}, as_json=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
