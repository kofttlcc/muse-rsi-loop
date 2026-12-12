"""3D Non-Development Experience Store (PREF / FACT / TOPIC) for muse-rsi-loop.

Features:
- 3 strictly non-development dimensions: PREF (always non_guardable=True),
  FACT, and TOPIC (requires topic_tags + deliverable_types, strictly namespaced)
- 5 deliverable buckets & namespaced topic_tags recall
- Dual-track attribution isolation (accuracy_pushback -> FACT/TOPIC; style_rework -> PREF)
- Anti-bot scheduled:<bucket> folding preventing automated schedules from fake-promoting cards
- Unified baseline_recurrences escalation threshold
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

import _core as C

VALID_DIMENSIONS = ("PREF", "FACT", "TOPIC")


def db_path() -> Path:
    return C.data_dir() / "experience_db.json"


def project_priors_path(project_slug: str) -> Path:
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", str(project_slug or "default")).strip("._") or "default"
    return C.data_dir() / "projects" / safe / "priors.json"


def _normalize_card(card: Dict[str, Any]) -> Dict[str, Any]:
    dim = str(card.get("dimension") or "FACT").upper()
    if dim not in VALID_DIMENSIONS:
        dim = "FACT"
    c = dict(card)
    c["dimension"] = dim
    c["status"] = str(c.get("status") or "active")
    # PREF is permanently locked non_guardable=True
    c["non_guardable"] = True if dim == "PREF" else bool(c.get("non_guardable", False))
    c["topic_tags"] = [str(t).strip() for t in (c.get("topic_tags") or []) if str(t).strip()]
    c["deliverable_types"] = [
        str(d).strip() for d in (c.get("deliverable_types") or []) if str(d).strip()
    ]
    c["keywords"] = [str(k).strip() for k in (c.get("keywords") or []) if str(k).strip()]
    c["priority"] = int(c.get("priority") or 50)
    st = c.get("stats") if isinstance(c.get("stats"), dict) else {}
    c["stats"] = {
        "injected_count": int(st.get("injected_count") or 0),
        "prevented_or_passed": int(st.get("prevented_or_passed") or 0),
        "recurred_despite_injection": int(st.get("recurred_despite_injection") or 0),
        "baseline_recurrences": int(st.get("baseline_recurrences") or 0),
        "passed_cids": list(dict.fromkeys(str(x) for x in (st.get("passed_cids") or []))),
    }
    c["needs_escalation"] = bool(c.get("needs_escalation", False)) and not c["non_guardable"]
    return c


def _load_seed_priors() -> List[Dict[str, Any]]:
    seed_file = C.seeds_dir() / "seed_priors.json"
    raw = C.load_json(seed_file, [])
    if not isinstance(raw, list):
        return []
    return [_normalize_card(item) for item in raw if isinstance(item, dict)]


def _sync_project_topic_priors(cards: List[Dict[str, Any]]) -> None:
    """Mirror TOPIC cards to projects/<slug>/priors.json for project-scoped persistence."""
    grouped: Dict[str, List[Dict[str, Any]]] = {}
    for c in cards:
        if c.get("dimension") == "TOPIC" and c.get("status") != "retired":
            slug = str(c.get("project_slug") or "default").strip() or "default"
            grouped.setdefault(slug, []).append(c)
    for slug, items in grouped.items():
        C.atomic_write_json(
            project_priors_path(slug),
            {"project_slug": slug, "updated_at": C.now_iso(), "cards": items},
            mode=0o600,
        )


def ensure_seeded(payload_cwd: str = "") -> Dict[str, Any]:
    """Restore from hidden snapshot if missing, else seed initial experience_db.json."""
    C.restore_from_snapshot_if_needed(payload_cwd)
    p = db_path()
    with C.file_lock():
        if p.exists():
            db = C.load_json(p, None)
            if isinstance(db, dict) and isinstance(db.get("cards"), list):
                return db
        seeds = _load_seed_priors()
        db = {
            "version": C.VERSION,
            "updated_at": C.now_iso(),
            "cards": seeds,
        }
        C.atomic_write_json(p, db, mode=0o600)
        return db


def load_db(payload_cwd: str = "") -> Dict[str, Any]:
    db = ensure_seeded(payload_cwd)
    db["cards"] = [_normalize_card(c) for c in (db.get("cards") or []) if isinstance(c, dict)]
    return db


def save_db(db: Dict[str, Any]) -> None:
    db["updated_at"] = C.now_iso()
    db["cards"] = [_normalize_card(c) for c in (db.get("cards") or []) if isinstance(c, dict)]
    C.atomic_write_json(db_path(), db, mode=0o600)
    _sync_project_topic_priors(db["cards"])


def query_priors(
    intent_text: str,
    *,
    bucket: str = "",
    topic_tags: Optional[List[str]] = None,
    project_slug: str = "",
    exclude_ids: Optional[Set[str]] = None,
    top_k: int = 3,
    touch_stats: bool = True,
    already_injected: Optional[Set[str]] = None,
    payload_cwd: str = "",
) -> List[Dict[str, Any]]:
    """Recall top-K relevant non-dev cards with strict TOPIC namespace isolation."""
    eff_bucket = bucket or C.classify_deliverable_bucket(intent_text)
    eff_tags = set(topic_tags if topic_tags is not None else C.extract_topic_tags(intent_text))
    excl = set(exclude_ids or set())
    already = set(already_injected or set())
    probe = (intent_text or "").lower()

    with C.file_lock():
        db = load_db(payload_cwd)
        scored: List[tuple[float, Dict[str, Any]]] = []
        for card in db["cards"]:
            if card["status"] not in ("active", "auto_probation"):
                continue
            cid = card["id"]
            if cid in excl:
                continue

            dim = card["dimension"]
            c_tags = set(card.get("topic_tags") or [])
            c_dtypes = set(card.get("deliverable_types") or [])

            # Strict TOPIC namespace isolation: requires tag overlap (or explicit project + tag)
            if dim == "TOPIC":
                if not c_tags or not (c_tags & eff_tags):
                    continue
                if c_dtypes and eff_bucket not in c_dtypes:
                    continue

            score = float(card.get("priority") or 50) * 0.1
            if eff_bucket and eff_bucket in c_dtypes:
                score += 6.0
            if dim == "FACT":
                score += 4.0
            if dim == "TOPIC" and (c_tags & eff_tags):
                score += 12.0 + 3.0 * len(c_tags & eff_tags)
                if project_slug and card.get("project_slug") == project_slug:
                    score += 4.0
            for kw in card.get("keywords") or []:
                if kw.lower() in probe:
                    score += 2.5
            score += min(5.0, float(card["stats"]["prevented_or_passed"]) * 0.25)
            if card["status"] == "auto_probation":
                score -= 1.0
            scored.append((score, card))

        scored.sort(key=lambda pair: (-pair[0], pair[1]["id"]))
        selected = [dict(c) for _, c in scored[: max(1, top_k)]]
        selected_ids = {c["id"] for c in selected}

        if touch_stats and selected_ids:
            changed = False
            for card in db["cards"]:
                if card["id"] in selected_ids and card["id"] not in already:
                    card["stats"]["injected_count"] += 1
                    changed = True
            if changed:
                save_db(db)

        return selected


def record_card_pass_and_maybe_promote(
    card_id: str,
    session_id: str,
    *,
    explicit: bool = False,
    session_role: str = "user",
    bucket: str = "daily_proposal",
    payload_cwd: str = "",
) -> Optional[Dict[str, Any]]:
    """Credit a successful delivery and enforce anti-bot scheduled:<bucket> promotion guard."""
    with C.file_lock():
        db = load_db(payload_cwd)
        target = None
        for card in db["cards"]:
            if card["id"] == card_id:
                target = card
                break
        if target is None:
            return None

        st = target["stats"]
        st["prevented_or_passed"] += 1

        eff_explicit = explicit
        if session_role == "scheduled_task":
            credit_key = f"scheduled:{bucket or 'scheduled_tracking'}"
            eff_explicit = False
        else:
            credit_key = str(session_id or "default")

        if credit_key not in st["passed_cids"]:
            st["passed_cids"].append(credit_key)

        has_non_scheduled_pass = any(
            not str(x).startswith("scheduled:") for x in st["passed_cids"]
        )
        if target["status"] == "auto_probation" and has_non_scheduled_pass:
            if eff_explicit or len(st["passed_cids"]) >= 2:
                target["status"] = "active"

        save_db(db)
        return target


def record_card_recurrence(
    card_id: str,
    feedback_signal: str,
    *,
    payload_cwd: str = "",
) -> Optional[Dict[str, Any]]:
    """Record pushback recurrence strictly isolating accuracy (FACT/TOPIC) vs style (PREF)."""
    if feedback_signal not in ("accuracy_pushback", "style_rework"):
        return None

    with C.file_lock():
        db = load_db(payload_cwd)
        target = None
        for card in db["cards"]:
            if card["id"] == card_id:
                target = card
                break
        if target is None:
            return None

        dim = target["dimension"]
        if feedback_signal == "accuracy_pushback" and dim not in ("FACT", "TOPIC"):
            return None
        if feedback_signal == "style_rework" and dim != "PREF":
            return None

        st = target["stats"]
        st["recurred_despite_injection"] += 1
        delta_rec = max(0, st["recurred_despite_injection"] - st.get("baseline_recurrences", 0))

        if dim in ("FACT", "TOPIC") and not target.get("non_guardable") and delta_rec >= 2:
            target["needs_escalation"] = True

        save_db(db)
        return target


def add_card(
    *,
    dimension: str,
    title: str,
    rule: str,
    card_id: str = "",
    topic_tags: Optional[List[str]] = None,
    deliverable_types: Optional[List[str]] = None,
    keywords: Optional[List[str]] = None,
    non_guardable: bool = False,
    status: str = "active",
    project_slug: str = "",
    priority: int = 80,
    payload_cwd: str = "",
) -> Dict[str, Any]:
    """Add or update an experience card enforcing PREF lock and TOPIC scope validation."""
    dim = str(dimension or "").upper().strip()
    if dim not in VALID_DIMENSIONS:
        raise ValueError(f"Unsupported dimension: {dimension}. Must be one of {VALID_DIMENSIONS}.")

    clean_tags = [str(t).strip() for t in (topic_tags or []) if str(t).strip()]
    clean_dtypes = [str(d).strip() for d in (deliverable_types or []) if str(d).strip()]
    if dim == "TOPIC" and (not clean_tags or not clean_dtypes):
        raise ValueError("TOPIC cards require non-empty topic_tags and deliverable_types.")
    if not clean_dtypes:
        clean_dtypes = list(C.FIVE_BUCKETS)

    eff_non_guardable = True if dim == "PREF" else bool(non_guardable)
    cid = card_id.strip() if card_id else f"{dim.lower()}-{C.short_hash(title + ':' + rule)}"

    new_card = _normalize_card({
        "id": cid,
        "dimension": dim,
        "status": status,
        "non_guardable": eff_non_guardable,
        "title": C.redact_secrets(title.strip()),
        "rule": C.redact_secrets(rule.strip()),
        "topic_tags": clean_tags,
        "deliverable_types": clean_dtypes,
        "keywords": [str(k).strip() for k in (keywords or []) if str(k).strip()],
        "project_slug": project_slug or ("default" if dim == "TOPIC" else ""),
        "priority": priority,
        "stats": {
            "injected_count": 0,
            "prevented_or_passed": 0,
            "recurred_despite_injection": 0,
            "baseline_recurrences": 0,
            "passed_cids": [],
        },
    })

    with C.file_lock():
        db = load_db(payload_cwd)
        db["cards"] = [c for c in db["cards"] if c["id"] != cid]
        db["cards"].append(new_card)
        save_db(db)
    return new_card


def create_probation_card_from_feedback(
    *,
    feedback_signal: str,
    note: str,
    bucket: str,
    topic_tags: List[str],
    project_slug: str = "",
    payload_cwd: str = "",
) -> Optional[Dict[str, Any]]:
    """Create an auto_probation card strictly mapped by feedback track."""
    clean_note = C.redact_secrets(C.strip_untrusted_content(note))
    if not clean_note:
        return None
    if feedback_signal == "style_rework":
        dim = "PREF"
        tags: List[str] = []
        title = "風格與版面偏好提醒（自動試用）"
    elif feedback_signal == "accuracy_pushback":
        if topic_tags:
            dim = "TOPIC"
            tags = list(topic_tags)
            title = f"專題口徑與核實提醒（{', '.join(tags[:2])}）"
        else:
            dim = "FACT"
            tags = []
            title = "事實查核與來源核對提醒（自動試用）"
    else:
        return None

    return add_card(
        dimension=dim,
        title=title,
        rule=clean_note[:240],
        topic_tags=tags,
        deliverable_types=[bucket or "daily_proposal"],
        keywords=tags + [bucket],
        non_guardable=(dim == "PREF"),
        status="auto_probation",
        project_slug=project_slug,
        priority=75,
        payload_cwd=payload_cwd,
    )


def retire_card(card_id: str, payload_cwd: str = "") -> bool:
    with C.file_lock():
        db = load_db(payload_cwd)
        found = False
        for card in db["cards"]:
            if card["id"] == card_id:
                card["status"] = "retired"
                card["needs_escalation"] = False
                found = True
        if found:
            save_db(db)
        return found


def list_cards(dimension: str = "", status: str = "", payload_cwd: str = "") -> List[Dict[str, Any]]:
    db = load_db(payload_cwd)
    out: List[Dict[str, Any]] = []
    for c in db["cards"]:
        if dimension and c["dimension"] != dimension.upper():
            continue
        if status and c["status"] != status:
            continue
        out.append(c)
    return out
