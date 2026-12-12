"""3D Non-Development Experience Store (PREF / FACT / TOPIC) for muse-rsi-loop v1.2.0.

Features:
- 3 strictly non-development dimensions: PREF (always non_guardable=True),
  FACT, and TOPIC (requires topic_tags + deliverable_types, strictly namespaced)
- 5 canonical deliverable buckets & extensible topic_tags recall
- Relevance-first recall with progressive seed decay and stratified slot selection
- Dual-track attribution isolation (accuracy_pushback -> FACT/TOPIC; style_rework -> PREF)
- Anti-bot scheduled:<bucket> folding preventing automated schedules from fake-promoting cards
- Extracted-keyword probation cards with similarity auto-merge & 30-day TTL
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta
from pathlib import Path

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any, Collection, Dict, List, Optional, Sequence, Set, Tuple

import _core as C

VALID_DIMENSIONS = ("PREF", "FACT", "TOPIC")
VALID_STATUSES = ("active", "auto_probation", "retired", "expired_probation")
SEED_CARD_IDS = frozenset({
    "pref-visual-hierarchy-editable-001",
    "pref-scheduled-four-part-report-002",
    "pref-plain-language-abs-path-links-003",
    "fact-source-timestamp-unverified-004",
    "fact-external-alert-honest-degrade-005",
    "pref-critical-reader-self-review-006",
})

_BOILERPLATE_PROBATION_TITLES = frozenset({
    "風格與版面偏好提醒（自動試用）",
    "事實查核與來源核對提醒（自動試用）",
})

_ZH_STOPWORDS = frozenset({
    "這個", "那個", "可以", "需要", "一個", "如果", "什麼", "因為", "所以",
    "就是", "已經", "我們", "你們", "他們", "她們", "沒有", "不要", "不能",
    "必須", "應該", "進行", "相關", "部分", "目前", "以及", "並且", "或者",
    "還是", "一些", "非常", "這份", "那份", "上面", "下面", "剛才", "之前",
    "之後", "提醒", "自動", "試用", "專題", "口徑", "核實", "偏好", "版面",
    "風格", "事實", "查核", "核對", "內容", "問題", "處理", "方式", "結果",
})

_EN_STOPWORDS = frozenset({
    "the", "and", "for", "that", "this", "with", "from", "are", "was", "were",
    "been", "have", "has", "had", "not", "but", "you", "your", "all", "can",
    "will", "just", "into", "more", "than", "very", "too", "should", "must",
    "please", "make", "use", "need", "about", "when", "what", "which", "there",
    "their", "they", "them", "these", "those", "some", "only", "also",
})

_GENERIC_BUCKET_WORDS = frozenset({
    "簡報", "報告", "方案", "文件", "整理", "分析", "製作", "提供", "確認",
    "報告中", "簡報中", "內容", "重點", "結構",
})

_ASCII_WORD_RE = re.compile(r"[a-z0-9][a-z0-9_.-]+")
_CJK_RUN_RE = re.compile(r"[\u4e00-\u9fff]+")
_ZH_SPLIT_RE = re.compile(
    r"(?:這個|那個|可以|需要|一個|如果|什麼|因為|所以|就是|已經|我們|你們|他們|沒有|不要|不能|必須|應該"
    r"|[的了和與及把被給讓向從對於為是有這那個些請幫我你他她它太很都也再又就還並或])+"
)


_SYN_CACHE: Optional[Tuple[Dict[str, Tuple[str, ...]], Dict[str, str], Tuple[str, ...]]] = None


def _build_synonym_maps() -> Tuple[Dict[str, Tuple[str, ...]], Dict[str, str]]:
    import _classify as CL
    term_to_group: Dict[str, Tuple[str, ...]] = {}
    term_to_canon: Dict[str, str] = {}
    for group in CL.SYNONYM_GROUPS:
        low_grp = tuple(str(t).strip().lower() for t in group if str(t).strip())
        if not low_grp:
            continue
        canon = f"__syn_{low_grp[0]}__"
        for term in low_grp:
            existing = term_to_group.get(term, ())
            term_to_group[term] = tuple(dict.fromkeys(existing + low_grp))
            if term not in term_to_canon:
                term_to_canon[term] = canon
    return term_to_group, term_to_canon


def _get_synonym_maps() -> Tuple[Dict[str, Tuple[str, ...]], Dict[str, str], Tuple[str, ...]]:
    global _SYN_CACHE
    if _SYN_CACHE is None:
        term_to_group, term_to_canon = _build_synonym_maps()
        ordered = tuple(sorted(term_to_canon.keys(), key=len, reverse=True))
        _SYN_CACHE = (term_to_group, term_to_canon, ordered)
    return _SYN_CACHE


def db_path() -> Path:
    return C.data_dir() / "experience_db.json"


def project_priors_path(project_slug: str) -> Path:
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", str(project_slug or "default")).strip("._") or "default"
    return C.data_dir() / "projects" / safe / "priors.json"


def _normalize_evidence_notes(raw_notes: Any) -> List[Dict[str, str]]:
    if not isinstance(raw_notes, list):
        return []
    out: List[Dict[str, str]] = []
    for item in raw_notes:
        if isinstance(item, dict):
            note_txt = C.redact_secrets(str(item.get("note") or "").strip())
            if not note_txt:
                continue
            out.append({
                "note": note_txt[:240],
                "at": str(item.get("at") or ""),
                "episode_id": str(item.get("episode_id") or ""),
            })
        elif isinstance(item, str) and item.strip():
            out.append({
                "note": C.redact_secrets(item.strip())[:240],
                "at": "",
                "episode_id": "",
            })
    return out


def _normalize_deliverable_types_lossless(raw_types: Any) -> List[str]:
    if not isinstance(raw_types, list):
        return []
    out: List[str] = []
    for item in raw_types:
        raw_s = str(item or "").strip()
        if not raw_s:
            continue
        try:
            norm = C.normalize_bucket(raw_s, allow_empty=True)
            if norm:
                out.append(norm)
        except ValueError:
            # Preserve unrecognized legacy strings verbatim on disk during v1.0->v1.1 load
            out.append(raw_s)
    return list(dict.fromkeys(out))


def _is_seed_card(card: Dict[str, Any]) -> bool:
    cid = str(card.get("id") or "").strip()
    raw_src = str(card.get("source") or "").strip().lower()
    if "is_seed" in card and card.get("is_seed") is not None:
        return bool(card.get("is_seed"))
    if cid in SEED_CARD_IDS and raw_src not in ("manual", "feedback", "bundle"):
        return True
    return raw_src == "seed"


def _normalize_card(card: Dict[str, Any]) -> Dict[str, Any]:
    dim = str(card.get("dimension") or "FACT").strip().upper()
    if dim not in VALID_DIMENSIONS:
        dim = "FACT"
    c = dict(card)
    cid = str(card.get("id") or "").strip()
    c["id"] = cid
    c["dimension"] = dim
    status = str(card.get("status") or "active").strip() or "active"
    c["status"] = status
    # PREF is permanently locked non_guardable=True (Red Line #1)
    c["non_guardable"] = True if dim == "PREF" else bool(c.get("non_guardable", False))
    c["title"] = C.redact_secrets(str(c.get("title") or "").strip())
    c["rule"] = C.redact_secrets(str(c.get("rule") or "").strip())
    c["topic_tags"] = list(dict.fromkeys(
        str(t).strip() for t in (c.get("topic_tags") or []) if str(t).strip()
    ))
    c["deliverable_types"] = _normalize_deliverable_types_lossless(c.get("deliverable_types") or [])
    c["keywords"] = list(dict.fromkeys(
        str(k).strip() for k in (c.get("keywords") or []) if str(k).strip()
    ))
    c["project_slug"] = str(c.get("project_slug") or "").strip()
    try:
        c["priority"] = int(c.get("priority") if c.get("priority") is not None else 50)
    except (TypeError, ValueError):
        c["priority"] = 50

    raw_src = str(card.get("source") or "").strip()
    if cid in SEED_CARD_IDS and raw_src not in ("manual", "feedback", "bundle"):
        is_seed = True if card.get("is_seed") is None else bool(card.get("is_seed"))
    else:
        is_seed = bool(card.get("is_seed", False))
    c["is_seed"] = is_seed
    c["source"] = raw_src or ("seed" if is_seed else "manual")

    raw_ev = card.get("evidence_count")
    try:
        ev_cnt = 1 if raw_ev is None else max(0, int(raw_ev))
    except (TypeError, ValueError):
        ev_cnt = 1
    c["evidence_count"] = ev_cnt
    c["evidence_notes"] = _normalize_evidence_notes(card.get("evidence_notes"))
    c["last_triggered_at"] = str(card.get("last_triggered_at") or "").strip()
    c["expires_at"] = str(card.get("expires_at") or "").strip()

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


def validate_card_schema(card: Dict[str, Any]) -> Optional[str]:
    """Strictly validate an incoming/imported experience card before write or import."""
    if not isinstance(card, dict):
        return "Card entry must be a JSON object."

    for req in ("id", "title", "rule"):
        val = card.get(req)
        if not isinstance(val, str) or not val.strip():
            return f"Card missing non-empty '{req}'."

    dim = str(card.get("dimension") or "").strip()
    if dim not in VALID_DIMENSIONS:
        return f"Invalid dimension {card.get('dimension')!r}; must be one of {VALID_DIMENSIONS}."

    if dim == "PREF" and card.get("non_guardable") is False:
        return "PREF card cannot have non_guardable=False."

    raw_dtypes = card.get("deliverable_types")
    if raw_dtypes is not None and not isinstance(raw_dtypes, list):
        return "'deliverable_types' must be a list."

    clean_dtypes: List[str] = []
    for item in (raw_dtypes or []):
        try:
            clean_dtypes.append(C.normalize_bucket(str(item), allow_empty=False))
        except ValueError as exc:
            return f"Invalid deliverable_types entry: {exc}"

    raw_tags = card.get("topic_tags")
    if raw_tags is not None and not isinstance(raw_tags, list):
        return "'topic_tags' must be a list."
    clean_tags = [str(t).strip() for t in (raw_tags or []) if str(t).strip()]

    if dim == "TOPIC":
        if not clean_tags:
            return "TOPIC card requires non-empty topic_tags."
        if not clean_dtypes:
            return "TOPIC card requires non-empty deliverable_types."

    return None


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
        if c.get("dimension") == "TOPIC" and c.get("status") not in ("retired", "expired_probation"):
            slug = str(c.get("project_slug") or "default").strip() or "default"
            grouped.setdefault(slug, []).append(c)
    for slug, items in grouped.items():
        C.atomic_write_json(
            project_priors_path(slug),
            {
                "schema_version": C.SCHEMA_VERSION,
                "version": C.VERSION,
                "project_slug": slug,
                "updated_at": C.now_iso(),
                "cards": items,
            },
            mode=0o600,
        )


def ensure_seeded(payload_cwd: str = "") -> Dict[str, Any]:
    """Restore from hidden snapshot if missing/corrupt, else seed initial experience_db.json."""
    C.restore_from_snapshot_if_needed(payload_cwd)
    p = db_path()
    with C.file_lock():
        db, status = C.load_json_strict(p, None)
        if status == "corrupt" or (
            status == "ok" and (not isinstance(db, dict) or not isinstance(db.get("cards"), list))
        ):
            C.restore_from_snapshot_if_needed(payload_cwd, force_artifacts={"experience_db"})
            db, status = C.load_json_strict(p, None)
        if status == "ok" and isinstance(db, dict) and isinstance(db.get("cards"), list):
            return db
        seeds = _load_seed_priors()
        db = {
            "schema_version": C.SCHEMA_VERSION,
            "version": C.VERSION,
            "updated_at": C.now_iso(),
            "cards": seeds,
        }
        C.atomic_write_json(p, db, mode=0o600)
        return db


def load_db(payload_cwd: str = "") -> Dict[str, Any]:
    db = ensure_seeded(payload_cwd)
    out = dict(db)
    out["schema_version"] = C.SCHEMA_VERSION
    out["version"] = C.VERSION
    out["cards"] = [_normalize_card(c) for c in (db.get("cards") or []) if isinstance(c, dict)]
    return out


def save_db(db: Dict[str, Any]) -> None:
    out = dict(db) if isinstance(db, dict) else {}
    out["schema_version"] = C.SCHEMA_VERSION
    out["version"] = C.VERSION
    out["updated_at"] = C.now_iso()
    out["cards"] = [_normalize_card(c) for c in (out.get("cards") or []) if isinstance(c, dict)]
    C.atomic_write_json(db_path(), out, mode=0o600)
    _sync_project_topic_priors(out["cards"])


# ---------------------------------------------------------------------------
# Relevance, Keyword Extraction & Card Similarity
# ---------------------------------------------------------------------------

def _term_in_text(term: str, low_text: str) -> bool:
    if not term or not low_text:
        return False
    if re.match(r"^[a-z0-9_.-]+$", term) and len(term) <= 6:
        return bool(re.search(rf"(?<![a-z0-9_]){re.escape(term)}(?![a-z0-9_])", low_text))
    return term in low_text


def _extract_feature_tokens(text: str, *, expand_synonyms: bool = True) -> Set[str]:
    low = (text or "").lower()
    if not low.strip():
        return set()
    feats: Set[str] = set()
    _, term_to_canon, _ = _get_synonym_maps() if expand_synonyms else ({}, {}, ())

    for tok in _ASCII_WORD_RE.findall(low):
        if len(tok) >= 2 and tok not in _EN_STOPWORDS:
            feats.add(tok)
            if expand_synonyms and tok in term_to_canon:
                feats.add(term_to_canon[tok])

    for run in _CJK_RUN_RE.findall(low):
        if len(run) == 1:
            continue
        for i in range(len(run) - 1):
            bg = run[i : i + 2]
            if bg not in _ZH_STOPWORDS:
                feats.add(bg)

    if expand_synonyms:
        for term, canon in term_to_canon.items():
            if _term_in_text(term, low):
                feats.add(canon)

    return feats


def _expand_intent_terms(intent_text: str) -> Tuple[str, Set[str], Set[str]]:
    low = (intent_text or "").lower()
    term_to_group, _, _ = _get_synonym_maps()
    expanded_terms: Set[str] = set()
    for term, grp in term_to_group.items():
        if _term_in_text(term, low):
            expanded_terms.update(grp)
    intent_feats = _extract_feature_tokens(low, expand_synonyms=True)
    return low, expanded_terms, intent_feats


def extract_salient_keywords(
    text: str,
    topic_tags: Sequence[str] = (),
    bucket: str = "",
) -> List[str]:
    """Extract up to 12 salient domain/style keywords (lexicon + CJK terms + Latin tokens + tags/bucket)."""
    import _classify as CL
    clean = C.redact_secrets(CL.strip_untrusted_content(text or ""))
    low = clean.lower()

    candidates: List[str] = []
    seen_low: Set[str] = set()
    matched_lex: List[str] = []

    def _add(kw: str) -> None:
        s = str(kw or "").strip()
        if not s:
            return
        sl = s.lower()
        if sl in _ZH_STOPWORDS or sl in _EN_STOPWORDS or sl in seen_low:
            return
        seen_low.add(sl)
        candidates.append(s)

    for tag in (topic_tags or ()):
        _add(tag)

    # 1. Domain/style synonym lexicon matches (keep actual matched terms first)
    for group in CL.SYNONYM_GROUPS:
        for term in group:
            t_low = term.lower()
            if _term_in_text(t_low, low):
                _add(term)
                if not re.match(r"^[a-z0-9_.-]+$", t_low):
                    matched_lex.append(term)

    # 2. Meaningful Latin/alphanumeric tokens (>= 2 chars)
    for tok in _ASCII_WORD_RE.findall(clean):
        if len(tok) >= 2 and tok.lower() not in _EN_STOPWORDS:
            _add(tok)

    # 3. CJK chunks split by particles/stopwords and already-matched lexicon terms
    lex_split_re: Optional[re.Pattern[str]] = None
    if matched_lex:
        ordered_lex = sorted(set(matched_lex), key=len, reverse=True)
        lex_split_re = re.compile("|".join(re.escape(x) for x in ordered_lex))

    for run in _CJK_RUN_RE.findall(clean):
        parts = [p for p in _ZH_SPLIT_RE.split(run) if p]
        for part in parts:
            sub_parts = [sp for sp in lex_split_re.split(part) if sp] if lex_split_re else [part]
            for sp in sub_parts:
                if sp in _ZH_STOPWORDS:
                    continue
                if 2 <= len(sp) <= 3:
                    _add(sp)
                elif len(sp) >= 4:
                    for i in range(0, len(sp) - 1, 2):
                        bg = sp[i : i + 2]
                        if bg not in _ZH_STOPWORDS:
                            _add(bg)
                    if len(sp) % 2 == 1:
                        tail = sp[-2:]
                        if tail not in _ZH_STOPWORDS:
                            _add(tail)

    if bucket:
        try:
            norm_b = C.normalize_bucket(bucket, allow_empty=True)
        except ValueError:
            norm_b = str(bucket).strip()
        if norm_b and norm_b.lower() not in seen_low:
            if len(candidates) >= 12:
                candidates = candidates[:11]
            candidates.append(norm_b)

    return candidates[:12]


def compute_text_relevance(intent_text: str, card: Dict[str, Any]) -> Tuple[float, int]:
    """Compute lightweight (<2ms) (relevance_score, lexical_hit_count) via synonyms + CJK 2-gram + Latin tokens."""
    low_intent, expanded_terms, intent_feats = _expand_intent_terms(intent_text)
    if not low_intent.strip():
        return 0.0, 0

    term_to_group, _, _ = _get_synonym_maps()
    hit_keys: Set[str] = set()
    for raw_kw in (card.get("keywords") or []):
        kw = str(raw_kw or "").strip().lower()
        if not kw or kw in _ZH_STOPWORDS or kw in _EN_STOPWORDS:
            continue
        if _term_in_text(kw, low_intent) or kw in expanded_terms:
            hit_keys.add(kw)
        elif kw in term_to_group:
            if any(syn in expanded_terms or _term_in_text(syn, low_intent) for syn in term_to_group[kw]):
                hit_keys.add(kw)

    title_raw = str(card.get("title") or "").strip()
    if title_raw and title_raw not in _BOILERPLATE_PROBATION_TITLES:
        for kw in extract_salient_keywords(title_raw):
            kw_l = kw.lower()
            if kw_l in _GENERIC_BUCKET_WORDS or kw_l in hit_keys:
                continue
            if _term_in_text(kw_l, low_intent) or kw_l in expanded_terms:
                hit_keys.add(kw_l)

    if not (card.get("keywords") or []):
        rule_raw = str(card.get("rule") or "").strip()
        for kw in extract_salient_keywords(rule_raw):
            kw_l = kw.lower()
            if kw_l in _GENERIC_BUCKET_WORDS or kw_l in hit_keys:
                continue
            if _term_in_text(kw_l, low_intent) or kw_l in expanded_terms:
                hit_keys.add(kw_l)

    card_text_parts = []
    if title_raw and title_raw not in _BOILERPLATE_PROBATION_TITLES:
        card_text_parts.append(title_raw)
    card_text_parts.append(str(card.get("rule") or ""))
    card_text_parts.extend(str(k) for k in (card.get("keywords") or []))
    card_feats = _extract_feature_tokens(" ".join(card_text_parts), expand_synonyms=True)

    if not intent_feats or not card_feats:
        return 0.0, len(hit_keys)

    inter = len(intent_feats & card_feats)
    union = len(intent_feats | card_feats)
    jaccard = (inter / union) if union else 0.0
    # Overlap coefficient blended lightly with Jaccard keeps short-prompt matches responsive
    overlap_short = inter / max(1, min(len(intent_feats), len(card_feats)))
    sim = min(1.0, 0.7 * jaccard + 0.3 * overlap_short) if inter > 0 else 0.0
    return round(sim, 4), len(hit_keys)


def _card_similarity_features(card: Dict[str, Any]) -> Tuple[Set[str], Set[str]]:
    _, term_to_canon, ordered_syns = _get_synonym_maps()
    title_raw = str(card.get("title") or "").strip()
    title_part = "" if title_raw in _BOILERPLATE_PROBATION_TITLES else title_raw
    rule_part = str(card.get("rule") or "").strip()
    kw_list = [str(k).strip().lower() for k in (card.get("keywords") or []) if str(k).strip()]

    text_blob = f"{title_part} {rule_part}".strip().lower()
    feats: Set[str] = set()
    rem_blob = text_blob
    for term in ordered_syns:
        if _term_in_text(term, rem_blob):
            feats.add(term_to_canon[term])
            if re.match(r"^[a-z0-9_.-]+$", term) and len(term) <= 6:
                rem_blob = re.sub(rf"(?<![a-z0-9_]){re.escape(term)}(?![a-z0-9_])", " ", rem_blob)
            else:
                rem_blob = rem_blob.replace(term, " ")

    for tok in _ASCII_WORD_RE.findall(rem_blob):
        if len(tok) >= 2 and tok not in _EN_STOPWORDS:
            feats.add(term_to_canon.get(tok, tok))
    for run in _CJK_RUN_RE.findall(rem_blob):
        for part in _ZH_SPLIT_RE.split(run):
            if not part or part in _ZH_STOPWORDS:
                continue
            if 2 <= len(part) <= 3:
                feats.add(part)
            elif len(part) >= 4:
                for i in range(0, len(part) - 1, 2):
                    bg = part[i : i + 2]
                    if bg not in _ZH_STOPWORDS:
                        feats.add(bg)

    kw_feats: Set[str] = set()
    for kw in kw_list:
        kw_feats.add(term_to_canon.get(kw, kw))
    for skw in extract_salient_keywords(text_blob):
        sl = skw.lower()
        kw_feats.add(term_to_canon.get(sl, sl))
    feats |= kw_feats
    return feats, kw_feats


def compute_card_similarity(card_a: Dict[str, Any], card_b: Dict[str, Any]) -> float:
    """Compute deterministic [0.0, 1.0] token + CJK 2-gram + keyword Jaccard similarity."""
    feats_a, kw_a = _card_similarity_features(card_a)
    feats_b, kw_b = _card_similarity_features(card_b)

    all_a = feats_a | kw_a
    all_b = feats_b | kw_b
    if not all_a or not all_b:
        return 0.0
    if all_a == all_b:
        return 1.0

    feat_j = len(feats_a & feats_b) / max(1, len(feats_a | feats_b))
    kw_j = len(kw_a & kw_b) / max(1, len(kw_a | kw_b)) if (kw_a or kw_b) else feat_j
    sim = 0.45 * feat_j + 0.55 * kw_j
    return round(min(1.0, max(0.0, sim)), 4)


def explain_card_similarity(card_a: Dict[str, Any], card_b: Dict[str, Any]) -> Dict[str, Any]:
    """Return similarity score plus human-readable shared keywords and bigram sample."""
    _, term_to_canon, _ = _get_synonym_maps()
    feats_a, kw_a = _card_similarity_features(card_a)
    feats_b, kw_b = _card_similarity_features(card_b)

    all_a = feats_a | kw_a
    all_b = feats_b | kw_b
    if not all_a or not all_b:
        score = 0.0
    elif all_a == all_b:
        score = 1.0
    else:
        feat_j = len(feats_a & feats_b) / max(1, len(feats_a | feats_b))
        kw_j = len(kw_a & kw_b) / max(1, len(kw_a | kw_b)) if (kw_a or kw_b) else feat_j
        score = round(min(1.0, max(0.0, 0.45 * feat_j + 0.55 * kw_j)), 4)

    def _lbl(feat: str) -> str:
        return feat[6:-2] if feat.startswith("__syn_") and feat.endswith("__") else feat

    raw_a = [str(k).strip() for k in (card_a.get("keywords") or []) if str(k).strip()]
    raw_b = [str(k).strip() for k in (card_b.get("keywords") or []) if str(k).strip()]
    canon_b = {term_to_canon.get(k.lower(), k.lower()) for k in raw_b}
    shared_kws: List[str] = []
    seen_sk: Set[str] = set()
    for kw in raw_a:
        ck = term_to_canon.get(kw.lower(), kw.lower())
        if ck in canon_b and ck not in seen_sk:
            seen_sk.add(ck)
            shared_kws.append(kw)
    for feat in sorted(kw_a & kw_b):
        lbl = _lbl(feat)
        if feat not in seen_sk and lbl.lower() not in seen_sk:
            seen_sk.add(feat)
            seen_sk.add(lbl.lower())
            shared_kws.append(lbl)

    shared_bg = sorted(_lbl(f) for f in ((feats_a & feats_b) - (kw_a & kw_b)))
    if not shared_bg:
        shared_bg = sorted(_lbl(f) for f in (feats_a & feats_b))

    return {
        "score": score,
        "shared_keywords": shared_kws[:10],
        "shared_bigrams_sample": shared_bg[:8],
    }


# ---------------------------------------------------------------------------
# Relevance-First Query & Stratified Selection
# ---------------------------------------------------------------------------

def query_priors(
    intent_text: str,
    *,
    bucket: str = "",
    topic_tags: Optional[List[str]] = None,
    project_slug: str = "",
    exclude_ids: Optional[Set[str]] = None,
    top_k: int = 3,
    touch_stats: bool = True,
    already_injected: Optional[Collection[str]] = None,
    payload_cwd: str = "",
) -> List[Dict[str, Any]]:
    """Recall top-K relevant non-dev cards with progressive seed decay and stratified slot selection."""
    import _classify as CL
    norm_bucket = C.normalize_bucket(bucket, allow_empty=True)
    eff_bucket = norm_bucket or CL.classify_deliverable_bucket(intent_text)
    eff_tags = set(topic_tags if topic_tags is not None else CL.extract_topic_tags(intent_text))
    excl = set(exclude_ids or set())
    already = set(already_injected or set())
    k = max(1, int(top_k or 3))

    with C.file_lock():
        db = load_db(payload_cwd)

        # Count verified active non-seed cards matching current bucket (probation does not dilute seeds)
        n_personal = 0
        for card in db["cards"]:
            if card.get("status") != "active":
                continue
            if _is_seed_card(card):
                continue
            c_dtypes = set(card.get("deliverable_types") or [])
            if not eff_bucket or eff_bucket in c_dtypes:
                n_personal += 1

        candidates: List[Tuple[float, Dict[str, Any], Dict[str, Any]]] = []
        for card in db["cards"]:
            if card["status"] not in ("active", "auto_probation"):
                continue
            cid = card["id"]
            if cid in excl:
                continue

            dim = card["dimension"]
            c_tags = set(card.get("topic_tags") or [])
            c_dtypes = set(card.get("deliverable_types") or [])

            # Strict TOPIC namespace isolation: requires tag overlap + matching bucket if scoped
            if dim == "TOPIC":
                if not c_tags or not (c_tags & eff_tags):
                    continue
                if c_dtypes and eff_bucket not in c_dtypes:
                    continue

            text_sim, lexical_hit_count = compute_text_relevance(intent_text, card)
            is_seed_card = _is_seed_card(card)
            unreinforced_seed = is_seed_card and int(card["stats"]["prevented_or_passed"]) == 0

            score = min(4.0, float(card.get("priority") or 50) * 0.04)
            if eff_bucket and eff_bucket in c_dtypes:
                score += 4.0
            score += lexical_hit_count * 3.5 + text_sim * 6.0
            if dim == "FACT" and ((eff_bucket and eff_bucket in c_dtypes) or lexical_hit_count > 0):
                score += 1.5
            if dim == "TOPIC" and (c_tags & eff_tags):
                score += 12.0 + 3.0 * len(c_tags & eff_tags)
                if project_slug and card.get("project_slug") == project_slug:
                    score += 4.0
            score += min(2.5, float(card["stats"]["prevented_or_passed"]) * 0.25)
            if card["status"] == "auto_probation":
                score -= 1.0

            if unreinforced_seed:
                score += max(0.0, 3.0 - 1.0 * n_personal)
                if lexical_hit_count == 0 and text_sim < 0.05:
                    score = min(score, 4.5)

            has_lex_match = lexical_hit_count > 0 or (dim == "TOPIC" and bool(c_tags & eff_tags))
            is_relevant_personal = (not is_seed_card) and (
                lexical_hit_count > 0
                or text_sim > 0.0
                or (len(c_dtypes) < len(C.FIVE_BUCKETS) and bool(eff_bucket) and eff_bucket in c_dtypes)
            )
            meta = {
                "is_seed": is_seed_card,
                "lexical_hit_count": lexical_hit_count,
                "text_sim": text_sim,
                "has_lex_match": has_lex_match,
                "is_relevant_personal": is_relevant_personal,
                "is_fact": dim == "FACT",
            }
            candidates.append((score, card, meta))

        candidates.sort(key=lambda item: (-item[0], item[1]["id"]))
        chosen = list(candidates[:k])

        if k >= 3 and len(candidates) > k:
            # 1. Guarantee >= 1 non-seed personalized slot when a relevant non-seed card exists
            if not any(not m["is_seed"] for _, _, m in chosen):
                pers_cand = next(
                    (item for item in candidates[k:] if item[2]["is_relevant_personal"]),
                    None,
                )
                if pers_cand is not None:
                    chosen[-1] = pers_cand

            # 2. Safety FACT slot ONLY when < k lexically matching cards exist OR a FACT card itself has lexical match
            if not any(m["is_fact"] for _, _, m in chosen):
                fact_cand = next(
                    (item for item in candidates[k:] if item[2]["is_fact"]),
                    None,
                )
                if fact_cand is not None:
                    lex_matching_count = sum(1 for _, _, m in candidates if m["has_lex_match"])
                    if lex_matching_count < k or fact_cand[2]["has_lex_match"]:
                        # Replace lowest-scoring card that does not strip the sole non-seed personalized slot
                        non_seed_count = sum(1 for _, _, m in chosen if not m["is_seed"])
                        replace_idx: Optional[int] = None
                        for idx in range(len(chosen) - 1, -1, -1):
                            m = chosen[idx][2]
                            if not m["is_seed"] and non_seed_count <= 1:
                                continue
                            replace_idx = idx
                            break
                        if replace_idx is not None:
                            chosen[replace_idx] = fact_cand

            chosen.sort(key=lambda item: (-item[0], item[1]["id"]))

        selected = [dict(c) for _, c, _ in chosen]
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


# ---------------------------------------------------------------------------
# Pass / Promotion / Recurrence / Add / Probation / Expiry
# ---------------------------------------------------------------------------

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
    eff_bucket = C.normalize_bucket(bucket, allow_empty=True) or "scheduled_tracking"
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
            credit_key = f"scheduled:{eff_bucket}"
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
                target["expires_at"] = ""

        target["last_triggered_at"] = C.now_iso()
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

        target["last_triggered_at"] = C.now_iso()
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
    source: str = "manual",
    evidence_count: int = 1,
    evidence_notes: Optional[List[Dict[str, Any]]] = None,
    last_triggered_at: str = "",
    expires_at: str = "",
    payload_cwd: str = "",
) -> Dict[str, Any]:
    """Add or update an experience card enforcing PREF lock, strict bucket validation, and TOPIC scope."""
    dim = str(dimension or "").upper().strip()
    if dim not in VALID_DIMENSIONS:
        raise ValueError(f"Unsupported dimension: {dimension}. Must be one of {VALID_DIMENSIONS}.")

    clean_tags = list(dict.fromkeys(str(t).strip() for t in (topic_tags or []) if str(t).strip()))
    raw_dtypes = list(deliverable_types or [])
    clean_dtypes: List[str] = [
        C.normalize_bucket(str(d), allow_empty=False)
        for d in raw_dtypes
    ]
    clean_dtypes = list(dict.fromkeys(clean_dtypes))

    if dim == "TOPIC" and (not clean_tags or not clean_dtypes):
        raise ValueError("TOPIC cards require non-empty topic_tags and deliverable_types.")
    if not clean_dtypes:
        clean_dtypes = list(C.FIVE_BUCKETS)

    clean_kws = list(dict.fromkeys(str(k).strip() for k in (keywords or []) if str(k).strip()))
    eff_non_guardable = True if dim == "PREF" else bool(non_guardable)
    cid = card_id.strip() if card_id else f"{dim.lower()}-{C.short_hash(title + ':' + rule)}"
    eff_source = str(source or "manual").strip() or "manual"
    is_seed = cid in SEED_CARD_IDS and eff_source == "seed"

    new_card = _normalize_card({
        "id": cid,
        "dimension": dim,
        "status": status,
        "non_guardable": eff_non_guardable,
        "title": C.redact_secrets(title.strip()),
        "rule": C.redact_secrets(rule.strip()),
        "topic_tags": clean_tags,
        "deliverable_types": clean_dtypes,
        "keywords": clean_kws,
        "project_slug": project_slug or ("default" if dim == "TOPIC" else ""),
        "priority": priority,
        "is_seed": is_seed,
        "source": eff_source,
        "evidence_count": max(1, int(evidence_count or 1)),
        "evidence_notes": evidence_notes or [],
        "last_triggered_at": last_triggered_at,
        "expires_at": expires_at,
        "stats": {
            "injected_count": 0,
            "prevented_or_passed": 0,
            "recurred_despite_injection": 0,
            "baseline_recurrences": 0,
            "passed_cids": [],
        },
    })

    if dim == "TOPIC" and clean_tags and clean_kws:
        import _classify as CL
        for tag in clean_tags:
            CL.register_custom_topic(tag, clean_kws)

    with C.file_lock():
        db = load_db(payload_cwd)
        db["cards"] = [c for c in db["cards"] if c["id"] != cid]
        db["cards"].append(new_card)
        save_db(db)
    return new_card


def _norm_rule_for_hash(rule: str) -> str:
    return re.sub(r"[\s，。、；：！？,.;:!?（）()]+", "", (rule or "").strip().lower())


def create_probation_card_from_feedback(
    *,
    feedback_signal: str,
    note: str,
    bucket: str,
    topic_tags: List[str],
    project_slug: str = "",
    episode_id: str = "",
    undo_meta_out: Optional[Dict[str, Any]] = None,
    payload_cwd: str = "",
) -> Optional[Dict[str, Any]]:
    """Create or merge an auto_probation card using salient keywords and similarity deduplication."""
    import _classify as CL
    clean_note = C.redact_secrets(CL.strip_untrusted_content(note))
    if not clean_note:
        return None

    eff_bucket = C.normalize_bucket(bucket, allow_empty=True) or "daily_proposal"

    if feedback_signal == "style_rework":
        dim = "PREF"
        tags: List[str] = []
        title = "風格與版面偏好提醒（自動試用）"
    elif feedback_signal == "accuracy_pushback":
        if topic_tags:
            dim = "TOPIC"
            tags = list(dict.fromkeys(str(t).strip() for t in topic_tags if str(t).strip()))
            title = f"專題口徑與核實提醒（{', '.join(tags[:2])}）"
        else:
            dim = "FACT"
            tags = []
            title = "事實查核與來源核對提醒（自動試用）"
    else:
        return None

    extracted_kws = extract_salient_keywords(clean_note, topic_tags=tags, bucket=eff_bucket)
    rule_text = clean_note[:240]
    candidate = {
        "dimension": dim,
        "title": title,
        "rule": rule_text,
        "topic_tags": tags,
        "deliverable_types": [eff_bucket],
        "keywords": extracted_kws,
    }
    cand_rule_hash = C.short_hash(_norm_rule_for_hash(rule_text))

    now_dt = C.now_utc()
    now_str = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    expires_str = (now_dt + timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
    note_entry = {
        "note": rule_text,
        "at": now_str,
        "episode_id": str(episode_id or ""),
    }

    with C.file_lock():
        db = load_db(payload_cwd)
        best_card: Optional[Dict[str, Any]] = None
        best_sim = -1.0

        for card in db["cards"]:
            if card.get("status") not in ("active", "auto_probation"):
                continue
            if card.get("dimension") != dim:
                continue
            c_dtypes = set(card.get("deliverable_types") or [])
            c_tags = set(card.get("topic_tags") or [])
            if dim == "TOPIC":
                if not ((c_tags & set(tags)) or (eff_bucket in c_dtypes)):
                    continue
            else:
                if c_dtypes and eff_bucket not in c_dtypes:
                    continue

            rule_match = C.short_hash(_norm_rule_for_hash(card.get("rule") or "")) == cand_rule_hash
            sim = 1.0 if rule_match else compute_card_similarity(card, candidate)
            if (rule_match or sim >= 0.42) and sim > best_sim:
                best_sim = sim
                best_card = card

        if best_card is not None:
            if isinstance(undo_meta_out, dict):
                undo_meta_out["action"] = "merged"
                undo_meta_out["merged_probation_snapshot"] = {
                    "id": best_card["id"],
                    "prev_evidence_count": int(best_card.get("evidence_count") or 1),
                    "prev_priority": int(best_card.get("priority") or 75),
                    "prev_rule": str(best_card.get("rule") or ""),
                    "prev_keywords": list(best_card.get("keywords") or []),
                    "prev_deliverable_types": list(best_card.get("deliverable_types") or []),
                    "prev_evidence_notes": list(best_card.get("evidence_notes") or []),
                    "prev_last_triggered_at": str(best_card.get("last_triggered_at") or ""),
                    "prev_expires_at": str(best_card.get("expires_at") or ""),
                }

            best_card["evidence_count"] = int(best_card.get("evidence_count") or 1) + 1
            notes = list(best_card.get("evidence_notes") or [])
            notes.append(note_entry)
            best_card["evidence_notes"] = notes[-5:]
            best_card["keywords"] = list(dict.fromkeys(list(best_card.get("keywords") or []) + extracted_kws))
            best_card["deliverable_types"] = list(dict.fromkeys(list(best_card.get("deliverable_types") or []) + [eff_bucket]))
            best_card["last_triggered_at"] = now_str
            best_card["expires_at"] = expires_str
            cur_prio = int(best_card.get("priority") or 75)
            best_card["priority"] = max(cur_prio, min(92, cur_prio + 2))

            if dim == "TOPIC" and tags and extracted_kws:
                for tag in tags:
                    CL.register_custom_topic(tag, extracted_kws)

            save_db(db)
            return dict(best_card)

    created = add_card(
        dimension=dim,
        title=title,
        rule=rule_text,
        topic_tags=tags,
        deliverable_types=[eff_bucket],
        keywords=extracted_kws,
        non_guardable=(dim == "PREF"),
        status="auto_probation",
        project_slug=project_slug,
        priority=75,
        source="feedback",
        evidence_count=1,
        evidence_notes=[note_entry],
        last_triggered_at=now_str,
        expires_at=expires_str,
        payload_cwd=payload_cwd,
    )
    if isinstance(undo_meta_out, dict):
        undo_meta_out["action"] = "created"
        undo_meta_out["created_probation_card_id"] = created["id"]
    return created


def retire_expired_probation_cards(
    payload_cwd: str = "",
    *,
    now_dt: Optional[datetime] = None,
) -> List[str]:
    """Expire unreinforced (>30d, 0 passes, evidence<=1) auto_probation cards during retrospect."""
    cur_dt = now_dt or C.now_utc()
    expired_ids: List[str] = []
    with C.file_lock():
        db = load_db(payload_cwd)
        for card in db["cards"]:
            if card.get("status") != "auto_probation":
                continue
            st = card.get("stats") or {}
            if int(st.get("prevented_or_passed") or 0) > 0:
                continue
            if int(card.get("evidence_count") or 1) > 1:
                continue
            exp_dt = C.parse_iso(str(card.get("expires_at") or ""))
            last_dt = C.parse_iso(str(card.get("last_triggered_at") or ""))
            is_expired = False
            if exp_dt is not None and cur_dt >= exp_dt:
                is_expired = True
            elif exp_dt is None and last_dt is not None and (cur_dt - last_dt) > timedelta(days=30):
                is_expired = True
            if is_expired:
                card["status"] = "expired_probation"
                card["needs_escalation"] = False
                expired_ids.append(card["id"])
        if expired_ids:
            save_db(db)
    return expired_ids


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
