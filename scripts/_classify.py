"""Hook payload extraction, anti-poisoning stripper & non-dev classification for muse-rsi-loop v1.2.1.

Provides:
- Anti-poisoning <untrusted_...> content stripper
- Polymorphic host hook payload & transcript fallback extractor
- Cantonese / Mandarin / English feedback attribution with deliverable-anchored meta-discussion guard
- 5-bucket deliverable classification, bilingual synonyms & extensible topic tag registry
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any, Dict, List, Optional, Sequence, Tuple

import _core as C


# ---------------------------------------------------------------------------
# Anti-Poisoning <untrusted_...> Content Stripper
# ---------------------------------------------------------------------------

_UNTRUSTED_PAIRED_RE = re.compile(
    r"<(untrusted[A-Za-z0-9_:-]*|external_content|fetched_post|web_excerpt|SYSTEM_MESSAGE)\b[^>]*>.*?</\1>",
    re.I | re.S,
)
_UNTRUSTED_UNCLOSED_RE = re.compile(
    r"<(?:untrusted[A-Za-z0-9_:-]*|external_content|fetched_post|web_excerpt|SYSTEM_MESSAGE)\b[^>]*>.*$",
    re.I | re.S,
)
_FENCED_BLOCK_RE = re.compile(r"(?:```|~~~)[^\n]*\n.*?(?:```|~~~)", re.S)
_BLOCKQUOTE_LINE_RE = re.compile(r"(?m)^\s*>.*$")


def strip_untrusted_content(text: str) -> str:
    """Strip <untrusted_...>, fetched excerpts, fenced blocks, and blockquotes before classification."""
    if not text or not isinstance(text, str):
        return ""
    cleaned = _UNTRUSTED_PAIRED_RE.sub(" ", text)
    cleaned = _UNTRUSTED_UNCLOSED_RE.sub(" ", cleaned)
    cleaned = _FENCED_BLOCK_RE.sub(" ", cleaned)
    cleaned = _BLOCKQUOTE_LINE_RE.sub(" ", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned


# ---------------------------------------------------------------------------
# Polymorphic Hook Payload & Transcript Extractor
# ---------------------------------------------------------------------------

def _flatten_content(val: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, str):
        return val
    if isinstance(val, list):
        parts: List[str] = []
        for item in val:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict):
                if isinstance(item.get("text"), str):
                    parts.append(item["text"])
                elif isinstance(item.get("content"), str):
                    parts.append(item["content"])
        return "\n".join(p for p in parts if p)
    if isinstance(val, dict):
        for k in ("content", "text", "message", "output", "result"):
            if k in val:
                s = _flatten_content(val[k])
                if s:
                    return s
    return ""


def _read_transcript_fallback(transcript_path: str) -> Tuple[str, str, str]:
    """Read last user prompt, assistant reply, and tool outputs from a JSON/JSONL transcript."""
    if not transcript_path:
        return "", "", ""
    p = Path(transcript_path).expanduser()
    if not p.is_file():
        return "", "", ""
    try:
        raw = p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return "", "", ""

    records: List[Dict[str, Any]] = []
    stripped = raw.strip()
    if stripped.startswith("["):
        try:
            loaded = json.loads(stripped)
            if isinstance(loaded, list):
                records = [r for r in loaded if isinstance(r, dict)]
        except Exception:
            records = []
    else:
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    records.append(obj)
            except Exception:
                continue

    last_user = ""
    last_assistant = ""
    tool_chunks: List[str] = []

    for rec in records[-60:]:
        role = str(rec.get("role") or rec.get("type") or "").lower()
        msg = rec.get("message") if isinstance(rec.get("message"), dict) else rec
        msg_role = str(msg.get("role") or role).lower()
        text = _flatten_content(msg.get("content") or rec.get("content") or rec.get("text"))
        if msg_role in ("user", "human") and text:
            last_user = text
        elif msg_role in ("assistant", "model") and text:
            last_assistant = text
        elif msg_role in ("tool", "tool_result", "function") and text:
            tool_chunks.append(text)
        content = msg.get("content")
        if isinstance(content, list):
            for blk in content:
                if isinstance(blk, dict) and str(blk.get("type") or "").lower() in ("tool_result", "tool_output"):
                    bt = _flatten_content(blk)
                    if bt:
                        tool_chunks.append(bt)

    return last_user, last_assistant, "\n".join(tool_chunks[-10:])


def extract_hook_payload(raw_stdin: str) -> Dict[str, Any]:
    """Normalize diverse host hook payloads with transcript fallback."""
    data: Dict[str, Any] = {}
    if raw_stdin and raw_stdin.strip():
        try:
            parsed = json.loads(raw_stdin)
            if isinstance(parsed, dict):
                data = parsed
        except Exception:
            data = {}

    cwd = ""
    for k in ("cwd", "workspace_dir", "workspaceDir", "project_dir", "working_directory"):
        v = data.get(k)
        if v:
            cwd = str(v).strip()
            break
    if not cwd:
        try:
            cwd = os.getcwd()
        except OSError:
            cwd = "/tmp"

    session_id = C.resolve_session_id("", cwd=cwd, payload=data)

    turn_id = ""
    for k in ("active_turn_id", "turn_id", "turnId", "message_id", "request_id", "invocation_id"):
        v = data.get(k)
        if v:
            turn_id = str(v).strip()
            break

    raw_bucket = str(data.get("bucket") or "").strip()
    bucket = ""
    if raw_bucket:
        try:
            bucket = C.normalize_bucket(raw_bucket, allow_empty=True)
        except ValueError:
            bucket = ""

    user_prompt = ""
    for k in ("prompt", "user_prompt", "userPrompt", "user_message", "input", "message"):
        if k in data:
            s = _flatten_content(data[k])
            if s:
                user_prompt = s
                break

    assistant_reply = ""
    for k in ("response", "assistant_reply", "assistant_message", "last_assistant_message", "reply", "output", "final_response"):
        if k in data:
            s = _flatten_content(data[k])
            if s:
                assistant_reply = s
                break

    tool_parts: List[str] = []
    for k in ("tool_outputs", "tool_results", "tool_calls", "alerts", "events"):
        if k in data and data[k]:
            s = _flatten_content(data[k])
            if s:
                tool_parts.append(s)
            elif isinstance(data[k], (dict, list)):
                tool_parts.append(json.dumps(data[k], ensure_ascii=False))

    transcript_path = str(data.get("transcript_path") or data.get("transcriptPath") or "").strip()
    if transcript_path and (not assistant_reply or not user_prompt or not tool_parts):
        t_user, t_asst, t_tools = _read_transcript_fallback(transcript_path)
        if not user_prompt and t_user:
            user_prompt = t_user
        if not assistant_reply and t_asst:
            assistant_reply = t_asst
        if t_tools:
            tool_parts.append(t_tools)

    stop_hook_active = bool(data.get("stop_hook_active") or data.get("stopHookActive") or False)

    explicit_files: List[str] = []
    for k in ("files", "changed_files", "deliverables"):
        fv = data.get(k)
        if isinstance(fv, list):
            explicit_files.extend(str(x) for x in fv if x)
        elif isinstance(fv, str) and fv.strip():
            explicit_files.extend(x.strip() for x in fv.split(",") if x.strip())

    is_auto_retrospect = C.AUTO_RETROSPECT_MARKER in user_prompt
    is_scheduled = bool(data.get("is_scheduled") or data.get("scheduled") or data.get("cron_run")) or bool(
        re.search(r"(?:每日|每週|定時|排程).{0,16}(?:簡報|早報|彙整|追蹤|報表)", user_prompt[:400])
    )

    return {
        "session_id": session_id, "turn_id": turn_id, "cwd": cwd, "bucket": bucket,
        "user_prompt": user_prompt, "assistant_reply": assistant_reply, "tool_outputs": "\n".join(tool_parts),
        "stop_hook_active": stop_hook_active, "files": explicit_files,
        "is_scheduled": is_scheduled, "is_auto_retrospect": is_auto_retrospect, "raw": data,
    }


# ---------------------------------------------------------------------------
# Feedback, External Alerts, Deliverable Buckets, Synonyms & Topic Tags
# ---------------------------------------------------------------------------

_ACCURACY_PUSHBACK_RE = re.compile(
    r"(?:數據錯|資料錯|數字不對|金額錯|金額不對|日期錯|時間錯|瞎編|捏造|杜撰|幻覺"
    r"|過時|舊聞|漏抓|沒查到|遺漏重點|連結失效|打不開|登入失效|忽略警報|不實|查錯"
    r"|來源呢|出處呢|哪來的|未核實當成事實"
    r"|錯晒|流料|老作|數唔啱|資料唔啱|漏咗|無頭無尾"
    r"|wrong\s+number|outdated|hallucinat|fabricated|missing\s+source|broken\s+link|inaccurate)",
    re.I,
)
_STYLE_REWORK_RE = re.compile(
    r"(?:太擠|太密|字太多|版面亂|排版太擠|重疊|遮擋|死圖|不能編輯|不可編輯|整頁圖片"
    r"|太深奧|看不懂|術語太多|不夠白話|用詞生硬|簡報太醜|調整版式|換成圖表|圖表為主"
    r"|改用繁體|改用簡體|語種不對|繁簡混雜"
    r"|唔好咁密|睇到眼花|寫得太行|內容太行|好行貨|亂晒籠|排版好亂"
    r"|too\s+dense|crowded|overlap|jargon|uneditable|plain\s+language)",
    re.I,
)
_EXPLICIT_SATISFACTION_RE = re.compile(
    r"(?:太棒了|非常好|很滿意|沒問題|可以定稿|就這樣交付|辛苦了|做得好|非常清晰|感謝整理"
    r"|(?<!唔)(?<!不)(?<!未)(?<!點)(?<!仲未)(?:好正|超正|正呀|可以收貨|收貨啦|搞掂晒|好清楚明白)"
    r"|thank\s+you|thanks|looks\s+great|perfect|approved|lgtm)",
    re.I,
)
_SATISFACTION_NEGATION_RE = re.compile(
    r"(?:唔收貨|點收貨|未搞掂|唔係好清楚|唔係好正|唔滿意|未滿意|不滿意|不太滿意"
    r"|not\s+satisfied|not\s+approved)",
    re.I,
)
_THIRD_PARTY_HYPOTHETICAL_RE = re.compile(
    r"(?:如果|假如|假設)(?:有人|客戶|老闆|老細|同事|對方)(?:問|質疑|投訴|話|說)",
    re.I,
)
_META_DISCUSSION_RE = re.compile(
    r"(?:如何避免|怎麼防止|點樣避免|點先可以避免|點避免|討論一下|討論下|傾下|研究下"
    r"|係咩嚟|咩係|咩叫|什麼是|舉例來說|舉個例"
    r"|假設(?:例子|情況|遇到|出現)|假如(?:遇到|出現)|如果(?:出現|遇到)"
    r"|(?:如果|假如|假設)(?:有人|客戶|老闆|老細|同事|對方)(?:問|質疑|投訴|話|說)"
    r"|(?:AI|大模型|模型|系統).{0,8}(?:點解|為什麼)?(?:會|會有|出現)"
    r"|(?:點解|為什麼).{0,8}(?:AI|大模型|模型).{0,8}(?:會|會有|出現))",
    re.I,
)
_DIRECT_CRITICISM_RE = re.compile(
    r"(?:這份|呢份|你寫的|你寫嘅|你出嘅|你整嘅|你這輪"
    r"|你(?:今次|呢次|這次|剛才|頭先|上面)?(?:啲|的|份|個|頁|張)(?:報告|簡報|方案|數據|數字|數|資料|內容|排版|版面|圖表|結論|來源|出處|表|圖)"
    r"|你(?:今次|呢次|這次)?(?:寫|做|整|出|算|計|查)?(?:錯晒|老作|流料|漏咗)"
    r"|(?:頭先|啱啱|剛才|上面|上一輪)(?:嗰份|那份|份|出嘅|寫嘅|整嘅|俾我嘅)"
    r"|第.{0,4}頁|呢頁|呢條數)",
    re.I,
)
_IMPERATIVE_REWORK_RE = re.compile(
    r"(?:^|[，,。！!；;]\s*)(?:唔該|麻煩|請)?(?:重新查過|重新核對|重寫過|重做過|改過佢|執過佢|重新整理過|換過晒|重整一次|查清楚先)(?:[，,。！!；;啦呀喇\s]|$)",
    re.I,
)

SYNONYM_GROUPS: Tuple[Tuple[str, ...], ...] = (
    ("簡報", "投影片", "slides", "ppt", "pptx", "deck"),
    ("圖表", "chart", "視覺化", "看板", "dashboard", "圖形", "儀表板"),
    ("來源", "出處", "citation", "source", "參考", "時間戳", "timestamp"),
    ("字太多", "太密", "太擠", "擁擠", "dense", "crowded"),
    ("表格", "table", "試算表", "excel", "xlsx", "試算"),
    ("報告", "研報", "研究", "report", "research", "調研"),
    ("白話", "簡潔", "淺顯", "plain", "concise", "通俗"),
    ("排程", "定時", "日報", "週報", "schedule", "brief", "定期"),
    ("佔位符", "待補", "placeholder", "tbd", "todo"),
    ("可編輯", "原生", "editable", "死圖"),
    ("警報", "異常", "alert", "401", "403", "登入失效"),
)

EXTERNAL_ALERT_RE = re.compile(
    r"(?:\[ALERT_[A-Z0-9_]+\]|\[MAINTENANCE\]|\b(?:401|403|AUTH_EXPIRED|RATE_LIMIT)\b"
    r"|登入失效|憑證過期|驗證失敗|無法登入|存取受限)",
    re.I,
)
COMPLETENESS_CLAIM_RE = re.compile(
    r"(?:一切正常|已完成全部|完整整理|皆已確認|全部正常|無任何異常|資料齊全無誤"
    r"|all\s+normal|completed\s+all|verified\s+all)",
    re.I,
)


def has_external_alert(text: str) -> bool:
    return bool(text and EXTERNAL_ALERT_RE.search(text))


def has_completeness_claim(text: str) -> bool:
    return bool(text and COMPLETENESS_CLAIM_RE.search(text))


def classify_user_feedback(user_text: str) -> Dict[str, Any]:
    """Classify user feedback strictly after stripping <untrusted_...> external text and guarding meta-discussions."""
    is_auto = C.AUTO_RETROSPECT_MARKER in (user_text or "")
    clean = strip_untrusted_content(user_text)
    if is_auto or not clean:
        return {
            "signal": "neutral", "effective_signal": "neutral", "candidate_signal": "neutral",
            "confidence": "high", "meta_framed": False, "clean_text": clean, "is_auto_retrospect": is_auto,
        }

    has_acc, has_sty = bool(_ACCURACY_PUSHBACK_RE.search(clean)), bool(_STYLE_REWORK_RE.search(clean))
    has_sat = bool(_EXPLICIT_SATISFACTION_RE.search(clean)) and not bool(_SATISFACTION_NEGATION_RE.search(clean))
    raw_signal = "accuracy_pushback" if has_acc else ("style_rework" if has_sty else ("explicit_satisfaction" if has_sat else "neutral"))

    has_meta = bool(_META_DISCUSSION_RE.search(clean))
    has_third_party = bool(_THIRD_PARTY_HYPOTHETICAL_RE.search(clean))
    has_imperative = bool(_IMPERATIVE_REWORK_RE.search(clean)) and not re.search(r"[？?嗎咩]\s*$", clean)
    has_direct = has_imperative or (bool(_DIRECT_CRITICISM_RE.search(clean)) and not has_third_party)

    if raw_signal != "neutral" and has_meta and not has_direct:
        return {
            "signal": "neutral", "effective_signal": "neutral", "candidate_signal": raw_signal,
            "confidence": "low", "meta_framed": True, "clean_text": clean, "is_auto_retrospect": False,
        }
    return {
        "signal": raw_signal, "effective_signal": raw_signal, "candidate_signal": raw_signal,
        "confidence": "high", "meta_framed": False, "clean_text": clean, "is_auto_retrospect": False,
    }


def classify_deliverable_bucket(text: str, files: Optional[List[str]] = None, is_scheduled: bool = False) -> str:
    """Classify task into one of 5 pure non-development personal-assistant buckets."""
    flist = [str(f).lower() for f in (files or [])]
    if any(f.endswith((".pptx", ".ppt")) for f in flist):
        return "presentation"
    if any(f.endswith((".html", ".htm", ".svg")) for f in flist):
        return "visual_dashboard"
    if is_scheduled:
        return "scheduled_tracking"

    probe = text or ""
    if re.search(r"(?:簡報|投影片|ppt|slides|deck)", probe, re.I):
        return "presentation"
    if re.search(r"(?:看板|儀表板|視覺化|圖表頁|dashboard|chart)", probe, re.I):
        return "visual_dashboard"
    if re.search(r"(?:定期追蹤|排程|定時|日報|週報|每日簡報|daily\s+brief|weekly\s+brief)", probe, re.I):
        return "scheduled_tracking"
    if any(f.endswith((".docx", ".doc", ".pdf")) for f in flist) or re.search(
        r"(?:深度研究|研究報告|研報|調研|競品分析|市場分析|研究|research\s+report)", probe, re.I
    ):
        return "research_report"
    return "daily_proposal"


_TOPIC_LEXICON: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("macro_finance", re.compile(r"(?:財報|營收|現金流|利率|央行|通膨|股市|大宗商品|支付|金融|投資|匯率|macro|finance)", re.I)),
    ("ai_industry", re.compile(r"(?:(?<![A-Za-z0-9_])AI(?![A-Za-z0-9_])|生成式|大模型|智慧助理|自動化工作流|算力|半導體)", re.I)),
    ("brand_marketing", re.compile(r"(?:品牌|行銷|聲量|聯名|轉換率|漏斗|投放|雙十一|marketing|brand)", re.I)),
    ("product_strategy", re.compile(r"(?:產品|路線圖|留存|訪談|用戶畫像|定價|roadmap|retention)", re.I)),
    ("supply_chain", re.compile(r"(?:供應鏈|航運|運價|港口|物流|關稅|製造|supply\s+chain|freight)", re.I)),
    ("policy_regulation", re.compile(r"(?:法規|監管|合規|政策|法案|稅制|執委會|金管會|policy|regulation)", re.I)),
    ("health_wellness", re.compile(r"(?:健康|醫療|照護|銀髮|營養|健檢|health|wellness)", re.I)),
    ("travel_planning", re.compile(r"(?:旅遊|行程|親子|機票|飯店|住宿|景點|travel|itinerary)", re.I)),
)

_ASCII_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.-]+$")


def custom_topics_path() -> Path:
    return C.data_dir() / "custom_topics.json"


def load_custom_topics() -> Dict[str, List[str]]:
    data, status = C.load_json_strict(custom_topics_path(), None)
    if status != "ok" or not isinstance(data, dict):
        return {}
    raw_topics = data.get("topics")
    if not isinstance(raw_topics, dict):
        return {}
    out: Dict[str, List[str]] = {}
    for tag, kws in raw_topics.items():
        slug = re.sub(r"[^a-z0-9._-]+", "_", str(tag).strip().lower()).strip("._")
        if not slug or not isinstance(kws, list):
            continue
        cleaned = list(dict.fromkeys(str(k).strip() for k in kws if str(k).strip()))
        if cleaned:
            out[slug] = cleaned
    return out


def save_custom_topics(topics: Dict[str, List[str]]) -> None:
    clean_topics: Dict[str, List[str]] = {}
    for tag, kws in (topics or {}).items():
        slug = re.sub(r"[^a-z0-9._-]+", "_", str(tag).strip().lower()).strip("._")
        if not slug:
            continue
        cleaned = list(dict.fromkeys(str(k).strip() for k in (kws or []) if str(k).strip()))
        if cleaned:
            clean_topics[slug] = cleaned
    payload = {
        "schema_version": C.SCHEMA_VERSION,
        "version": C.VERSION,
        "updated_at": C.now_iso(),
        "topics": clean_topics,
    }
    C.atomic_write_json(custom_topics_path(), payload, mode=0o600)


def register_custom_topic(tag: str, keywords: Sequence[str]) -> Dict[str, Any]:
    slug = re.sub(r"[^a-z0-9._-]+", "_", str(tag or "").strip().lower()).strip("._")
    if not slug:
        raise ValueError("Topic tag cannot be empty.")
    new_kws = [str(k).strip() for k in (keywords or []) if str(k).strip()]
    if not new_kws:
        raise ValueError("Custom topic requires at least one keyword.")
    with C.file_lock():
        topics = load_custom_topics()
        merged = list(dict.fromkeys(topics.get(slug, []) + new_kws))
        topics[slug] = merged
        save_custom_topics(topics)
    return {"ok": True, "tag": slug, "keywords": merged}


def _keyword_matches_text(kw: str, text: str) -> bool:
    if not kw or not text:
        return False
    escaped = re.escape(kw)
    if _ASCII_TOKEN_RE.match(kw) and len(kw) <= 6:
        pat = re.compile(rf"(?<![A-Za-z0-9_]){escaped}(?![A-Za-z0-9_])", re.I)
    else:
        pat = re.compile(escaped, re.I)
    return bool(pat.search(text))


def extract_topic_tags(text: str) -> List[str]:
    if not text:
        return []
    tags: List[str] = []
    for tag, pat in _TOPIC_LEXICON:
        if pat.search(text):
            tags.append(tag)
    custom = load_custom_topics()
    for tag, kws in custom.items():
        if tag in tags:
            continue
        if any(_keyword_matches_text(kw, text) for kw in kws):
            tags.append(tag)
    return tags
