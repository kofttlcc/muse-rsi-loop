"""Core offline utilities for muse-rsi-loop v1.2.0 (100% Python 3 stdlib).

Ultra-fast startup module (<10ms cold under -I -B): constants, lazy 9-category
redaction, atomic 0o600 I/O, 7-level writable path probe, reentrant PID-liveness
file lock, config, session ID, fast-path bootstrap check, and PEP 562 lazy shims.
"""

from __future__ import annotations

import errno
import fcntl
import json
import os
import stat
import sys
import time

TYPE_CHECKING = False
if TYPE_CHECKING:
    from datetime import datetime
    from pathlib import Path
    from typing import Any, Dict, Iterator, List, Optional, Set, Tuple, Union

VERSION = "1.2.0"
SCHEMA_VERSION = 2
MAX_ACTIVE_EPISODES = 500
AUTO_RETROSPECT_MARKER = "[MUSE_AUTO_RETROSPECT_RUN]"

FIVE_BUCKETS = (
    "presentation", "research_report", "visual_dashboard",
    "scheduled_tracking", "daily_proposal",
)

BUCKET_ALIASES: Dict[str, str] = {
    "slides": "presentation", "ppt": "presentation", "pptx": "presentation", "deck": "presentation",
    "report": "research_report", "research": "research_report",
    "dashboard": "visual_dashboard", "chart": "visual_dashboard",
    "scheduled_brief": "scheduled_tracking", "schedule": "scheduled_tracking", "brief": "scheduled_tracking",
    "document": "daily_proposal", "doc": "daily_proposal", "proposal": "daily_proposal",
}


def normalize_bucket(raw: str, *, allow_empty: bool = True) -> str:
    """Normalize canonical bucket or known alias; reject unknown non-empty values."""
    s = (raw or "").strip().lower()
    if not s:
        if allow_empty:
            return ""
        raise ValueError("Empty bucket")
    if s in FIVE_BUCKETS:
        return s
    if s in BUCKET_ALIASES:
        return BUCKET_ALIASES[s]
    raise ValueError(f"Unknown bucket: {raw!r}. Valid: {', '.join(FIVE_BUCKETS)} (aliases: {', '.join(sorted(BUCKET_ALIASES))})")


WHITELIST_RUNTIME_TOP_ITEMS: Tuple[str, ...] = (
    "scripts", "skills", "agents", "hooks", "templates",
    ".claude-plugin", "README.md", "LICENSE", "install_on_muse.sh",
)

RUNTIME_SCRIPT_FILES: Tuple[str, ...] = (
    "_core.py", "_storage_sync.py", "_classify.py", "_store.py",
    "_guards.py", "_doc_inspect.py", "_retrospect.py", "_proposals.py",
    "_bundle.py", "_audit.py", "muse_rsi_cli.py", "hook_user_prompt.py", "hook_stop.py",
)

DELIVERABLE_EXTENSIONS = frozenset({
    ".pptx", ".ppt", ".docx", ".doc", ".xlsx", ".xls",
    ".pdf", ".md", ".markdown", ".html", ".htm", ".csv", ".svg",
})

EXCLUDED_SCAN_DIRS = frozenset({
    "uploads", ".user_uploaded", "inbox", ".muse-rsi",
    ".git", "node_modules", "__pycache__", ".venv",
})

_LOCK_DEPTH: Dict[str, int] = {}
_SKIP_ANCESTOR_ROOTS = frozenset({"/", "/tmp", "/var/tmp"})
_RESTORED_OK_DIRS: Set[str] = set()
_SLUG_SAFE_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-")

# --- Lazy-Compiled 9-Category Secret Redaction (Idempotent) ---

_REDACT_PRECHECK_RE: Any = None
_REDACT_PATTERNS: Any = None


def _ensure_redact_compiled() -> Tuple[Any, Tuple[Tuple[Any, str], ...]]:
    global _REDACT_PRECHECK_RE, _REDACT_PATTERNS
    if _REDACT_PATTERNS is not None and _REDACT_PRECHECK_RE is not None:
        return _REDACT_PRECHECK_RE, _REDACT_PATTERNS

    import re
    _REDACT_PRECHECK_RE = re.compile(
        r"(?:-----BEGIN|://|cookie|bearer\s|eyJ|4/0A|1//|:AA"
        r"|sk-|gh[pousr]_|github_pat_|AIza|xox[baprs]-|AKIA|ASIA|hf_"
        r"|password|passwd|pwd|secret|api[_-]?key|(?:access|refresh|auth|bot|session)[_-]?token"
        r"|private[_-]?key|client[_-]?secret|ct0"
        r"|密碼|密鑰|金鑰|令牌|憑證|授權碼|權杖)",
        re.I,
    )
    _REDACT_PATTERNS = (
        (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.S), "[REDACTED_PEM_KEY]"),
        (re.compile(r"(https?://[^\s:/@]+:)[^\s/@]{1,128}(@)", re.I), r"\1[REDACTED]\2"),
        (re.compile(r"((?:Set-)?Cookie\s*[:=]\s*)[^\r\n]{4,512}", re.I), r"\1[REDACTED_COOKIE]"),
        (re.compile(r"(Bearer\s+)[A-Za-z0-9._~+/=-]{12,}", re.I), r"\1[REDACTED]"),
        (re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"), "[REDACTED_JWT]"),
        (re.compile(r"\b(?:4/0A[A-Za-z0-9_\-]{16,}|1//[A-Za-z0-9_\-]{16,})\b"), "[REDACTED_OAUTH]"),
        (re.compile(r"\b\d{8,12}:AA[A-Za-z0-9_\-]{20,}\b"), "[REDACTED_TG_TOKEN]"),
        (re.compile(
            r"\b(?:sk-[A-Za-z0-9_\-]{16,}|sk-ant-[A-Za-z0-9_\-]{16,}"
            r"|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"
            r"|AIza[0-9A-Za-z_\-]{25,}|xox[baprs]-[A-Za-z0-9\-]{16,}"
            r"|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|hf_[A-Za-z0-9]{20,})\b"
        ), "[REDACTED_TOKEN]"),
        (re.compile(
            r"((?:\\?[\"'])?(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token"
            r"|refresh[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret"
            r"|bot[_-]?token|ct0|session[_-]?token)(?:\\?[\"'])?"
            r"(?:\s*的\s*(?:value|值)\s*(?:是|為|爲)|\s*的值?(?:是|為|爲)|\s*(?:為|是))?\s*[:=：]\s*)"
            r"(?:\\?\"[^\"\\\n]{1,256}\\?\"|\\?'[^'\\\n]{1,256}\\?'|(?![\"']?\[REDACTED)[^\s,;\])}，。；]{3,256})",
            re.I,
        ), r'\1"[REDACTED]"'),
        (re.compile(
            r"((?:密碼|密鑰|金鑰|令牌|憑證|授權碼|權杖)"
            r"(?:\s*的\s*(?:value|值)\s*(?:是|為|爲)|\s*的值?(?:是|為|爲)|\s*(?:為|是))?\s*[:=：]\s*)"
            r"(?:\\?\"[^\"\\\n]{1,256}\\?\"|\\?'[^'\\\n]{1,256}\\?'|(?![\"']?\[REDACTED)[^\s,;\])}，。；]{4,256})"
        ), r'\1"[REDACTED]"'),
    )
    return _REDACT_PRECHECK_RE, _REDACT_PATTERNS


def redact_secrets(text: str) -> str:
    """Redact all 9 categories of sensitive credentials idempotently."""
    if not text or not isinstance(text, str) or len(text) < 6:
        return text if isinstance(text, str) else ""
    precheck, patterns = _ensure_redact_compiled()
    if not precheck.search(text):
        return text
    out = text
    for pat, repl in patterns:
        out = pat.sub(repl, out)
    return out


def redact_json_leaves(obj: Any) -> Any:
    """Recursively apply redact_secrets() to every string leaf in JSON structures."""
    if isinstance(obj, str):
        return redact_secrets(obj)
    if isinstance(obj, list):
        return [redact_json_leaves(x) for x in obj]
    if isinstance(obj, dict):
        return {k: redact_json_leaves(v) for k, v in obj.items()}
    return obj


# --- Time & Atomic File Helpers ---

def now_utc() -> datetime:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc)


def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def parse_iso(ts: str) -> Optional[datetime]:
    if not ts:
        return None
    from datetime import datetime, timezone
    try:
        s = str(ts).strip()
        dt = datetime.fromisoformat(s[:-1] + "+00:00" if s.endswith("Z") else s)
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return None


def _atomic_write_bytes(
    path: Union[str, Path], raw: bytes, mode: int = 0o600, *, sync: bool = False, ensure_parent: bool = True,
) -> None:
    p_str = os.fspath(path)
    parent = os.path.dirname(p_str) or "."
    if ensure_parent:
        os.makedirs(parent, exist_ok=True)
    tmp = os.path.join(parent, f".{os.path.basename(p_str)}.tmp.{os.getpid()}.{time.monotonic_ns()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    closed = False
    try:
        try:
            os.fchmod(fd, mode)
        except OSError:
            pass
        view, written, total = memoryview(raw), 0, len(raw)
        while written < total:
            if (n := os.write(fd, view[written:])) <= 0:
                raise OSError("Short write")
            written += n
        if sync:
            os.fsync(fd)
        os.close(fd)
        closed = True
        os.replace(tmp, p_str)
    except Exception:
        for fn in (() if closed else (lambda: os.close(fd),)) + (lambda: os.unlink(tmp),):
            try:
                fn()
            except OSError:
                pass
        raise


def atomic_write_text(path: Union[str, Path], content: str, mode: int = 0o600, *, sync: bool = False, ensure_parent: bool = True) -> None:
    _atomic_write_bytes(path, content.encode("utf-8"), mode=mode, sync=sync, ensure_parent=ensure_parent)


def atomic_write_json(path: Union[str, Path], data: Any, mode: int = 0o600, *, compact: bool = False, sync: bool = False, ensure_parent: bool = True) -> None:
    raw = json.dumps(data, ensure_ascii=False, separators=(",", ":")) if compact else (json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    _atomic_write_bytes(path, raw.encode("utf-8"), mode=mode, sync=sync, ensure_parent=ensure_parent)


def load_json_strict(path: Union[str, Path], default: Any = None) -> Tuple[Any, str]:
    """Load JSON strictly, returning (data, 'ok'|'missing'|'corrupt')."""
    p_str = os.fspath(path)
    try:
        if not os.path.exists(p_str):
            return default, "missing"
        with open(p_str, "r", encoding="utf-8") as fh:
            return json.load(fh), "ok"
    except Exception:
        return default, "corrupt"


def load_json(path: Union[str, Path], default: Any = None) -> Any:
    data, status = load_json_strict(path, default)
    return data if status == "ok" else default


# --- 7-Level Writable Path Probe ---

_PROBE_CACHE: Dict[Tuple[str, ...], str] = {}
_DATA_SIG_VARS = ("MUSE_RSI_DATA_DIR", "HOME", "MUSE_PERSISTENT_ROOT", "XDG_DATA_HOME", "XDG_CONFIG_HOME", "TMPDIR")
_ENGINE_SIG_VARS = ("MUSE_RSI_ENGINE_DIR",) + _DATA_SIG_VARS


def invalidate_probe_cache() -> None:
    _PROBE_CACHE.clear()
    _RESTORED_OK_DIRS.clear()


def _env_cache_sig(*names: str) -> Tuple[str, ...]:
    return tuple(os.environ.get(n, "") for n in names)


def _probe_writable_dir(cand: Union[str, Path]) -> bool:
    try:
        cand_str = os.fspath(cand)
        if not os.path.isdir(cand_str):
            os.makedirs(cand_str, exist_ok=True)
        probe = os.path.join(cand_str, f".probe.{os.getpid()}.{time.monotonic_ns()}")
        fd = os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
        os.unlink(probe)
        return True
    except Exception:
        return False


def _uid_tag() -> str:
    try:
        return str(os.getuid())
    except Exception:
        return "0"


def _iter_leaf_candidates_str(leaf: str, *, include_override: bool = True) -> Iterator[str]:
    seen: Set[str] = set()

    def _dedup(paths: List[str]) -> Iterator[str]:
        for p in paths:
            norm = os.path.normpath(p)
            if norm not in seen:
                seen.add(norm)
                yield norm

    fast: List[str] = []
    if include_override and (env_ov := os.environ.get("MUSE_RSI_DATA_DIR" if leaf == "data" else "MUSE_RSI_ENGINE_DIR", "").strip()):
        fast.append(os.path.expanduser(env_ov))
    if env_home := os.environ.get("HOME", "").strip():
        fast.append(os.path.join(os.path.expanduser(env_home), ".muse-rsi", leaf))
    yield from _dedup(fast)

    fallbacks: List[str] = []
    try:
        import pwd
        if pw_dir := pwd.getpwuid(os.getuid()).pw_dir:
            fallbacks.append(os.path.join(pw_dir, ".muse-rsi", leaf))
    except Exception:
        pass
    try:
        if (ph := os.path.expanduser("~")) and os.path.isabs(ph):
            fallbacks.append(os.path.join(ph, ".muse-rsi", leaf))
    except Exception:
        pass
    for var_name, sub in (("MUSE_PERSISTENT_ROOT", ".muse-rsi"), ("XDG_DATA_HOME", "muse-rsi"), ("XDG_CONFIG_HOME", "muse-rsi")):
        if raw_v := os.environ.get(var_name, "").strip():
            fallbacks.append(os.path.join(os.path.expanduser(raw_v), sub, leaf))
    if leaf == "engine" and (env_data := os.environ.get("MUSE_RSI_DATA_DIR", "").strip()):
        fallbacks.append(os.path.join(os.path.dirname(os.path.normpath(os.path.expanduser(env_data))), "engine"))
    uid = _uid_tag()
    if tmpdir_env := os.environ.get("TMPDIR", "").strip():
        fallbacks.append(os.path.join(os.path.expanduser(tmpdir_env), f"muse-rsi-{uid}", leaf))
    fallbacks.append(os.path.join("/tmp", f"muse-rsi-{uid}", leaf))
    yield from _dedup(fallbacks)


def _candidate_base_dirs(include_data_override: bool = True) -> List[Path]:
    return [_to_path(p) for p in _iter_leaf_candidates_str("data", include_override=include_data_override)]


def _resolve_leaf_dir_str(leaf: str, sig_vars: Tuple[str, ...]) -> str:
    sig = (leaf,) + _env_cache_sig(*sig_vars)
    if (cached := _PROBE_CACHE.get(sig)) is not None and os.path.isdir(cached):
        return cached
    for cand in _iter_leaf_candidates_str(leaf, include_override=True):
        if _probe_writable_dir(cand):
            _PROBE_CACHE[sig] = os.path.realpath(cand)
            return _PROBE_CACHE[sig]
    try:
        import tempfile
        if td := tempfile.gettempdir():
            lvl7 = os.path.join(td, f"muse-rsi-{_uid_tag()}", leaf)
            if _probe_writable_dir(lvl7):
                _PROBE_CACHE[sig] = os.path.realpath(lvl7)
                return _PROBE_CACHE[sig]
    except Exception:
        pass
    fallback = os.path.join("/tmp", f"muse-rsi-{_uid_tag()}", leaf)
    os.makedirs(fallback, exist_ok=True)
    _PROBE_CACHE[sig] = os.path.realpath(fallback)
    return _PROBE_CACHE[sig]


def _to_path(p_str: str) -> Path:
    from pathlib import Path
    return Path(p_str)


def _data_dir_str() -> str: return _resolve_leaf_dir_str("data", _DATA_SIG_VARS)
def _engine_dir_str() -> str: return _resolve_leaf_dir_str("engine", _ENGINE_SIG_VARS)
def _plugin_source_root_str() -> str: return os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
def data_dir() -> Path: return _to_path(_data_dir_str())
def engine_dir() -> Path: return _to_path(_engine_dir_str())
def plugin_source_root() -> Path: return _to_path(_plugin_source_root_str())
def seeds_dir() -> Path: return _to_path(os.path.join(os.path.dirname(os.path.realpath(__file__)), "seeds"))
def state_lock_path() -> Path: return data_dir() / ".state.lock"
def config_path() -> Path: return data_dir() / "config.json"


# --- Reentrant flock + Lazy PID-Liveness-Checked O_EXCL File Lock ---

class _FileLockCtx:
    """Reentrant flock + lazy PID-liveness-checked O_EXCL context manager."""

    __slots__ = ("_lock_path", "_stale_sec", "_timeout_sec", "_key", "_reentrant", "_fh", "_oexcl_path", "_token")

    def __init__(self, lock_path: Optional[Union[str, Path]], stale_sec: Optional[float], timeout_sec: Optional[float]) -> None:
        self._lock_path, self._stale_sec, self._timeout_sec = lock_path, stale_sec, timeout_sec
        self._key, self._reentrant, self._fh, self._oexcl_path, self._token = "", False, None, "", ""

    def __enter__(self) -> None:
        raw_lock = os.fspath(self._lock_path) if self._lock_path is not None else os.path.join(_data_dir_str(), ".state.lock")
        target_str = os.path.realpath(raw_lock)
        self._key = target_str
        if (depth := _LOCK_DEPTH.get(target_str, 0)) > 0:
            _LOCK_DEPTH[target_str], self._reentrant = depth + 1, True
            return

        os.makedirs(os.path.dirname(target_str) or ".", exist_ok=True)
        eff_stale = self._stale_sec if self._stale_sec is not None else float(os.environ.get("MUSE_RSI_LOCK_STALE_SEC", "10.0"))
        eff_timeout = self._timeout_sec if self._timeout_sec is not None else float(os.environ.get("MUSE_RSI_LOCK_TIMEOUT_SEC", "30.0"))
        fh = None

        if os.environ.get("MUSE_RSI_FORCE_OEXCL_LOCK", "") != "1":
            try:
                fh = open(target_str, "a+", encoding="utf-8")
                deadline = time.monotonic() + eff_timeout
                while True:
                    try:
                        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                        self._fh, _LOCK_DEPTH[target_str] = fh, 1
                        return
                    except OSError as exc:
                        if exc.errno not in (errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK):
                            break
                        if time.monotonic() >= deadline:
                            raise TimeoutError(f"Timed out waiting for flock: {target_str}")
                        time.sleep(0.02)
            except OSError:
                pass
            if fh is not None:
                try:
                    fh.close()
                except Exception:
                    pass

        import _storage_sync as _ss
        self._oexcl_path, self._token = _ss._oexcl_acquire(target_str, eff_stale, eff_timeout)
        _LOCK_DEPTH[target_str] = 1

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        key = self._key
        if self._reentrant:
            rem = _LOCK_DEPTH.get(key, 1) - 1
            if rem <= 0:
                _LOCK_DEPTH.pop(key, None)
            else:
                _LOCK_DEPTH[key] = rem
            return
        _LOCK_DEPTH.pop(key, None)
        if self._fh is not None:
            for fn in (lambda: fcntl.flock(self._fh.fileno(), fcntl.LOCK_UN), self._fh.close):
                try:
                    fn()
                except Exception:
                    pass
        elif self._oexcl_path:
            import _storage_sync as _ss
            _ss._oexcl_release(self._oexcl_path, self._token)


def file_lock(
    lock_path: Optional[Union[str, Path]] = None, *, stale_sec: Optional[float] = None, timeout_sec: Optional[float] = None,
) -> _FileLockCtx:
    """Reentrant file lock using flock with PID-liveness-checked O_EXCL fallback."""
    return _FileLockCtx(lock_path, stale_sec, timeout_sec)


# --- Config, Session ID & Fast-Path Engine Bootstrap Check ---

def _default_config() -> Dict[str, Any]:
    return {"schema_version": SCHEMA_VERSION, "version": VERSION, "persistent_root": "", "scan_depth": 4, "extra_excludes": [], "updated_at": now_iso()}


def load_config() -> Dict[str, Any]:
    data, status = load_json_strict(os.path.join(_data_dir_str(), "config.json"), None)
    cfg = _default_config()
    if status != "ok" or not isinstance(data, dict):
        return cfg
    cfg.update(data)
    cfg["schema_version"], cfg["version"] = SCHEMA_VERSION, VERSION
    if not isinstance(cfg.get("extra_excludes"), list):
        cfg["extra_excludes"] = []
    try:
        cfg["scan_depth"] = max(1, int(cfg.get("scan_depth") or 4))
    except (TypeError, ValueError):
        cfg["scan_depth"] = 4
    cfg["persistent_root"] = str(cfg.get("persistent_root") or "").strip()
    return cfg


def save_config(cfg: Dict[str, Any]) -> None:
    out = _default_config()
    if isinstance(cfg, dict):
        out.update(cfg)
    out.update({"schema_version": SCHEMA_VERSION, "version": VERSION, "updated_at": now_iso()})
    atomic_write_json(os.path.join(_data_dir_str(), "config.json"), out, mode=0o600)
    invalidate_probe_cache()


_SESSION_ENV_VARS = ("MUSE_SESSION_ID", "MUSE_CONVERSATION_ID", "MUSE_THREAD_ID", "CLAUDE_SESSION_ID", "CONVERSATION_ID", "SESSION_ID")
_SESSION_PAYLOAD_KEYS = ("session_id", "sessionId", "conversation_id", "conversationId", "thread_id", "chat_id")


def _sanitize_slug(raw: str) -> str:
    out, in_bad = [], False
    for ch in raw:
        if ch in _SLUG_SAFE_CHARS:
            out.append(ch)
            in_bad = False
        elif not in_bad:
            out.append("_")
            in_bad = True
    return "".join(out).strip("._") or "default"


def project_slug_from_cwd(cwd: str) -> str:
    return _sanitize_slug(os.path.basename(os.path.normpath(cwd)).strip() or "default") if cwd else "default"


def short_hash(text: str) -> str:
    import hashlib
    return hashlib.sha1((text or "").encode("utf-8", errors="replace")).hexdigest()[:12]


def resolve_session_id(explicit_session_id: str = "", cwd: str = "", payload: Optional[Dict[str, Any]] = None) -> str:
    """Resolve deterministic subshell-safe session ID (never using parent PID)."""
    if (exp := str(explicit_session_id or "").strip()) and exp != "default":
        return exp
    if isinstance(payload, dict):
        for k in _SESSION_PAYLOAD_KEYS:
            if (val := str(payload.get(k) or "").strip()) and val != "default":
                return val
    for env_name in _SESSION_ENV_VARS:
        if (val := os.environ.get(env_name, "").strip()) and val != "default":
            return val
    if isinstance(payload, dict) and (tp := str(payload.get("transcript_path") or payload.get("transcriptPath") or "").strip()):
        return f"tr-{short_hash(tp)}"
    eff_cwd = (cwd or "").strip()
    if not eff_cwd:
        try:
            eff_cwd = os.getcwd()
        except OSError:
            eff_cwd = "/tmp"
    try:
        resolved_cwd = os.path.realpath(os.path.expanduser(eff_cwd))
    except Exception:
        resolved_cwd = eff_cwd
    return f"ws-{project_slug_from_cwd(resolved_cwd)}-{short_hash(resolved_cwd)[:8]}"


def _collect_runtime_file_stats(root: Union[str, Path]) -> Dict[str, List[int]]:
    """Collect {rel_posix: [st_mtime_ns, st_size]} via stat-only os.scandir walk."""
    stats: Dict[str, List[int]] = {}
    root_str = os.fspath(root)

    def _walk_dir(dir_str: str, rel_prefix: str) -> None:
        try:
            with os.scandir(dir_str) as it:
                for e in it:
                    if e.is_symlink():
                        continue
                    rel = f"{rel_prefix}/{e.name}" if rel_prefix else e.name
                    if e.is_dir(follow_symlinks=False):
                        if e.name not in ("__pycache__", ".git"):
                            _walk_dir(e.path, rel)
                    elif e.is_file(follow_symlinks=False) and not e.name.endswith((".pyc", ".pyo")) and e.name != ".DS_Store":
                        st = e.stat(follow_symlinks=False)
                        stats[rel] = [int(st.st_mtime_ns), int(st.st_size)]
        except OSError:
            return

    for item in WHITELIST_RUNTIME_TOP_ITEMS:
        p_str = os.path.join(root_str, item)
        try:
            st = os.lstat(p_str)
        except OSError:
            continue
        if stat.S_ISLNK(st.st_mode):
            continue
        if stat.S_ISREG(st.st_mode):
            stats[item] = [int(st.st_mtime_ns), int(st.st_size)]
        elif stat.S_ISDIR(st.st_mode):
            _walk_dir(p_str, item)
    return stats


def ensure_engine_bootstrapped() -> Dict[str, Any]:
    """Fast-path (<1ms) bootstrap check; lazy-imports _storage_sync only on miss or upgrade."""
    src_root_str, dst_root_str = _plugin_source_root_str(), _engine_dir_str()
    if src_root_str == dst_root_str:
        return {"bootstrapped": False, "engine_dir": dst_root_str, "already_in_engine": True}

    skill_stamp_file = os.path.join(_data_dir_str(), "skill_deploy_stamp.json")
    stamp = load_json(os.path.join(dst_root_str, ".engine_stamp.json"), None)
    scripts_dst = os.path.join(dst_root_str, "scripts")
    has_core = all(os.path.isfile(os.path.join(scripts_dst, f)) for f in RUNTIME_SCRIPT_FILES)

    cur_stats: Optional[Dict[str, List[int]]] = None
    if (
        isinstance(stamp, dict) and stamp.get("version") == VERSION and stamp.get("source") == src_root_str
        and isinstance(stamp.get("file_stats"), dict) and isinstance(stamp.get("manifest_sha256"), str)
        and has_core and os.path.isfile(skill_stamp_file)
    ):
        cur_stats = _collect_runtime_file_stats(src_root_str)
        if cur_stats == stamp["file_stats"]:
            return {"bootstrapped": False, "engine_dir": dst_root_str, "cached": True}

    import _storage_sync as _ss
    return _ss.do_engine_bootstrap(_to_path(src_root_str), _to_path(dst_root_str), stamp=stamp, has_core=has_core, cur_stats=cur_stats)


def _resolve_persistent_root_str(payload_cwd: str = "") -> str:
    """Resolve persistent root in pure os.path: env -> config -> ancestor snapshot -> data parent."""
    sig = ("persist", payload_cwd) + _env_cache_sig("MUSE_PERSISTENT_ROOT", "MUSE_RSI_DATA_DIR", "HOME", "TMPDIR")
    if (cached := _PROBE_CACHE.get(sig)) is not None and os.path.isdir(cached):
        return cached

    def _cache_ret(p_str: str) -> str:
        resolved = os.path.realpath(p_str)
        _PROBE_CACHE[sig] = resolved
        return resolved

    for raw_root in (os.environ.get("MUSE_PERSISTENT_ROOT", "").strip(),):
        if raw_root and _probe_writable_dir(cand := os.path.expanduser(raw_root)):
            return _cache_ret(cand)
    if (cfg_root := str(load_config().get("persistent_root") or "").strip()) and _probe_writable_dir(cand := os.path.expanduser(cfg_root)):
        return _cache_ret(cand)

    walk_seeds: List[str] = []
    for raw_s in (payload_cwd, os.path.join(os.path.expanduser(h), "workspace") if (h := os.environ.get("HOME", "").strip()) else ""):
        if raw_s:
            try:
                walk_seeds.append(os.path.realpath(os.path.expanduser(raw_s)))
            except Exception:
                pass

    seen_anc: Set[str] = set()
    for cur in walk_seeds:
        while cur:
            norm = os.path.normpath(cur)
            if norm not in _SKIP_ANCESTOR_ROOTS and norm not in seen_anc:
                seen_anc.add(norm)
                snap_dir = os.path.join(cur, ".muse-rsi")
                try:
                    if os.path.isfile(os.path.join(snap_dir, "snapshot.json")) and _probe_writable_dir(snap_dir):
                        return _cache_ret(cur)
                except OSError:
                    pass
            if (parent := os.path.dirname(cur)) == cur:
                break
            cur = parent
    return _cache_ret(os.path.dirname(_data_dir_str()))


def _delegate_restore(dd_str: str, payload_cwd: str, force_artifacts: Optional[Set[str]]) -> bool:
    import _storage_sync as _ss
    return _ss._restore_corrupt_or_forced(dd_str, payload_cwd, force_artifacts)


def restore_from_snapshot_if_needed(
    payload_cwd: str = "", *, force_artifacts: Optional[Set[str]] = None,
) -> bool:
    """Fast-path (<2ms) VM-reset restore; delegates corrupt/forced recovery to _storage_sync."""
    dd_str = _data_dir_str()
    if force_artifacts is None and dd_str in _RESTORED_OK_DIRS:
        return False
    exp_str, rules_str, state_str = (os.path.join(dd_str, f) for f in ("experience_db.json", "check_rules.json", "retrospect_state.json"))
    if force_artifacts is None and os.path.exists(exp_str) and os.path.exists(rules_str) and os.path.exists(state_str):
        _RESTORED_OK_DIRS.add(dd_str)
        return False
    if force_artifacts is not None:
        return _delegate_restore(dd_str, payload_cwd, force_artifacts)

    snap_file = os.path.join(_resolve_persistent_root_str(payload_cwd), ".muse-rsi", "snapshot.json")
    if not os.path.exists(snap_file):
        return False
    snap, snap_status = load_json_strict(snap_file, None)
    if snap_status != "ok" or not isinstance(snap, dict) or not isinstance(snap.get("artifacts"), dict):
        return _delegate_restore(dd_str, payload_cwd, None)

    arts = snap["artifacts"]
    restored_any = config_restored = False
    with file_lock(os.path.join(dd_str, ".state.lock")):
        if os.path.exists(exp_str) and os.path.exists(rules_str) and os.path.exists(state_str):
            _RESTORED_OK_DIRS.add(dd_str)
            return False

        json_targets = (
            ("experience_db", exp_str), ("check_rules", rules_str), ("retrospect_state", state_str),
            ("custom_topics", os.path.join(dd_str, "custom_topics.json")),
            ("pending_proposals", os.path.join(dd_str, "pending_proposals.json")),
            ("config", os.path.join(dd_str, "config.json")),
        )
        ep_str, proj_priors, proj_base = os.path.join(dd_str, "episodes.jsonl"), arts.get("project_priors"), os.path.join(dd_str, "projects")
        has_existing = os.path.exists(ep_str) or any(os.path.exists(tp) for _, tp in json_targets)
        if not has_existing and isinstance(proj_priors, dict):
            has_existing = any(
                os.path.exists(os.path.join(proj_base, _sanitize_slug(str(slug)), "priors.json"))
                for slug, pdata in proj_priors.items() if pdata is not None
            )
        if has_existing:
            return _delegate_restore(dd_str, payload_cwd, None)

        for art_key, target_str in json_targets:
            if (snap_val := arts.get(art_key)) is not None:
                atomic_write_json(target_str, snap_val, mode=0o600, compact=True, sync=False, ensure_parent=False)
                restored_any, config_restored = True, config_restored or (art_key == "config")

        if isinstance(ep_snap := arts.get("episodes"), list) and ep_snap:
            lines = [json.dumps(r, ensure_ascii=False, separators=(",", ":")) for r in ep_snap if isinstance(r, dict)]
            atomic_write_text(ep_str, ("\n".join(lines) + "\n") if lines else "", mode=0o600, sync=False, ensure_parent=False)
            restored_any = True

        if isinstance(proj_priors, dict):
            for slug, pdata in proj_priors.items():
                if pdata is not None:
                    pdir = os.path.join(proj_base, _sanitize_slug(str(slug)))
                    os.makedirs(pdir, exist_ok=True)
                    atomic_write_json(os.path.join(pdir, "priors.json"), pdata, mode=0o600, compact=True, sync=False, ensure_parent=False)
                    restored_any = True

    if config_restored:
        invalidate_probe_cache()
    elif os.path.exists(exp_str) and os.path.exists(rules_str) and os.path.exists(state_str):
        _RESTORED_OK_DIRS.add(dd_str)
    return restored_any


# --- PEP 562 Backward-Compatible Lazy Forwarding Shims ---

_STORAGE_SYNC_EXPORTS = frozenset({
    "quarantine_corrupt_file", "_is_pid_alive", "_read_lock_holder", "_try_unlink_same_inode",
    "compute_tree_manifest", "_compute_dir_sha256", "_clean_copy_dir", "sync_skill_stamps",
    "do_engine_bootstrap", "resolve_persistent_root", "snapshot_paths", "_ensure_hidden_snap_dir",
    "_read_jsonl_strict", "_cap_active_episodes", "_count_archive_lines", "sync_snapshot",
    "_record_recovery_warning_in_state", "migrate_state_files", "_is_tmp_path",
})

_CLASSIFY_EXPORTS = frozenset({
    "strip_untrusted_content", "_flatten_content", "_read_transcript_fallback", "extract_hook_payload",
    "SYNONYM_GROUPS", "EXTERNAL_ALERT_RE", "COMPLETENESS_CLAIM_RE", "has_external_alert",
    "has_completeness_claim", "classify_user_feedback", "classify_deliverable_bucket", "_TOPIC_LEXICON",
    "custom_topics_path", "load_custom_topics", "save_custom_topics", "register_custom_topic",
    "extract_topic_tags", "_ACCURACY_PUSHBACK_RE", "_STYLE_REWORK_RE", "_EXPLICIT_SATISFACTION_RE",
    "_SATISFACTION_NEGATION_RE", "_META_DISCUSSION_RE", "_DIRECT_CRITICISM_RE",
})


def __getattr__(name: str) -> Any:
    if name in _STORAGE_SYNC_EXPORTS:
        import _storage_sync as _mod
    elif name in _CLASSIFY_EXPORTS:
        import _classify as _mod
    else:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    val = getattr(_mod, name)
    globals()[name] = val
    return val
