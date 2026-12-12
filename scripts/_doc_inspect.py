"""Multi-format offline deliverable inspector (OOXML, hardened linear-time PDF, SVG, text).

Lazy-loaded ONLY when Delivery Gate actually has files to inspect.
"""

from __future__ import annotations

import math
import re
import time
import xml.etree.ElementTree as ET
import zipfile
import zlib
from pathlib import Path

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any, Dict, List, Optional, Set, Tuple

import _guards as G

MAX_OOXML_ARCHIVE_BYTES = 64 * 1024 * 1024
MAX_OOXML_MEMBER_BYTES = 4 * 1024 * 1024
MAX_TEXT_FILE_BYTES = 2 * 1024 * 1024
MAX_TEXT_PARTIAL_CHUNK_BYTES = 512 * 1024
MAX_PDF_TOTAL_BYTES = 16 * 1024 * 1024
MAX_PDF_STREAM_BYTES = 4 * 1024 * 1024
MAX_PDF_STREAMS = 2000
MAX_PDF_CMAP_ENTRIES = 65536
MAX_PDF_CMAP_RANGE_SPAN = 4096
MAX_PDF_CMAP_KEY_BYTES = 4
MAX_PDF_CMAP_DST_BYTES = 64
MAX_PDF_PAREN_DEPTH = 64
PDF_PARSE_DEADLINE_SEC = 0.5
MAX_SVG_BYTES = 4 * 1024 * 1024

_LEGACY_OFFICE_EXTS = frozenset({".ppt", ".doc", ".xls"})
_TEXT_DELIVERABLE_EXTS = frozenset({".md", ".markdown", ".html", ".htm", ".txt", ".csv"})
_TAGGED_CODE_BLOCK_EXTS = frozenset({".md", ".markdown", ".txt"})
_OOXML_EXTS = frozenset({".pptx", ".docx", ".xlsx"})

_XXE_SCAN_RE = re.compile(rb"<!(?:ENTITY|DOCTYPE)\b", re.I)

_PDF_WS_BYTES = frozenset(b" \t\r\n\f\x00")
_PDF_WS_OR_DELIM = _PDF_WS_BYTES | frozenset(b"()<>[]{}/%")
_PDF_WS_TRANSLATE = b" \t\r\n\f\x00"
_PDF_ESC_MAP = {
    0x6E: 0x0A, 0x72: 0x0D, 0x74: 0x09, 0x62: 0x08,
    0x66: 0x0C, 0x28: 0x28, 0x29: 0x29, 0x5C: 0x5C,
}


def _is_pdf_word_byte(b: int) -> bool:
    return (0x30 <= b <= 0x39) or (0x41 <= b <= 0x5A) or (0x61 <= b <= 0x7A) or b == 0x5F


def _skip_pdf_comment(buf: bytes, pos: int, end: int) -> int:
    nl = buf.find(b"\n", pos + 1, end)
    cr = buf.find(b"\r", pos + 1, end)
    if nl < 0 and cr < 0:
        return end
    if nl < 0:
        return cr + 1
    if cr < 0:
        return nl + 1
    return min(nl, cr) + 1


# ---------------------------------------------------------------------------
# XXE-Safe Paragraph-Concatenated OOXML Checker
# ---------------------------------------------------------------------------

def _read_zip_xml_safe(zf: zipfile.ZipFile, member: str) -> Tuple[Optional[ET.Element], Optional[str]]:
    """Read an OOXML XML member safely (<4MB, reject <!ENTITY/<!DOCTYPE before parsing)."""
    try:
        info = zf.getinfo(member)
    except KeyError:
        return None, None
    if info.file_size > MAX_OOXML_MEMBER_BYTES:
        return None, f"{member}: XML exceeds 4MB safety limit ({info.file_size} bytes)"
    with zf.open(info, "r") as fh:
        raw = fh.read(MAX_OOXML_MEMBER_BYTES + 1)
    if len(raw) > MAX_OOXML_MEMBER_BYTES:
        return None, f"{member}: decompressed XML exceeds 4MB safety limit"
    if _XXE_SCAN_RE.search(raw):
        return None, f"{member}: blocked forbidden <!ENTITY or <!DOCTYPE declaration (XXE guard)"
    try:
        return ET.fromstring(raw), None
    except ET.ParseError as exc:
        return None, f"{member}: malformed XML ({exc})"


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _concat_paragraphs(root: ET.Element, para_local: str, text_local: str) -> List[str]:
    paragraphs: List[str] = []
    for elem in root.iter():
        if _local_name(elem.tag) == para_local:
            parts: List[str] = []
            for sub in elem.iter():
                ln = _local_name(sub.tag)
                if ln == text_local and sub.text:
                    parts.append(sub.text)
                elif ln == "tab":
                    parts.append(" ")
                elif ln == "br":
                    parts.append("\n")
            joined = "".join(parts).strip()
            if joined:
                paragraphs.append(joined)
    return paragraphs


def _extract_sp_bbox_with_text(sp: ET.Element) -> Optional[Tuple[int, int, int, int]]:
    if not any(_local_name(s.tag) == "t" and s.text and s.text.strip() for s in sp.iter()):
        return None
    for sub in sp.iter():
        if _local_name(sub.tag) == "xfrm":
            off_x = off_y = ext_cx = ext_cy = None
            for ch in sub:
                cln = _local_name(ch.tag)
                try:
                    if cln == "off":
                        off_x, off_y = int(ch.attrib.get("x", "")), int(ch.attrib.get("y", ""))
                    elif cln == "ext":
                        ext_cx, ext_cy = int(ch.attrib.get("cx", "")), int(ch.attrib.get("cy", ""))
                except ValueError:
                    return None
            if None not in (off_x, off_y, ext_cx, ext_cy) and ext_cx > 0 and ext_cy > 0:
                return (off_x, off_y, off_x + ext_cx, off_y + ext_cy)
    return None


def _detect_slide_overlaps(slide_root: ET.Element, slide_num: int) -> List[str]:
    warnings: List[str] = []
    for container in slide_root.iter():
        if _local_name(container.tag) in ("spTree", "grpSp"):
            boxes = [
                bb for ch in list(container)
                if _local_name(ch.tag) == "sp" and (bb := _extract_sp_bbox_with_text(ch)) is not None
            ]
            for i in range(len(boxes)):
                ax1, ay1, ax2, ay2 = boxes[i]
                area_a = max(1, (ax2 - ax1) * (ay2 - ay1))
                for j in range(i + 1, len(boxes)):
                    bx1, by1, bx2, by2 = boxes[j]
                    area_b = max(1, (bx2 - bx1) * (by2 - by1))
                    ix1, iy1, ix2, iy2 = max(ax1, bx1), max(ay1, by1), min(ax2, bx2), min(ay2, by2)
                    if ix2 > ix1 and iy2 > iy1:
                        ratio = ((ix2 - ix1) * (iy2 - iy1)) / float(min(area_a, area_b))
                        if ratio > 0.35:
                            warnings.append(f"投影片第 {slide_num} 頁偵測到同容器文字框重疊（重疊比 {ratio:.0%} > 35%）")
    return warnings


def inspect_ooxml_deliverable(path: Path, *, source: str = "explicit") -> Dict[str, Any]:
    """Inspect .pptx / .docx / .xlsx with XXE protection and paragraph concatenation."""
    ext = path.suffix.lower()
    report: Dict[str, Any] = {
        "file": str(path), "ext": ext, "check_status": "passed",
        "blocked": False, "reasons": [], "warnings": [], "placeholders": [],
    }
    if ext not in _OOXML_EXTS or not path.is_file():
        return report

    def _block(msg: str) -> None:
        report["blocked"] = True
        report["check_status"] = "blocked"
        report["reasons"].append(msg)

    try:
        file_size = path.stat().st_size
    except OSError as exc:
        msg = f"{path.name}: 無法讀取 OOXML 檔案 ({exc})"
        if source == "explicit":
            _block(msg)
        else:
            report["check_status"] = "unverified_warning"
            report["warnings"].append(msg)
        return report

    if file_size > MAX_OOXML_ARCHIVE_BYTES:
        report["check_status"] = "unverified_warning"
        report["warnings"].append(
            f"{path.name}: OOXML 檔案超過 64 MB 上限 ({file_size} bytes)，未執行完整解析，請人工確認交付品質"
        )
        return report

    try:
        zf = zipfile.ZipFile(path, "r")
    except Exception as exc:
        msg = f"{path.name}: 無法以 OOXML 開啟 ({exc})"
        report["warnings"].append(msg)
        if source == "explicit":
            _block(msg)
        else:
            report["check_status"] = "unverified_warning"
        return report

    with zf:
        names = [n for n in zf.namelist() if "/media/" not in n.lower() and not n.lower().startswith("media/")]

        if ext in (".docx", ".xlsx"):
            if ext == ".docx":
                targets = sorted(
                    n for n in names
                    if n == "word/document.xml" or re.match(r"^word/(?:header|footer|footnotes|endnotes)\d*\.xml$", n)
                )
            else:
                targets = [n for n in names if n == "xl/sharedStrings.xml"] + sorted(
                    n for n in names if re.match(r"^xl/worksheets/sheet\d+\.xml$", n)
                )
            all_ph: List[str] = []
            for member in targets:
                root, err = _read_zip_xml_safe(zf, member)
                if err:
                    _block(err)
                elif root is not None:
                    paras = _concat_paragraphs(root, "p", "t") if ext == ".docx" else (
                        _concat_paragraphs(root, "si", "t") + _concat_paragraphs(root, "is", "t")
                    )
                    all_ph.extend(G._find_placeholders(paras))
            if all_ph:
                uniq = list(dict.fromkeys(all_ph))
                report["placeholders"] = uniq
                label = "試算表內含未填佔位符" if ext == ".xlsx" else "內含未填佔位符"
                _block(f"{path.name} {label}: {', '.join(uniq)}")
            return report

        slide_entries = sorted(
            ((int(m.group(1)), n) for n in names if (m := re.match(r"^ppt/slides/slide(\d+)\.xml$", n))),
            key=lambda x: x[0],
        )
        for nm in sorted(n for n in names if re.match(r"^ppt/notesSlides/notesSlide\d+\.xml$", n)):
            root, err = _read_zip_xml_safe(zf, nm)
            if err:
                _block(err)
            elif root is not None:
                report["placeholders"].extend(G._find_placeholders(_concat_paragraphs(root, "p", "t")))

        slide_stats: List[Dict[str, Any]] = []
        for idx, (s_num, s_member) in enumerate(slide_entries):
            root, err = _read_zip_xml_safe(zf, s_member)
            if err:
                _block(err)
                continue
            if root is None:
                continue

            paras = _concat_paragraphs(root, "p", "t")
            report["placeholders"].extend(G._find_placeholders(paras))
            editable_chars = len(re.sub(r"\s+", "", " ".join(paras)))
            pic_count = sum(1 for e in root.iter() if _local_name(e.tag) == "pic")
            table_count = sum(1 for e in root.iter() if _local_name(e.tag) == "tbl")

            chart_count = smartart_count = 0
            rels_root, rels_err = _read_zip_xml_safe(zf, f"ppt/slides/_rels/slide{s_num}.xml.rels")
            if rels_err:
                _block(rels_err)
            elif rels_root is not None:
                for rel in rels_root.iter():
                    if _local_name(rel.tag) == "Relationship":
                        rt = str(rel.attrib.get("Type") or "").lower()
                        tg = str(rel.attrib.get("Target") or "").lower()
                        if "charts/chart" in tg or rt.endswith("/chart"):
                            chart_count += 1
                        if "diagrams/data" in tg or "diagramdata" in rt:
                            smartart_count += 1

            report["warnings"].extend(_detect_slide_overlaps(root, s_num))
            slide_stats.append({
                "idx": idx, "slide_num": s_num, "editable_chars": editable_chars,
                "paragraph_count": len(paras), "pic_count": pic_count,
                "has_native_chart_or_table": (chart_count + smartart_count + table_count) > 0,
            })

        if report["placeholders"]:
            uniq = list(dict.fromkeys(report["placeholders"]))
            report["placeholders"] = uniq
            _block(f"{path.name} 簡報內含未填佔位符: {', '.join(uniq)}")

        pure_img = [
            s["slide_num"] for s in slide_stats
            if s["pic_count"] > 0 and s["editable_chars"] == 0 and not s["has_native_chart_or_table"]
        ]
        if len(pure_img) >= 2:
            _block(f"{path.name} 出現 {len(pure_img)} 頁純圖片無字且無圖表頁面（頁碼 {pure_img}），請改用原生可編輯文字框與圖表。")

        total_slides = len(slide_stats)
        if total_slides >= 3:
            exempt_quota = max(2, math.ceil(total_slides * 0.35))
            exempted: Set[int] = set()
            for s in slide_stats:
                if len(exempted) >= exempt_quota:
                    break
                if (
                    2 <= s["editable_chars"] <= 28
                    and not s["has_native_chart_or_table"]
                    and (s["idx"] == 0 or s["idx"] == total_slides - 1 or s["paragraph_count"] <= 2)
                ):
                    exempted.add(s["idx"])
            remaining = [s for s in slide_stats if s["idx"] not in exempted]
            if remaining:
                dead_flags = [
                    (s["pic_count"] > 0 and not s["has_native_chart_or_table"] and s["editable_chars"] < 18)
                    for s in remaining
                ]
                dead_ratio = sum(1 for f in dead_flags if f) / float(len(remaining))
                two_consec = any(dead_flags[i] and dead_flags[i + 1] for i in range(len(dead_flags) - 1))
                if dead_ratio >= 0.40 or two_consec:
                    dead_nums = [remaining[i]["slide_num"] for i, f in enumerate(dead_flags) if f]
                    _block(
                        f"{path.name} 內容頁疑似整頁燒成死圖（頁碼 {dead_nums} 僅含圖片且可編輯文字 < 18 字、無原生圖表或表格），請改為原生可編輯簡報。"
                    )

    if report["blocked"]:
        report["check_status"] = "blocked"
    return report


# ---------------------------------------------------------------------------
# Hardened Linear O(N) Pure-Stdlib PDF Inspector (R4 + C3)
# ---------------------------------------------------------------------------

def _decode_pdf_cmap_dst(dst_bytes: bytes) -> str:
    if len(dst_bytes) >= 2 and len(dst_bytes) % 2 == 0:
        try:
            return dst_bytes.decode("utf-16-be")
        except UnicodeDecodeError:
            pass
    try:
        return dst_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return dst_bytes.decode("latin-1", errors="replace")


def _parse_bounded_hex(raw_hex: bytes, *, max_bytes: int) -> Optional[bytes]:
    cleaned = raw_hex.translate(None, _PDF_WS_TRANSLATE)
    if not cleaned or len(cleaned) > max_bytes * 2:
        return None
    try:
        s = cleaned.decode("ascii")
        if len(s) % 2:
            s = "0" + s
        return bytes.fromhex(s)
    except (UnicodeDecodeError, ValueError):
        return None


def _next_cmap_token(buf: bytes, pos: int, end: int) -> Tuple[str, bytes, int]:
    """Linear O(N) CMap token scanner skipping whitespace and % comments."""
    while pos < end:
        ch = buf[pos]
        if ch in _PDF_WS_BYTES:
            pos += 1
            continue
        if ch == 0x25:
            pos = _skip_pdf_comment(buf, pos, end)
            continue
        if ch == 0x3C:
            if pos + 1 < end and buf[pos + 1] == 0x3C:
                pos += 2
                continue
            gt = buf.find(b">", pos + 1, end)
            return ("EOF", b"", end) if gt < 0 else ("HEX", buf[pos + 1:gt], gt + 1)
        if ch == 0x5B:
            return "LBRACK", b"[", pos + 1
        if ch == 0x5D:
            return "RBRACK", b"]", pos + 1
        pos += 1
        while pos < end and buf[pos] not in _PDF_WS_OR_DELIM:
            pos += 1
        return "OTHER", b"", pos
    return "EOF", b"", end


def _skip_cmap_array(data: bytes, cur: int, end: int, deadline: float) -> Tuple[int, bool]:
    steps = 0
    while cur < end:
        steps += 1
        if (steps & 255) == 0 and time.monotonic() > deadline:
            return cur, True
        ak, _, cur = _next_cmap_token(data, cur, end)
        if ak in ("RBRACK", "EOF"):
            break
    return cur, False


def _parse_tounicode_cmap(data: bytes, cmap: Dict[bytes, str], deadline: Optional[float] = None) -> bool:
    """Linear O(N) CMap parser with 1..4-byte key cap, 65,536 entry cap, and wall-clock deadline."""
    if b"beginbfchar" not in data and b"beginbfrange" not in data:
        return False
    eff_deadline = deadline if deadline is not None else (time.monotonic() + PDF_PARSE_DEADLINE_SEC)
    data_len = len(data)
    hit_limit = False

    # 1. beginbfchar ... endbfchar
    pos = 0
    while pos < data_len:
        if time.monotonic() > eff_deadline or len(cmap) >= MAX_PDF_CMAP_ENTRIES:
            return True
        start = data.find(b"beginbfchar", pos)
        if start < 0:
            break
        end = data.find(b"endbfchar", start + 11)
        if end < 0:
            hit_limit = True
            break
        cur, steps = start + 11, 0
        while cur < end:
            steps += 1
            if ((steps & 255) == 0 and time.monotonic() > eff_deadline) or len(cmap) >= MAX_PDF_CMAP_ENTRIES:
                return True
            k1, v1, cur = _next_cmap_token(data, cur, end)
            if k1 == "EOF":
                break
            if k1 != "HEX":
                continue
            k2, v2, cur = _next_cmap_token(data, cur, end)
            if k2 == "EOF":
                break
            if k2 != "HEX":
                continue
            src_b = _parse_bounded_hex(v1, max_bytes=MAX_PDF_CMAP_KEY_BYTES)
            dst_b = _parse_bounded_hex(v2, max_bytes=MAX_PDF_CMAP_DST_BYTES)
            if src_b and dst_b and 1 <= len(src_b) <= MAX_PDF_CMAP_KEY_BYTES:
                cmap[src_b] = _decode_pdf_cmap_dst(dst_b)
        pos = end + 9

    # 2. beginbfrange ... endbfrange
    pos = 0
    while pos < data_len:
        if time.monotonic() > eff_deadline or len(cmap) >= MAX_PDF_CMAP_ENTRIES:
            return True
        start = data.find(b"beginbfrange", pos)
        if start < 0:
            break
        end = data.find(b"endbfrange", start + 12)
        if end < 0:
            hit_limit = True
            break
        cur, steps = start + 12, 0
        while cur < end:
            steps += 1
            if ((steps & 255) == 0 and time.monotonic() > eff_deadline) or len(cmap) >= MAX_PDF_CMAP_ENTRIES:
                return True
            k1, v1, cur = _next_cmap_token(data, cur, end)
            if k1 == "EOF":
                break
            if k1 != "HEX":
                continue
            k2, v2, cur = _next_cmap_token(data, cur, end)
            if k2 == "EOF":
                break
            if k2 != "HEX":
                continue
            k3, v3, cur = _next_cmap_token(data, cur, end)
            if k3 == "EOF":
                break

            s_b = _parse_bounded_hex(v1, max_bytes=MAX_PDF_CMAP_KEY_BYTES)
            e_b = _parse_bounded_hex(v2, max_bytes=MAX_PDF_CMAP_KEY_BYTES)
            if not s_b or not e_b:
                if k3 == "LBRACK":
                    cur, arr_to = _skip_cmap_array(data, cur, end, eff_deadline)
                    if arr_to:
                        return True
                continue
            key_len = max(len(s_b), len(e_b))
            s_int, e_int = int.from_bytes(s_b, "big"), int.from_bytes(e_b, "big")
            if key_len < 1 or key_len > MAX_PDF_CMAP_KEY_BYTES or e_int < s_int or (e_int - s_int) > MAX_PDF_CMAP_RANGE_SPAN:
                hit_limit = True
                if k3 == "LBRACK":
                    cur, arr_to = _skip_cmap_array(data, cur, end, eff_deadline)
                    if arr_to:
                        return True
                continue

            if k3 == "LBRACK":
                offset = arr_steps = 0
                while cur < end:
                    arr_steps += 1
                    if (arr_steps & 255) == 0 and time.monotonic() > eff_deadline:
                        return True
                    ak, av, cur = _next_cmap_token(data, cur, end)
                    if ak in ("RBRACK", "EOF"):
                        break
                    if ak != "HEX":
                        continue
                    if s_int + offset <= e_int and len(cmap) < MAX_PDF_CMAP_ENTRIES:
                        dst_b = _parse_bounded_hex(av, max_bytes=MAX_PDF_CMAP_DST_BYTES)
                        if dst_b:
                            try:
                                cmap[(s_int + offset).to_bytes(key_len, "big")] = _decode_pdf_cmap_dst(dst_b)
                            except OverflowError:
                                pass
                    offset += 1
            elif k3 == "HEX":
                dst_b = _parse_bounded_hex(v3, max_bytes=MAX_PDF_CMAP_DST_BYTES)
                if not dst_b:
                    continue
                d_len, d_int = max(1, len(dst_b)), int.from_bytes(dst_b, "big")
                for offset in range(e_int - s_int + 1):
                    if ((offset & 255) == 0 and time.monotonic() > eff_deadline) or len(cmap) >= MAX_PDF_CMAP_ENTRIES:
                        return True
                    try:
                        cmap[(s_int + offset).to_bytes(key_len, "big")] = _decode_pdf_cmap_dst(
                            (d_int + offset).to_bytes(d_len, "big")
                        )
                    except OverflowError:
                        break
        pos = end + 10

    return hit_limit


def _decode_pdf_bytes_with_cmap_bounded(
    raw_bytes: bytes,
    cmap: Dict[bytes, str],
    key_sizes: Tuple[int, ...],
    deadline: Optional[float] = None,
) -> Tuple[str, bool]:
    if not raw_bytes:
        return "", False
    if cmap and key_sizes:
        out_chars: List[str] = []
        i, n, matched_any, steps = 0, len(raw_bytes), False, 0
        while i < n:
            steps += 1
            if deadline is not None and (steps & 4095) == 0 and time.monotonic() > deadline:
                return ("".join(out_chars) if matched_any else ""), True
            hit = None
            for ks in key_sizes:
                if i + ks <= n and (chunk := raw_bytes[i:i + ks]) in cmap:
                    hit = (ks, cmap[chunk])
                    break
            if hit is not None:
                out_chars.append(hit[1])
                i += hit[0]
                matched_any = True
            else:
                out_chars.append(raw_bytes[i:i + 1].decode("latin-1"))
                i += 1
        if matched_any:
            return "".join(out_chars), False

    if raw_bytes.startswith(b"\xfe\xff"):
        return raw_bytes[2:].decode("utf-16-be", errors="replace"), False
    if len(raw_bytes) >= 2 and len(raw_bytes) % 2 == 0 and raw_bytes[0] == 0 and b"\x00" in raw_bytes[::2]:
        try:
            return raw_bytes.decode("utf-16-be"), False
        except UnicodeDecodeError:
            pass
    try:
        return raw_bytes.decode("utf-8"), False
    except UnicodeDecodeError:
        return raw_bytes.decode("latin-1", errors="replace"), False


def _decode_pdf_bytes_with_cmap(raw_bytes: bytes, cmap: Dict[bytes, str], key_sizes: Tuple[int, ...]) -> str:
    txt, _ = _decode_pdf_bytes_with_cmap_bounded(raw_bytes, cmap, key_sizes, deadline=None)
    return txt


def _parse_pdf_literal_string_bounded(buf: bytes, start: int, deadline: float) -> Tuple[bytes, int, bool]:
    """Parse PDF (...) literal string starting right after '(', enforcing paren depth <= 64 and deadline."""
    out = bytearray()
    depth, i, n, steps = 1, start, len(buf), 0
    while i < n and depth > 0:
        steps += 1
        if (steps & 4095) == 0 and time.monotonic() > deadline:
            return bytes(out), i, True
        ch = buf[i]
        if ch == 0x5C:
            i += 1
            if i >= n:
                break
            esc = buf[i]
            mapped = _PDF_ESC_MAP.get(esc)
            if mapped is not None:
                out.append(mapped)
                i += 1
            elif esc in (0x0A, 0x0D):
                i += 2 if (esc == 0x0D and i + 1 < n and buf[i + 1] == 0x0A) else 1
            elif 0x30 <= esc <= 0x37:
                oct_digits = bytes([esc])
                i += 1
                for _ in range(2):
                    if i < n and 0x30 <= buf[i] <= 0x37:
                        oct_digits += bytes([buf[i]])
                        i += 1
                    else:
                        break
                out.append(int(oct_digits, 8) & 0xFF)
            else:
                out.append(esc)
                i += 1
        elif ch == 0x28:
            depth += 1
            if depth > MAX_PDF_PAREN_DEPTH:
                return bytes(out), i + 1, True
            out.append(ch)
            i += 1
        elif ch == 0x29:
            depth -= 1
            i += 1
            if depth == 0:
                break
            out.append(ch)
        else:
            out.append(ch)
            i += 1
    return bytes(out), i, False


def _parse_pdf_literal_string(buf: bytes, start: int) -> Tuple[bytes, int]:
    raw, next_i, _ = _parse_pdf_literal_string_bounded(buf, start, time.monotonic() + PDF_PARSE_DEADLINE_SEC)
    return raw, next_i


def _extract_bt_et_text_bounded(
    stream_data: bytes, cmap: Dict[bytes, str], key_sizes: Tuple[int, ...], deadline: float,
) -> Tuple[List[str], bool]:
    """Linear O(N) tokenizing state machine for PDF BT..ET respecting (...), <...>, /Name, and % comments."""
    lines: List[str] = []
    if b"BT" not in stream_data:
        return lines, False
    in_text, cur_parts, i, n, steps, had_limit = False, [], 0, len(stream_data), 0, False

    def _flush() -> None:
        if cur_parts:
            joined = "".join(cur_parts).strip()
            if joined:
                lines.append(joined)
            cur_parts.clear()

    while i < n:
        steps += 1
        if (steps & 1023) == 0 and time.monotonic() > deadline:
            _flush()
            return lines, True
        ch = stream_data[i]
        if ch == 0x25:
            i = _skip_pdf_comment(stream_data, i, n)
            continue
        if ch == 0x28:
            raw_lit, i, lit_err = _parse_pdf_literal_string_bounded(stream_data, i + 1, deadline)
            if in_text and raw_lit:
                dec_txt, dec_to = _decode_pdf_bytes_with_cmap_bounded(raw_lit, cmap, key_sizes, deadline)
                if dec_txt:
                    cur_parts.append(dec_txt)
                if dec_to:
                    had_limit = True
                    break
            if lit_err:
                had_limit = True
                break
            continue
        if ch == 0x3C:
            if i + 1 < n and stream_data[i + 1] == 0x3C:
                i += 2
                continue
            end_hex = stream_data.find(b">", i + 1)
            if end_hex < 0:
                had_limit = True
                break
            if in_text:
                hex_clean = stream_data[i + 1:end_hex].translate(None, _PDF_WS_TRANSLATE)
                if hex_clean:
                    if len(hex_clean) % 2:
                        hex_clean += b"0"
                    try:
                        dec_txt, dec_to = _decode_pdf_bytes_with_cmap_bounded(
                            bytes.fromhex(hex_clean.decode("ascii")), cmap, key_sizes, deadline
                        )
                        if dec_txt:
                            cur_parts.append(dec_txt)
                        if dec_to:
                            had_limit = True
                            break
                    except (ValueError, UnicodeDecodeError):
                        pass
            i = end_hex + 1
            continue
        if ch == 0x2F:
            i += 1
            while i < n and stream_data[i] not in _PDF_WS_OR_DELIM:
                i += 1
            continue
        if ch in (0x27, 0x22):
            if in_text:
                _flush()
            i += 1
            continue
        if ch in _PDF_WS_OR_DELIM:
            i += 1
            continue

        tok_start = i
        i += 1
        while i < n and stream_data[i] not in _PDF_WS_OR_DELIM:
            i += 1
        tok = stream_data[tok_start:i]
        if tok == b"BT":
            if in_text:
                _flush()
            in_text = True
        elif tok == b"ET":
            if in_text:
                _flush()
            in_text = False
        elif in_text and tok in (b"Td", b"TD", b"T*"):
            _flush()

    if in_text:
        _flush()
    return lines, had_limit


def _extract_bt_et_text(stream_data: bytes, cmap: Dict[bytes, str], key_sizes: Tuple[int, ...]) -> List[str]:
    lines, _ = _extract_bt_et_text_bounded(stream_data, cmap, key_sizes, time.monotonic() + PDF_PARSE_DEADLINE_SEC)
    return lines


def _classify_pdf_stream_filter(dict_slice: bytes) -> Tuple[str, bool]:
    """Return (mode: 'raw'|'flate'|'skip', flagged_unverified) for a PDF stream dictionary slice."""
    is_image = bool(re.search(rb"/Subtype\s*/Image\b", dict_slice))
    has_predictor = bool(re.search(rb"/Predictor\b", dict_slice))
    arr_m = re.search(rb"/Filter\s*\[([^\]]{0,256})\]", dict_slice, re.S)
    if arr_m is not None:
        filters = re.findall(rb"/([A-Za-z0-9_]+)", arr_m.group(1))
        if filters == [b"FlateDecode"] and not has_predictor:
            return "flate", False
        return "skip", (not is_image)
    single_m = re.search(rb"/Filter\s*/([A-Za-z0-9_]+)", dict_slice)
    if single_m is not None:
        fname = single_m.group(1)
        if fname == b"FlateDecode":
            return ("skip", not is_image) if has_predictor else ("flate", False)
        img_filters = (b"DCTDecode", b"JPXDecode", b"CCITTFaxDecode", b"JBIG2Decode")
        return "skip", (not is_image and fname not in img_filters)
    if has_predictor and not is_image:
        return "skip", True
    return "raw", False


def inspect_pdf_deliverable(path: Path) -> Dict[str, Any]:
    """Hardened linear-time pure-stdlib PDF inspector with strict resource & wall-clock caps."""
    report: Dict[str, Any] = {
        "file": str(path), "ext": ".pdf", "check_status": "unverified_warning",
        "blocked": False, "reasons": [], "warnings": [], "placeholders": [],
        "decoded_chars": 0, "truncated_or_stream_error": False,
    }
    if not path.is_file():
        return report
    try:
        file_size = path.stat().st_size
    except OSError as exc:
        report["warnings"].append(f"{path.name}: 無法讀取 PDF 檔案 ({exc})")
        return report
    if file_size > MAX_PDF_TOTAL_BYTES:
        report["warnings"].append(
            f"{path.name}: PDF 超過 16 MB 上限 ({file_size} bytes)，未執行完整解析，請人工確認無佔位符殘留"
        )
        return report
    try:
        raw = path.read_bytes()
    except OSError as exc:
        report["warnings"].append(f"{path.name}: 無法讀取 PDF 內容 ({exc})")
        return report

    deadline = time.monotonic() + PDF_PARSE_DEADLINE_SEC
    truncated_or_stream_error = bool(re.search(rb"/Encrypt\b", raw))
    decoded_streams: List[bytes] = []
    total_decompressed = streams_scanned = pos = 0
    raw_len = len(raw)

    while pos < raw_len:
        if time.monotonic() > deadline:
            truncated_or_stream_error = True
            break
        idx = raw.find(b"stream", pos)
        if idx < 0:
            break
        if idx > 0 and _is_pdf_word_byte(raw[idx - 1]):
            pos = idx + 6
            continue
        after = idx + 6
        if after >= raw_len:
            break
        if raw[after] == 0x0D:
            data_start = after + 2 if (after + 1 < raw_len and raw[after + 1] == 0x0A) else after + 1
        elif raw[after] == 0x0A:
            data_start = after + 1
        else:
            pos = after
            continue

        streams_scanned += 1
        if streams_scanned > MAX_PDF_STREAMS:
            truncated_or_stream_error = True
            break

        dict_slice = raw[max(0, idx - 1024):idx]
        for marker in (b"endstream", b"endobj"):
            m_idx = dict_slice.rfind(marker)
            if m_idx >= 0:
                dict_slice = dict_slice[m_idx + len(marker):]

        end_idx, has_declared_len = -1, False
        len_m = re.findall(rb"/Length\s+(\d+)\b(?!\s+\d+\s+R)", dict_slice)
        if len_m:
            try:
                declared_len = int(len_m[-1])
                cand_end = data_start + declared_len
                if 0 <= declared_len <= MAX_PDF_TOTAL_BYTES and cand_end <= raw_len:
                    if re.match(rb"^\s*endstream\b", raw[cand_end:cand_end + 16]):
                        end_idx, has_declared_len = cand_end, True
            except ValueError:
                pass
        if end_idx < 0:
            end_idx = raw.find(b"endstream", data_start)
        if end_idx < 0:
            truncated_or_stream_error = True
            break

        end_marker_pos = raw.find(b"endstream", end_idx)
        pos = (end_marker_pos + 9) if end_marker_pos >= 0 else (end_idx + 9)

        stream_bytes = raw[data_start:end_idx]
        if not has_declared_len:
            if stream_bytes.endswith(b"\r\n"):
                stream_bytes = stream_bytes[:-2]
            elif stream_bytes.endswith((b"\n", b"\r")):
                stream_bytes = stream_bytes[:-1]

        mode, flagged = _classify_pdf_stream_filter(dict_slice)
        if flagged:
            truncated_or_stream_error = True
        if mode == "skip":
            continue

        remaining = MAX_PDF_TOTAL_BYTES - total_decompressed
        if remaining <= 0:
            truncated_or_stream_error = True
            break
        stream_cap = min(MAX_PDF_STREAM_BYTES, remaining)

        if mode == "flate":
            try:
                decomp = zlib.decompressobj()
                out = decomp.decompress(stream_bytes, stream_cap + 1)
                if len(out) > stream_cap or bool(decomp.unconsumed_tail):
                    truncated_or_stream_error = True
                    out = out[:stream_cap]
                else:
                    flushed = decomp.flush(4096)
                    if len(out) + len(flushed) > stream_cap:
                        truncated_or_stream_error = True
                        out = (out + flushed)[:stream_cap]
                    else:
                        out = out + flushed
                        if not decomp.eof:
                            truncated_or_stream_error = True
                total_decompressed += len(out)
                decoded_streams.append(out)
            except zlib.error:
                truncated_or_stream_error = True
        else:
            if len(stream_bytes) > stream_cap:
                truncated_or_stream_error = True
                stream_bytes = stream_bytes[:stream_cap]
            total_decompressed += len(stream_bytes)
            decoded_streams.append(stream_bytes)

    cmap: Dict[bytes, str] = {}
    for st_data in decoded_streams:
        if time.monotonic() > deadline:
            truncated_or_stream_error = True
            break
        if _parse_tounicode_cmap(st_data, cmap, deadline):
            truncated_or_stream_error = True
            if time.monotonic() > deadline:
                break
    key_sizes = tuple(sorted({len(k) for k in cmap.keys()}, reverse=True))

    extracted_lines: List[str] = []
    for st_data in decoded_streams:
        if time.monotonic() > deadline:
            truncated_or_stream_error = True
            break
        part_lines, had_limit = _extract_bt_et_text_bounded(st_data, cmap, key_sizes, deadline)
        extracted_lines.extend(part_lines)
        if had_limit:
            truncated_or_stream_error = True
            if time.monotonic() > deadline:
                break

    decoded_chars = len(re.sub(r"\s+", "", "\n".join(extracted_lines)))
    report["decoded_chars"] = decoded_chars
    report["truncated_or_stream_error"] = truncated_or_stream_error

    phs = G._find_placeholders(extracted_lines) if extracted_lines else []
    if phs:
        report["blocked"] = True
        report["check_status"] = "blocked"
        report["placeholders"] = phs
        report["reasons"].append(f"{path.name} PDF 內含未填佔位符: {', '.join(phs)}")
        return report

    if truncated_or_stream_error or decoded_chars < 4:
        report["warnings"].append(
            f"{path.name}: PDF 無可解析文字層、加密、含複合過濾器／預測器、逾時或串流超過解壓上限，請人工確認無佔位符殘留"
        )
        return report

    report["check_status"] = "passed"
    return report


# ---------------------------------------------------------------------------
# SVG, Text / Markdown / HTML / CSV & Unified File Dispatcher
# ---------------------------------------------------------------------------

def _blocked_report(path: Path, ext: str, reason: str) -> Dict[str, Any]:
    return {
        "file": str(path), "ext": ext, "check_status": "blocked",
        "blocked": True, "reasons": [reason], "warnings": [],
    }


def inspect_svg_deliverable(path: Path) -> Dict[str, Any]:
    res: Dict[str, Any] = {
        "file": str(path), "ext": ".svg", "check_status": "passed",
        "blocked": False, "reasons": [], "warnings": [],
    }
    if not path.is_file():
        return res
    try:
        size = path.stat().st_size
    except OSError as exc:
        return _blocked_report(path, ".svg", f"{path.name}: 無法讀取 SVG 檔案 ({exc})")
    if size > MAX_SVG_BYTES:
        res["check_status"] = "unverified_warning"
        res["warnings"].append(f"{path.name}: SVG 超過 4 MB 上限 ({size} bytes)，未執行完整解析，請人工確認無佔位符殘留")
        return res
    try:
        raw = path.read_bytes()
    except OSError as exc:
        return _blocked_report(path, ".svg", f"{path.name}: 無法讀取 SVG 內容 ({exc})")
    if _XXE_SCAN_RE.search(raw):
        return _blocked_report(path, ".svg", f"{path.name}: blocked forbidden <!ENTITY or <!DOCTYPE declaration (XXE guard)")
    phs = G._find_placeholders(raw.decode("utf-8", errors="replace").splitlines())
    if phs:
        return _blocked_report(path, ".svg", f"{path.name} SVG 內含未填佔位符: {', '.join(phs)}")
    return res


def inspect_text_deliverable(path: Path) -> Dict[str, Any]:
    ext = path.suffix.lower()
    res: Dict[str, Any] = {
        "file": str(path), "ext": ext, "check_status": "passed",
        "blocked": False, "reasons": [], "warnings": [],
    }
    if ext not in _TEXT_DELIVERABLE_EXTS or not path.is_file():
        return res
    is_md_txt = ext in _TAGGED_CODE_BLOCK_EXTS
    try:
        size = path.stat().st_size
    except OSError as exc:
        return _blocked_report(path, ext, f"{path.name}: 無法讀取檔案 ({exc})")

    if size > MAX_TEXT_FILE_BYTES:
        try:
            with path.open("rb") as fh:
                head_raw = fh.read(MAX_TEXT_PARTIAL_CHUNK_BYTES)
                fh.seek(max(0, size - MAX_TEXT_PARTIAL_CHUNK_BYTES))
                tail_raw = fh.read(MAX_TEXT_PARTIAL_CHUNK_BYTES)
        except OSError as exc:
            return _blocked_report(path, ext, f"{path.name}: 無法讀取檔案 ({exc})")
        phs: List[str] = []
        for chunk_raw in (head_raw, tail_raw):
            sanitized = G.sanitize_meta_placeholder_mentions(chunk_raw.decode("utf-8", errors="replace"), allow_tagged_code_blocks=is_md_txt)
            phs.extend(G._find_placeholders(sanitized.splitlines()))
        if phs:
            return _blocked_report(path, ext, f"{path.name} 內含未填佔位符: {', '.join(dict.fromkeys(phs))}")
        res["check_status"] = "partial_scan_warning"
        res["warnings"].append(f"{path.name}: 檔案超過 2 MB 上限，僅抽檢首尾各 512 KB（已通過部分掃描，其餘區段未檢查）")
        return res

    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return _blocked_report(path, ext, f"{path.name}: 無法讀取檔案 ({exc})")
    sanitized = G.sanitize_meta_placeholder_mentions(text, allow_tagged_code_blocks=is_md_txt)
    phs = G._find_placeholders(sanitized.splitlines())
    if phs:
        return _blocked_report(path, ext, f"{path.name} 內含未填佔位符: {', '.join(phs)}")
    return res


def _wrap_file_report(fp: Path, source: str, ext: str, rep: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "file": str(fp), "source": source, "ext": ext,
        "check_status": rep.get("check_status", "passed"),
        "blocked": bool(rep.get("blocked")),
        "reasons": list(rep.get("reasons") or []),
        "warnings": list(rep.get("warnings") or []),
    }


def inspect_file_deliverable(
    fp: Path, *, source: str = "explicit",
) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]]]:
    """Dispatch single-file deliverable check; returns (file_report, optional_ooxml_report)."""
    ext = fp.suffix.lower()
    accessible = False
    try:
        if fp.exists() and fp.is_file() and not fp.is_dir():
            with fp.open("rb"):
                pass
            accessible = True
    except OSError:
        accessible = False

    if not accessible:
        if source == "explicit":
            return _wrap_file_report(fp, source, ext, _blocked_report(fp, ext, f"交付檔案不存在或無法讀取: {fp}")), None
        warn = f"自動偵測檔案已消失，未完成檢查: {fp}"
        return _wrap_file_report(fp, source, ext, {"check_status": "unverified_warning", "blocked": False, "warnings": [warn]}), None

    if ext in _OOXML_EXTS:
        rep = inspect_ooxml_deliverable(fp, source=source)
        return _wrap_file_report(fp, source, ext, rep), rep
    if ext in _LEGACY_OFFICE_EXTS:
        warn = f"舊版二進位格式 ({ext}) 無法進行內容解析，建議轉存為現代格式 (.pptx/.docx/.xlsx) 或人工確認無佔位符殘留: {fp.name}"
        return _wrap_file_report(fp, source, ext, {"check_status": "unsupported_warning", "blocked": False, "warnings": [warn]}), None
    if ext == ".pdf":
        return _wrap_file_report(fp, source, ext, inspect_pdf_deliverable(fp)), None
    if ext == ".svg":
        return _wrap_file_report(fp, source, ext, inspect_svg_deliverable(fp)), None
    if ext in _TEXT_DELIVERABLE_EXTS:
        return _wrap_file_report(fp, source, ext, inspect_text_deliverable(fp)), None
    warn = f"不支援內容掃描的檔案格式 ({ext or '無副檔名'})，請人工確認交付品質: {fp.name}"
    return _wrap_file_report(fp, source, ext, {"check_status": "unsupported_warning", "blocked": False, "warnings": [warn]}), None
