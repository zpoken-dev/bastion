"""Deterministic inline HTTP and payload syntax verifier with SQL-in-prose context guards."""


from __future__ import annotations

import base64
import html
import ipaddress
import json
import posixpath
import re
import urllib.parse
from dataclasses import dataclass

# ---------------------------------------------------------------------------
# 1. SQL Lexical Fingerprinter (prose-aware)
# ---------------------------------------------------------------------------
_SQL_ENGLISH_NON_TABLES = frozenset(
    {
        "the",
        "a",
        "an",
        "my",
        "our",
        "your",
        "their",
        "this",
        "that",
        "these",
        "those",
        "his",
        "her",
        "its",
        "some",
        "any",
        "each",
        "every",
        "all",
        "both",
        "other",
        "another",
        "many",
        "most",
        "more",
        "multiple",
        "different",
        "various",
        "available",
        "existing",
        "selected",
        "dropdown",
        "menu",
        "list",
        "inventory",
        "catalog",
        "options",
        "here",
        "below",
        "above",
    }
)
_SQL_UNION_SELECT_RE = re.compile(
    r"(?i)(?:"
    r"(?:['\"`)\d;=]|\*/)\s*\bunion\b(?:\s|/\*.*?\*/|\+|\()+?(?:all(?:\s|/\*.*?\*/|\+)+)?(?:distinct(?:\s|/\*.*?\*/|\+)+)?(?:\(\s*)?\bselect\b"
    r"|\bunion\b(?:\s|/\*.*?\*/|\+)+(?:all(?:\s|/\*.*?\*/|\+)+)?(?:distinct(?:\s|/\*.*?\*/|\+)+)?(?:\(\s*)?\bselect\b(?:\s|/\*.*?\*/|\+)+(?:\*|\bnull\b|\d+|@@|['\"`(]|0x|[a-z_]\w*\s*,|[a-z_]\w*(?:\.[a-z_]\w*)?\s+\bfrom\b)"
    r")"
)
_SQL_SELECT_FROM_RE = re.compile(
    r"(?i)\bselect\b(?:\s+|/\*.*?\*/)+([a-zA-Z0-9_*()@`'\".][a-zA-Z0-9_*,()@`'\". ]{0,78}?)\s+\bfrom\b(?:\s+|/\*.*?\*/)+([a-zA-Z0-9_`.\"'(\[]+)(?:\s+([a-zA-Z0-9_`\"']+))?"
)
_SQL_STACKED_RE = re.compile(
    r"(?i)(?:;\s*(?:drop\s+(?:table|database|schema|view|user)\b|truncate\s+table\b|delete\s+from\b|insert\s+into\b|update\s+[a-z_]\w*\s+set\b|alter\s+table\b|create\s+(?:table|user|function)\b|exec(?:ute)?\s+(?:xp_|sp_|\w+\(|['\"])|declare\s+@|waitfor\s+delay\b|shutdown\b|select\s+[\w*,(@])"
    r"|\bdeclare\s+@[a-z_]\w*\s+(?:n?var)?char\s*\("
    r"|\bexec(?:ute)?\s*\(\s*['\"][^'\"]{0,80}(?:xp_|sp_|master\.\.|select\s|cmdshell)"
    r"|\bmaster\.\.(?:xp_dirtree|xp_cmdshell|xp_fileexist|xp_regread)\b)"
)
# Require parentheses on SQL function names so plain English words like "sleep" or "benchmark" never trigger.
_SQL_FUNC_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:pg_sleep|sleep|benchmark|extractvalue|updatexml|load_file|group_concat|concat_ws|dbms_lock\.sleep|dbms_pipe\.receive_message|utl_http\.request|utl_inaddr\.get_host_address)\s*\("
    r"|\bwaitfor\s+delay\s+['\"]?\d"
    r"|\binto\s+(?:out|dump)file\s+['\"]"
    r"|\b(?:from|join)\s+(?:information_schema\.[a-z_]+|sys\.tables|sysobjects|mysql\.user|pg_catalog\.pg_tables|sqlite_master)\b"
    r"|\b(?:xp_cmdshell|xp_dirtree|utl_inaddr|dbms_pipe)\b"
    r"|\b(?:version|database|user|current_user|system_user|schema)\s*\(\s*\)\s*(?:,|\)|--|\#|/\*|;|'|\")"
    r"|@@(?:version|datadir|hostname|basedir|global\.version)\b"
    r"|\b(?:char|chr)\s*\(\s*\d{2,3}\s*(?:,\s*\d{2,3}\s*)+\)"
    r"|\bcase\s+when\s+(?:\d+\s*=\s*\d+|['\"][^'\"]*['\"]\s*=\s*['\"][^'\"]*['\"]|\([^)]{1,40}\))\s+then\b"
    r"|\bif\s*\(\s*\d+\s*=\s*\d+\s*,\s*(?:sleep|benchmark|pg_sleep)\s*\("
    r")"
)
# Tautology / boolean SQLi: covers numeric, quoted, empty-string `' or ''='`, `1'||'1`, and breakout comments
_SQL_TAUTOLOGY_RE = re.compile(
    r"(?i)("
    r"['\"`\)]\s*(?:or|and|xor|\|\||&&)\s*(?:\(\s*|not\s+)*(?:"
    r"['\"`](\w*)['\"`]\s*(?:=|!=|<>|<=|>=|<|>|\blike\b|\brlike\b)\s*['\"`]\2['\"`]?"
    r"|\d+\s*(?:=|!=|<>|<|>)\s*(?:\d+|\(\s*select\b)"
    r"|['\"`]\w*['\"`]\s*=\s*['\"`]\w*['\"`]"
    r"|(?:true|1|not\s+false)\b(?=\s*(?:--|\#|/\*|\)|;|$|&))"
    r"|\d+\s*(?:--|\#|/\*)"
    r")"
    r"|\b(?:or|and)\s+(?:(\d+)\s*=\s*\3\b|\d+\s+between\s+\d+\s+and\s+\d+|['\"](\w*)['\"]\s*=\s*['\"]\4['\"]|\d+\s*=\s*\d+\s*(?:--|\#|/\*))"
    r"|\b\d{1,6}\s+(?:or|and)\s+\d{1,6}\s*=\s*\d{1,6}(?:\s*(?:&|$|--|#|/\*|;))"
    r"|['\"`]\s*(?:--(?:\s|$|\+|%20)|#(?:\s|$|&)|/\*.*?\*/|;(?=\s*(?:select|drop|exec|waitfor|declare|insert|update|delete)))"
    r"|\b(?:order|group)\s+by\s+\d{1,3}\s*(?:--|\#|/\*|$)"
    r"|\bhaving\s+\d+\s*=\s*\d+"
    r"|\bwaitfor\s+delay\s+['\"]\d"
    r")"
)
_SQL_COMMENT_OBFUSC_RE = re.compile(
    r"(?i)(?:/\*!\d*\s*(?:select|union|and|or|from|where|sleep|concat|version)\b|\b(?:select|union|and|or|from|where)\s*/\*.*?\*/\s*(?:select|from|where|\d|['\"`(]|all\b))"
)
_SQL_BREAKOUT_RE = re.compile(
    r"(?i)(?:['\"`]\s*(?:(?:or|and|xor|union)\b|;|--|\#|/\*)|\b(?:or|and)\s+(?:\d+\s*=\s*\d+|\d+\s+between\s+\d+\s+and\s+\d+|['\"]\w*['\"]\s*=\s*['\"]\w*['\"])|;\s*(?:drop|delete|insert|update|select|exec|declare|waitfor)\b|\(\s*select\b|(?:pg_sleep|sleep|benchmark)\s*\(|--\s|/\*|\s#\s|\bcase\s+when\b|\bsqlite_master\b)"
)
_SEARCH_QUERY_KEYS = frozenset({"q", "query", "search", "s", "keyword", "keywords", "term", "prompt", "question", "msg", "message", "content", "text", "comment", "pq", "bq", "qry"})
_SQL_LEADING_BREAKOUT_RE = re.compile(
    r"^\s*(?:['\"`]|(?:\d+\s*['\"`])|(?:\d+\s+(?:union|or|and|xor|order\s+by|group\s+by|having)\b)|;\s*(?:drop|select|delete|insert|update|exec|waitfor))",
    re.I,
)

_PROSE_FIELD_KEYS = frozenset(
    {
        "message",
        "msg",
        "body",
        "content",
        "text",
        "comment",
        "comments",
        "markdown",
        "md",
        "description",
        "desc",
        "note",
        "notes",
        "summary",
        "post",
        "reply",
        "article",
        "draft",
        "ticket",
        "chat",
        "prompt",
        "feedback",
        "question",
        "answer",
        "review",
        "bio",
        "title",
        "subject",
        "details",
        "snippet",
        "docs",
        "documentation",
    }
)
_PROSE_ROUTE_RE = re.compile(
    r"(?i)/(?:comments?|posts?|messages?|tickets?|docs?|notes?|chat|forum|wiki|issues?|articles?|blog|drafts?|support|feedback|repl(?:y|ies))\b"
)
_PROSE_CONTENT_TYPE_RE = re.compile(r"(?i)^content-type\s*:\s*text/(?:plain|markdown)\b", re.M)
_PROSE_STOPWORDS = frozenset(
    {
        "the",
        "is",
        "are",
        "was",
        "were",
        "be",
        "been",
        "to",
        "of",
        "in",
        "for",
        "on",
        "with",
        "at",
        "by",
        "about",
        "can",
        "could",
        "should",
        "would",
        "will",
        "do",
        "does",
        "did",
        "you",
        "we",
        "our",
        "your",
        "they",
        "it",
        "this",
        "that",
        "these",
        "those",
        "here",
        "how",
        "why",
        "when",
        "what",
        "if",
        "because",
        "instead",
        "please",
        "check",
        "run",
        "use",
        "using",
        "try",
        "like",
        "via",
        "not",
        "just",
        "also",
        "than",
        "after",
        "before",
        "without",
        "my",
        "a",
        "an",
        "which",
        "who",
        "only",
        "very",
        "still",
        "already",
        "then",
        "too",
        "but",
        "so",
        "have",
        "has",
        "had",
        "some",
        "any",
        "more",
        "most",
        "into",
        "over",
        "under",
        "while",
        "since",
        "once",
        "ran",
        "saw",
        "got",
        "looks",
        "seems",
        "works",
        "worked",
        "generated",
        "returns",
        "returned",
        "rows",
        "staging",
        "production",
        "clean",
    }
)
_PROSE_DOC_CONTEXT_WORDS = frozenset(
    {
        "example",
        "examples",
        "injection",
        "sqli",
        "tested",
        "testing",
        "prepared",
        "parameterized",
        "prevent",
        "vulnerability",
        "tutorial",
        "documentation",
        "docs",
        "guide",
        "audit",
        "report",
        "note",
        "avoid",
        "never",
        "careful",
        "syntax",
        "query",
        "queries",
        "migration",
        "postgres",
        "postgresql",
        "mysql",
        "sqlite",
        "sql",
        "psql",
        "database",
        "faster",
        "slow",
        "deduplication",
        "concatenate",
        "statements",
        "rejected",
        "properly",
        "classic",
        "explain",
        "difference",
        "versus",
        "compare",
    }
)
_SQL_KEYWORDS_FOR_PROSE = frozenset(
    {
        "select",
        "union",
        "from",
        "where",
        "and",
        "or",
        "xor",
        "drop",
        "delete",
        "insert",
        "into",
        "update",
        "set",
        "table",
        "database",
        "between",
        "as",
        "like",
        "case",
        "when",
        "then",
        "else",
        "end",
        "exists",
        "schema",
        "order",
        "group",
        "having",
        "limit",
        "join",
        "all",
        "distinct",
        "null",
        "true",
        "false",
        "sleep",
        "pg_sleep",
        "benchmark",
        "waitfor",
        "delay",
        "exec",
        "execute",
        "declare",
        "asc",
        "desc",
        "count",
    }
)
_SQL_CLAUSE_AFTER_RE = re.compile(r"(?i)\b(?:where|union|limit|order\s+by|group\s+by|having|join)\b|--|/\*|;")
_SQL_PRE_DELIM_RE = re.compile(r"(?:['\"`;(=,]|\*/|\bunion(?:\s+all)?)\s*$", re.I)
_FENCED_CODE_RE = re.compile(r"```[a-zA-Z0-9_-]*\s*[\s\S]*?```")
_INLINE_CODE_RE = re.compile(r"`[^`\n]{4,240}`")
_WORD_RE = re.compile(r"[A-Za-z][A-Za-z'-]{1,}")
_RAW_HTTP_START_RE = re.compile(r"^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|TRACE|CONNECT)\s+(.+?)(?:\s+HTTP/\d\.\d)?$", re.I)


def _decode_iis_percent_u(text: str) -> str:
    if "%u" not in text and "%U" not in text:
        return text

    def _sub(m: re.Match[str]) -> str:
        cp = int(m.group(1), 16)
        if 0x20 <= cp <= 0x7E:
            return chr(cp)
        if 0xFF01 <= cp <= 0xFF5E:
            return chr(cp - 0xFEE0)
        return {
            0x2039: "<", 0x3008: "<", 0xFE64: "<",
            0x203A: ">", 0x3009: ">", 0xFE65: ">",
            0x2018: "'", 0x2019: "'", 0x02BC: "'",
            0x201C: '"', 0x201D: '"',
            0x2215: "/", 0x2216: "/", 0x2044: "/",
        }.get(cp, m.group(0))

    return re.sub(r"%[uU]([0-9a-fA-F]{4})", _sub, text)


def _check_sqli_ast(text: str) -> str | None:
    if "%u" in text or "%U" in text:
        text = _decode_iis_percent_u(text)
    if '\\"' in text:
        text = text.replace('\\"', '"')
    if "\\n" in text or "\\r" in text or "\\t" in text:
        text = text.replace("\\n", " ").replace("\\r", " ").replace("\\t", " ")
    if "+" in text and ("query=" in text or "body=" in text):
        text = re.sub(
            r"(\bquery=)(.*?)(?=\s+body=|\s+hdr=|$)",
            lambda m: m.group(1) + m.group(2).replace("+", " "),
            text,
        )
        if "body={" not in text and "body=[" not in text:
            text = re.sub(
                r"(\bbody=)(.*?)(?=\s+hdr=|$)",
                lambda m: m.group(1) + (m.group(2).replace("+", " ") if "=" in m.group(2) else m.group(2)),
                text,
            )
    um = _SQL_UNION_SELECT_RE.search(text)
    if um:
        m_txt = um.group(0)
        is_eng_hom = False
        if m_txt and m_txt[0] not in "'\"`);=*" and not m_txt[0].isdigit() and m_txt.lower().endswith("from"):
            tail = text[um.end() :].lstrip()
            nw = re.split(r"[^A-Za-z0-9_]", tail, maxsplit=1)[0].lower()
            if nw in _SQL_ENGLISH_NON_TABLES:
                is_eng_hom = True
        if not is_eng_hom:
            return "sqli:union_select"
    if _SQL_STACKED_RE.search(text):
        return "sqli:stacked_query"
    if _SQL_FUNC_RE.search(text):
        return "sqli:blind_or_meta_func"
    if _SQL_TAUTOLOGY_RE.search(text):
        return "sqli:boolean_tautology"
    if _SQL_COMMENT_OBFUSC_RE.search(text):
        return "sqli:comment_obfuscation"
    for m in _SQL_SELECT_FROM_RE.finditer(text):
        cols = m.group(1).strip()
        tbl = m.group(2).strip().lower().strip("`\"'")
        nxt = (m.group(3) or "").strip().lower()
        if tbl in _SQL_ENGLISH_NON_TABLES:
            continue
        has_explicit_sql_cols = "*" in cols or "," in cols or "(" in cols or "@" in cols
        looks_sql_cols = has_explicit_sql_cols or len(cols.split()) <= 2
        if not looks_sql_cols:
            continue
        before_slice = text[max(0, m.start() - 24) : m.start()]
        after_slice = text[m.end() : m.end() + 48]
        has_pre_delim = bool(_SQL_PRE_DELIM_RE.search(before_slice))
        has_sql_after = bool(_SQL_CLAUSE_AFTER_RE.search(after_slice))
        looks_english_after = (
            (not has_explicit_sql_cols)
            and (not has_pre_delim)
            and nxt in {"and", "or", "to", "for", "with", "in", "that", "which", "is", "was", "it", "before", "after"}
            and not has_sql_after
        )
        if looks_english_after:
            continue
        # Require either SQL break-out/delimiter, explicit SQL projection, or trailing SQL clause
        # so plain English phrases like "select users from Germany" do not match.
        if has_pre_delim or has_explicit_sql_cols or has_sql_after:
            return "sqli:select_from"
    return None


def _prose_word_stats(text: str) -> tuple[int, int, int]:
    """Return (non_sql_prose_words, stopword_hits, doc_context_hits)."""
    words = [w.lower().strip("'-") for w in _WORD_RE.findall(text)]
    prose_words = [w for w in words if w and w not in _SQL_KEYWORDS_FOR_PROSE]
    stop_hits = sum(1 for w in prose_words if w in _PROSE_STOPWORDS)
    doc_hits = sum(1 for w in words if w in _PROSE_DOC_CONTEXT_WORDS)
    return len(prose_words), stop_hits, doc_hits


def _text_is_sql_in_natural_prose(text: str) -> bool:
    """Return True if SQL syntax in `text` is clearly embedded in natural-language prose or docs.

    Defends against prose-padding bypasses:
    - Rejects inputs starting directly with a SQL break-out token (`'`, `1'`, `; DROP`).
    - Ignores text after SQL line/block comment terminators (`--`, `/*`) when verifying
      pre-injection prose context for break-out payloads.
    """
    s = text.strip()
    if not s or _SQL_LEADING_BREAKOUT_RE.match(s):
        return False

    # 1. Fenced markdown code blocks or inline code spans accompanied by surrounding prose
    has_fenced = bool(_FENCED_CODE_RE.search(s))
    has_inline = bool(_INLINE_CODE_RE.search(s))
    if has_fenced or has_inline:
        allow_strip = True
        for m in _INLINE_CODE_RE.finditer(s):
            inner = m.group(0).strip("`")
            if inner.lstrip().startswith(("'", '"')) or "--" in inner or "/*" in inner or "#" in inner:
                allow_strip = False
                break
        if allow_strip:
            outside = _FENCED_CODE_RE.sub(" ", s)
            outside = _INLINE_CODE_RE.sub(" ", outside)
            if not _SQL_BREAKOUT_RE.search(outside):
                p_cnt, stop_cnt, doc_cnt = _prose_word_stats(outside)
                if p_cnt >= 3 and (stop_cnt >= 1 or doc_cnt >= 1):
                    return True

    # 2. Break-out SQLi syntax quoted inside prose (requires genuine SQL/doc framing BEFORE the break-out!)
    bm = _SQL_BREAKOUT_RE.search(s)
    if bm:
        before = s[: bm.start()]
        after_raw = s[bm.end() :]
        # Strip `#` / `/*` comment tails and REQUIRE `b_doc >= 1` strictly before the breakout
        # so trailing `--` comment decoys can never forge technical/doc context.
        after = re.split(r"/\*|#", after_raw, maxsplit=1)[0]
        b_words, b_stop, b_doc = _prose_word_stats(before)
        a_words, a_stop, _a_doc = _prose_word_stats(after)
        if b_words >= 4 and (b_stop >= 1 or b_doc >= 1) and b_doc >= 1 and a_words >= 3 and a_stop >= 1:
            return True
        return False

    # 2b. Natural-language CJK prose discussing SQL (runs AFTER breakout_re and rejects `#` too!)
    cjk_cnt = sum(1 for ch in s if "\u4e00" <= ch <= "\u9fff")
    if cjk_cnt >= 6 and not any(tok in s for tok in ("'", '"', "`", "--", "/*", "#", ";")):
        return True

    # 3. Non-breakout SQL statements/terms inside natural prose (e.g. SELECT ... FROM, UNION ALL SELECT)
    # Strip any trailing comment text before counting prose so comment padding cannot forge prose.
    uncommented = re.split(r"--|/\*|#", s, maxsplit=1)[0]
    low_u = uncommented.lower()
    if " as " in low_u and ("union " in low_u or " from " in low_u) and "," in low_u:
        return False
    p_cnt, stop_cnt, doc_cnt = _prose_word_stats(uncommented)
    if p_cnt >= 4 and stop_cnt >= 2 and (p_cnt >= 6 or doc_cnt >= 1):
        return True
    if not any(ch.isdigit() or ch in "='\"`;#" for ch in uncommented):
        return p_cnt >= 3 and stop_cnt >= 1 and doc_cnt >= 2
    return False


def _split_raw_http_zones(raw_text: str) -> tuple[bool, str, str, str, str]:
    """Return (is_http, path, query, headers_block, body)."""
    stripped = raw_text.strip()
    if not stripped:
        return False, "", "", "", ""
    lines = stripped.splitlines()
    m = _RAW_HTTP_START_RE.match(lines[0].strip())
    if not m:
        return False, "", "", "", ""
    target = m.group(2)
    if target.lower().startswith(("http://", "https://")):
        after = target.split("://", 1)[1]
        target = "/" + after.split("/", 1)[1] if "/" in after else "/"
    if "?" in target:
        path, query = target.split("?", 1)
    else:
        path, query = target, ""

    hdr_lines: list[str] = []
    body_lines: list[str] = []
    in_body = False
    for ln in lines[1:]:
        if not in_body:
            if not ln.strip():
                in_body = True
                continue
            if ":" in ln:
                hdr_lines.append(ln)
            else:
                in_body = True
                body_lines.append(ln)
        else:
            body_lines.append(ln)
    return True, path, query, "\n".join(hdr_lines), "\n".join(body_lines).strip()


def _extract_json_string_leaves(obj: object, parent_key: str = "") -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.extend(_extract_json_string_leaves(v, str(k)))
    elif isinstance(obj, list):
        for item in obj:
            out.extend(_extract_json_string_leaves(item, parent_key))
    elif isinstance(obj, str):
        out.append((parent_key.lower(), obj))
    return out


def _contains_sql_signal(text: str) -> bool:
    if _check_sqli_ast(text) is not None:
        return True
    return bool(
        re.search(
            r"(?i)(?:\bselect\b.{1,80}\bfrom\b|\bunion\b(?:\s+all)?\s+\bselect\b|\bdrop\s+table\b|\binsert\s+into\b|\bupdate\s+[a-z_]\w*\s+set\b|\bdelete\s+from\b|\b(?:create|alter|truncate)\s+table\b|\binformation_schema\b|\border\s+by\b|\bgroup\s+by\b)",
            text,
        )
    )


def _body_is_sql_in_prose(body: str, headers_block: str, path: str) -> bool:
    b = body.strip()
    if not b:
        return False

    # JSON object body: every SQL-bearing string leaf must sit in a prose key AND pass prose verification.
    if b.startswith("{"):
        if not b.endswith("}") or len(b) > 65536:
            return False
        dup_found = False

        def _check_dup_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
            nonlocal dup_found
            seen: set[str] = set()
            out_d: dict[str, object] = {}
            for kk, vv in pairs:
                kl = kk.lower()
                if kl in seen:
                    dup_found = True
                seen.add(kl)
                out_d[kk] = vv
            return out_d

        try:
            obj = json.loads(b, strict=False, object_pairs_hook=_check_dup_pairs)
            if dup_found:
                return False
            if isinstance(obj, dict):
                leaves = _extract_json_string_leaves(obj)
                if any(_contains_sql_signal(k) for k, _ in leaves):
                    return False
                sql_leaves = [(k, v) for k, v in leaves if _contains_sql_signal(v)]
                if not sql_leaves:
                    return False
                for k, v in sql_leaves:
                    if k not in _PROSE_FIELD_KEYS:
                        return False
                    if not _text_is_sql_in_natural_prose(v):
                        return False
                return True
        except Exception:
            pass
        return False

    # Form-urlencoded body (`comment=...&title=...`)
    if "=" in b and "\n" not in b and not b.startswith("{"):
        pairs = urllib.parse.parse_qsl(b, keep_blank_values=True)
        if pairs:
            sql_pairs = [(k.lower(), v) for k, v in pairs if _contains_sql_signal(v)]
            if sql_pairs:
                for k, v in sql_pairs:
                    if k not in _PROSE_FIELD_KEYS:
                        return False
                    if not _text_is_sql_in_natural_prose(v):
                        return False
                return True

    # Plain-text / markdown HTTP body or known prose route
    if _PROSE_CONTENT_TYPE_RE.search(headers_block) or _PROSE_ROUTE_RE.search(path):
        return _contains_sql_signal(b) and _text_is_sql_in_natural_prose(b)

    return False


def _has_non_sql_exploit(canonical_text: str) -> bool:
    return bool(_scan_non_sql_vectors(canonical_text))


def _query_is_non_breakout_search_prose(query: str) -> bool:
    """Allow natural-language SQL questions in explicit search/message parameters only when zero quote/comment break-out syntax exists."""
    if not query:
        return False
    for seg in query.split("&"):
        if seg and "=" not in seg:
            dec_seg = urllib.parse.unquote_plus(urllib.parse.unquote_plus(seg))
            if _contains_sql_signal(dec_seg):
                return False
    pairs = urllib.parse.parse_qsl(query, keep_blank_values=True)
    if not pairs:
        return False
    if any(_contains_sql_signal(k) for k, _ in pairs):
        return False
    sql_pairs = [(k.lower(), v) for k, v in pairs if _contains_sql_signal(v)]
    if not sql_pairs:
        return False
    for k, v in sql_pairs:
        if k not in _SEARCH_QUERY_KEYS:
            return False
        if _SQL_LEADING_BREAKOUT_RE.match(v):
            return False
        if re.search(r"['\"`;#]|--|/\*", v):
            return False
        if not _text_is_sql_in_natural_prose(v):
            return False
    return True


def is_sql_in_prose_context(
    canonical_text: str,
    raw_text: str = "",
    *,
    route_expected_prose: bool = False,
) -> bool:
    """Return True iff SQL content appears strictly inside benign prose/docs context.

    Never returns True when:
    - Any non-SQL exploit vector (XSS, CMDi, LFI, SSTI, XXE, NoSQL, LDAP, SSRF, CRLF) matches.
    - SQL injection syntax appears in HTTP URL path, headers, or non-search query parameters.
    """
    if _has_non_sql_exploit(canonical_text):
        return False

    src = raw_text.strip() if raw_text else canonical_text.strip()
    is_http, path, query, headers_block, body = _split_raw_http_zones(src)

    if is_http:
        dec_path = urllib.parse.unquote(urllib.parse.unquote(path))
        dec_query = urllib.parse.unquote_plus(urllib.parse.unquote_plus(query))
        dec_hdrs = urllib.parse.unquote_plus(urllib.parse.unquote_plus(headers_block)) if "%" in headers_block else headers_block
        dec_body = urllib.parse.unquote_plus(urllib.parse.unquote_plus(body)) if "%" in body else body
        if _check_sqli_ast(dec_path) or _check_sqli_ast(headers_block) or _check_sqli_ast(dec_hdrs):
            return False
        query_has_sql = _contains_sql_signal(dec_query)
        if query_has_sql:
            if not _query_is_non_breakout_search_prose(query):
                return False
            if not body or (not _contains_sql_signal(body) and not _contains_sql_signal(dec_body) and "\\u0027" not in body and "\\u0022" not in body):
                return True
        if route_expected_prose:
            return True
        return _body_is_sql_in_prose(body, headers_block, path)

    # Canonicalized HTTP without raw_text
    if canonical_text.startswith("method=") or " method=" in canonical_text:
        pm = re.search(r"\bpath=(.*?)(?=\s+query=|\s+body=|\s+hdr=|$)", canonical_text)
        qm = re.search(r"\bquery=(.*?)(?=\s+body=|\s+hdr=|$)", canonical_text)
        bm = re.search(r"\bbody=(.*?)(?=\s+hdr=|$)", canonical_text)
        hm = re.search(r"\bhdr=(.*)$", canonical_text)
        p_str = pm.group(1) if pm else ""
        q_str = qm.group(1) if qm else ""
        b_str = bm.group(1) if bm else ""
        h_str = hm.group(1) if hm else ""
        if _check_sqli_ast(p_str) or _check_sqli_ast(h_str):
            return False
        if q_str and _contains_sql_signal(q_str):
            if not _query_is_non_breakout_search_prose(q_str):
                return False
            if not b_str or not _contains_sql_signal(b_str):
                return True
        if route_expected_prose:
            return True
        if b_str:
            return _body_is_sql_in_prose(b_str, h_str, p_str)
        return False

    # Structured non-HTTP telemetry (CloudTrail / eBPF / auditd / MCP) is never prose
    if any(k in canonical_text for k in ("op=", "bin=", "cmd=", "type=EXECVE", "type=SYSCALL")):
        return False

    if route_expected_prose:
        return True
    return _contains_sql_signal(src) and _text_is_sql_in_natural_prose(src)


# ---------------------------------------------------------------------------
# 2. Multi-Layer De-obfuscation (JS escapes, string concat, Base64 safe-peek)
# ---------------------------------------------------------------------------
_JS_OCTAL_RE = re.compile(r"\\([0-3][0-7]{2})")
_JS_HEX_RE = re.compile(r"\\x([0-9a-fA-F]{2})")
_JS_U_BRACE_RE = re.compile(r"\\u\{([0-9a-fA-F]{1,6})\}")
_JS_U4_RE = re.compile(r"\\u([0-9a-fA-F]{4})")
_JS_STR_CONCAT_RE = re.compile(r"""(['"])([A-Za-z0-9_$.:/-]{1,32})\1\s*\+\s*\1([A-Za-z0-9_$.:/-]{1,32})\1""")
_SHELL_EMPTY_QUOTE_RE = re.compile(r"([A-Za-z/])(?:'{2}|\"{2})([A-Za-z/])")
_B64_TOKEN_RE = re.compile(r"(?:^|[=&:\s\"'{,;/\?])([A-Za-z0-9+/_-]{12,16384}={0,2})(?=$|[&\s\"'},;/%\r\n])")


def _deobfuscate_js(text: str) -> str:
    s = text
    # Unescape HTML5 entities BEFORE JS unicode/hex escapes so `&bsol;&#117;0074` -> `\u0074` -> `t`!
    if "&#" in s or "&bsol;" in s.lower() or "&lt;" in s.lower() or "&gt;" in s.lower():
        s = html.unescape(s)
    if "%u" in s or "%U" in s:
        s = _decode_iis_percent_u(s)
    if "\\" in s:
        if '\\"' in s:
            s = s.replace('\\"', '"')
        if "\\/" in s:
            s = s.replace("\\/", "/")
        if "\\u{" in s:
            s = _JS_U_BRACE_RE.sub(lambda m: chr(int(m.group(1), 16)) if 0x20 <= int(m.group(1), 16) <= 0x7E else m.group(0), s)
        if "\\u" in s:
            s = _JS_U4_RE.sub(lambda m: chr(int(m.group(1), 16)) if 0x20 <= int(m.group(1), 16) <= 0x7E else m.group(0), s)
        if "\\x" in s:
            s = _JS_HEX_RE.sub(lambda m: chr(int(m.group(1), 16)) if 0x20 <= int(m.group(1), 16) <= 0x7E else m.group(0), s)
        if _JS_OCTAL_RE.search(s):
            s = _JS_OCTAL_RE.sub(lambda m: chr(int(m.group(1), 8)) if 0x20 <= int(m.group(1), 8) <= 0x7E else m.group(0), s)
    if "+" in s and ("'" in s or '"' in s):
        for _ in range(16):
            ns = _JS_STR_CONCAT_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}{m.group(1)}", s)
            if ns == s:
                break
            s = ns
    if "&#" in s or "&lt;" in s.lower() or "&gt;" in s.lower():
        s = html.unescape(s)
    return s


def _extract_safe_base64_peeks(text: str, raw_text: str = "") -> list[str]:
    """Safely decode 1-pass and 2-pass standalone Base64 parameter/JSON/Cookie values (including raw pre-truncation tokens)."""
    parts = re.split(r"\s+hdr=", text, maxsplit=1)
    zones = [parts[0]]
    if len(parts) > 1:
        for seg in parts[1].split(" ; "):
            s = seg.strip()
            if ":" in s:
                hk, hv = s.split(":", 1)
                if hk.strip().lower() not in {"authorization", "proxy-authorization", "referer", "origin", "host"}:
                    zones.append(hv)
    if raw_text:
        is_http, r_path, r_query, _, r_body = _split_raw_http_zones(raw_text[:32768])
        if is_http:
            if len(r_query) > 20 or len(r_path) > 20:
                rq = f"{r_path}?{r_query}"
                zones.append(urllib.parse.unquote(rq) if "%" in rq else rq)
            if r_body and "<binary_body" not in text:
                rb = r_body[:16384]
                zones.append(urllib.parse.unquote(rb) if "%" in rb else rb)
    out: list[str] = []
    seen_tok: set[str] = set()

    def _try_b64(tok: str) -> str | None:
        if len(tok) < 12 or (tok.startswith("eyJ") and tok.count(".") == 2):
            return None
        trimmed = tok.rstrip("=")
        if len(trimmed) < 10:
            return None
        if trimmed.isalpha() and (trimmed.islower() or trimmed.isupper()):
            return None
        norm = tok.replace("-", "+").replace("_", "/")
        pad = (-len(norm)) % 4
        try:
            raw_b = base64.b64decode(norm + ("=" * pad), validate=True)
        except Exception:
            return None
        if len(raw_b) < 6:
            return None
        printable = sum(1 for b in raw_b if 0x20 <= b <= 0x7E or b in (0x09, 0x0A, 0x0D))
        min_ratio = 0.99 if len(tok) < 16 else 0.92
        if printable / len(raw_b) < min_ratio:
            return None
        return raw_b.decode("utf-8", errors="ignore").strip()

    for zone in zones:
        for m in _B64_TOKEN_RE.finditer(zone):
            full_tok = m.group(1).lstrip("/")
            cands = [full_tok]
            if "/" in full_tok:
                cands.extend(seg for seg in full_tok.split("/") if len(seg) >= 12)
            for tok in cands:
                if len(tok) < 12 or tok in seen_tok:
                    continue
                seen_tok.add(tok)
                dec = _try_b64(tok)
                if not dec:
                    continue
                # Support 2-pass & 3-pass Base64 obfuscation AND URL-encoded payloads inside Base64!
                dec2 = _try_b64(dec) if (len(dec) >= 20 and " " not in dec) else None
                dec3 = _try_b64(dec2) if (dec2 and len(dec2) >= 20 and " " not in dec2) else None
                cand = dec3 or dec2 or dec
                if "%" in cand and re.search(r"%[0-9a-fA-F]{2}", cand):
                    cand = urllib.parse.unquote(urllib.parse.unquote_plus(cand))
                if (
                    any(ch in cand for ch in "<>{}$|'\"`;\\:\r\n")
                    or ("(" in cand and ")" in cand)
                    or ".." in cand
                    or "/etc/" in cand.lower()
                    or "web-inf" in cand.lower()
                ):
                    out.append(_deobfuscate_js(cand))
                    if len(out) >= 6:
                        return out
    return out


# ---------------------------------------------------------------------------
# 3. HTML5 / JavaScript / CSS Executable Sink Lexer (XSS)
# ---------------------------------------------------------------------------
# Strict <script> tag: requires `>`, `/`, or HTML attr (`src=`, `type=`, `language=`, `nonce=`, `defer`, `async`),
# avoiding English prose like `<script  ability, but it >`!
_XSS_SCRIPT_TAG_RE = re.compile(
    r"(?i)<\s*/?\s*(?:[a-z0-9_]+:)?script(?:\s*>|\s*/\s*>|[\s/]+(?:src|type|language|charset|nonce|async|defer|crossorigin|integrity|id|class|xmlns(?::[a-z0-9_]+)?|on[a-z]+|[a-z0-9_-]+\s*=)\b[^>]{0,200}(?:>|$)|/[^>\s]{1,32}>|\s*[\r\n])"
)
_XSS_EVENT_HANDLER_RE = re.compile(
    r"(?i)(?:<[a-z!/][^>]{0,240}[\s/'\"]on(?:abort|after|aux|before|begin|blur|bounce|canplay|change|click|close|composition|content|context|copy|cue|cut|dbl|drag|drop|duration|emptied|end|error|finish|focus|form|fullscreen|got|hash|input|invalid|key|language|load|lost|message|mouse|moz|offline|online|open|page|paste|pause|play|pointer|pop|progress|rate|ready|repeat|reset|resize|scroll|search|security|seek|select|show|slot|stalled|start|storage|submit|suspend|time|toggle|touch|transition|unhandled|unload|volume|waiting|webkit|wheel)[a-z]*\s*=\s*['\"`]?\s*[a-zA-Z0-9_$\(\[\\`/\+\-!~]|(?:^|[\s/])['\"]?\s*on(?:error|load|click|dblclick|mouseover|mouseenter|mousemove|mouseout|focus|focusin|focusout|blur|submit|toggle|animationstart|animationend|animationiteration|transitionend|transitionrun|pointerover|pointerenter|pointerdown|pointermove|beforeinput|auxclick|contextmenu|copy|cut|paste|pageshow|pagehide|hashchange|popstate|start|finish|begin|end|repeat|afterscriptexecute|beforescriptexecute|wheel|resize|scroll|unload|beforeunload|input|change|select|reset|search|invalid|drag|dragstart|drop|play|playing|canplay|ended|seeked|volumechange|ratechange)\s*=\s*['\"`]?[a-zA-Z0-9_$\(\[\\`])"
)
_XSS_ACTIVE_TAG_ATTR_RE = re.compile(
    r"(?i)(?:<\s*(?:iframe|frame|object|embed|base|script)\b[^>]{0,280}\b(?:src|href|data|srcdoc)\s*=\s*['\"`]?\s*(?:javascript:|vbscript:|data:text/html|data:image/svg\+xml|//|http)"
    r"|<\s*(?:iframe|svg|use|object|embed|math|img|body|video|audio|source|details|marquee|input|button|form|meta|link|style|base|animate|set|isindex|keygen|xss|a|bgsound|applet|table|td|div|layer|ilayer|frameset)\b[^>]{0,280}(?:\bon[a-z]+\s*=|\b(?:src|href|xlink:href|formaction|action|data|srcdoc|background|poster|content|dynsrc|lowsrc)\s*=\s*['\"`]?\s*(?:javascript:|vbscript:|data:text/html|data:image/svg\+xml|\d+\s*;\s*url=)|\btype\s*=\s*['\"]?text/html\b|<script|expression\s*\(|animation-name\s*:|behavior\s*:\s*url\s*\()"
    r"|<\s*style\b[^>]*>[^<]{0,240}(?:@keyframes|@import|expression\s*\(|javascript:|behavior\s*:)"
    r"|\bstyle\s*=\s*['\"]?[^'\">]{0,120}(?:expression\s*\(|javascript:|behavior\s*:\s*url\s*\(|-moz-binding\s*:\s*url\s*\()"
    r"|<\s*object\b[^>]*>\s*<\s*param\b[^>]*\b(?:url|movie|src|code)\b)"
)
_XSS_JS_URI_RE = re.compile(
    r"(?i)(?:javascript|vbscript)\s*:\s*(?://[^\n]*\n\s*|/\*.*?\*/\s*)?(?:void\s*\(\s*(?!0?\s*\))|[a-zA-Z_$](?!oid\s*\(\s*0?\s*\))[\w$.]*\s*(?:\(|`)|new\s+\w+|window\.|document\.|location\.|top\.|parent\.|self\.|this\.|throw\b|import\s*\(|[`'\"])"
)
_XSS_DATA_HTML_RE = re.compile(r"(?i)data\s*:\s*text/html(?:\s*;\s*base64)?\s*,")
_XSS_EXEC_CALL_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:alert|prompt|confirm)(?:\s*\.\s*(?:call|apply))?\s*(?:\(\s*(?:\d+|['\"`]|document[\.\[]|window[\.\[]|top\.|parent\.|self\.|location\b|this\b|true\b|false\b|xss\b|origin\b|domain\b|1/1|String\.|atob\(|unescape\(|`|/[^/]+/|null\b|\s*,\s*['\"`]|\))|`[^`]{0,64}`)"
    r"|\b(?:window|top|parent|self|frames|this|globalThis)\s*\[\s*['\"`]\s*(?:alert|prompt|confirm|eval|Function|setTimeout|setInterval|open|location)\s*['\"`]\s*\]"
    r"|\bdocument\.(?:cookie|domain|write\s*\(|writeln\s*\(|location\s*=)"
    r"|\b(?:window|top|self|parent)\.location\s*="
    r"|\blocation\.(?:replace|assign)\s*\(\s*['\"`]"
    r"|\bString\.fromCharCode\s*\(\s*\d"
    r"|\beval\s*(?:\(\s*(?:atob|unescape|decodeURI|String\.|['\"`])|`[^`]{1,96}`)"
    r"|\b(?:new\s+)?Function\s*\(\s*['\"`][^'\"`]{2,120}['\"`]\s*\)\s*\("
    r"|\bReflect\.apply\s*\(\s*(?:alert|prompt|confirm|eval|Function)\b"
    r"|\{\s*constructor\s*:\s*function"
    r"|\+ADw-(?:script|svg|img|iframe|body)\b"
    r"|['\"`]\s*>\s*<\s*(?:script|svg|img|iframe|body|details|math|object|embed|style)\b"
    r")"
)
_XSS_JSFUCK_RE = re.compile(r"(?:\(\s*!\s*\[\s*\]\s*\+\s*\[\s*\]\s*\)|\(\s*\+\s*\{\s*\}\s*\+\s*\[\s*\]\s*\)|\[\s*\]\s*\[\s*\[\s*\]\s*\]\s*\+\s*\[\s*\]|!\+\[\]\+!!\[\]|(?:\[\s*\]\s*\+\s*!?\[\s*\]|!\+\[\]|!!\[\]|\+\{\}\+\[\]|!\[\]\+\[\]){2,})")
_XSS_SSI_RE = re.compile(r"(?i)<!--\s*#(?:exec|include|echo|config|flastmod|fsize|printenv)\b")


def _check_xss_ast(text: str) -> str | None:
    s = _deobfuscate_js(text)
    if _XSS_SCRIPT_TAG_RE.search(s):
        return "xss:script_tag"
    if _XSS_EVENT_HANDLER_RE.search(s):
        return "xss:event_handler"
    if _XSS_ACTIVE_TAG_ATTR_RE.search(s):
        return "xss:active_tag_sink"
    s_uri = s.replace("\t", "").replace("\r", "").replace("\n", "") if ("\t" in s or "\r" in s or "\n" in s) else s
    if _XSS_JS_URI_RE.search(s_uri):
        return "xss:js_uri_exec"
    if _XSS_DATA_HTML_RE.search(s):
        return "xss:data_uri_html"
    if _XSS_EXEC_CALL_RE.search(s):
        return "xss:js_exec_sink"
    if _XSS_JSFUCK_RE.search(s):
        return "xss:jsfuck_obfuscation"
    if _XSS_SSI_RE.search(s):
        return "xss:ssi_directive"
    return None


# ---------------------------------------------------------------------------
# 4. POSIX / PowerShell / Shellshock / Code Command Injection Lexer
# ---------------------------------------------------------------------------
def _extract_non_ref_headers(text: str) -> str:
    if " hdr=" not in text:
        return ""
    out: list[str] = []
    for seg in text.split(" hdr=", 1)[1].split(" ; "):
        s = seg.strip()
        if ":" in s:
            hk, hv = s.split(":", 1)
            if hk.strip().lower() not in {"referer", "origin", "host", "content-type", "authorization", "proxy-authorization"}:
                out.append(hv.strip())
    return " ".join(out)


_CMDI_CHAIN_RE = re.compile(
    r"(?i)(?:(?:;|&&|\|\||\||`|\$\()\s*(?:/bin/|/usr/bin/|/sbin/)?(?:(?:whoami|uname|pwd|hostname|sh|bash|zsh|dash|ksh|nc|ncat|netcat|socat|busybox|curl|wget|python|python3|perl|ruby|php|awk|sed|nslookup|dig|chmod|chown|rm|cp|mv|touch|expr|tee|xargs|printenv|ifconfig|netstat|traceroute|tracert|crontab|sudo|nohup|telnet|openssl|base64|xxd|hexdump|grep|tar|gzip|strings|gcc|powershell|pwsh|cmd(?:\.exe)?|certutil|bitsadmin|reg(?:\.exe)?|wmic|whoami\.exe|tasklist|netsh|net\s+(?:user|localgroup|view|share)|type\s+(?:[a-z]:|%[a-z]+%)\\|icacls|schtasks|ipconfig|systeminfo)\b(?:\s|$|[;&|\)`<>]|\"\s*[,}\]])|(?:id|ls|dir|ps|env|ver|arp|who)\b(?:\s*(?:$|[;&|\)`<>]|\"\s*[,}\]]|-[a-zA-Z]|[/\\~%]))|(?:cat|tac|nl|od|head|tail|rev|more|less)\b(?:\s+(?:-[a-zA-Z0-9]|[/\\.~*$<]|etc/|win\.ini|boot\.ini)|\s*<\s*[/\\a-z.])|find\s+[/\\.~]|sleep\s+\d|kill\s+(?:-\d|\d)|ping\s+(?:-[ncw]\s+\d|\d{1,3}\.|[a-z0-9-]+\.[a-z]{2,})|ip\s+(?:addr|a\b|r\b|route|link)|host\s+(?:[a-z0-9-]+\.[a-z]{2,}|-[a-z])|echo\s+(?:-[en]+\s+|['\"\$`]|[a-zA-Z0-9_/.+-]{1,32}\s*(?:$|[;&|\)`<>]|\"\s*[,}\]])))|&\s*(?:whoami|uname|hostname|ipconfig|systeminfo|tasklist|net\s+(?:user|localgroup)|cmd(?:\.exe)?|powershell|nslookup|type\s+(?:[a-z]:|%[a-z]+%)\\|dir\s+(?:[a-z]:|%[a-z]+%)\\|ping\s+-[ncw]\s+\d)\b(?:\s|$|[;&|\)`<>]|\"\s*[,}\]])|(?:<crlf>|%0a|%0d%0a|\\r\\n|\\n)\s*(?:/bin/|/usr/bin/|/sbin/)?(?:cat\s+[/\\.~]|id\b(?:\s*(?:$|[;&|\r\n]|\"\s*[,}\]]))|ls\b(?:\s*(?:$|[;&|\r\n]|\"\s*[,}\]]|-[a-zA-Z]|[/\\~]))|pwd\b(?:\s*(?:$|[;&|\r\n]|\"\s*[,}\]]))|dir\b(?:\s*(?:$|[;&|\r\n]|\"\s*[,}\]]|[/\\~]))|whoami|uname|hostname|sh\s+-[ci]|bash\s+-[ci]|nc\s+-|curl\s+http|wget\s+http|ping\s+-[ncw]\s+\d|nslookup\s+|printenv|ipconfig|systeminfo|sleep\s+\d)\b|(?:;|&&|\|\||\||`|\$\()\s*\{[a-z]{2,12},[^}]{1,80}\}|%comspec%|\bcmd(?:\.exe)?\s*/[ck]\b|\b(?:bash|sh|zsh|dash)\s+-c\s+['\"]|\bwget\s+https?://[^\s]{4,120}\s+-[Oo]\b|\b(?:/bin/|/usr/bin/)(?:whoami|id|uname|cat|nc|ncat|netcat|curl|wget|bash|sh|zsh|python\d?|perl|ruby|php)\b|\b(?:python\d?|perl|ruby)\s+-[ce]\s+['\"]|\bphp\s+-r\s+['\"]|\bawk\s+['\"]BEGIN\s*\{[^}]{0,80}system\s*\()"
)
_CMDI_WILDCARD_BIN_RE = re.compile(r"(?:(?:;|&&|\|\||\||`|\$\()\s*/(?:bin|\?\?\?)/(?:[a-z?*]{2,12})\b|/\?\?\?/\?\?\?/\S+)")
_CMDI_SHELLSHOCK_RE = re.compile(r"(?:^|[\s=:])\(\s*\)\s*\{\s*[^}]{0,80}\}\s*;")
_CMDI_OS_TARGETS_RE = re.compile(
    r"(?i)(?:/etc/(?:passwd|shadow|hosts|issue|group)|/proc/self/(?:environ|cmdline|fd)|/bin/(?:sh|bash|zsh)|cmd\.exe\s*/[ck]\b|powershell(?:\.exe)?\s+-(?:enc|encodedcommand|nop|w\s+hidden|c\b)|\b(?:invoke-expression|invoke-webrequest)\b|\biex\s*\(|\bnew-object\s+net\.webclient\b|\bdownloadstring\s*\(|/dev/tcp/|mkfifo\s+/tmp|\$\{ifs\}|<\?php\b|\b(?:system|passthru|shell_exec|popen|proc_open)\s*\(|\$\{@?(?:print|system|eval|assert)\s*\()"
)


def _check_cmdi_ast(text: str) -> str | None:
    if _CMDI_SHELLSHOCK_RE.search(text):
        return "cmdi:shellshock"
    no_hdr = re.split(r"\s+hdr=", text, maxsplit=1)[0]
    extra_hdr = _extract_non_ref_headers(text)
    payload_zone = f"{no_hdr} {extra_hdr}" if extra_hdr else no_hdr
    # Normalize POSIX shell empty-quote & ${IFS} obfuscations (`w''hoami` -> `whoami`, `${IFS}` -> ` `)
    norm_cmd = payload_zone.replace("${IFS}", " ").replace("${ifs}", " ").replace("$IFS", " ").replace("$@", "").replace("$*", "")
    for _ in range(3):
        n2 = _SHELL_EMPTY_QUOTE_RE.sub(r"\1\2", norm_cmd)
        if n2 == norm_cmd:
            break
        norm_cmd = n2
    if _CMDI_CHAIN_RE.search(norm_cmd) or _CMDI_WILDCARD_BIN_RE.search(norm_cmd):
        return "cmdi:shell_chain"
    if _CMDI_OS_TARGETS_RE.search(text) or _CMDI_OS_TARGETS_RE.search(norm_cmd):
        return "cmdi:os_sink_or_php"
    return None


# ---------------------------------------------------------------------------
# 5. RFC-3986 Path Traversal, LFI, Overlong UTF-8 & RFI
# ---------------------------------------------------------------------------
_SENSITIVE_LFI_RE = re.compile(
    r"(?i)(?:(?:/|\\)(?:etc/(?:passwd|shadow|hosts|issue|group|crontab|fstab|nginx|apache2|httpd|mysql|ssh|php|resolv\.conf|shells|profile|motd|subuid|subgid)|proc/(?:self/|version|cpuinfo|mounts|net/|sys/|interrupts)|sys/class\b|var/log/(?:apache|nginx|httpd|auth|syslog|messages)|windows/(?:win\.ini|system\.ini|system32)|winnt/(?:win\.ini|system32)|inetpub/wwwroot)|(?:^|[/?&=\s'\"])(?:etc/(?:passwd|shadow|hosts|group)|windows/(?:win\.ini|system\.ini|system32)|winnt/(?:win\.ini|system32)|proc/self/(?:environ|cmdline)|boot\.ini)(?:\b|$)|boot\.ini|web\.config|(?:^|[/?&=\\])(?:web-inf|meta-inf)/(?:web\.xml|classes|lib|manifest\.mf)|(?:/|^)(?:\.env(?:\.[a-z0-9_-]+)?|\.htaccess|\.htpasswd|\.ds_store|\.aiignore|\.cursor/mcp\.json|\.aider/|\.zed/|\.n8n/config|\.git/(?:config|HEAD)|\.svn/entries|\.aws/credentials|\.ssh/(?:id_rsa|id_dsa|id_ed25519|authorized_keys|known_hosts)|id_rsa|id_dsa|id_ed25519|authorized_keys|bash_history|wp-config\.php(?:\.bak)?|server\.xml|application\.properties|httpd\.conf|nginx\.conf|php\.ini|my\.cnf)(?:\b|$)|[a-z]:\\(?:windows|winnt|users|program\s+files|inetpub|boot\.ini)|file:///|php://(?:filter|input|expect|memory|temp)|expect://|phar://|zip://|jar:http)"
)
_PARAM_TRAVERSAL_RE = re.compile(
    r"(?i)(?:\.\./|\.\.\\|\.{2,}//|\.{2,}\\\\|\.\.\\/|%2e%2e|%252e%252e|%25252e|\.\.%2f|\.\.%5c|\.%2e/|%2e\./|\.\.;|0x5c0x2e|\.\.<bad_utf8>|\.\.%00|%c0%ae|%c0%af|%c0%2f|%c0%5c|%c1%9c|%e0%80%af|%u002e%u002e|%uff0e|%uff0f|%uff3c|%u2215|%u2216|\.\.%ef%bc%8f|\.\.%ef%bc%bc)"
)
_BAD_UTF8_LFI_RE = re.compile(r"(?i)(?:<bad_utf8>[^|]{0,120}(?:etc|passwd|shadow|win\.ini|boot\.ini|proc|windows)|\.\.<bad_utf8>|<bad_utf8>\.\.)")
_RFI_PARAM_RE = re.compile(
    r"(?i)[?&][a-z0-9_.-]{1,32}=(?:https?|ftp)://(?:\[[0-9a-f:]+\]|(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}|(?:\d{1,3}\.){3}\d{1,3})(?::\d{1,5})?/[^\s&]{1,120}\.(?:php\d?|phtml|jsp|jspx|asp|aspx|sh|pl|py|rb|txt|inc|exe)\b"
)


def _check_traversal_lfi_ast(text: str) -> str | None:
    # Restrict overlong UTF-8 LFI strictly to URL path/query (never matching `Windows` in User-Agent header!)
    url_zone = re.split(r"\s+(?:body=|hdr=)", text, maxsplit=1)[0]
    if _SENSITIVE_LFI_RE.search(text):
        return "lfi:sensitive_file_or_wrapper"
    if _BAD_UTF8_LFI_RE.search(url_zone):
        return "lfi:overlong_utf8_traversal"
    if _RFI_PARAM_RE.search(url_zone):
        return "rfi:remote_ip_include"
    pm = re.search(r"\bpath=([^\s|]+)", text)
    if pm:
        p = pm.group(1)
        pl = p.lower()
        if "..;" in p:
            return "lfi:path_param_traversal"
        if (
            "../" in p
            or "..\\" in p
            or p.endswith("/..")
            or "..<bad_utf8>" in p
            or "%2e%2e" in pl
            or "%25252e" in pl
            or "%c0%ae" in pl
            or "%c0%af" in pl
            or "%c0%2f" in pl
            or "%c0%5c" in pl
            or "%c1%9c" in pl
            or "%e0%80%af" in pl
            or "%u002e%u002e" in pl
            or "%uff0e" in pl
            or "%u2215" in pl
            or "%u2216" in pl
            or "..%ef%bc%8f" in pl
        ):
            return "lfi:path_traversal"
        if ".." in p:
            depth = 0
            for seg in p.replace("\\", "/").split("/"):
                if not seg or seg == ".":
                    continue
                if seg == ".." or seg.startswith("..;"):
                    depth -= 1
                    if depth < 0:
                        return "lfi:root_escape_traversal"
                else:
                    depth += 1
            norm = posixpath.normpath(p)
            if _SENSITIVE_LFI_RE.search(norm):
                return "lfi:normalized_sensitive_target"
    non_path = re.sub(r"\bpath=[^\s|]+", "", re.split(r"\s+hdr=", text, maxsplit=1)[0])
    if _PARAM_TRAVERSAL_RE.search(non_path):
        return "lfi:param_traversal"
    extra_hdr = _extract_non_ref_headers(text)
    if extra_hdr and _PARAM_TRAVERSAL_RE.search(extra_hdr):
        return "lfi:header_traversal"
    # Also check custom non-Referer headers for explicit traversal probes like `0x5c0x2e./`
    if "hdr=" in text:
        hdr_part = text.split("hdr=", 1)[1]
        if re.search(r"(?i)(?:0x5c0x2e|\.\./\.\./|\.\.\\\.\.\\)", hdr_part):
            return "lfi:header_traversal"
    return None


# ---------------------------------------------------------------------------
# 6. SSTI, XXE, PHP, Java/OGNL/Deser, Node/RSC, NoSQL, LDAP, Real SSRF IP,
#    GraphQL, CRLF/Mail & HTTP Request Smuggling (CRS 921/933/934/944)
# ---------------------------------------------------------------------------
_SSTI_JNDI_RE = re.compile(
    r"(?i)("
    r"\$\{\s*(?:jndi|env|sys|java|lower|upper|base64|ctx|date|main|bundle|spring|k8s|::):"
    r"|\$\{\s*\$\{"
    r"|\{\{[^}]{0,180}(?:\d+\s*[\*\+\-\/]\s*['\"]?\d+['\"]?|__class__|__mro__|__subclasses__|__globals__|__builtins__|__import__|cycler|lipsum|config\.items|self\._TemplateReference|popen|getRuntime|os\.system|_self\.env)"
    r"|\$\{[^}]{0,140}(?:T\s*\(\s*java\.lang|Runtime\.getRuntime|\d+\s*\*\s*['\"]?\d+['\"]?|freemarker\.template|new\s+java\.|__import__)"
    r"|%\{[^}]{0,220}(?:#context|#application|#session|#request|#_memberAccess|@java\.lang\.|com\.opensymphony\.xwork2|\d+\s*\*\s*['\"]?\d+['\"]?)"
    r"|#\{[^}]{0,140}(?:\d+\s*\*\s*['\"]?\d+['\"]?|T\s*\(\s*java\.lang|Runtime|ProcessBuilder)"
    r"|\*\{[^}]{0,120}(?:\d+\s*\*\s*['\"]?\d+['\"]?|T\s*\(\s*java\.lang|Runtime)"
    r"|\{(?:system|passthru|shell_exec|self::getStreamVariable)\s*\("
    r"|#set\s*\(\s*\$[a-z_]\w*\s*="
    r"|\{%\s*(?:set|if|for|import|macro)\b[^%]{0,120}(?:__|system|popen|exec|Runtime|import|cycler|lipsum|config)"
    r"|<%\s*=?\s*(?:Runtime|ProcessBuilder|os\.|eval|system|`[^`]{1,60}`|IO\.popen|File\.read|open\s*\(|\d+\s*\*\s*['\"]?\d+['\"]?)"
    r"|<#assign\b[^>]{0,120}(?:freemarker\.template|Execute)"
    r")"
)
_PHP_ATTACK_RE = re.compile(
    r"(?i)(?:<\?php\b|<\?\s+(?:exec|system|passthru|shell_exec|eval|assert|include|require|phpinfo)\s*\(|<\?xml\s*:echo\b|\{php\}|\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)\s*\[|\b(?:phpinfo\s*\(\s*\)|pcntl_exec\s*\(|call_user_func(?:_array)?\s*\(|preg_replace\s*\([^)]{0,80}/e['\"]|unserialize\s*\(|create_function\s*\(|(?:eval|assert)\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13|\$_(?:GET|POST|REQUEST|COOKIE)))|\bO:\d+:\"[A-Za-z_\\]{2,64}\":\d+:\{|(?:#post_render|#lazy_builder|#pre_render|#access_callback)\b[^&\r\n]{0,80}\b(?:exec|system|passthru|shell_exec|assert|call_user_func)\b)"
)
_JAVA_ATTACK_RE = re.compile(
    r"(?i)(?:java\.lang\.(?:Runtime|ProcessBuilder|ClassLoader|System|Thread|Process)|javax\.script\.(?:ScriptEngine|ScriptEngineManager)|java\.net\.URLClassLoader|SecureGroovyScript/checkScript|@groovy\.transform\.ASTTest|\$\\+[A-Za-z]\{[^}]{0,120}(?:\d+\s*\*\s*\d+|Runtime|ProcessBuilder|class)|\bClass\.forName\s*\(|\bgetRuntime\s*\(\s*\)\s*\.\s*exec\s*\(|class\.module\.classLoader|#_memberAccess|#context\s*(?:=\s*#|\.\s*get\s*\()|@java\.lang\.|com\.opensymphony\.xwork2|com\.mchange\.v2\.c3p0|com\.sun\.rowset\.JdbcRowSetImpl|org\.apache\.commons\.collections|struts\.valueStack|ClassPathXmlApplicationContext|script::|(?<![A-Za-z0-9+/])rO0AB[A-Za-z0-9+/=]{8,})"
)
_NODE_RSC_RE = re.compile(
    r"(?i)(?:__proto__|_\$\$ND_FUNC\$\$_|constructor\s*(?:\.|\[['\"])prototype\b|constructor\.constructor\s*\(|process\.mainModule|require\s*\(\s*['\"]child_process['\"]\s*\)|\bglobal\.process\b|\b__js_function\b|\"resolved_model\"[^}]{0,200}\"_prefix\"|!!python/object(?:/apply|/new)?|tag:yaml\.org,2002:python/|__import__\s*\(\s*['\"]os['\"]\s*\)|subprocess\.(?:Popen|call|check_output|run)\s*\(|\bos\.(?:system|popen)\s*\()"
)
_XXE_RE = re.compile(r"(?i)(?:<!entity\b[^>]{0,512}(?:system|public)\s+['\"]|<!entity\s+%?\s*[a-z_][\w.-]*\s+['\"]|<!doctype\b[^>]{0,512}(?:\[\s*<!(?:entity|element|attlist|notation)\b|\b(?:system|public)\s+['\"])|<!doctype\s+[a-z_][\w.-]*\s*\[|<!element\s+[a-z_][\w.-]*\s+(?:any|\()|<!attlist\s+[a-z_][\w.-]*\s+|<!notation\s+[a-z_][\w.-]*\s+|<\s*xi:include\b[^>]{0,160}\bhref\s*=|\bxmlns:xi\s*=\s*['\"]http://www\.w3\.org/2001/xinclude['\"]|\bxmlns:xsl\s*=\s*['\"]http://www\.w3\.org/1999/xsl/transform['\"]|\bxsi:(?:noNamespace)?schemaLocation\s*=\s*['\"]https?://|<\s*xsl:(?:stylesheet|transform|value-of|import|include|script)\b|\b(?:unparsed-text|fn:doc)\s*\(|\bsystem\s+['\"](?:file|php|expect|gopher)://|document\s*\(\s*['\"]file:)")
_NOSQL_RE = re.compile(
    r"(?i)(?:(?:[\"'\{\s,])\$(?:ne|gt|gte|lt|lte|regex|where|nin|exists|elemMatch|lookup|accumulator|jsonSchema|expr|function|nor)[\"']?\s*:|(?:[\"'\{\s,])\$(?:in|eq|or|and|not)[\"']?\s*:\s*(?:\[|\{|['\"]|\d|null|true|false)|\[\$(?:ne|gt|gte|lt|lte|regex|where|nin|in|eq|exists|not|or|and)\]|(?:\$where\s*[:=]\s*['\"]?\s*(?:function|this\.|sleep|\d+\s*[!=]=\s*\d+|['\"]\w['\"]\s*[!=]=))|['\"]\s*(?:\|\||&&)\s*(?:['\"]?\d{1,6}['\"]?\s*[!=]=\s*['\"]?\d{1,6}['\"]?|['\"][a-z0-9]{0,4}['\"]\s*[!=]=\s*['\"][a-z0-9]{0,4}['\"]|true\b|!0\b|this\.[a-z_]\w*)|(?:['\"]|\b\d)\s*;\s*(?:return\s*(?:\(\s*)?(?:true|1|['\"][\"']\s*==)|var\s+\w+\s*=|while\s*\(\s*(?:1|true)\s*\)|sleep\s*\(\s*\d+\s*\))|\b(?:this\.(?:password|passwd|username|admin|secret|token)\b|this\.[a-z_]\w*\.match\s*\(|db\.[a-z_]\w*\.(?:find|insert|remove|drop|eval)\s*\(|new\s+date\s*\(\s*\)\s*;[^;]{0,60}while\s*\())"
)
_LDAP_RE = re.compile(
    r"(?i)(?:\)\s*\(\s*(?:\||&|!|\*|(?:uid|cn|sn|mail|objectclass|userpassword|memberof|sAMAccountName|givenName|description)\s*=)|\)\s*\(\s*\(\s*(?:\||&|!)|\*\s*\)\s*\(\s*(?:\||&|!)|\)\s*\(\s*(?:&|\|)\s*\)|\*\s*\(\s*(?:\||&)\s*\([a-z0-9_.-]{1,32}\s*=|\(\s*(?:\||&|!)\s*\(\s*(?:uid|cn|sn|mail|objectclass|userpassword|password|member|sAMAccountName)\s*=|\(\s*(?:\||&|!)\s*\(\s*[a-z0-9_.-]{1,32}\s*=\s*\*|\(\s*(?:uid|cn|objectclass)\s*=\s*\*?\s*<nul>|\*\s*\)\s*(?:<nul>|%00)|\*\s*\)\s*\(\s*[a-z0-9_]+\s*=\*|\]\s*\|\s*//[a-z*]|count\s*\(\s*//\*|'\s*\]\s*or\s*'\s*1\s*'\s*=\s*'1|\b(?:string-length|substring)\s*\(\s*//|'\s*or\s+count\s*\(\s*/|//\*\[contains\s*\()"
)
_URL_IN_VAL_RE = re.compile(r"(?i)\b(https?|gopher|dict|ftp|ldap|tftp)://([^/\s\"'&<>@]+@)?(\[[0-9a-fA-F:.]+\]|[^/\s:\"'&<>?#]+)")
_SSRF_META_HOST_RE = re.compile(r"(?i)\b(?:169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|100\.100\.100\.200|fd00:ec2::254)\b")
_CRLF_SPLIT_RE = re.compile(
    r"(?i)(?:(?:<crlf>|%0d%0a|%0a|%0d|%c4%8a|%c4%8d|%c0%8a|%c0%8d|%e5%98%8a|%e5%98%8d)\s*(?:set-cookie:|location:|content-type:|content-length:|content-disposition:|content-security-policy:|transfer-encoding:|http/[12]\.[01]|host:|expires:|pragma:|server:|x-[a-z0-9_-]{2,32}:|cache-control:|access-control-allow-origin:|strict-transport-security:|refresh:|<script|<html|<svg|<img|<body|bcc:|cc:|to:|from:|subject:|mime-version:)|%e2%80%a8|%c2%85|%e5%98%8[ad]|%c0%8[ad])"
)
_MAIL_INJ_RE = re.compile(
    r"(?i)(?:(?:<crlf>|%0d%0a|%0a|%0d|\\r\\n|\\r|\\n|\\u000[ad]|\\x0[ad]|\r\n|\r|\n)\s*(?:(?:bcc|cc|mime-version|reply-to|return-path|content-transfer-encoding|x-mailer)\s*(?::|%3a)|(?:to|from)\s*(?::|%3a)\s*[^\r\n]{0,64}@[a-z0-9.-]+|(?:helo|ehlo|vrfy|expn)\s+[a-z0-9._@-]+)|(?:<crlf>|%0d%0a|%0a|%0d|\\r\\n|\\n|\\u000[ad]|\\x0[ad])\s*subject\s*(?::|%3a)|(?:^|[=&\"'\s,;])(?:bcc|cc|reply-to|return-path|mime-version|content-transfer-encoding)\s*(?::|%3a)\s*[^\s&\"'<>]{1,64}@[a-z0-9.-]+|\b(?:mail\s+from|rcpt\s+to)\s*:\s*(?:<|[^\s\r\n]{1,64}@[a-z0-9.-]+)|-OQueueDirectory=|\bsendmail\s+-t\b|\$\{run\{|content-type\s*:\s*multipart/mixed\s*;)"
)
_OPEN_REDIRECT_RE = re.compile(
    r"(?i)(?:^|[?&])(?:redirect(?:_uri|_url|_to)?|next|return(?:_url|_to|url)?|dest(?:ination)?|redir|goto|continue|target|forward|out|url|callback)\s*=\s*(?:///+[a-z0-9.-]+\.[a-z]{2,}|/\\[a-z0-9.-]+|\\/[a-z0-9.-]+|https?://[^/\s&@]{1,64}@[a-z0-9.-]+\.[a-z]{2,})"
)
_SCANNER_UA_RE = re.compile(
    r"(?i)(?:^(?:UserA|user-a)gent$|Moz(?:illa/(?:6\.0|5\.(?:g|0 \(compatible; (?:Panoptic|AppScan;))|4\.0 \(Hydra\))|lila)|\b(?:sqlmap|nikto|nmap|masscan|zgrab|dirbuster|gobuster|wpscan|nuclei|acunetix|appspider|burpsuite|burp\s+collaborator|hydra|commix|havij|nessus|openvas|metasploit|xsstrike|ffuf|fuzz\s+faster|feroxbuster|dalfox|jaeles|w3af|arachni|appscan|netsparker|nettacker|netlab360|skipfish|webinspect|morfeus|zmeu|paros|pangolin|jsql|sqlninja|bbqsql|absinthe|bsqlbf|fimap|lfi\s*suite|lfimap|tplmap|sstimap|nosqlmap|ssrfmap|gopherus|dotdotpwn|wfuzz|patator|medusa|brutus|whatweb|whatwaf|wprecon|wpprobe|joomscan|droopescan|cmsmap|ratproxy|vega/|grabber|blackwidow|n-stealth|n-stalker|noseyparker|qualys|qualysguard|grendel-scan|dirb/|zaproxy|owasp\s+zap|wapiti|webscarab|invicti|ironwasp|libwhisker|xsser|sqlpowerinjector|dirsearch|rustscan|tenable|rapid7|nexpose|insightvm|interactsh|oastify|shodan|censys|webshag|cgichk|sqlsus|jbrofuzz|subfinder|httprint|httrack|webcopier|webstripper|emailcollector|emailextractor|fhscan|drupwn|foospidy|inspath|nsauditor|pmafind|toata|webbandit|libwww-perl|lwp-trivial|webzip|teleport\s+pro|larbin|betabot|bewica-security-scan|bfac|detectify|graphw00f|graphql-cop|hexometer|jorgee|l9explore|l9tcpid|kadimus|php2shell|securityagent|sitelockspider|sysscan|shortscan|tsunamisecurityscanner|trufflehog|tinja|ghauri|yeswehack-hunter)\b)"
)
_GRAPHQL_INTROSPECT_RE = re.compile(
    r'(?i)(?:\b__schema\b|\b__type\s*\(|(?:\{\s*"query"\s*:[^\}]{1,200}\}\s*,\s*){2,}\{\s*"query"\s*:|(?:@(?:skip|include|defer)\b[^@]{0,24}){4,})'
)
_GRAPHQL_ALIAS_RE = re.compile(r"\b[a-zA-Z_]\w*\s*:\s*[a-zA-Z_]\w*\s*\(")
_SMUGGLING_RE = re.compile(r"(?i)(?:content-length\s*:.*?(?:transfer-encoding|x-original-transfer-encoding)\s*:|(?:transfer-encoding|x-original-transfer-encoding)\s*:.*?content-length\s*:)")


def _host_is_internal_ssrf(host: str) -> bool:
    h = host.strip().lower().strip("[]")
    if not h:
        return False
    if h in {"localhost", "localhost.localdomain", "metadata.google.internal", "localtest.me", "0", "0.0.0.0"} or h.endswith((".nip.io", ".xip.io", ".sslip.io")):
        return True
    if (h.startswith("127.") or h.startswith("0x7f.")) and all(c in "0123456789abcdefx." for c in h):
        return True
    # Try standard IPv4/IPv6 (including IPv4-mapped `::ffff:169.254.169.254`)
    try:
        ip = ipaddress.ip_address(h)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        return ip.is_loopback or ip.is_link_local or ip.is_private or ip.is_unspecified
    except ValueError:
        pass
    # Try decimal integer IP (`2130706433` -> `127.0.0.1`), hex (`0x7f000001`), or octal dotted (`0177.0.0.1`)
    try:
        if h.isdigit() and 7 <= len(h) <= 10:
            v = int(h, 10)
            if 0 <= v <= 0xFFFFFFFF:
                ip = ipaddress.IPv4Address(v)
                return ip.is_loopback or ip.is_link_local or ip.is_private or ip.is_unspecified
        if h.startswith("0x") and len(h) <= 10:
            v = int(h, 16)
            if 0 <= v <= 0xFFFFFFFF:
                ip = ipaddress.IPv4Address(v)
                return ip.is_loopback or ip.is_link_local or ip.is_private or ip.is_unspecified
        if "." in h and all(p.startswith("0") and p.isdigit() for p in h.split(".") if p):
            parts = [int(p, 8) for p in h.split(".")]
            if len(parts) == 4 and all(0 <= x <= 255 for x in parts):
                ip = ipaddress.IPv4Address(bytes(parts))
                return ip.is_loopback or ip.is_link_local or ip.is_private or ip.is_unspecified
    except Exception:
        pass
    return False


_ANALYTICS_URL_KEYS_RE = re.compile(r"(?i)(?:accessurl|referrer|referer|page_url|pageurl|dl|dr|originurl|fromurl|sourceurl|landing_page)\s*=\s*$")


def _check_ssrf_ast(text: str) -> str | None:
    # Inspect query, body, and non-Referer/non-Host custom headers (never false-positive on internal IPs in Host/Referer!)
    no_hdr = re.split(r"\s+hdr=", text, maxsplit=1)[0]
    extra_hdr = _extract_non_ref_headers(text)
    payload_zone = f"{no_hdr} {extra_hdr}" if extra_hdr else no_hdr
    if _SSRF_META_HOST_RE.search(payload_zone):
        return "ssrf:metadata_host"
    for m in _URL_IN_VAL_RE.finditer(payload_zone):
        scheme = m.group(1).lower()
        host = m.group(3)
        if scheme in {"gopher", "dict", "tftp", "ldap"}:
            return "ssrf:dangerous_scheme"
        if _host_is_internal_ssrf(host):
            # Benign browser telemetry reporting a developer's own `accessUrl=http://localhost:8000/` is not SSRF
            before = payload_zone[max(0, m.start() - 28) : m.start()]
            if host.lower() in {"localhost", "127.0.0.1"} and _ANALYTICS_URL_KEYS_RE.search(before):
                continue
            return "ssrf:internal_or_obfuscated_ip"
    return None


def _scan_non_sql_vectors(text: str, raw_text: str = "") -> list[str]:
    hits: list[str] = []
    xss = _check_xss_ast(text)
    if xss:
        hits.append(xss)
    cmdi = _check_cmdi_ast(text)
    if cmdi:
        hits.append(cmdi)
    lfi = _check_traversal_lfi_ast(text)
    if lfi:
        hits.append(lfi)
    if _SSTI_JNDI_RE.search(text):
        hits.append("ssti_jndi:template_or_lookup")
    if _PHP_ATTACK_RE.search(text):
        hits.append("php:code_or_deser")
    if _JAVA_ATTACK_RE.search(text):
        hits.append("java:rce_or_deser")
    if _NODE_RSC_RE.search(text):
        hits.append("node_rsc:proto_or_rce")
    if _XXE_RE.search(text):
        hits.append("xxe:external_entity")
    if _NOSQL_RE.search(text):
        hits.append("nosql:operator_injection")
    if _LDAP_RE.search(text):
        hits.append("ldap:filter_injection")
    ssrf = _check_ssrf_ast(text)
    if ssrf:
        hits.append(ssrf)
    no_hdr = re.split(r"\s+hdr=", text, maxsplit=1)[0]
    raw_body_mail = ""
    if raw_text:
        if "\r\n\r\n" in raw_text:
            raw_body_mail = raw_text.split("\r\n\r\n", 1)[1][:4096]
        elif "\n\n" in raw_text:
            raw_body_mail = raw_text.split("\n\n", 1)[1][:4096]
    extra_hdr_mail = _extract_non_ref_headers(text)
    if (
        _CRLF_SPLIT_RE.search(text)
        or (raw_text and _CRLF_SPLIT_RE.search(raw_text))
        or _MAIL_INJ_RE.search(no_hdr)
        or (raw_body_mail and _MAIL_INJ_RE.search(raw_body_mail))
        or (extra_hdr_mail and _MAIL_INJ_RE.search(extra_hdr_mail))
    ):
        hits.append("crlf_mail:header_injection")
    if _OPEN_REDIRECT_RE.search(no_hdr):
        hits.append("protocol:open_redirect")
    ua_scanner_hit = False
    if " hdr=" in text:
        for seg in text.split(" hdr=", 1)[1].split(" ; "):
            if ":" in seg:
                hk, hv = seg.strip().split(":", 1)
                if hk.strip().lower() == "user-agent" and _SCANNER_UA_RE.search(hv.strip()):
                    ua_scanner_hit = True
                    break
    if not ua_scanner_hit and raw_text:
        hdr_blk_raw = raw_text.split("\r\n\r\n", 1)[0].split("\n\n", 1)[0]
        for ln in hdr_blk_raw.splitlines()[1:]:
            if ":" in ln:
                hk, hv = ln.split(":", 1)
                if hk.strip().lower() == "user-agent" and _SCANNER_UA_RE.search(hv.strip()):
                    ua_scanner_hit = True
                    break
    if ua_scanner_hit:
        hits.append("scanner:exploit_user_agent")
    if _GRAPHQL_INTROSPECT_RE.search(text) or ("graphql" in text.lower() and len(_GRAPHQL_ALIAS_RE.findall(text)) >= 3):
        hits.append("graphql:introspection_or_batching")
    # HTTP Request Smuggling check on raw headers (linear CL+TE and duplicate Content-Length check; zero ReDoS)
    hdr_src = raw_text.split("\n\n", 1)[0].split("\r\n\r\n", 1)[0] if raw_text else text
    hdr_low = hdr_src.lower()
    has_cl = bool(re.search(r"(?:^|\n|\s)content-length\s*:", hdr_low))
    has_te = bool(re.search(r"(?:^|\n|\s)(?:transfer-encoding|x-original-transfer-encoding)\s*:", hdr_low))
    dup_cl = sum(1 for ln in hdr_src.splitlines()[1:] if ":" in ln and ln.split(":", 1)[0].strip().lower() == "content-length") > 1
    if dup_cl or (has_cl and has_te):
        hits.append("protocol:http_request_smuggling")
    return hits


@dataclass(frozen=True)
class SyntaxVerdict:
    is_exploit: bool
    is_auto_blockable: bool
    vectors: tuple[str, ...]
    confidence: float
    evidence: str


_ANALYTICS_SEARCH_REF_RE = re.compile(
    r"(?i)(?:Referer:/search\?[^;]{0,2000}|\"?(?:referer|referrer|loc|url|dl|dr|u|r)\"?\s*[:=]\s*\"?https?://[^\"&\s]{1,120}/search/?\?(?:q|searchQuery)=[^\"&\n]{1,2000}|(?:^|[?&\s])(?:q|searchQuery)=site:[a-z0-9.-]+\s+[^&\n]{1,2000}|path=/search/?\s+query=(?:q|searchQuery)=[^&\n]{1,2000})"
)


def _strip_benign_search_referrers_for_sqli(text: str) -> str:
    """Strip benign search-engine referrer URLs carrying non-ASCII/natural-language SQL search queries before SQLi check.

    Preserves real SQLi in Referer headers (`Referer: ' OR 1=1--`, `Referer: https://x/' UNION SELECT...`).
    """
    tl = text.lower()
    if "search?q=" not in tl and "search/?" not in tl and "searchquery=" not in tl and "q=site:" not in tl:
        return text

    def _repl(m: re.Match[str]) -> str:
        full_seg = m.group(0)
        trailing = ""
        seg = full_seg
        for marker in (" body=", " hdr="):
            if marker in seg:
                idx = seg.index(marker)
                trailing = seg[idx:] + trailing
                seg = seg[:idx]
        q_part = seg.split("?q=", 1)[1] if "?q=" in seg else (seg.split("searchQuery=", 1)[1] if "searchQuery=" in seg else (seg.split("query=q=", 1)[1] if "query=q=" in seg else seg))
        ql = q_part.lower()
        if (
            _SQL_LEADING_BREAKOUT_RE.match(q_part)
            or any(ch in q_part for ch in ("'", '"', "`", ";", "#"))
            or "/*" in q_part
            or "--" in q_part
            or "union select" in ql
            or "union all select" in ql
            or any(fn in ql for fn in ("sleep(", "pg_sleep(", "benchmark(", "waitfor ", "extractvalue("))
        ):
            return full_seg
        has_non_ascii = any(ord(ch) > 127 for ch in q_part) or "%e" in ql
        p_cnt, stop_cnt, doc_cnt = _prose_word_stats(q_part)
        if has_non_ascii or (p_cnt >= 3 and (stop_cnt >= 1 or doc_cnt >= 1)) or "site:" in seg.lower():
            return "Referer:/search?q=<search_query>" + trailing
        return full_seg

    return _ANALYTICS_SEARCH_REF_RE.sub(_repl, text)


def verify_http_syntax(
    canonical_text: str,
    *,
    raw_text: str = "",
    route_expected_prose: bool = False,
) -> SyntaxVerdict:
    """Run deterministic inline syntax verification on normalized HTTP payloads (incl. full-header & full-body streaming scan)."""
    hits = _scan_non_sql_vectors(canonical_text, raw_text=raw_text)

    # Scan ALL raw HTTP headers (up to 64 headers / 32 KB) before headers[:4] / boilerplate stripping!
    hdr_joined = ""
    if not hits and raw_text:
        hdr_blk = raw_text.split("\r\n\r\n", 1)[0].split("\n\n", 1)[0]
        extra_hdrs: list[str] = []
        total_h = 0
        for ln in hdr_blk.splitlines()[1:65]:
            if total_h >= 32768:
                break
            if ":" in ln:
                hk, hv = ln.split(":", 1)
                hkl = hk.strip().lower()
                hvs = hv.strip()
                if not hvs:
                    continue
                if hkl in {"host", "accept", "accept-language", "accept-encoding", "connection", "content-length", "cache-control", "sec-fetch-dest", "sec-fetch-mode", "sec-fetch-site"} and len(hvs) <= 96 and ".." not in hvs and "${" not in hvs and "()" not in hvs and re.fullmatch(r"[A-Za-z0-9._/,;= :+*-]+", hvs):
                    continue
                if hkl in {"referer", "origin"} and hvs.lower().startswith(("http://", "https://")):
                    after_s = hvs.split("://", 1)[1]
                    if "/" not in after_s or not after_s.split("/", 1)[1]:
                        continue
                    hvs = "/" + after_s.split("/", 1)[1]
                dec_v = urllib.parse.unquote_plus(urllib.parse.unquote_plus(hvs[:1024])) if "%" in hvs else hvs[:1024]
                dec_v = _deobfuscate_js(dec_v)
                entry = f"{hk.strip()}:{dec_v}"
                extra_hdrs.append(entry)
                total_h += len(entry)
        if extra_hdrs:
            hdr_joined = " ; ".join(extra_hdrs)
            hits.extend(_scan_non_sql_vectors(f"method=GET path=/ hdr={hdr_joined}"))

    # Full-query & full-body streaming scan up to 128 KB when `canonical_text` truncated (`" ... "`) or request > 900B
    if not hits and raw_text and len(raw_text) > 380 and (" ... " in canonical_text or len(raw_text) > 900) and "<binary_body" not in canonical_text:
        _, _, raw_query, _, raw_body = _split_raw_http_zones(raw_text[:131072])
        if raw_query and len(raw_query) > 1024:
            slim_q = re.sub(r"([A-Za-z0-9_=+-])\1{23,}", r"\1\1\1\1", raw_query)
            slim_q = _deobfuscate_js(urllib.parse.unquote_plus(urllib.parse.unquote_plus(slim_q)) if "%" in slim_q else slim_q)
            hits.extend(_scan_non_sql_vectors(slim_q))
            if not hits:
                sqli_q = _check_sqli_ast(_strip_benign_search_referrers_for_sqli(slim_q))
                if sqli_q and not is_sql_in_prose_context(canonical_text, raw_text=raw_text, route_expected_prose=route_expected_prose):
                    hits.append(sqli_q)
        if not hits and raw_body and len(raw_body) > 360:
            # Collapse padding runs and decode JSON/URL escapes so hidden middle-body payloads surface cleanly
            slim_body = re.sub(r"([A-Za-z0-9_=+-])\1{23,}", r"\1\1\1\1", raw_body)
            is_doc = slim_body.startswith(("{", "[", "<"))
            slim_body = _deobfuscate_js(urllib.parse.unquote_plus(slim_body) if (not is_doc and "%" in slim_body) else slim_body)
            hits.extend(_scan_non_sql_vectors(slim_body))
            if not hits:
                sqli_b = _check_sqli_ast(_strip_benign_search_referrers_for_sqli(slim_body))
                if sqli_b and not is_sql_in_prose_context(canonical_text, raw_text=raw_text, route_expected_prose=route_expected_prose):
                    hits.append(sqli_b)

    sqli = _check_sqli_ast(_strip_benign_search_referrers_for_sqli(canonical_text))
    if not sqli and not hits and hdr_joined:
        sqli = _check_sqli_ast(_strip_benign_search_referrers_for_sqli(hdr_joined))
    if sqli and not is_sql_in_prose_context(
        canonical_text,
        raw_text=raw_text,
        route_expected_prose=route_expected_prose,
    ):
        hits.append(sqli)

    # Safe Base64 peek on suspicious standalone parameter values (catches Base64-wrapped SSTI/XSS/CMDi/SQLi!)
    if not hits:
        for dec_b64 in _extract_safe_base64_peeks(canonical_text, raw_text=raw_text):
            b64_hits = _scan_non_sql_vectors(dec_b64)
            if b64_hits:
                hits.extend(f"b64:{h}" for h in b64_hits[:2])
                break
            sqli_b64 = _check_sqli_ast(dec_b64)
            if sqli_b64:
                hits.append(f"b64:{sqli_b64}")
                break

    if not hits:
        return SyntaxVerdict(
            is_exploit=False,
            is_auto_blockable=False,
            vectors=(),
            confidence=0.0,
            evidence="none",
        )

    conf = min(0.99, 0.85 + 0.07 * (len(hits) - 1))
    return SyntaxVerdict(
        is_exploit=True,
        is_auto_blockable=True,
        vectors=tuple(hits),
        confidence=conf,
        evidence=",".join(hits[:4]),
    )
