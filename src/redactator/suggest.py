"""Interactive, LLM-assisted config-term suggestion.

Powers ``redactor --suggest-config INPUT``: the local LLM reads the log and
proposes terms that a regex redactor would miss (client/company names, project
codenames, person names, bare internal hostnames). Each proposal is verified to
actually occur in the text, de-duplicated, and reviewed by the operator (accept
/ skip / re-categorise / accept-all), then merged into a JSON config file.

If the LLM is disabled or unreachable, it falls back to pattern-based candidates
(host-like tokens) so the command still does something useful, clearly labelled.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
from typing import NamedTuple
from dataclasses import dataclass
from pathlib import Path

from .ansi import strip_ansi
from .config import Config
from .detectors import iter_matches, llm_candidates

# suggestion category -> config file key
CATEGORY_TO_KEY = {
    "client": "client_names",
    "hostname": "hostnames",
    "username": "usernames",
    "domain": "domains",
    "extra": "extra_terms",
    "term": "extra_terms",
    "netbios": "extra_terms",
}
CONFIG_TERM_KEYS = ("client_names", "hostnames", "usernames", "domains", "extra_terms", "allow")

# interactive menu: choice digit -> config key
MENU = {
    "1": "client_names",
    "2": "hostnames",
    "3": "usernames",
    "4": "domains",
    "5": "extra_terms",
    "6": "allow",
}

_CHUNK_CHARS = 6000
MAX_LLM_CHUNKS = 40  # bound LLM work on very large inputs (~240 KB scanned)


@dataclass
class SuggestItem:
    term: str
    category: str          # normalized suggestion category
    cat_key: str           # config key it would go into
    reason: str
    count: int
    sample: str


class SuggestResult(NamedTuple):
    items: list
    used_fallback: bool
    llm_error: str | None
    truncated: bool


def _chunk(text: str, max_chars: int = _CHUNK_CHARS) -> list[str]:
    lines = text.splitlines(keepends=True)
    chunks: list[str] = []
    buf: list[str] = []
    size = 0
    for ln in lines:
        if size + len(ln) > max_chars and buf:
            chunks.append("".join(buf))
            buf, size = [], 0
        buf.append(ln)
        size += len(ln)
    if buf:
        chunks.append("".join(buf))
    return chunks or ([text] if text else [])


def _occurrences(stripped: str, term: str) -> tuple[int, str]:
    lb = r"(?<!\w)" if re.match(r"\w", term[:1] or "") else ""
    rb = r"(?!\w)" if re.match(r"\w", term[-1:] or "") else ""
    try:
        rx = re.compile(lb + re.escape(term) + rb, re.IGNORECASE)
    except re.error:
        return 0, ""
    matches = list(rx.finditer(stripped))
    if not matches:
        return 0, ""
    first = matches[0]
    ls = stripped.rfind("\n", 0, first.start()) + 1
    le = stripped.find("\n", first.end())
    le = len(stripped) if le < 0 else le
    sample = stripped[ls:le].strip()
    if len(sample) > 100:
        sample = sample[:97] + "..."
    return len(matches), sample


def _regex_fallback(text: str, aggressive: bool) -> list[dict]:
    """Pattern-based suggestions used only when the LLM is unavailable.

    Deliberately conservative: skips anything the regex layer already redacts
    (no point adding it to config) and bare hex blobs (hashes/checksums, never
    useful config terms). What is left is host-like tokens the regex missed.
    """
    cfg = Config()
    matches = iter_matches(text, cfg)
    taken = [(m.start, m.end) for m in matches]
    detected = {m.text.lower() for m in matches}
    cands = llm_candidates(text, taken=taken, config=cfg, aggressive=aggressive)
    out = []
    for tok in cands:
        if tok.lower() in detected:
            continue
        if re.fullmatch(r"[0-9a-fA-F]{32,}", tok):
            continue
        hostish = any(c.isdigit() for c in tok) or (tok.isupper() and len(tok) >= 2)
        out.append({
            "term": tok,
            "category": "hostname" if hostish else "extra",
            "reason": "pattern-based candidate (LLM unavailable)",
        })
    return out


def collect_suggestions(
    text: str,
    existing_terms_lower: set[str],
    llm=None,
    aggressive: bool = False,
) -> SuggestResult:
    """Return a SuggestResult(items, used_fallback, llm_error, truncated).

    Items are verified to occur in *text*, de-duplicated (case-insensitively),
    and exclude anything already present in the config.
    """
    stripped = strip_ansi(text)
    used_fallback = False
    llm_error = None

    truncated = False
    raw: list[dict] = []
    if llm is not None:
        chunks = _chunk(stripped)
        if len(chunks) > MAX_LLM_CHUNKS:
            truncated = True
            chunks = chunks[:MAX_LLM_CHUNKS]
        raw = llm.suggest_terms(chunks)
        llm_error = getattr(llm, "last_error", None)
    if not raw:
        used_fallback = True
        raw = _regex_fallback(stripped, aggressive)

    items: dict[str, SuggestItem] = {}
    for el in raw:
        term = (el.get("term") or "").strip()
        if not term:
            continue
        low = term.lower()
        if low in existing_terms_lower or low in items:
            continue
        category = el.get("category", "extra")
        cat_key = CATEGORY_TO_KEY.get(category, "extra_terms")
        count, sample = _occurrences(stripped, term)
        if count == 0:
            continue  # model hallucinated a term not in the text
        items[low] = SuggestItem(term, category, cat_key, el.get("reason", ""), count, sample)

    ordered = sorted(items.values(), key=lambda it: (it.cat_key, -it.count, it.term.lower()))
    return SuggestResult(ordered, used_fallback, llm_error, truncated)


def interactive_review(items: list[SuggestItem], write, read_line) -> dict[str, list[str]]:
    """Prompt for each item; return accepted terms keyed by config key.

    *write(str)* emits a line; *read_line(prompt)->str* returns the user's input.
    """
    accepted: dict[str, list[str]] = {}

    def add(key: str, term: str) -> None:
        accepted.setdefault(key, [])
        if term not in accepted[key]:
            accepted[key].append(term)

    accept_all = False
    for i, it in enumerate(items):
        if accept_all:
            add(it.cat_key, it.term)
            continue
        write(f"\n[{i + 1}/{len(items)}] {it.term}")
        write(f"    suggested: {it.category} -> {it.cat_key}   ({it.count}x)")
        if it.reason:
            write(f"    reason: {it.reason}")
        if it.sample:
            write(f"    e.g.: {it.sample}")
        raw = read_line("    add? [Y]es [n]o [c]ategory [a]ll [q]uit > ")
        if not raw:  # EOF / closed stream -> stop; never auto-accept the rest
            break
        low = raw.strip().lower()
        if low in ("", "y", "yes"):
            add(it.cat_key, it.term)
        elif low in ("n", "no"):
            continue
        elif low in ("a", "all"):
            accept_all = True
            add(it.cat_key, it.term)
        elif low in ("q", "quit"):
            break
        elif low in ("c", "category"):
            write("      1)client 2)hostname 3)username 4)domain 5)extra 6)allow(never redact)")
            sub = (read_line("      category > ") or "").strip()
            key = MENU.get(sub)
            if key:
                add(key, it.term)
            else:
                write("      (invalid choice, skipped)")
        # anything else: treat as skip
    return accepted


def load_config_dict(path: Path) -> dict:
    if path.exists():
        return json.loads(path.read_text(encoding="utf-8"))
    return {}


def existing_terms_lower(data: dict) -> set[str]:
    out: set[str] = set()
    for key in CONFIG_TERM_KEYS:
        for t in data.get(key, []) or []:
            out.add(str(t).lower())
    return out


def apply_to_config(path: Path, accepted: dict[str, list[str]]) -> tuple[dict, int]:
    """Merge accepted terms into the config at *path* (JSON). Returns (data, added)."""
    data = load_config_dict(path)
    added = 0
    for key, terms in accepted.items():
        cur = list(data.get(key, []) or [])
        seen = {str(t).lower() for t in cur}
        for t in terms:
            if t.lower() not in seen:
                cur.append(t)
                seen.add(t.lower())
                added += 1
        if cur:
            data[key] = cur
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    # Atomic, never-world-readable write (config lists client-identifying terms).
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".cfg-", suffix=".tmp")
    try:
        os.write(fd, payload)
    finally:
        os.close(fd)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return data, added
