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
from .constants import (ALLOWLIST, COMMON_ACRONYMS, DEFAULT_LLM_CHUNK_CHARS, GENERIC_HOST_PREFIXES,
                        GENERIC_ORG_WORDS, HOST_ROLE_CODES, LLM_CHUNK_OVERLAP, STOPWORDS)
from .detectors import RE_EMAIL, RE_PHONE_INTL, RE_PHONE_NANP, iter_matches, llm_candidates

# suggestion category -> config file key
CATEGORY_TO_KEY = {
    "client": "client_names",
    "hostname": "hostnames",
    "username": "usernames",
    "domain": "domains",
    "extra": "extra_terms",
    "term": "extra_terms",
    "netbios": "extra_terms",
    "person": "people",
    "people": "people",
    "pattern": "patterns.hostname",
}
CONFIG_TERM_KEYS = ("client_names", "hostnames", "usernames", "domains", "people",
                    "extra_terms", "allow")

# interactive menu: choice digit -> config key
MENU = {
    "1": "client_names",
    "2": "hostnames",
    "3": "usernames",
    "4": "domains",
    "5": "extra_terms",
    "6": "allow",
    "7": "people",
}



@dataclass
class SuggestItem:
    term: str
    category: str          # normalized suggestion category
    cat_key: str           # config key it would go into
    reason: str
    count: int
    sample: str
    product: bool = False   # LLM second pass: likely a third-party product name


class SuggestResult(NamedTuple):
    items: list
    used_fallback: bool
    llm_error: str | None
    truncated: bool
    ner_error: str | None = None
    ner_count: int = 0
    products: tuple = ()
    product_error: str | None = None
    links: dict = {}   # alias -> client name it abbreviates (from structural finds)


def _split_long(line: str, max_chars: int) -> list[str]:
    """Cut a line longer than *max_chars*, at a space where there is one."""
    out = []
    while len(line) > max_chars:
        cut = line.rfind(" ", max_chars // 2, max_chars)
        cut = cut + 1 if cut > 0 else max_chars
        out.append(line[:cut])
        line = line[cut:]
    out.append(line)
    return out


def _chunk(text: str, max_chars: int = DEFAULT_LLM_CHUNK_CHARS,
           overlap: int = LLM_CHUNK_OVERLAP) -> list[str]:
    """Split *text* into chunks of at most ~*max_chars*.

    Chunks end on a line, preferably after a blank line in the chunk's second
    half (a paragraph or table edge). Each chunk after the first repeats up to
    *overlap* chars of whole lines from the end of the one before, so a term at
    the seam is seen with its context. Lines longer than a chunk are cut.
    """
    if not text:
        return []
    units = [u for ln in text.splitlines(keepends=True) for u in _split_long(ln, max_chars)]
    chunks: list[str] = []
    i, n = 0, len(units)
    while i < n:
        size, j = 0, i
        while j < n and (j == i or size + len(units[j]) <= max_chars):
            size += len(units[j])
            j += 1
        if j < n:                                   # prefer a paragraph break
            acc = size
            for k in range(j - 1, i, -1):
                acc -= len(units[k])
                if acc < max_chars // 2:
                    break
                if not units[k - 1].strip():
                    j = k
                    break
        chunks.append("".join(units[i:j]))
        if j >= n:
            break
        back, ov = j, 0
        while back - 1 > i and ov + len(units[back - 1]) <= overlap:
            back -= 1
            ov += len(units[back])
        i = back
    return chunks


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


# ---------------------------------------------------------------------------
# structural heuristics (always on; no LLM needed)
# ---------------------------------------------------------------------------
_TAG = re.compile(r"</?[A-Za-z][^>@]*>")  # HTML tags, not <user@example.com>
_ORG_SUFFIX = (r"(?:Inc|Incorporated|LLC|L\.L\.C|Ltd|Limited|GmbH|Corp|Corporation|Company"
               r"|PLC|LLP|AG|S\.A|SAS|SARL|SRL|BV|B\.V|NV|Pty|ASA|Oy|KK|S\.p\.A)")
_ORG_RE = re.compile(
    r"\b((?:[A-Z][\w&'\u2019\-]*[ \t]+){0,4}[A-Z][\w&'\u2019\-]*)(,?)[ \t]+(" + _ORG_SUFFIX + r")\b\.?"
)
# Suffixes that are also common technical words (a PLC is a controller): only
# trusted when written after a comma ("Acme Holdings, PLC").
_AMBIGUOUS_SUFFIXES = {"PLC", "AG", "SA", "S.A", "NV", "BV", "B.V", "AS", "ASA", "KK", "Oy", "Pty", "SE"}
_ORG_LEAD_NOISE = {"the", "to", "from", "for", "and", "of", "by", "with", "at", "in", "on",
                   "between", "this", "that", "dear", "attn", "re", "subject"}
_GENERIC_ORG_WORDS = GENERIC_ORG_WORDS

_NAME_WORD = r"[A-Z][a-z]+(?:[\-'\u2019][A-Z]?[a-z]+)?"
_NAME = rf"{_NAME_WORD}(?:[ \t]+(?:[A-Z]\.[ \t]+)?{_NAME_WORD}){{1,2}}"
_FIELD_RE = re.compile(
    r"(?im)^[^\w\n]*(?:to|from|attn|attention|cc|bcc|name|contact|author|owner|poc"
    r"|prepared by|prepared for|signed by|approved by|reviewed by)[ \t]*:[^\w\n]*(" + _NAME + r")"
)
_NAME_CELL = re.compile(rf"^{_NAME}$")
# Words that make a capitalised phrase a job title / heading rather than a name.
_TITLE_WORDS = {
    "senior", "junior", "lead", "chief", "head", "vice", "president", "director", "manager",
    "engineer", "engineering", "analyst", "consultant", "specialist", "administrator",
    "architect", "architecture", "officer", "security", "information", "technical",
    "services", "service", "team", "systems", "solutions", "cloud", "digital", "network",
    "operations", "support", "department", "name", "position", "title", "phone", "email",
    "company", "technologies", "data", "center", "assessment", "objective", "scope",
    "table", "contact", "contacts", "points", "point", "rules", "engagement", "agreement",
    "notification", "records", "reporting", "escalation", "microsoft", "azure", "google",
}
_ROLE_LINE = re.compile(
    r"(?i)\b(?:ceo|cio|ciso|cto|cfo|coo|vp|president|director|manager|engineer|officer"
    r"|analyst|consultant|head of|lead)\b"
)


def _plain(text: str) -> str:
    """Text with HTML tags and markdown emphasis removed (line structure kept)."""
    return _TAG.sub(" ", text).replace("**", "").replace("__", "")


def _is_name(phrase: str) -> bool:
    words = phrase.split()
    return (2 <= len(words) <= 4
            and not any(w.strip(".").lower() in _TITLE_WORDS for w in words)
            and not any(w.lower() in STOPWORDS for w in words))


def _word_present(text: str, word: str) -> bool:
    return re.search(r"(?<![A-Za-z0-9])" + re.escape(word) + r"(?![A-Za-z0-9])", text) is not None


def _heuristic_terms(text: str) -> list[dict]:
    """High-signal names found from document structure.

    * organisations written with a legal suffix (Morvex Technologies, Inc.),
      their distinctive short form (Morvex) and initialisms in use (MT, MTI)
    * people in To:/From:/Name: style fields, in contact-table rows that also
      hold an e-mail or phone number, and in signature blocks
    """
    plain = _plain(text)
    out: list[dict] = []

    for m in _ORG_RE.finditer(plain):
        words = m.group(1).split()
        while words and words[0].lower() in _ORG_LEAD_NOISE:
            words = words[1:]
        if not words:
            continue
        name = " ".join(words)
        comma, suffix = m.group(2), m.group(3)
        if suffix in _AMBIGUOUS_SUFFIXES and not comma:
            continue
        if len(words) > 1 or words[0].lower() not in _GENERIC_ORG_WORDS:
            out.append({"term": name, "category": "client",
                        "reason": f"organisation name ({name}, {suffix})"})
        head = words[0]
        if (len(words) > 1 and len(head) >= 4 and head.lower() not in _GENERIC_ORG_WORDS
                and head.lower() not in STOPWORDS and head.lower() not in ALLOWLIST):
            out.append({"term": head, "category": "client",
                        "reason": f"short form of {name}"})
        initials = "".join(w[0] for w in words if w[0].isalpha()).upper()
        for acro in {initials, initials + suffix[0].upper()}:
            if len(acro) >= 2 and acro.lower() not in COMMON_ACRONYMS and _word_present(plain, acro):
                out.append({"term": acro, "category": "client",
                            "reason": f"initialism of {name}, {suffix}", "alias_of": name})

    for m in _FIELD_RE.finditer(plain):
        if _is_name(m.group(1)):
            out.append({"term": m.group(1), "category": "person", "reason": "name in a To/From-style field"})

    lines = plain.splitlines()
    for i, line in enumerate(lines):
        if "|" in line and (RE_EMAIL.search(line) or RE_PHONE_NANP.search(line)
                            or RE_PHONE_INTL.search(line)):
            for cell in line.split("|"):
                cell = cell.strip()
                if _NAME_CELL.match(cell) and _is_name(cell):
                    out.append({"term": cell, "category": "person", "reason": "name in a contact row"})
        cell = line.strip()
        if _NAME_CELL.match(cell) and _is_name(cell):
            nxt = " ".join(l.strip() for l in lines[i + 1:i + 3])
            if _ROLE_LINE.search(nxt):
                out.append({"term": cell, "category": "person", "reason": "name in a signature block"})
    return out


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
    plain = _plain(text)
    out = []
    for tok in cands:
        if tok.lower() in detected or tok.lower() in COMMON_ACRONYMS:
            continue
        if re.fullmatch(r"[0-9a-fA-F]{32,}", tok):
            continue
        if tok.isalpha() and tok.isupper():
            # an ordinary word in capitals (ENGAGEMENT when "Engagement" is
            # also in the text), or only ever a field label ("SUBJECT:")
            occ = list(re.finditer(r"(?<![A-Za-z0-9])" + re.escape(tok) + r"(?![A-Za-z0-9])",
                                   plain, re.IGNORECASE))
            if any(not o.group(0).isupper() for o in occ):
                continue
            if occ and all(plain[o.end():o.end() + 1] == ":" for o in occ):
                continue
        hostish = any(c.isdigit() for c in tok) or "-" in tok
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
    heuristics: bool = True,
    ner=None,
    product_check: bool = True,
    existing_hostnames=(),
    progress=None,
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
        cfg = getattr(llm, "cfg", None) or Config()
        chunks = _chunk(stripped, cfg.llm_chunk_chars)
        if cfg.llm_max_chunks and len(chunks) > cfg.llm_max_chunks:
            truncated = True
            chunks = chunks[:cfg.llm_max_chunks]
        raw = llm.suggest_terms(chunks, progress=progress) if progress else llm.suggest_terms(chunks)
        llm_error = getattr(llm, "last_error", None)
    # Structural finds (orgs with legal suffix, people in contact blocks) are
    # high-signal and cheap, so they are always offered. Order sets precedence
    # on duplicates: LLM terms, then structural finds, then the pattern fallback.
    # GLiNER entities (when a service is configured) rank after the LLM's terms.
    ner_terms: list[dict] = []
    ner_error = None
    if ner is not None:
        ner_terms = ner.suggest_terms(stripped)
        ner_error = getattr(ner, "last_error", None)
    if raw:
        from .ner import clean_term  # shared sanity rules (no import cycle: ner -> suggest is lazy)
        cleaned = []
        for el in raw:
            cat, term = clean_term(str(el.get("category", "extra")).lower(), (el.get("term") or "").strip())
            if cat is not None:
                cleaned.append({**el, "term": term, "category": cat})
        raw = cleaned
    heur = _heuristic_terms(stripped) if heuristics else []
    if not raw and not ner_terms:
        used_fallback = True
        raw = heur + _regex_fallback(stripped, aggressive)
    else:
        raw = list(raw) + ner_terms + heur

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

    items = _drop_redundant(items, {h["term"].casefold() for h in heur})
    hosts = [it.term for it in items.values() if it.cat_key == "hostnames"] + list(existing_hostnames)
    for pat, examples in _host_patterns(hosts).items():
        if pat.lower() in existing_terms_lower or pat.lower() in items:
            continue
        rx = re.compile(r"(?<![^\W_])(?:%s)(?![^\W_])" % pat, re.IGNORECASE)
        found = list(rx.finditer(stripped))
        if not found:
            continue
        m0 = found[0]
        ls = stripped.rfind("\n", 0, m0.start()) + 1
        le = stripped.find("\n", m0.end())
        sample = stripped[ls:le if le >= 0 else len(stripped)].strip()[:100]
        items[pat.lower()] = SuggestItem(
            pat, "pattern", "patterns.hostname",
            f"hostname pattern for {', '.join(examples[:3])} - also catches other hosts named this way",
            len(found), sample)
    ordered = sorted(items.values(), key=lambda it: (it.cat_key, -it.count, it.term.lower()))
    products: tuple = ()
    product_error = None
    if product_check and llm is not None and not llm_error and hasattr(llm, "flag_products"):
        structural = {h["term"].casefold() for h in heur if h.get("category") == "client"}
        cands = [it for it in ordered
                 if it.cat_key in ("client_names", "extra_terms", "hostnames")
                 and it.term.casefold() not in structural]
        flagged = llm.flag_products([{"term": it.term, "category": it.category, "context": it.sample}
                                     for it in cands])
        product_error = getattr(llm, "last_error", None)
        # a "vendor" that is a party to the engagement means the model got it wrong
        parties = [it.term.casefold() for it in ordered
                   if it.cat_key == "client_names" and len(it.term) >= 3]
        for it in cands:
            if it.term not in flagged:
                continue
            vendor = (flagged.get(it.term) or "") if isinstance(flagged, dict) else ""
            if vendor and any(p in vendor.casefold() for p in parties):
                continue
            it.product = True
        products = tuple(it.term for it in cands if it.product)
    links = {h["term"]: h["alias_of"] for h in heur if h.get("alias_of")}
    return SuggestResult(ordered, used_fallback, llm_error, truncated, ner_error, len(ner_terms),
                         products, product_error, links)


def _strip_roles(prefix: str) -> str:
    changed = True
    while changed and len(prefix) > 3:
        changed = False
        for code in HOST_ROLE_CODES:
            if prefix.endswith(code) and len(prefix) - len(code) >= 3:
                prefix = prefix[: -len(code)]
                changed = True
                break
    return prefix


def _host_patterns(hosts) -> dict[str, list[str]]:
    """Org/site prefix patterns shared by two or more hostnames.

    MVXDC01 + MVXDC02 -> "MVX[A-Z0-9-]{2,}" (role code DC stripped), so other
    hosts named the same way (MVXFS01, MVXSQL02) are caught too.
    """
    alpha: dict[str, str] = {}
    for h in hosts:
        m = re.match(r"[A-Za-z]+", h or "")
        if m and len(m.group(0)) >= 3 and re.fullmatch(r"[A-Za-z0-9-]+", h):
            alpha[h] = m.group(0).upper()
    groups: dict[str, list[str]] = {}
    for h, a in alpha.items():
        groups.setdefault(a[:3], []).append(h)
    out: dict[str, list[str]] = {}
    for members in groups.values():
        if len(members) < 2:
            continue
        lcp = alpha[members[0]]
        for h in members[1:]:
            a = alpha[h]
            i = 0
            while i < min(len(lcp), len(a)) and lcp[i] == a[i]:
                i += 1
            lcp = lcp[:i]
        prefix = _strip_roles(lcp)
        if len(prefix) < 3 or prefix in GENERIC_HOST_PREFIXES or prefix.lower() in COMMON_ACRONYMS:
            continue
        out[re.escape(prefix) + r"[A-Za-z0-9-]{2,}"] = sorted(members)
    return out


def _drop_redundant(items: dict, keep: set[str]) -> dict:
    """Drop model-suggested terms that only extend a shorter suggested name
    with non-generic words ("Morvex UK", "Tech Center QLM Data", "Rubrik on
    Prem"): the shorter term already redacts the identifying part. Generic
    extensions ("Morvex Technologies") are kept - they get a related
    placeholder (Client1 Technologies). People and structural finds (*keep*)
    are never dropped."""
    names = [it for it in items.values() if it.cat_key in ("client_names", "extra_terms")]
    out = {}
    for key, it in items.items():
        if it.cat_key == "people" or it.term.casefold() in keep:
            out[key] = it
            continue
        # split on spaces, hyphens, underscores and slashes so joined forms
        # ("Morvex-Guest", "Morvex_Pentest_Report") count as extensions
        words = [w for w in re.split(r"[\s_\-/]+", it.term) if w]
        redundant = False
        for other in names:
            ow = [w for w in re.split(r"[\s_\-/]+", other.term) if w]
            if other is it or len(ow) >= len(words):
                continue
            for i in range(len(words) - len(ow) + 1):
                if [w.casefold() for w in words[i:i + len(ow)]] == [w.casefold() for w in ow]:
                    rest = words[:i] + words[i + len(ow):]
                    if not all(w.strip(",.").casefold() in GENERIC_ORG_WORDS for w in rest):
                        redundant = True
            if redundant:
                break
        if not redundant:
            out[key] = it
    return out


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
            if not it.product:   # "all" never sweeps in likely product names
                add(it.cat_key, it.term)
            continue
        write(f"\n[{i + 1}/{len(items)}] {it.term}")
        write(f"    suggested: {it.category} -> {it.cat_key}   ({it.count}x)")
        if it.reason:
            write(f"    reason: {it.reason}")
        if it.product:
            write("    note: likely a third-party product name, not client-identifying (LLM) - default No")
        if it.sample:
            write(f"    e.g.: {it.sample}")
        prompt = ("    add? [y]es [N]o [c]ategory [a]ll [q]uit > " if it.product
                  else "    add? [Y]es [n]o [c]ategory [a]ll [q]uit > ")
        raw = read_line(prompt)
        if not raw:  # EOF / closed stream -> stop; never auto-accept the rest
            break
        low = raw.strip().lower()
        if low == "" and it.product:
            continue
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
            write("      1)client 2)hostname 3)username 4)domain 5)extra 6)allow(never redact) 7)person")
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
    for pats in (data.get("patterns") or {}).values():
        for p in ([pats] if isinstance(pats, str) else pats or []):
            out.add(str(p).lower())
    return out


def merge_links(data: dict, links: dict) -> dict:
    """Add alias links whose alias and target are both configured client names.

    Returns the links that were newly added. Existing links are kept.
    """
    clients = {str(t).casefold(): str(t) for t in data.get("client_names", []) or []}
    current = dict(data.get("aliases") or {})
    known = {k.casefold() for k in current}
    new = {}
    for alias, target in links.items():
        if alias.casefold() in known or target.casefold() == alias.casefold():
            continue
        if alias.casefold() in clients and target.casefold() in clients:
            new[clients[alias.casefold()]] = clients[target.casefold()]
    if new:
        current.update(new)
        data["aliases"] = current
    return new


def apply_to_config(path: Path, accepted: dict[str, list[str]],
                    links: dict | None = None) -> tuple[dict, int]:
    """Merge accepted terms (and alias links) into the config at *path* (JSON).

    Returns (data, added) where *added* counts new terms. Links are stored
    under "aliases" when both ends are configured client names; the ones added
    are returned in data["_new_links"] (not written to disk).
    """
    data = load_config_dict(path)
    added = 0
    for key, terms in accepted.items():
        if key.startswith("patterns."):
            sub = key.split(".", 1)[1]
            pats = data.setdefault("patterns", {})
            cur = list(pats.get(sub, []) or [])
            for t in terms:
                if t not in cur:
                    cur.append(t)
                    added += 1
            pats[sub] = cur
            continue
        cur = list(data.get(key, []) or [])
        seen = {str(t).lower() for t in cur}
        for t in terms:
            if t.lower() not in seen:
                cur.append(t)
                seen.add(t.lower())
                added += 1
        if cur:
            data[key] = cur
    new_links = merge_links(data, links or {})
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
    data["_new_links"] = new_links
    return data, added
