"""Redaction / unredaction orchestration.

``redact`` detects sensitive spans, resolves overlaps by priority, optionally
consults the local LLM for ambiguous tokens, then rewrites only the chosen spans
into consistent placeholders (recording each in the vault). ``unredact`` reverses
it.

Colour-coded terminal logs need care: a token glued to an ANSI escape (e.g.
``\\x1b[31m10.0.0.1``) would hide from look-behind-based detectors because the
escape's trailing byte (``m``) looks like a word char. So detection runs over an
ANSI-stripped *view* of the text - each escape replaced by a single NUL sentinel
that acts as a boundary - and matched spans are mapped back to original offsets.
Because only those original spans are rewritten, every escape (and all other
bytes) survives untouched. Tokens split *across* an escape are left alone rather
than corrupted.
"""
from __future__ import annotations

import bisect
import re
from dataclasses import dataclass

from . import detectors
from .ansi import ansi_spans
from .config import Config
from .constants import GENERIC_ORG_WORDS, GENERIC_SUBDOMAINS, MULTI_SUFFIXES
from .detectors import LLM_PRIORITY, Match
from .vault import IP_CATEGORIES, Vault, recase

_SENTINEL = "\x00"


@dataclass
class RedactionResult:
    text: str
    num_replacements: int
    categories: dict[str, int]
    llm_used: bool = False
    llm_error: str | None = None
    llm_skipped: int = 0          # candidates over llm.max_candidates, not asked


# ---------------------------------------------------------------------------
# interval helper (non-overlapping, sorted)
# ---------------------------------------------------------------------------
class IntervalSet:
    def __init__(self, spans=()):
        merged: list[list[int]] = []
        for s, e in sorted(spans):
            if merged and s <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], e)
            else:
                merged.append([s, e])
        self.starts = [a for a, _ in merged]
        self.ends = [b for _, b in merged]

    def overlaps(self, s: int, e: int) -> bool:
        if s >= e:
            return False
        i = bisect.bisect_right(self.starts, s) - 1
        if i >= 0 and self.ends[i] > s:
            return True
        k = i + 1
        return k < len(self.starts) and self.starts[k] < e

    def add(self, s: int, e: int) -> None:
        i = bisect.bisect_right(self.starts, s)
        self.starts.insert(i, s)
        self.ends.insert(i, e)

    def spans(self):
        return list(zip(self.starts, self.ends))


# ---------------------------------------------------------------------------
# ANSI-stripped view with offset mapping
# ---------------------------------------------------------------------------
def _clean_and_map(text: str):
    """Return (clean_text, segmap) where segmap maps clean->original offsets.

    Each ANSI escape becomes a single NUL sentinel so it acts as a token
    boundary. ``segmap`` is ``None`` when there are no escapes (identity).
    """
    spans = ansi_spans(text)
    if not spans:
        return text, None
    parts: list[str] = []
    starts: list[int] = []
    origs: list[int] = []
    clap = 0
    last = 0
    for s, e in spans:
        if s > last:
            starts.append(clap)
            origs.append(last)
            parts.append(text[last:s])
            clap += s - last
        starts.append(clap)
        origs.append(s)
        parts.append(_SENTINEL)
        clap += 1
        last = e
    if last < len(text):
        starts.append(clap)
        origs.append(last)
        parts.append(text[last:])
    return "".join(parts), (starts, origs)


def _translator(segmap):
    if segmap is None:
        return lambda ci: ci
    starts, origs = segmap

    def to_orig(ci: int) -> int:
        j = bisect.bisect_right(starts, ci) - 1
        return origs[j] + (ci - starts[j])

    return to_orig


# ---------------------------------------------------------------------------
# domain decomposition
# ---------------------------------------------------------------------------
def registered_domain(domain: str) -> tuple[str, str]:
    """Split a domain into ``(subdomain, registered_domain)``."""
    labels = domain.split(".")
    if len(labels) <= 2:
        return "", domain
    last2 = ".".join(labels[-2:]).lower()
    if last2 in MULTI_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[:-3]), ".".join(labels[-3:])
    return ".".join(labels[:-2]), ".".join(labels[-2:])


def _is_hostish_label(label: str) -> bool:
    """Does an FQDN sub-label look like a specific host (vs a generic service)?"""
    low = label.lower()
    if low in GENERIC_SUBDOMAINS:
        return False
    if any(ch.isdigit() for ch in label):
        return True
    if label.isupper() and len(label) >= 2:
        return True
    return False


def _domain_placeholder(vault: Vault, token: str) -> str:
    sub, reg = registered_domain(token)
    regph = vault.get_or_create(reg, "domain")
    if not sub:
        return regph
    labels = [
        vault.get_or_create(lab, "hostname") if _is_hostish_label(lab) else lab
        for lab in sub.split(".")
    ]
    return vault.register_alias(token, ".".join(labels + [regph]), "domain")


def _related_text(vault: Vault, text: str, config) -> str | None:
    """'Morvex Technologies' -> 'Client1 Technologies' when 'Morvex' is also a
    configured client name and the extra words are generic corporate words.

    Keeps one organisation recognisable as one entity to the reader while the
    placeholder stays unique (so it still reverses exactly).
    """
    if config is None:
        return None
    words = text.split()
    if len(words) < 2:
        return None
    best = None
    for term in getattr(config, "client_names", []) or []:
        tw = term.split()
        if not tw or len(tw) >= len(words):
            continue
        if [w.casefold() for w in words[:len(tw)]] != [w.casefold() for w in tw]:
            continue
        rest = words[len(tw):]
        if all(w.strip(",").casefold() in GENERIC_ORG_WORDS for w in rest):
            if best is None or len(tw) > best:
                best = len(tw)
    if best is None:
        return None
    base = vault.get_or_create(" ".join(words[:best]), "client")
    return vault.register_alias(text, " ".join([base] + words[best:]), "client")


def _related_client_placeholder(vault: Vault, m: Match, config) -> str | None:
    if m.source != "config" or m.category != "client":
        return None
    return _related_text(vault, m.text, config)


def _abbreviate(placeholder: str) -> str:
    """'Client1 Technologies' -> 'C1T' (numbered words keep their number)."""
    parts = []
    for w in placeholder.split():
        w = w.strip(",.")
        m = re.fullmatch(r"([A-Za-z]+?)(\d+)", w)
        if m:
            parts.append(m.group(1)[0].upper() + m.group(2))
        elif w and w[0].isalnum():
            parts.append(w[0].upper())
    return "".join(parts)


def _alias_placeholder(vault: Vault, m: Match, config) -> str | None:
    """Config "aliases": an abbreviation gets a placeholder built from the
    placeholder of the name it abbreviates: MT -> C1T, MTI -> C1TI when
    "Morvex Technologies" is Client1 Technologies."""
    aliases = getattr(config, "aliases", None) if config is not None else None
    if not aliases or m.source != "config" or m.category != "client":
        return None
    target = {k.casefold(): v for k, v in aliases.items()}.get(m.text.casefold())
    if not target or target.casefold() == m.text.casefold():
        return None
    base = (vault.lookup(target, "client") or _related_text(vault, target, config)
            or vault.get_or_create(target, "client"))
    abbr = _abbreviate(base)
    initials = "".join(w[0] for w in target.split() if w[:1].isalpha()).upper()
    alias_up = m.text.upper()
    if initials and alias_up.startswith(initials) and len(alias_up) > len(initials):
        abbr += alias_up[len(initials):]          # MTI: C1T + I
    return vault.register_alias(m.text, recase(abbr, m.text), "client")


def _placeholder_for(vault: Vault, m: Match, config=None) -> str:
    if m.category == "domain":
        return _domain_placeholder(vault, m.text)
    known = vault.lookup(m.text, m.category)
    if known is not None:
        return known
    derived = _alias_placeholder(vault, m, config) or _related_client_placeholder(vault, m, config)
    if derived is not None:
        return derived
    return vault.get_or_create(m.text, m.category)


# ---------------------------------------------------------------------------
# selection helpers
# ---------------------------------------------------------------------------
def _select(matches: list[Match], protected: IntervalSet) -> list[Match]:
    items = [m for m in matches if not protected.overlaps(m.start, m.end)]
    items.sort(key=lambda m: (-m.priority, -(m.end - m.start), m.start))
    occupied = IntervalSet()
    chosen: list[Match] = []
    for m in items:
        if not occupied.overlaps(m.start, m.end):
            occupied.add(m.start, m.end)
            chosen.append(m)
    return chosen


def _line_context(text: str, span: tuple[int, int]) -> str:
    s, e = span
    ls = text.rfind("\n", 0, s) + 1
    le = text.find("\n", e)
    le = len(text) if le < 0 else le
    return text[ls:le].replace(_SENTINEL, "")


# Placeholder boundaries: not glued to a letter or digit. Underscore counts as
# a boundary so "Client1_prod" (from "Globex_prod") still reverses.
_LB = r"(?<![^\W_])"
_RB = r"(?![^\W_])"


def _placeholder_regex(phs: list[str]):
    alt = "|".join(re.escape(p) for p in sorted(phs, key=len, reverse=True))
    return re.compile(r"%s(?:%s)%s" % (_LB, alt, _RB), re.DOTALL)


def _placeholder_spans(text: str, vault: Vault) -> list[tuple[int, int]]:
    """Spans of existing placeholders, kept as-is when re-redacting text.

    IP placeholders are deliberately NOT protected: real client addresses can
    look exactly like them (10.200.x.x), and leaking a real value is worse than
    re-mapping an already-redacted one.
    """
    phs = vault.placeholders(exclude=IP_CATEGORIES)
    if not phs:
        return []
    return [(m.start(), m.end()) for m in _placeholder_regex(phs).finditer(text)]


def _ip_sort_key(m: Match):
    if m.category.endswith("_cidr"):
        try:
            return (0, int(m.text.rsplit("/", 1)[1]))
        except ValueError:
            return (0, 999)
    return (1, 0)


def _premap_ips(vault: Vault, chosen: list[Match]) -> None:
    """Register every IP/CIDR before rewriting, widest network first.

    Doing this up front lets the allocator steer clear of all originals in the
    text and lets subnets nest inside the networks that contain them.
    """
    ips = [m for m in chosen if m.category in IP_CATEGORIES]
    if not ips:
        return
    vault.note_originals(m.text for m in ips)
    for m in sorted(ips, key=_ip_sort_key):
        vault.get_or_create(m.text, m.category)


# ---------------------------------------------------------------------------
# public API
# ---------------------------------------------------------------------------
def redact(text: str, vault: Vault, config: Config, llm=None) -> RedactionResult:
    work, segmap = _clean_and_map(text)
    to_orig = _translator(segmap)

    protected = IntervalSet(_placeholder_spans(work, vault))
    matches = detectors.iter_matches(work, config)
    chosen = _select(matches, protected)

    llm_used = False
    llm_error = None
    llm_skipped = 0
    if config.llm_enabled and llm is not None:
        taken = [(m.start, m.end) for m in chosen] + protected.spans()
        cands = detectors.llm_candidates(work, taken, config, aggressive=config.llm_aggressive)
        if cands:
            decided: dict[str, dict] = {}
            to_ask: list[str] = []
            for tok in cands:
                cached = vault.recall_decision(tok)
                if cached is None:
                    to_ask.append(tok)
                else:
                    decided[tok] = cached
            llm_skipped = max(0, len(to_ask) - config.llm_max_candidates)
            to_ask = to_ask[: config.llm_max_candidates]
            if to_ask:
                items = [{"token": t, "context": _line_context(work, cands[t][0])} for t in to_ask]
                result = llm.classify(items)
                llm_used = True
                llm_error = llm.last_error
                for t in to_ask:
                    d = result.get(t, {"sensitive": False, "category": "term"})
                    vault.remember_decision(t, d.get("sensitive", False), d.get("category", "term"))
                    decided[t] = d
            extra = [
                Match(s, e, tok, (d.get("category") or "term"), LLM_PRIORITY, "llm")
                for tok, d in decided.items() if d.get("sensitive")
                for (s, e) in cands[tok]
            ]
            if extra:
                chosen = _select(matches + extra, protected)

    _premap_ips(vault, chosen)
    chosen.sort(key=lambda m: m.start)
    out: list[str] = []
    last = 0
    counts: dict[str, int] = {}
    for m in chosen:
        if _SENTINEL in work[m.start:m.end]:
            continue  # token straddles an ANSI escape; leave it intact
        os_ = to_orig(m.start)
        oe_ = to_orig(m.end - 1) + 1
        if os_ < last:
            continue  # safety: never emit overlapping replacements
        ph = _placeholder_for(vault, m, config)
        out.append(text[last:os_])
        out.append(ph)
        last = oe_
        counts[m.category] = counts.get(m.category, 0) + 1
    out.append(text[last:])
    return RedactionResult("".join(out), sum(counts.values()), dict(sorted(counts.items())), llm_used, llm_error,
                           llm_skipped)


def _ip_candidates(work: str):
    """IPv4/IPv6 addresses and CIDRs anywhere in *work* (for reverse mapping)."""
    rxs = (detectors.RE_IPV4_CIDR, detectors.RE_IPV4, detectors.RE_IPV6_CIDR, detectors.RE_IPV6)
    for rx in rxs:
        for m in rx.finditer(work):
            if rx in (detectors.RE_IPV6, detectors.RE_IPV6_CIDR) and ":" not in m.group(0):
                continue
            yield m.start(), m.end(), m.group(0)


def unredact(text: str, vault: Vault) -> tuple[str, int]:
    """Replace placeholders with originals.

    Besides exact placeholders, any address or CIDR inside a placeholder
    network block is mapped back too, so hosts and subranges an LLM proposes
    (10.200.1.62, 10.200.1.0/25) come back as real, in-scope values.
    """
    phs = vault.placeholders()
    if not phs:
        return text, 0
    # ANSI-aware, mirroring redact: match on a stripped view so a placeholder
    # glued to a colour code still reverses, then rebuild from the original
    # bytes so escapes survive.
    work, segmap = _clean_and_map(text)
    to_orig = _translator(segmap)

    cands: list[tuple[int, int, int, str]] = []  # (start, end, rank, replacement)
    for m in _placeholder_regex(phs).finditer(work):
        original = vault.original_for(m.group(0))
        if original is not None:
            cands.append((m.start(), m.end(), 0, original))
    if vault.networks.maps:
        for s, e, tok in _ip_candidates(work):
            real = vault.networks.reverse(tok)
            if real is not None:
                cands.append((s, e, 1, real))
    # longest span wins; exact placeholders beat derived reversals on ties
    cands.sort(key=lambda c: (c[0], -(c[1] - c[0]), c[2]))

    out: list[str] = []
    last = 0      # end of the last replacement, original-text offsets
    last_w = 0    # same, stripped-view offsets
    count = 0
    for s, e, _rank, original in cands:
        if s < last_w or _SENTINEL in work[s:e]:
            continue
        os_ = to_orig(s)
        oe_ = to_orig(e - 1) + 1
        if os_ < last:
            continue
        out.append(text[last:os_])
        out.append(original)
        last, last_w = oe_, e
        count += 1
    out.append(text[last:])
    return "".join(out), count
