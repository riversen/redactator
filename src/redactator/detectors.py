"""Sensitive-data detectors.

Each detector reports zero or more :class:`Match` spans. Detectors never mutate
text; the engine collects every match, resolves overlaps by priority, and does
the actual replacement. This keeps colour codes and surrounding bytes intact.

Detectors fall into three groups:

* **structured** - formats with strong signal (PEM keys, JWTs, secretsdump /
  shadow lines, ``key=value`` credentials, ``DOMAIN\\user``, UNC paths, e-mail).
* **pattern** - standalone regexes (IPs, CIDRs, MAC, UUID, SID, card numbers).
* **config** - exact strings the operator supplied (client names, hostnames,
  usernames, domains, extra terms).

Anything genuinely ambiguous is left to the LLM candidate pass (see
:func:`llm_candidates`) rather than guessed at here.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from .constants import (
    ALLOWLIST, COMMON_ACRONYMS, DEFAULT_ACCOUNTS, DEFAULT_HASHES, FILE_EXTS, MULTI_SUFFIXES,
    PUBLIC_DOMAINS, STOPWORDS, TLDS,
)
from .netmap import is_generic as _generic_ip

CONFIG_PRIORITY = 82
LLM_PRIORITY = 20


@dataclass(frozen=True)
class Match:
    start: int
    end: int
    text: str
    category: str
    priority: int
    source: str = "regex"


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def _luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0 and len(digits) >= 13


def _strip_quotes(text: str, start: int, end: int) -> tuple[int, int]:
    if end - start >= 2 and text[start] in "\"'" and text[end - 1] == text[start]:
        return start + 1, end - 1
    return start, end


# macOS daemon/service accounts are underscore-prefixed by convention
# (_mdnsresponder, _spotlight, ...). This catches the long tail generically.
_SERVICE_ACCT_RE = re.compile(r"^_[a-z][a-z0-9_.\-]*$")


def _is_default_user(token: str, allow: set) -> bool:
    """True if *token* is a built-in/default account that must not be redacted."""
    low = token.lower()
    return low in allow or _SERVICE_ACCT_RE.match(low) is not None


def _registered(d: str) -> str:
    labels = d.lower().rstrip(".").split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _keep_domain(d: str, config, allow: set) -> bool:
    """True when a detected domain should stay readable: an allow-listed name
    or a public reference site (unless keep_public_domains is off)."""
    low = d.lower()
    reg = _registered(low)
    if low in allow or reg in allow:
        return True
    keep_public = getattr(config, "keep_public_domains", True) if config is not None else True
    return keep_public and reg in PUBLIC_DOMAINS


def _valid_domain(d: str) -> bool:
    labels = d.split(".")
    if len(labels) < 2:
        return False
    tld = labels[-1].lower()
    if tld not in TLDS:
        return False
    if len(labels) == 2 and tld in FILE_EXTS:
        return False  # looks like filename.ext (README.md, run.sh)
    return True


# ---------------------------------------------------------------------------
# compiled patterns
# ---------------------------------------------------------------------------
_IPV4 = r"(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)"
_IPV6 = (
    r"(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,7}:"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}"
    r"|[0-9A-Fa-f]{1,4}:(?::[0-9A-Fa-f]{1,4}){1,6}"
    r"|:(?:(?::[0-9A-Fa-f]{1,4}){1,7}|:)"
)

RE_PEM = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----.*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----",
    re.DOTALL,
)
RE_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b")
RE_CRYPT = re.compile(
    r"\$(?:1|2[abxy]?|5|6|y|apr1|md5|argon2(?:id|i|d)?)\$[A-Za-z0-9./$=+,-]{4,}"
)
RE_SECRETSDUMP = re.compile(
    r"^(?P<user>[^\s:]+):(?P<rid>\d+):(?P<lm>[0-9a-fA-F]{32}):(?P<nt>[0-9a-fA-F]{32}):::\s*$",
    re.MULTILINE,
)
RE_SHADOW = re.compile(
    r"^(?P<user>[A-Za-z0-9._-]+):(?P<hash>\$[0-9a-zA-Z][^:\s]{3,}):",
    re.MULTILINE,
)
RE_LMNT = re.compile(r"(?<![0-9a-fA-F])(?P<lm>[0-9a-fA-F]{32}):(?P<nt>[0-9a-fA-F]{32})(?![0-9a-fA-F])")
RE_HASH_KW = re.compile(
    r"(?i)\b(?:ntlm|nthash|nt[-_ ]?hash|lm[-_ ]?hash|lmhash|md5|sha-?1|sha-?256|sha-?512|hash)\b"
    r"[\"\']?\s*[=:]\s*[\"\']?(?P<h>[0-9a-fA-F]{16,128})(?![0-9a-fA-F])"
)
RE_AWSKEY = re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}(?![0-9A-Z])")
RE_BEARER = re.compile(r"(?i)\bbearer\s+(?P<t>[A-Za-z0-9._~+/-]{10,}=*)")

RE_PW_KV = re.compile(
    r"(?i)\b(?:password|passwd|pwd|passphrase)\b[\"\']?\s*[:=]\s*"
    r"(?P<v>\"[^\"]*\"|'[^']*'|[^\s,;]+)"
)
RE_PW_CLI = re.compile(
    r"(?i)(?:^|\s)--(?:password|pass|pwd|passphrase)[=\s]+(?P<v>[^\s,;]+)"
)
RE_SECRET_KV = re.compile(
    r"(?i)\b(?:secret|api[_-]?key|apikey|access[_-]?key|secret[_-]?key|client[_-]?secret"
    r"|auth[_-]?token|session[_-]?token|refresh[_-]?token|private[_-]?token)\b[\"\']?\s*[:=]\s*"
    r"(?P<v>\"[^\"]*\"|'[^']*'|[^\s,;]+)"
)
RE_USER_KV = re.compile(
    r"(?i)\b(?:username|user|login|logon|uid|account)\b[\"\']?\s*[:=]\s*"
    r"(?P<v>\"[^\"]*\"|'[^']*'|[\w.\\@-]+)"
)
RE_USER_CLI = re.compile(
    r"(?i)(?:^|\s)--(?:username|user|login)[=\s]+(?P<v>[\w.\\@-]+)"
)
RE_HOST_KV = re.compile(
    r"(?i)\b(?:hostname|host[-_ ]?name|computer[-_ ]?name|machine[-_ ]?name|netbios[-_ ]?name)\b"
    r"[\"\']?\s*[:=]\s*[\"\']?(?P<v>[\w.-]+)"
)
RE_DOMAIN_KV = re.compile(
    r"(?i)\b(?:domain|realm|workgroup|netbios[-_ ]?domain|dns[-_ ]?domain)\b[\"\']?\s*[:=]\s*"
    r"[\"\']?(?P<v>[A-Za-z0-9][\w.\-]*)"
)
RE_EMAIL = re.compile(
    r"(?<![\w.+\-])(?P<local>[^\s@,;:<>()\"']+)@(?P<dom>[A-Za-z0-9.\-]+\.[A-Za-z]{2,})(?![\w.\-])"
)
RE_DOMAIN = re.compile(
    r"(?<![\w@.\-])(?P<d>(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,})(?![\w\-])"
)
RE_UNC = re.compile(r"(?<!\S)\\\\(?P<host>[\w.\-]+)(?=\\)")
RE_DOMUSER = re.compile(
    r"(?<![\w\\])(?P<dom>[\w.\-]{1,64})\\(?P<user>[\w.$@\-]{1,64})(?![\w])"
)
RE_IPV4_CIDR = re.compile(rf"(?<![\w.])(?P<ip>{_IPV4})/(?P<p>3[0-2]|[12]?\d)(?![\w.])")
RE_IPV4 = re.compile(rf"(?<![\w.])(?:{_IPV4})(?![\w.])")
RE_IPV6_CIDR = re.compile(rf"(?<![0-9A-Fa-f:])(?:{_IPV6})/(?:12[0-8]|1[01]\d|\d{{1,2}})(?![0-9A-Fa-f:])")
RE_IPV6 = re.compile(rf"(?<![0-9A-Fa-f:])(?:{_IPV6})(?![0-9A-Fa-f:])")
RE_MAC = re.compile(r"(?<![\w:\-])(?:[0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}(?![\w:\-])")
RE_UUID = re.compile(
    r"(?<![0-9A-Za-z\-])[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?![0-9A-Za-z\-])"
)
RE_SID = re.compile(r"(?<![\w\-])S-1-(?:\d{1,10}-){1,14}\d{1,10}(?![\w\-])")
RE_CCARD = re.compile(r"(?<![\d\-])(?:\d[ \-]?){13,19}(?![\d\-])")
# North American numbers: 312-555-0142, 646.555.0177, (312) 555-0142, +1 312 555 0142
RE_PHONE_NANP = re.compile(
    r"(?<![\w.+\-/])(?:\+?1[ .\-]?)?(?:\(\d{3}\)[ .\-]?|\d{3}[ .\-])\d{3}[ .\-]\d{4}(?![\w\-/]|\.\d)"
)
# International with an explicit +country code: +44 20 7946 0958, +91-80-1234-5678
RE_PHONE_INTL = re.compile(
    r"(?<![\w+])\+\d{1,3}(?:[ .\-]?\(?\d{1,5}\)?){2,6}(?![\w\-]|\.\d)"
)


# ---------------------------------------------------------------------------
# detection
# ---------------------------------------------------------------------------
def iter_matches(text: str, config) -> list[Match]:
    allow = set(ALLOWLIST) | set(DEFAULT_ACCOUNTS)
    if config is not None:
        allow |= {a.lower() for a in getattr(config, "allow", [])}

    def enabled(cat: str) -> bool:
        if config is None:
            return True
        return config.is_enabled(cat)

    out: list[Match] = []

    def add(start: int, end: int, category: str, priority: int, source: str = "regex") -> None:
        if end > start:
            out.append(Match(start, end, text[start:end], category, priority, source))

    from .constants import CATEGORY_PRIORITY
    pr = lambda c: CATEGORY_PRIORITY.get(c, 10)

    # --- structured / high-confidence ----------------------------------
    if enabled("privkey"):
        for m in RE_PEM.finditer(text):
            add(m.start(), m.end(), "privkey", pr("privkey"))
    if enabled("jwt"):
        for m in RE_JWT.finditer(text):
            add(m.start(), m.end(), "jwt", pr("jwt"))
    if enabled("hash"):
        for m in RE_CRYPT.finditer(text):
            add(m.start(), m.end(), "hash", pr("hash"))
        for m in RE_SECRETSDUMP.finditer(text):
            if enabled("username") and not _is_default_user(m.group("user"), allow):
                add(*m.span("user"), "username", pr("hash"))
            if m.group("lm").lower() not in DEFAULT_HASHES:
                add(*m.span("lm"), "hash", pr("hash"))
            if m.group("nt").lower() not in DEFAULT_HASHES:
                add(*m.span("nt"), "hash", pr("hash"))
        for m in RE_SHADOW.finditer(text):
            if enabled("username") and not _is_default_user(m.group("user"), allow):
                add(*m.span("user"), "username", pr("hash"))
            add(*m.span("hash"), "hash", pr("hash"))
        for m in RE_LMNT.finditer(text):
            for grp in ("lm", "nt"):
                if m.group(grp).lower() not in DEFAULT_HASHES:
                    add(*m.span(grp), "hash", pr("hash"))
        for m in RE_HASH_KW.finditer(text):
            if m.group("h").lower() not in DEFAULT_HASHES:
                add(*m.span("h"), "hash", pr("hash"))
    if enabled("awskey"):
        for m in RE_AWSKEY.finditer(text):
            add(m.start(), m.end(), "awskey", pr("awskey"))
    if enabled("token"):
        for m in RE_BEARER.finditer(text):
            add(*m.span("t"), "token", pr("token"))
        for m in RE_SECRET_KV.finditer(text):
            s, e = _strip_quotes(text, *m.span("v"))
            add(s, e, "token", pr("token"))
    if enabled("password"):
        for rx in (RE_PW_KV, RE_PW_CLI):
            for m in rx.finditer(text):
                s, e = _strip_quotes(text, *m.span("v"))
                add(s, e, "password", pr("password"))
    if enabled("username"):
        for rx in (RE_USER_KV, RE_USER_CLI):
            for m in rx.finditer(text):
                s, e = _strip_quotes(text, *m.span("v"))
                if not _is_default_user(text[s:e], allow):
                    add(s, e, "username", pr("username"))
    if enabled("hostname"):
        for m in RE_HOST_KV.finditer(text):
            if m.group("v").lower() not in allow:
                add(*m.span("v"), "hostname", pr("hostname"))
        for m in RE_UNC.finditer(text):
            if m.group("host").lower() not in allow:
                add(*m.span("host"), "hostname", pr("hostname"))

    if enabled("netbios") or enabled("domain"):
        for m in RE_DOMAIN_KV.finditer(text):
            s0, e0 = _strip_quotes(text, *m.span("v"))
            val = text[s0:e0]
            if val.lower() in allow:
                continue
            if _valid_domain(val):
                if enabled("domain") and not _keep_domain(val, config, allow):
                    add(s0, e0, "domain", pr("domain"))
            elif enabled("netbios"):
                add(s0, e0, "netbios", pr("netbios"))

    # DOMAIN\user
    for m in RE_DOMUSER.finditer(text):
        dom, user = m.group("dom"), m.group("user")
        if enabled("netbios") and dom.lower() not in allow:
            add(*m.span("dom"), "netbios", pr("netbios"))
        if enabled("username") and not _is_default_user(user, allow):
            add(*m.span("user"), "username", pr("username"))

    # e-mail -> username + domain
    if enabled("email"):
        for m in RE_EMAIL.finditer(text):
            if _valid_domain(m.group("dom")):
                if not _is_default_user(m.group("local"), allow):
                    add(*m.span("local"), "username", pr("email"))
                # same rank as any domain, so a config term inside it ("Morvex"
                # in morvex.com) loses to the longer domain match
                if not _keep_domain(m.group("dom"), config, allow):
                    add(*m.span("dom"), "domain", pr("domain"))

    # --- standalone patterns --------------------------------------------
    # Whole private blocks (10.0.0.0/8) and special addresses (0.0.0.0,
    # 127.0.0.1) identify nobody: keep them, and keep their address part from
    # being picked up as a bare IP.
    generic_spans: list[tuple[int, int]] = []

    def not_generic(m) -> bool:
        if _generic_ip(m.group(0)):
            generic_spans.append(m.span())
            return False
        s0, e0 = m.span()
        return not any(gs <= s0 and e0 <= ge for gs, ge in generic_spans)

    if enabled("ipv4"):
        for m in RE_IPV4_CIDR.finditer(text):
            if not_generic(m):
                add(m.start(), m.end(), "ipv4_cidr", pr("ipv4_cidr"))
        for m in RE_IPV4.finditer(text):
            if not_generic(m):
                add(m.start(), m.end(), "ipv4", pr("ipv4"))
    if enabled("ipv6"):
        for m in RE_IPV6_CIDR.finditer(text):
            if not_generic(m):
                add(m.start(), m.end(), "ipv6_cidr", pr("ipv6_cidr"))
        for m in RE_IPV6.finditer(text):
            if ":" in m.group(0) and not_generic(m):
                add(m.start(), m.end(), "ipv6", pr("ipv6"))
    if enabled("phone"):
        for rx in (RE_PHONE_NANP, RE_PHONE_INTL):
            for m in rx.finditer(text):
                digits = re.sub(r"\D", "", m.group(0))
                if 10 <= len(digits) <= 15:
                    add(m.start(), m.end(), "phone", pr("phone"))
    if enabled("mac"):
        for m in RE_MAC.finditer(text):
            add(m.start(), m.end(), "mac", pr("mac"))
    if enabled("uuid"):
        for m in RE_UUID.finditer(text):
            add(m.start(), m.end(), "uuid", pr("uuid"))
    if enabled("sid"):
        for m in RE_SID.finditer(text):
            add(m.start(), m.end(), "sid", pr("sid"))
    if enabled("ccard"):
        for m in RE_CCARD.finditer(text):
            digits = re.sub(r"\D", "", m.group(0))
            if 13 <= len(digits) <= 19 and _luhn_ok(digits):
                add(m.start(), m.end(), "ccard", pr("ccard"))

    # --- domains (standalone) -------------------------------------------
    if enabled("domain"):
        for m in RE_DOMAIN.finditer(text):
            if _valid_domain(m.group("d")) and not _keep_domain(m.group("d"), config, allow):
                add(*m.span("d"), "domain", pr("domain"))

    # --- config-supplied exact terms ------------------------------------
    out.extend(_config_matches(text, config))
    return out


def _config_matches(text: str, config) -> list[Match]:
    if config is None:
        return []
    out: list[Match] = []
    flags = 0 if getattr(config, "case_sensitive", False) else re.IGNORECASE
    buckets = [
        (getattr(config, "client_names", []), "client"),
        (getattr(config, "hostnames", []), "hostname"),
        (getattr(config, "usernames", []), "username"),
        (getattr(config, "domains", []), "domain"),
        (getattr(config, "people", []), "person"),
        (getattr(config, "extra_terms", []), "term"),
    ]
    for terms, category in buckets:
        terms = [t for t in terms if t]
        if not terms or not config.is_enabled(category):
            continue
        terms = sorted(set(terms), key=len, reverse=True)
        # Boundary = not next to a letter/digit, so "Globex" also matches in
        # "globex_prod" and "globex-corp".
        pattern = r"(?<![^\W_])(?:%s)(?![^\W_])" % "|".join(re.escape(t) for t in terms)
        for m in re.finditer(pattern, text, flags):
            out.append(Match(m.start(), m.end(), m.group(0), category, CONFIG_PRIORITY, "config"))
    # regex patterns ("patterns": {"hostname": ["MVX[A-Z0-9-]{2,}"]})
    allow = {a.lower() for a in getattr(config, "allow", []) or []}
    for cat, pats in (getattr(config, "patterns", None) or {}).items():
        category = _PATTERN_CATS.get(cat, cat)
        pats = [p for p in pats if p]
        if not pats or not config.is_enabled(category):
            continue
        rx = re.compile(r"(?<![^\W_])(?:%s)(?![^\W_])" % "|".join(f"(?:{p})" for p in pats), flags)
        for m in rx.finditer(text):
            if m.end() > m.start() and m.group(0).lower() not in allow:
                out.append(Match(m.start(), m.end(), m.group(0), category, CONFIG_PRIORITY, "config"))
    return out


_PATTERN_CATS = {"hostnames": "hostname", "usernames": "username", "client_names": "client",
                 "clients": "client", "people": "person", "extra": "term", "extra_terms": "term",
                 "domains": "domain"}


# ---------------------------------------------------------------------------
# LLM candidate extraction ("when in doubt")
# ---------------------------------------------------------------------------
RE_BARE_HEX = re.compile(r"(?<![0-9a-fA-F])(?P<h>[0-9a-fA-F]{32,128})(?![0-9a-fA-F])")
RE_HOSTISH_UPPER = re.compile(r"(?<![\w.\-])(?P<t>[A-Z][A-Z0-9]{2,}(?:-[A-Z0-9]+)*)(?![\w.\-])")
RE_CAPWORD = re.compile(r"(?<![\w.\-])(?P<t>[A-Z][a-zA-Z]{2,})(?![\w.\-])")


def llm_candidates(text: str, taken: list[tuple[int, int]], config, aggressive: bool = False) -> dict[str, list[tuple[int, int]]]:
    """Collect ambiguous tokens worth asking the local LLM about.

    Returns a mapping ``token -> [spans]`` for tokens that are not already
    covered by a higher-confidence match and are not obviously safe.
    """
    allow = set(ALLOWLIST) | set(DEFAULT_ACCOUNTS)
    if config is not None:
        allow |= {a.lower() for a in getattr(config, "allow", [])}
    taken_sorted = sorted(taken)

    def is_free(s: int, e: int) -> bool:
        for ts, te in taken_sorted:
            if s < te and ts < e:
                return False
        return True

    cands: dict[str, list[tuple[int, int]]] = {}

    def consider(token: str, s: int, e: int) -> None:
        low = token.lower()
        if low in allow or low in STOPWORDS or low in COMMON_ACRONYMS:
            return
        if len(token) < 3:
            return
        if not is_free(s, e):
            return
        cands.setdefault(token, []).append((s, e))

    for m in RE_BARE_HEX.finditer(text):
        if len(m.group("h")) in (32, 40, 64, 128):
            consider(m.group("h"), *m.span("h"))
    for m in RE_HOSTISH_UPPER.finditer(text):
        consider(m.group("t"), *m.span("t"))
    if aggressive:
        for m in RE_CAPWORD.finditer(text):
            consider(m.group("t"), *m.span("t"))

    return cands
