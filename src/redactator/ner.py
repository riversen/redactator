"""Client for a GLiNER entity-extraction service ("NER").

Talks to a service exposing ``POST /v1/detect`` with ``{text, labels,
threshold}`` and returning ``{entities: [{text, label, start, end, score}]}``
- the API of NVIDIA's gliner-pii container and of the small self-hosted
``gliner_server.py``. Standard library only, fail-soft like the LLM client.

Used by ``--suggest-config`` to propose people, organisations, hostnames and
usernames found by a model built for span extraction.
"""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.request

from .config import Config
from .constants import COMMON_ACRONYMS, GENERIC_ORG_WORDS, VENDOR_WORDS
from .detectors import iter_matches
from .llm import describe_error

DEFAULT_NER_LABELS = ["person", "organization", "company_name", "hostname", "user_name",
                      "project_name"]
# Always sent alongside the wanted labels. GLiNER assigns every span to the
# closest label it was given; without somewhere to put phone numbers, IPs or
# job titles it files them under "hostname" or "person". These are discarded.
DECOY_LABELS = ["phone_number", "email", "ip_address", "url", "domain_name", "job_title",
                "date"]

# GLiNER label -> suggestion category (None = handled by regex already, skip).
LABEL_TO_CATEGORY = {
    "person": "person", "name": "person", "first_name": None, "last_name": None,
    "organization": "client", "organisation": "client", "company_name": "client",
    "company": "client", "hostname": "hostname", "host": "hostname",
    "user_name": "username", "username": "username",
    "project_name": "extra", "project": "extra", "product": "extra",
    "phone_number": None, "email": None, "ip_address": None, "url": None,
    "domain_name": None, "job_title": None, "date": None,
}
# trailing words that describe a unit, not the name ("XRT team"); a bare
# trailing "PLC" is usually the controller ("Tech Center PLC"), not plc Ltd
_TRAILING_GROUP = re.compile(r"\s+(?:team|department|dept|division|unit|office|group|PLC)$")
_PERSON = re.compile(r"[A-Z][a-z'\u2019\-]+(?:\s+(?:[A-Z]\.\s+)?[A-Z][a-z'\u2019\-]+){1,3}")

_LEGAL_SUFFIX = re.compile(   # only after a comma: "Morvex Technologies, Inc." (not "Acme Corp")
    r",\s*(?:Inc|Incorporated|LLC|L\.L\.C|Ltd|Limited|GmbH|Corp|Corporation|Co|PLC|LLP"
    r"|AG|S\.A|SAS|BV|B\.V|NV|Pty)\.?$"
)


class NERClient:
    def __init__(self, config: Config):
        self.cfg = config
        self.last_error: str | None = None

    @property
    def base(self) -> str:
        return (self.cfg.ner_url or "").rstrip("/")

    def detect(self, text: str) -> list[dict] | None:
        """Return entities, or None on failure (see :attr:`last_error`)."""
        self.last_error = None
        url = self.base + "/v1/detect"
        labels = list(self.cfg.ner_labels or DEFAULT_NER_LABELS)
        labels += [d for d in DECOY_LABELS if d not in labels]
        body = json.dumps({
            "text": text,
            "labels": labels,
            "threshold": self.cfg.ner_threshold,
        }).encode("utf-8")
        req = urllib.request.Request(url, data=body, method="POST",
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.cfg.ner_timeout) as resp:
                data = json.loads(resp.read().decode("utf-8", "replace"))
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            self.last_error = f"{type(exc).__name__}: " + describe_error(exc, url, self.cfg.ner_timeout)
            return None
        ents = data.get("entities") if isinstance(data, dict) else None
        if not isinstance(ents, list):
            self.last_error = f"unexpected response from {url} (no 'entities' list)"
            return None
        return [e for e in ents if isinstance(e, dict) and e.get("text")]

    def check(self) -> tuple[bool, str]:
        url = self.base + "/v1/health/ready"
        try:
            with urllib.request.urlopen(url, timeout=10) as resp:
                info = json.loads(resp.read().decode("utf-8", "replace"))
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            return False, describe_error(exc, url, 10)
        return True, f"{url}: {info.get('status', 'ok')} ({info.get('model', '?')})"

    def suggest_terms(self, text: str) -> list[dict]:
        """Entities as suggestion dicts ({term, category, reason}), cleaned up.

        Drops anything the regex layer already redacts (IPs, phones, domains,
        e-mails), roles and titles posing as people, and person names filed
        as usernames are moved to people.
        """
        ents = self.detect(text)
        if not ents:
            return []
        out = []
        for e in ents:
            label = str(e.get("label", "")).lower()
            category = LABEL_TO_CATEGORY.get(label, LABEL_TO_CATEGORY.get(label.replace(" ", "_")))
            if category is None:
                continue
            term = str(e["text"]).strip()
            category, term = clean_term(category, term)
            if category is None:
                continue
            score = e.get("score")
            reason = f"GLiNER {label}" + (f" ({float(score):.2f})" if score is not None else "")
            out.append({"term": term, "category": category, "reason": reason})
        return out


def _regex_covers(term: str) -> bool:
    """True when a regex detector already matches the whole term."""
    return any(m.start == 0 and m.end == len(term) for m in iter_matches(term, None))


def _only_generic(term: str) -> bool:
    words = re.findall(r"[A-Za-z0-9]+", term)
    return bool(words) and all(
        w.lower() in VENDOR_WORDS or w.lower() in GENERIC_ORG_WORDS or w.lower() in COMMON_ACRONYMS
        for w in words)


def clean_term(category: str, term: str):
    """Sanity rules shared by GLiNER and LLM suggestions.

    Returns (category, term), or (None, term) to drop it.
    """
    category = {"extra_terms": "extra", "term": "extra", "people": "person",
                "company": "client"}.get(category, category)
    term = re.sub(r"['\u2019]s$", "", term).strip()   # "Morvex's" -> "Morvex"
    if category == "domain":
        if _regex_covers(term):
            return None, term                  # real domains are redacted anyway
        category = "extra"                     # "Morvex CN" is not a domain
    if category == "hostname" and re.search(r"\s", term):
        return None, term                      # "London Datacenter": a description
    category, term = _clean(category, term)
    if category in ("client", "extra") and _only_generic(term):
        return None, term                      # "Microsoft Azure", "M365 - Microsoft Teams"
    return category, term


def _clean(category: str, term: str):
    """Return (category, term) after sanity rules, or (None, term) to drop it."""
    if len(term) < 3 or re.fullmatch(r"[\d\s.\-/()+:]+", term) or _regex_covers(term):
        return None, term
    from .suggest import _is_name  # local import: suggest does not import ner
    if category in ("person", "username") and _PERSON.fullmatch(term) and _is_name(term):
        return "person", term
    if category == "person":
        return None, term                      # role, title or single word
    if category in ("client", "extra"):
        term = _TRAILING_GROUP.sub("", _LEGAL_SUFFIX.sub("", term)).strip()
        words = term.split()
        if not words or all(w.lower() in COMMON_ACRONYMS for w in words):
            return None, term                  # CIO, CISO, NIST ...
    if category == "hostname" and (" " in term or term.lower() in COMMON_ACRONYMS):
        return None, term
    return category, term
