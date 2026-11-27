"""The reversible mapping store ("vault").

The vault remembers every ``original -> placeholder`` pair so redaction stays
consistent (the same value always gets the same placeholder) and so a later
``--unredact`` pass can put the originals back. It also caches LLM decisions so
repeated runs are fast and stable.

Name-like categories (domains, hostnames, client names, usernames, people,
...) are matched case-insensitively: ``Morvex.com`` and ``morvex.com`` share
one placeholder. IP addresses and CIDRs go through :mod:`netmap` so subnet
structure survives redaction.

Security note: the vault necessarily holds the *real* secrets in clear text -
that is the price of reversibility. Files are written with ``0600`` permissions
and the CLI warns about it. Treat the vault like the sensitive material it
contains; delete it once you have finished reversing.
"""
from __future__ import annotations

import datetime as _dt
import json
import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from . import placeholders
from .netmap import NetMap

VAULT_VERSION = 3

# Categories whose originals are compared case-insensitively.
CASE_INSENSITIVE = frozenset({
    "domain", "hostname", "netbios", "client", "term", "username", "person", "llm",
})
IP_CATEGORIES = frozenset({"ipv4", "ipv6", "ipv4_cidr", "ipv6_cidr"})


def recase(placeholder: str, original: str) -> str:
    """Give *placeholder* the case pattern of *original*.

    UPPER -> UPPER, lower -> lower, Capitalised -> first letter upper. Distinct
    spellings of one value then get distinct (exactly reversible) placeholders
    that are still obviously the same entity.
    """
    letters = [c for c in original if c.isalpha()]
    if not letters:
        return placeholder
    if all(c.isupper() for c in letters):
        return placeholder.upper()
    if all(c.islower() for c in letters):
        return placeholder.lower()
    if letters[0].isupper():
        return placeholder[:1].upper() + placeholder[1:]
    return placeholder


@dataclass
class Entry:
    placeholder: str
    original: str
    category: str


@dataclass
class Vault:
    path: Path | None = None
    entries: list[Entry] = field(default_factory=list)
    counters: dict[str, int] = field(default_factory=dict)
    llm_decisions: dict[str, dict] = field(default_factory=dict)
    created: str = field(default_factory=lambda: _dt.datetime.now().isoformat(timespec="seconds"))
    networks: NetMap = field(default_factory=NetMap)
    version: int = VAULT_VERSION

    # Fast lookup indexes (rebuilt on load; not serialized).
    _exact: dict[str, str] = field(default_factory=dict, repr=False)     # case-sensitive cats
    _ci_exact: dict[str, str] = field(default_factory=dict, repr=False)  # every CI spelling seen
    _folded: dict[str, str] = field(default_factory=dict, repr=False)    # casefold -> base placeholder
    _by_placeholder: dict[str, str] = field(default_factory=dict, repr=False)
    _ph_category: dict[str, str] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        for e in self.entries:
            self._index(e)
            if e.category in IP_CATEGORIES:
                self.networks.note_original(e.original)
                self.networks.note_placeholder(e.placeholder)

    # -- core mapping ------------------------------------------------------
    def _index(self, e: Entry, base: str | None = None) -> None:
        if e.category in CASE_INSENSITIVE:
            self._ci_exact.setdefault(e.original, e.placeholder)
            self._folded.setdefault(e.original.casefold(), base or e.placeholder)
        else:
            self._exact.setdefault(e.original, e.placeholder)
        self._by_placeholder.setdefault(e.placeholder, e.original)
        self._ph_category.setdefault(e.placeholder, e.category)

    def _lookup(self, original: str, category: str) -> str | None:
        if category in CASE_INSENSITIVE:
            return self._ci_exact.get(original)
        return self._exact.get(original)

    def _store(self, original: str, placeholder: str, category: str, base: str | None = None) -> None:
        e = Entry(placeholder, original, category)
        self.entries.append(e)
        self._index(e, base)

    def _is_free(self, ph: str, original: str) -> bool:
        if ph == original or ph.casefold() == original.casefold():
            return False
        if ph in self._by_placeholder:
            return False
        if ph in self._exact or ph.casefold() in self._folded:
            return False  # would equal a known original -> avoid
        return True

    def note_originals(self, tokens) -> None:
        """Tell the network allocator about originals before any are mapped."""
        for t in tokens:
            self.networks.note_original(t)

    def _ip_placeholder(self, original: str, category: str) -> str | None:
        try:
            if category.endswith("_cidr"):
                return self.networks.map_cidr(original)
            return self.networks.map_address(original)
        except ValueError:
            return None

    def get_or_create(self, original: str, category: str) -> str:
        """Return the placeholder for *original*, allocating one if needed."""
        existing = self._lookup(original, category)
        if existing is not None:
            return existing
        if category in IP_CATEGORIES:
            ph = self._ip_placeholder(original, category)
            if ph is not None and self._is_free(ph, original):
                self._store(original, ph, category)
                return ph
        ci = category in CASE_INSENSITIVE
        if ci:
            base = self._folded.get(original.casefold())
            if base is not None:
                # Another spelling of a known value: same placeholder, the
                # case pattern of this spelling (Client1 / client1 / CLIENT1).
                ph = recase(base, original)
                self._store(original, ph, category, base)
                return ph
        idx = self.counters.get(category, 0)
        base = placeholders.generate(category, original, idx)
        ph = recase(base, original) if ci else base
        idx += 1
        while not self._is_free(ph, original):
            base = placeholders.generate(category, original, idx)
            ph = recase(base, original) if ci else base
            idx += 1
        self.counters[category] = idx
        self._store(original, ph, category, base)
        return ph

    def register_alias(self, original: str, placeholder: str, category: str) -> str:
        """Record a precomputed *placeholder* (used for composite domains).

        Ensures the placeholder is unique; if it clashes, a numeric suffix is
        woven into the left-most label so the result stays shape-appropriate.
        """
        existing = self._lookup(original, category)
        if existing is not None:
            return existing
        ph = placeholder
        suffix = 1
        while not self._is_free(ph, original):
            labels = placeholder.split(".")
            labels[0] = f"{labels[0]}{suffix}"
            ph = ".".join(labels)
            suffix += 1
        self._store(original, ph, category)
        return ph

    def lookup(self, original: str, category: str) -> str | None:
        """Existing placeholder for *original*, or None (never allocates)."""
        return self._lookup(original, category)

    def original_for(self, placeholder: str) -> str | None:
        return self._by_placeholder.get(placeholder)

    def placeholders(self, exclude: frozenset[str] | set[str] = frozenset()) -> list[str]:
        if not exclude:
            return list(self._by_placeholder.keys())
        return [p for p, c in self._ph_category.items() if c not in exclude]

    def is_placeholder(self, text: str) -> bool:
        return text in self._by_placeholder

    @property
    def has_legacy_ip_entries(self) -> bool:
        """True for a pre-v3 vault holding IPs mapped without subnet structure."""
        return self.version < 3 and any(e.category in IP_CATEGORIES for e in self.entries)

    # -- LLM decision cache ------------------------------------------------
    def remember_decision(self, token: str, sensitive: bool, category: str) -> None:
        self.llm_decisions[token] = {"sensitive": bool(sensitive), "category": category}

    def recall_decision(self, token: str) -> dict | None:
        return self.llm_decisions.get(token)

    # -- stats -------------------------------------------------------------
    def stats(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for e in self.entries:
            out[e.category] = out.get(e.category, 0) + 1
        return dict(sorted(out.items()))

    # -- persistence -------------------------------------------------------
    def to_dict(self) -> dict:
        return {
            "version": self.version if self.has_legacy_ip_entries else VAULT_VERSION,
            "created": self.created,
            "entries": [
                {"placeholder": e.placeholder, "original": e.original, "category": e.category}
                for e in self.entries
            ],
            "networks": self.networks.to_list(),
            "counters": self.counters,
            "llm_decisions": self.llm_decisions,
        }

    def save(self, path: str | os.PathLike | None = None) -> Path:
        target = Path(path) if path is not None else self.path
        if target is None:
            raise ValueError("no vault path given")
        target.parent.mkdir(parents=True, exist_ok=True)
        data = json.dumps(self.to_dict(), ensure_ascii=False, indent=2)
        # Atomic write with restrictive permissions.
        fd, tmp = tempfile.mkstemp(dir=str(target.parent), prefix=".vault-", suffix=".tmp")
        try:
            os.write(fd, data.encode("utf-8"))
        finally:
            os.close(fd)
        os.chmod(tmp, 0o600)
        os.replace(tmp, target)
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
        self.path = target
        return target

    @classmethod
    def load(cls, path: str | os.PathLike) -> "Vault":
        p = Path(path)
        raw = json.loads(p.read_text(encoding="utf-8"))
        entries = [
            Entry(e["placeholder"], e["original"], e.get("category", "term"))
            for e in raw.get("entries", [])
        ]
        return cls(
            path=p,
            entries=entries,
            counters=dict(raw.get("counters", {})),
            llm_decisions=dict(raw.get("llm_decisions", {})),
            created=raw.get("created", _dt.datetime.now().isoformat(timespec="seconds")),
            networks=NetMap.from_list(raw.get("networks", [])),
            version=int(raw.get("version", 1)),
        )

    @classmethod
    def load_or_new(cls, path: str | os.PathLike | None) -> "Vault":
        if path is not None and Path(path).exists():
            return cls.load(path)
        return cls(path=Path(path) if path is not None else None)
