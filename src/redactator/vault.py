"""The reversible mapping store ("vault").

The vault remembers every ``original -> placeholder`` pair so redaction stays
consistent (the same value always gets the same placeholder) and so a later
``--unredact`` pass can put the originals back. It also caches LLM decisions so
repeated runs are fast and stable.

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

VAULT_VERSION = 2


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

    # Fast lookup indexes (rebuilt on load; not serialized).
    _by_original: dict[str, str] = field(default_factory=dict, repr=False)
    _by_placeholder: dict[str, str] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        for e in self.entries:
            self._by_original[e.original] = e.placeholder
            self._by_placeholder[e.placeholder] = e.original

    # -- core mapping ------------------------------------------------------
    def _store(self, original: str, placeholder: str, category: str) -> None:
        self.entries.append(Entry(placeholder, original, category))
        self._by_original[original] = placeholder
        self._by_placeholder[placeholder] = original

    def _is_free(self, ph: str, original: str) -> bool:
        if ph == original:
            return False
        if ph in self._by_placeholder:
            return False
        if ph in self._by_original:  # would equal a known original -> avoid
            return False
        return True

    def get_or_create(self, original: str, category: str) -> str:
        """Return the placeholder for *original*, allocating one if needed."""
        existing = self._by_original.get(original)
        if existing is not None:
            return existing
        idx = self.counters.get(category, 0)
        ph = placeholders.generate(category, original, idx)
        idx += 1
        while not self._is_free(ph, original):
            ph = placeholders.generate(category, original, idx)
            idx += 1
        self.counters[category] = idx
        self._store(original, ph, category)
        return ph

    def register_alias(self, original: str, placeholder: str, category: str) -> str:
        """Record a precomputed *placeholder* (used for composite domains).

        Ensures the placeholder is unique; if it clashes, a numeric suffix is
        woven into the left-most label so the result stays shape-appropriate.
        """
        existing = self._by_original.get(original)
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

    def original_for(self, placeholder: str) -> str | None:
        return self._by_placeholder.get(placeholder)

    def placeholders(self) -> list[str]:
        return list(self._by_placeholder.keys())

    def is_placeholder(self, text: str) -> bool:
        return text in self._by_placeholder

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
            "version": VAULT_VERSION,
            "created": self.created,
            "entries": [
                {"placeholder": e.placeholder, "original": e.original, "category": e.category}
                for e in self.entries
            ],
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
        )

    @classmethod
    def load_or_new(cls, path: str | os.PathLike | None) -> "Vault":
        if path is not None and Path(path).exists():
            return cls.load(path)
        return cls(path=Path(path) if path is not None else None)
