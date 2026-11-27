"""Configuration: term lists, category toggles, and LLM settings.

Config can come from a JSON or TOML file (``--config``) and/or environment
variables. Everything has a sensible default so the tool works with no config
at all; a config file mainly adds the operator's known client names, hostnames,
usernames and domains, which are the most reliable signal of all.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from .constants import (
    CATEGORY_PRIORITY,
    DEFAULT_LLM_BATCH,
    DEFAULT_LLM_CHUNK_CHARS,
    DEFAULT_LLM_MAX_CANDIDATES,
    DEFAULT_LLM_MAX_CHUNKS,
    DEFAULT_LLM_MODEL,
    DEFAULT_LLM_PATH,
    DEFAULT_LLM_TIMEOUT,
    DEFAULT_LLM_URL,
)

ALL_CATEGORIES = tuple(c for c in CATEGORY_PRIORITY if c not in {"ipv4_cidr", "ipv6_cidr"})


def _load_patterns(raw) -> dict[str, list[str]]:
    """Validate config "patterns": {category: [regex, ...]}; ValueError if bad."""
    import re
    out: dict[str, list[str]] = {}
    for cat, pats in (raw or {}).items():
        if isinstance(pats, str):
            pats = [pats]
        for pat in pats:
            try:
                re.compile(pat)
            except re.error as exc:
                raise ValueError(f"bad pattern {pat!r} under patterns.{cat}: {exc}") from None
        out[str(cat)] = [str(p) for p in pats]
    return out


@dataclass
class Config:
    # operator-supplied exact terms (strongest signal)
    client_names: list[str] = field(default_factory=list)
    hostnames: list[str] = field(default_factory=list)
    usernames: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    people: list[str] = field(default_factory=list)
    # alias -> the configured client name it abbreviates ("MT": "Morvex Technologies");
    # the alias gets a placeholder built from that name's (C1T for Client1 Technologies)
    aliases: dict[str, str] = field(default_factory=dict)
    # category -> regexes matched like config terms ({"hostname": ["MVX[A-Z0-9-]{2,}"]})
    patterns: dict[str, list[str]] = field(default_factory=dict)
    keep_public_domains: bool = True  # leave wordpress.org, nist.gov ... readable
    extra_terms: list[str] = field(default_factory=list)
    allow: list[str] = field(default_factory=list)  # never redact these
    case_sensitive: bool = False
    disabled: set[str] = field(default_factory=set)  # categories turned off

    # LLM ("when in doubt") settings
    llm_enabled: bool = True
    llm_url: str = DEFAULT_LLM_URL
    llm_path: str = DEFAULT_LLM_PATH
    llm_model: str = DEFAULT_LLM_MODEL
    llm_api_key: str | None = None
    llm_timeout: float = DEFAULT_LLM_TIMEOUT
    llm_aggressive: bool = False
    llm_max_candidates: int = DEFAULT_LLM_MAX_CANDIDATES
    llm_batch_size: int = DEFAULT_LLM_BATCH
    llm_chunk_chars: int = DEFAULT_LLM_CHUNK_CHARS
    llm_max_chunks: int = DEFAULT_LLM_MAX_CHUNKS
    # Reasoning models think before answering; for short extraction tasks that
    # mostly costs time. low|medium|high, or none to disable where supported.
    llm_reasoning: str | None = "low"
    # Only send client text to a model confirmed to run locally (see llm.py).
    llm_allow_remote: bool = False

    # GLiNER entity-extraction service (used by --suggest-config)
    ner_url: str | None = None
    ner_labels: list[str] = field(default_factory=list)  # empty -> built-in default set
    ner_threshold: float = 0.3
    ner_timeout: float = 120.0

    def is_enabled(self, category: str) -> bool:
        # CIDR detectors are gated by their base family toggle.
        if category == "ipv4_cidr":
            category = "ipv4"
        elif category == "ipv6_cidr":
            category = "ipv6"
        return category not in self.disabled

    # -- construction ------------------------------------------------------
    @classmethod
    def load(cls, path: str | os.PathLike | None) -> "Config":
        data: dict = {}
        if path is not None:
            p = Path(path)
            raw = p.read_text(encoding="utf-8")
            if p.suffix.lower() == ".toml":
                import tomllib
                data = tomllib.loads(raw)
            else:
                data = json.loads(raw)
        cfg = cls.from_dict(data)
        cfg.apply_env()
        return cfg

    @classmethod
    def from_dict(cls, data: dict) -> "Config":
        llm = data.get("llm", {}) if isinstance(data.get("llm"), dict) else {}
        ner = data.get("ner", {}) if isinstance(data.get("ner"), dict) else {}
        disabled = set(data.get("disabled", []) or [])
        # allow either "enabled" allow-list style or "disabled" list
        if data.get("enabled"):
            enabled = set(data["enabled"])
            disabled |= {c for c in ALL_CATEGORIES if c not in enabled}
        return cls(
            client_names=list(data.get("client_names", [])),
            hostnames=list(data.get("hostnames", [])),
            usernames=list(data.get("usernames", [])),
            domains=list(data.get("domains", [])),
            people=list(data.get("people", [])),
            aliases={str(k): str(v) for k, v in (data.get("aliases") or {}).items()},
            patterns=_load_patterns(data.get("patterns")),
            keep_public_domains=bool(data.get("keep_public_domains", True)),
            extra_terms=list(data.get("extra_terms", [])),
            allow=list(data.get("allow", [])),
            case_sensitive=bool(data.get("case_sensitive", False)),
            disabled=disabled,
            llm_enabled=bool(llm.get("enabled", True)),
            llm_url=str(llm.get("url", DEFAULT_LLM_URL)),
            llm_path=str(llm.get("path", DEFAULT_LLM_PATH)),
            llm_model=str(llm.get("model", DEFAULT_LLM_MODEL)),
            llm_api_key=llm.get("api_key"),
            llm_timeout=float(llm.get("timeout", DEFAULT_LLM_TIMEOUT)),
            llm_aggressive=bool(llm.get("aggressive", False)),
            llm_max_candidates=int(llm.get("max_candidates", DEFAULT_LLM_MAX_CANDIDATES)),
            llm_batch_size=max(1, int(llm.get("batch_size", DEFAULT_LLM_BATCH))),
            llm_chunk_chars=max(500, int(llm.get("chunk_chars", DEFAULT_LLM_CHUNK_CHARS))),
            llm_max_chunks=max(0, int(llm.get("max_chunks", DEFAULT_LLM_MAX_CHUNKS))),
            llm_reasoning=llm.get("reasoning", "low"),
            llm_allow_remote=bool(llm.get("allow_remote", False)),
            ner_url=ner.get("url"),
            ner_labels=list(ner.get("labels", []) or []),
            ner_threshold=float(ner.get("threshold", 0.3)),
            ner_timeout=float(ner.get("timeout", 120.0)),
        )

    def apply_env(self) -> None:
        """Environment variables override file/defaults for LLM connection."""
        self.llm_url = os.environ.get("OPENWEBUI_URL", os.environ.get("REDACTATOR_LLM_URL", self.llm_url))
        self.llm_model = os.environ.get("REDACTATOR_LLM_MODEL", self.llm_model)
        self.ner_url = os.environ.get("REDACTATOR_NER_URL", self.ner_url)
        key = os.environ.get("OPENWEBUI_API_KEY", os.environ.get("REDACTATOR_LLM_KEY"))
        if key:
            self.llm_api_key = key
