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
    DEFAULT_LLM_MAX_CANDIDATES,
    DEFAULT_LLM_MODEL,
    DEFAULT_LLM_PATH,
    DEFAULT_LLM_TIMEOUT,
    DEFAULT_LLM_URL,
)

ALL_CATEGORIES = tuple(c for c in CATEGORY_PRIORITY if c not in {"ipv4_cidr", "ipv6_cidr"})


@dataclass
class Config:
    # operator-supplied exact terms (strongest signal)
    client_names: list[str] = field(default_factory=list)
    hostnames: list[str] = field(default_factory=list)
    usernames: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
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
        )

    def apply_env(self) -> None:
        """Environment variables override file/defaults for LLM connection."""
        self.llm_url = os.environ.get("OPENWEBUI_URL", os.environ.get("REDACTATOR_LLM_URL", self.llm_url))
        self.llm_model = os.environ.get("REDACTATOR_LLM_MODEL", self.llm_model)
        key = os.environ.get("OPENWEBUI_API_KEY", os.environ.get("REDACTATOR_LLM_KEY"))
        if key:
            self.llm_api_key = key
