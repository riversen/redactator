"""redactator - reversible, local redaction of sensitive data in logs/output.

Redact client-identifying and secret material (IPs, domains, hostnames,
usernames, client names, passwords, hashes, ...) into consistent, format-
preserving placeholders so text can be sent to a cloud LLM, then reverse the
LLM's reply back to the real values using the saved vault.
"""
from __future__ import annotations

from .config import Config
from .engine import RedactionResult, redact, unredact
from .vault import Vault

__version__ = "0.1.0"
__all__ = ["Config", "Vault", "RedactionResult", "redact", "unredact", "__version__"]
