"""Command-line interface.

    redactor --redact   input.txt   output.txt      # hide secrets
    redactor --unredact llmresult.json  restored.json  # put them back

Use ``-`` for stdin/stdout. Both commands share a vault (default
``$XDG_CACHE_HOME/redactator/vault.json``); pass ``--vault`` to keep one vault
per engagement, or ``--reset`` to start fresh.
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import __version__, engine
from .config import Config
from .llm import LLMClient
from .vault import Vault


def default_vault_path() -> Path:
    env = os.environ.get("REDACTATOR_VAULT")
    if env:
        return Path(env)
    base = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
    return Path(base) / "redactator" / "vault.json"


def _read(path: str) -> str:
    if path == "-":
        return sys.stdin.buffer.read().decode("utf-8", "surrogateescape")
    return Path(path).read_bytes().decode("utf-8", "surrogateescape")


def _write(path: str, text: str) -> None:
    data = text.encode("utf-8", "surrogateescape")
    if path == "-":
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
        return
    Path(path).write_bytes(data)


def _eprint(*a) -> None:
    print(*a, file=sys.stderr)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="redactor",
        description="Reversible local redaction of sensitive data for safe cloud-LLM use.",
    )
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--redact", nargs=2, metavar=("INPUT", "OUTPUT"), help="redact INPUT into OUTPUT")
    mode.add_argument("--unredact", nargs=2, metavar=("INPUT", "OUTPUT"), help="restore originals from INPUT into OUTPUT")

    p.add_argument("--vault", metavar="PATH", help="vault file (default: user cache)")
    p.add_argument("--config", metavar="PATH", help="JSON or TOML config with client names etc.")
    p.add_argument("--reset", action="store_true", help="ignore any existing vault and start fresh (redact only)")

    p.add_argument("--no-llm", action="store_true", help="disable the local LLM fallback")
    p.add_argument("--llm-url", metavar="URL", help="OpenWebUI base URL (default http://localhost:3000)")
    p.add_argument("--llm-model", metavar="NAME", help="model name (default gpt-oss:20b)")
    p.add_argument("--llm-aggressive", action="store_true", help="send more candidate tokens to the LLM")
    p.add_argument("--timeout", type=float, metavar="SECS", help="LLM request timeout")

    p.add_argument("--disable", metavar="CATS", help="comma-separated categories to skip (e.g. uuid,ccard)")
    p.add_argument("--stats", action="store_true", help="print a per-category summary")
    p.add_argument("-q", "--quiet", action="store_true", help="suppress informational output on stderr")
    p.add_argument("--version", action="version", version=f"redactator {__version__}")
    return p


def _make_config(args) -> Config:
    config = Config.load(args.config) if args.config else Config()
    config.apply_env()
    if args.no_llm:
        config.llm_enabled = False
    if args.llm_url:
        config.llm_url = args.llm_url
    if args.llm_model:
        config.llm_model = args.llm_model
    if args.llm_aggressive:
        config.llm_aggressive = True
    if args.timeout:
        config.llm_timeout = args.timeout
    if args.disable:
        config.disabled |= {c.strip() for c in args.disable.split(",") if c.strip()}
    return config


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    config = _make_config(args)
    vault_path = Path(args.vault) if args.vault else default_vault_path()

    try:
        if args.redact:
            return _do_redact(args, config, vault_path)
        return _do_unredact(args, config, vault_path)
    except FileNotFoundError as exc:
        _eprint(f"redactor: error: {exc}")
        return 2
    except KeyboardInterrupt:  # pragma: no cover
        return 130


def _do_redact(args, config: Config, vault_path: Path) -> int:
    in_path, out_path = args.redact
    text = _read(in_path)
    vault = Vault(path=vault_path) if args.reset else Vault.load_or_new(vault_path)

    llm = LLMClient(config) if config.llm_enabled else None
    result = engine.redact(text, vault, config, llm)
    _write(out_path, result.text)
    vault.save(vault_path)

    if not args.quiet:
        _eprint(f"redacted {result.num_replacements} item(s) into {out_path}")
        if config.llm_enabled and result.llm_error:
            _eprint(f"  note: LLM fallback unavailable ({result.llm_error}); used regex + config only")
        _eprint(f"  vault: {vault_path}  (contains ORIGINAL secrets in clear text, mode 0600 - keep safe)")
    if args.stats or (not args.quiet and result.categories):
        for cat, n in result.categories.items():
            _eprint(f"    {cat:<12} {n}")
    return 0


def _do_unredact(args, config: Config, vault_path: Path) -> int:
    in_path, out_path = args.unredact
    if not vault_path.exists():
        _eprint(f"redactor: error: vault not found at {vault_path} (use --vault to point at the right one)")
        return 2
    text = _read(in_path)
    vault = Vault.load(vault_path)
    restored, count = engine.unredact(text, vault)
    _write(out_path, restored)
    if not args.quiet:
        _eprint(f"restored {count} placeholder(s) into {out_path}")
    return 0
