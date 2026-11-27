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
import time
from pathlib import Path

from . import __version__, engine, stream, suggest
from .config import Config
from .constants import DEFAULT_SUGGEST_TIMEOUT
from .llm import LLMClient, is_plaintext_remote
from .ner import NERClient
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
    mode.add_argument("--suggest-config", metavar="INPUT", dest="suggest_config",
                      help="interactively build/extend a config with LLM-suggested terms from INPUT")
    mode.add_argument("--check-llm", action="store_true", dest="check_llm",
                      help="test the local LLM (and NER service, if set) and exit")

    p.add_argument("--follow", action="store_true",
                   help="with --redact: keep following INPUT as it grows (like tail -F), or read "
                        "stdin line by line when INPUT is -; redacts complete lines as they arrive. "
                        "If INPUT is a folder (e.g. iTerm2's session log folder), every log in it "
                        "is followed and written to the same name under OUTPUT, which is a folder")
    p.add_argument("--glob", metavar="PATTERN", default="*",
                   help="with --follow on a folder: only files matching PATTERN (default: *)")
    p.add_argument("--new-only", action="store_true",
                   help="with --follow on a folder: skip what existing logs already hold; "
                        "only new output and new sessions are redacted")
    p.add_argument("--raw-terminal", action="store_true",
                   help="with --follow: do not clean terminal redraws/escape codes first")
    p.add_argument("--vault", metavar="PATH", help="vault file (default: user cache)")
    p.add_argument("--config", metavar="PATH", help="JSON or TOML config with client names etc.")
    p.add_argument("--reset", action="store_true", help="ignore any existing vault and start fresh (redact only)")

    p.add_argument("--no-llm", action="store_true", help="disable the local LLM fallback")
    p.add_argument("--llm-url", metavar="URL", help="OpenWebUI base URL (default http://localhost:3000)")
    p.add_argument("--llm-model", metavar="NAME", help="model name (default gpt-oss:20b)")
    p.add_argument("--llm-reasoning", choices=["low", "medium", "high", "none"],
                   help="reasoning effort for thinking models (default low; none disables "
                        "thinking where the model allows it)")
    p.add_argument("--llm-allow-remote", action="store_true",
                   help="allow sending text to a model that is not confirmed local (off by default)")
    p.add_argument("--keep-products", action="store_true",
                   help="suggest-config: skip the LLM pass that flags third-party product names")
    p.add_argument("--llm-aggressive", action="store_true", help="send more candidate tokens to the LLM")
    p.add_argument("--llm-chunk", type=int, metavar="CHARS",
                   help="suggest-config: characters of text per LLM request (default 4000); "
                        "smaller is faster per request and easier on small models")
    p.add_argument("--llm-max-chunks", type=int, metavar="N",
                   help="suggest-config: stop after N chunks (default 0 = whole input)")
    p.add_argument("--ner-url", metavar="URL",
                   help="GLiNER service for --suggest-config, e.g. http://localhost:8090 "
                        "(env REDACTATOR_NER_URL)")
    p.add_argument("--timeout", type=float, metavar="SECS",
                   help=f"LLM request timeout (default 30, {DEFAULT_SUGGEST_TIMEOUT:g} for --suggest-config)")

    p.add_argument("--disable", metavar="CATS", help="comma-separated categories to skip (e.g. uuid,ccard)")
    p.add_argument("--stats", action="store_true", help="print a per-category summary")
    p.add_argument("-y", "--yes", action="store_true", help="accept all suggestions without prompting (suggest-config)")
    p.add_argument("-q", "--quiet", action="store_true", help="suppress informational output on stderr")
    p.add_argument("--version", action="version", version=f"redactator {__version__}")
    return p


def _make_config(args) -> Config:
    config = Config.load(args.config) if (args.config and Path(args.config).exists()) else Config()
    config.apply_env()
    if args.no_llm:
        config.llm_enabled = False
    if args.llm_url:
        config.llm_url = args.llm_url
    if args.llm_model:
        config.llm_model = args.llm_model
    if args.llm_aggressive:
        config.llm_aggressive = True
    if args.llm_reasoning:
        config.llm_reasoning = args.llm_reasoning
    if args.llm_allow_remote:
        config.llm_allow_remote = True
    if args.timeout:
        config.llm_timeout = args.timeout
    if args.llm_chunk:
        config.llm_chunk_chars = max(500, args.llm_chunk)
    if args.llm_max_chunks is not None:
        config.llm_max_chunks = max(0, args.llm_max_chunks)
    if args.ner_url:
        config.ner_url = args.ner_url
    if args.disable:
        config.disabled |= {c.strip() for c in args.disable.split(",") if c.strip()}
    return config


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.config and args.suggest_config is None and not Path(args.config).exists():
        _eprint(f"redactor: error: config not found: {args.config}")
        return 2
    try:
        config = _make_config(args)
    except ValueError as exc:  # malformed JSON/TOML config
        _eprint(f"redactor: error: could not parse config {args.config}: {exc}")
        return 2
    vault_path = Path(args.vault) if args.vault else default_vault_path()

    if args.suggest_config is not None and not args.timeout:
        config.llm_timeout = max(config.llm_timeout, DEFAULT_SUGGEST_TIMEOUT)
    if not args.quiet and not args.unredact:
        remote = []
        if config.llm_enabled and is_plaintext_remote(config.llm_url):
            remote.append(config.llm_url)
        if config.ner_url and (args.suggest_config is not None or args.check_llm) \
                and is_plaintext_remote(config.ner_url):
            remote.append(config.ner_url)
        for url in remote:
            _eprint(f"warning: {url} is plain HTTP to another host - client text (and any API "
                    "key) cross the network unencrypted; use HTTPS or an SSH tunnel to localhost")

    try:
        if args.check_llm:
            return _do_check(config)
        if args.redact and args.follow:
            return _do_follow(args, config, vault_path)
        if args.redact:
            return _do_redact(args, config, vault_path)
        if args.unredact:
            return _do_unredact(args, config, vault_path)
        return _do_suggest(args, config)
    except FileNotFoundError as exc:
        _eprint(f"redactor: error: {exc}")
        return 2
    except KeyboardInterrupt:  # pragma: no cover
        return 130


def _do_check(config: Config) -> int:
    ok = True
    if config.llm_enabled:
        llm_ok, detail = LLMClient(config).check()
        key = "set" if config.llm_api_key else "not set"
        _eprint(f"llm {'ok' if llm_ok else 'FAILED'}: {detail}")
        _eprint(f"  url {config.llm_url}  model {config.llm_model}  api key {key}  "
                f"reasoning {config.llm_reasoning or 'default'}  timeout {config.llm_timeout:g}s")
        ok = ok and llm_ok
    else:
        _eprint("llm disabled (--no-llm or config llm.enabled=false)")
    if config.ner_url:
        ner_ok, detail = NERClient(config).check()
        _eprint(f"ner {'ok' if ner_ok else 'FAILED'}: {detail}")
        ok = ok and ner_ok
    elif not config.llm_enabled:
        return 1
    return 0 if ok else 1


def _do_redact(args, config: Config, vault_path: Path) -> int:
    in_path, out_path = args.redact
    text = _read(in_path)
    vault = Vault(path=vault_path) if args.reset else Vault.load_or_new(vault_path)
    if vault.has_legacy_ip_entries and not args.quiet:
        _eprint(f"note: {vault_path} holds IPs from an older version without subnet-consistent "
                "mapping; use --reset or a fresh --vault per engagement for consistent results")

    llm = LLMClient(config) if config.llm_enabled else None
    result = engine.redact(text, vault, config, llm)
    _write(out_path, result.text)
    vault.save(vault_path)

    if not args.quiet:
        _eprint(f"redacted {result.num_replacements} item(s) into {out_path}")
        if config.llm_enabled and result.llm_error:
            _eprint(f"  note: LLM fallback unavailable ({result.llm_error}); used regex + config only")
        if result.llm_skipped:
            _eprint(f"  note: {result.llm_skipped} uncertain token(s) over llm.max_candidates "
                    f"({config.llm_max_candidates}) were not sent to the LLM; raise it in the config")
        _eprint(f"  vault: {vault_path}  (contains ORIGINAL secrets in clear text, mode 0600 - keep safe)")
    if args.stats or (not args.quiet and result.categories):
        for cat, n in result.categories.items():
            _eprint(f"    {cat:<12} {n}")
    return 0


def _do_follow(args, config: Config, vault_path: Path) -> int:
    """Live mode: redact complete lines of a growing file, a folder of logs, or stdin."""
    import signal

    in_path, out_path = args.redact
    folder = in_path != "-" and Path(in_path).is_dir()
    if in_path != "-" and not Path(in_path).exists():
        _eprint(f"redactor: error: no such file or folder: {in_path}")
        return 2
    if in_path != "-" and out_path != "-" and Path(in_path).resolve() == Path(out_path).resolve():
        _eprint("redactor: error: --follow cannot write into what it is reading")
        return 2
    if folder:
        if out_path == "-" or (Path(out_path).exists() and not Path(out_path).is_dir()):
            _eprint("redactor: error: with a folder as INPUT, OUTPUT must be a folder")
            return 2
        Path(out_path).mkdir(mode=0o700, parents=True, exist_ok=True)

    config.llm_enabled = False   # per-line LLM calls would stall the stream
    vault = Vault(path=vault_path) if args.reset else Vault.load_or_new(vault_path)
    cfg = [config]
    cfg_mtime = [_mtime(args.config)]
    stats = {"lines": 0, "items": 0, "files": set()}
    saved = {"at": time.monotonic(), "entries": len(vault.entries)}
    stop = {"flag": False}

    def make_channel(write):
        asm = stream.Assembler()

        def redact_units(units):
            if units:
                res = engine.redact("".join(units), vault, cfg[0], None)
                write(res.text.encode("utf-8", "surrogateescape"))
                stats["items"] += res.num_replacements

        def feed(raw):
            texts = []
            for b in raw:
                line = b.decode("utf-8", "surrogateescape")
                nl = line.endswith("\n")
                body = line[:-1] if nl else line
                if body.endswith("\r"):
                    body = body[:-1]
                if not args.raw_terminal:
                    body = stream.clean_line(body)
                texts.append(body + ("\n" if nl else ""))
            stats["lines"] += len(texts)
            redact_units(asm.feed(texts))
            save_if_due()

        def flush():
            redact_units(asm.flush())

        return feed, flush

    def save_if_due(force=False):
        if len(vault.entries) != saved["entries"] and (force or time.monotonic() - saved["at"] >= 2):
            vault.save(vault_path)
            saved["at"], saved["entries"] = time.monotonic(), len(vault.entries)

    def on_idle():
        save_if_due()
        m = _mtime(args.config)
        if m != cfg_mtime[0]:
            cfg_mtime[0] = m
            try:
                new = _make_config(args)
            except ValueError as exc:
                if not args.quiet:
                    _eprint(f"note: config change ignored ({exc})")
                return
            new.llm_enabled = False
            cfg[0] = new
            if not args.quiet:
                _eprint(f"note: reloaded {args.config}; new terms apply from the next line")

    def _stop(*_a):
        stop["flag"] = True
        if in_path == "-":
            raise KeyboardInterrupt

    old = {sig: signal.signal(sig, _stop) for sig in (signal.SIGINT, signal.SIGTERM)}
    if not args.quiet:
        src = "stdin" if in_path == "-" else in_path + ("/" + args.glob if folder else "")
        _eprint(f"following {src} -> {out_path} (complete lines; regex + config only; Ctrl-C to stop)")
    try:
        if folder:
            _follow_folder(args, in_path, Path(out_path), vault_path, make_channel, stop, on_idle, stats)
        else:
            if out_path == "-":
                out = sys.stdout.buffer
            else:
                out = open(out_path, "wb")
                os.chmod(out_path, 0o600)

            def write(b):
                out.write(b)
                out.flush()

            feed, flush = make_channel(write)
            try:
                if in_path == "-":
                    stream.follow_stream(sys.stdin.buffer, feed, stop=lambda: stop["flag"], on_idle=on_idle)
                else:
                    stream.follow_file(in_path, feed, stop=lambda: stop["flag"], on_idle=on_idle)
            except KeyboardInterrupt:
                pass
            finally:
                flush()
                if out is not sys.stdout.buffer:
                    out.close()
    finally:
        for sig, h in old.items():
            signal.signal(sig, h)
        vault.save(vault_path)
    if not args.quiet:
        files = f" from {len(stats['files'])} log(s)" if folder else ""
        _eprint(f"stopped: {stats['lines']} line(s){files}, {stats['items']} item(s) redacted into {out_path}")
        _eprint(f"  vault: {vault_path}  (contains ORIGINAL secrets in clear text, mode 0600 - keep safe)")
    return 0


STATE_FILE = ".redactor-follow.json"


def _follow_folder(args, in_dir, out_dir: Path, vault_path, make_channel, stop, on_idle, stats,
                   poll: float = 0.5) -> None:
    """Follow every log in *in_dir*; each goes to the same name in *out_dir*.

    Read offsets live in OUT/.redactor-follow.json and are saved after the
    redacted text is written, so a restart neither repeats nor skips lines.
    asciinema logs become plain .txt terminal output.
    """
    import json

    state_path = out_dir / STATE_FILE
    try:
        state = json.loads(state_path.read_text())
    except (OSError, ValueError):
        state = {}
    exclude = [out_dir, vault_path] + ([args.config] if args.config else [])
    fol = stream.DirFollower(in_dir, args.glob, state, exclude=exclude, new_only=args.new_only)
    channels = {}

    def channel(name):
        if name not in channels:
            tail = fol.tails[name]
            oname = Path(name).with_suffix(".txt").name if tail.cast else name
            opath = out_dir / oname

            def write(b, opath=opath):
                fd = os.open(opath, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                try:
                    os.write(fd, b)
                finally:
                    os.close(fd)

            channels[name] = make_channel(write)
            stats["files"].add(name)
            if not args.quiet:
                _eprint(f"  + {name} -> {opath}")
        return channels[name]

    def save_state():
        tmp = state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(fol.snapshot(), indent=1))
        os.replace(tmp, state_path)

    try:
        while not stop["flag"]:
            batches = fol.poll()
            for name, lines in batches:
                channel(name)[0](lines)
            if batches:
                save_state()
            else:
                on_idle()
                time.sleep(poll)
    finally:
        for name, lines in fol.flush():
            channel(name)[0](lines)
        for feed, flush in channels.values():
            flush()
        save_state()


def _mtime(path) -> float | None:
    try:
        return os.stat(path).st_mtime if path else None
    except OSError:
        return None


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

class _Tty:
    def __init__(self):
        self.r = open("/dev/tty", "r", encoding="utf-8")
        try:
            self.w = open("/dev/tty", "w", encoding="utf-8")
        except OSError:
            self.r.close()
            raise

    def write(self, s):
        self.w.write(s)

    def flush(self):
        self.w.flush()

    def readline(self):
        return self.r.readline()

    def close(self):
        self.r.close()
        self.w.close()


def _open_tty():
    try:
        return _Tty()
    except OSError:
        return None


def _do_suggest(args, config: Config) -> int:
    text = _read(args.suggest_config)
    cfg_path = Path(args.config) if args.config else Path("redactator.config.json")
    if cfg_path.suffix.lower() == ".toml":
        _eprint("redactor: error: suggest-config writes JSON; pass a .json path via --config")
        return 2

    try:
        existing = suggest.load_config_dict(cfg_path)
    except ValueError as exc:
        _eprint(f"redactor: error: could not parse config {cfg_path}: {exc}")
        return 2
    existing_lower = suggest.existing_terms_lower(existing)

    llm = LLMClient(config) if config.llm_enabled else None
    if llm is None and not args.quiet:
        src = "structural finds" + (" + GLiNER" if config.ner_url else " + pattern-based tokens")
        _eprint(f"note: --no-llm set; suggestions come from {src}")

    ner = NERClient(config) if config.ner_url else None

    def progress(i, total, chars, secs, n_terms, status):
        if args.quiet:
            return
        what = f"{n_terms} term(s)" if status == "ok" else status
        _eprint(f"  llm chunk {i}/{total}  {chars / 1000:.1f} KB  {secs:.1f}s  {what}")

    t0 = time.monotonic()
    res = suggest.collect_suggestions(text, existing_lower, llm, aggressive=config.llm_aggressive,
                                      ner=ner, product_check=not args.keep_products,
                                      existing_hostnames=existing.get("hostnames", []) or [],
                                      progress=progress)
    if not args.quiet:
        model = (f"LLM {config.llm_model}, reasoning {config.llm_reasoning or 'default'}"
                 if llm is not None else "no LLM")
        _eprint(f"note: suggestions took {time.monotonic() - t0:.1f}s ({model})")
    items = res.items
    if ner is not None and not args.quiet:
        if res.ner_error:
            _eprint(f"note: NER service unavailable ({res.ner_error})")
        else:
            _eprint(f"note: GLiNER proposed {res.ner_count} term(s)")
    if config.llm_enabled and not args.quiet:
        if res.llm_error:
            others = "GLiNER and structural finds" if (ner is not None and res.ner_count) else \
                "structural finds and pattern-based candidates"
            _eprint(f"note: LLM unavailable ({res.llm_error}); showing {others}")
        elif res.used_fallback:
            _eprint("note: LLM returned no suggestions; showing pattern-based candidates only")
        if res.truncated:
            _eprint(f"note: --llm-max-chunks {config.llm_max_chunks}: the rest of the input "
                    "was not scanned by the LLM")

    if not args.quiet and res.products:
        _eprint(f"note: {len(res.products)} likely third-party product name(s) default to No "
                f"(--keep-products to treat them normally): {', '.join(res.products)}")
    elif not args.quiet and res.product_error and not res.llm_error:
        _eprint(f"note: product check skipped ({res.product_error})")

    if not items:
        if not args.quiet:
            extra = " (all candidates already in config)" if existing_lower else ""
            _eprint("no new terms suggested" + extra)
        if res.links and cfg_path.exists():
            data, _ = suggest.apply_to_config(cfg_path, {}, res.links)
            _print_links(data.get("_new_links"), args)
        return 0

    if args.yes:
        accepted: dict[str, list[str]] = {}
        for it in items:
            if it.product:
                continue  # --yes accepts everything except likely product names
            accepted.setdefault(it.cat_key, [])
            if it.term not in accepted[it.cat_key]:
                accepted[it.cat_key].append(it.term)
    else:
        tty = _open_tty()
        if tty is None:
            if not args.quiet:
                _eprint(f"{len(items)} term(s) suggested but no terminal is available for review:")
                for it in items:
                    _eprint(f"  [{it.category}] {it.term}  ({it.count}x)")
                _eprint("re-run with --yes to accept all, or run in an interactive terminal.")
            return 0

        def write(line: str) -> None:
            tty.write(line + "\n")
            tty.flush()

        def read_line(prompt: str) -> str:
            tty.write(prompt)
            tty.flush()
            return tty.readline()

        try:
            write(f"Reviewing {len(items)} suggested term(s) for {cfg_path}:")
            accepted = suggest.interactive_review(items, write, read_line)
        finally:
            tty.close()

    total = sum(len(v) for v in accepted.values())
    if total == 0:
        if res.links and cfg_path.exists():
            data, _ = suggest.apply_to_config(cfg_path, {}, res.links)
            _print_links(data.get("_new_links"), args)
        elif not args.quiet:
            _eprint("nothing accepted; config unchanged")
        return 0

    data, added = suggest.apply_to_config(cfg_path, accepted, res.links)
    if not args.quiet:
        _eprint(f"added {added} term(s) to {cfg_path} (mode 0600 - contains client-identifying terms)")
        for key, terms in accepted.items():
            if terms:
                _eprint(f"    {key}: {', '.join(terms)}")
        if args.config is None:
            _eprint(f"note: redaction does not auto-load this file; pass --config {cfg_path} when you --redact")
    _print_links(data.get("_new_links"), args)
    return 0


def _print_links(links, args) -> None:
    if links and not args.quiet:
        pairs = ", ".join(f"{a} -> {t}" for a, t in links.items())
        _eprint(f"    aliases: {pairs} (their placeholders are built from the linked name's)")
