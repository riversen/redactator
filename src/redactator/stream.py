"""Live redaction of growing logs (``--follow``).

Line-buffered: a line is redacted once it is complete (ends in a newline), so
a token is never split across two writes. Pieces:

* :func:`clean_line` turns raw terminal output (``script``, ``tmux
  pipe-pane``) into what the screen showed: carriage-return and backspace
  redraws are applied, erase-line is honoured, window-title and cursor
  sequences are dropped. Colour codes survive when no redraw happened.
* :class:`Assembler` holds a multi-line private key until its END line so it
  is redacted as one block.
* :class:`Tail` reads a growing file incrementally; :func:`follow_file`,
  :class:`DirFollower` (a folder of per-session logs, as iTerm2 writes them)
  and :func:`follow_stream` (stdin) feed complete lines to a callback.
* :class:`CastDecoder` turns asciinema recordings into terminal output.
"""
from __future__ import annotations

import fnmatch
import json
import os
import re
import time
from pathlib import Path

_TOKEN = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?"      # OSC (window title, cwd, hyperlinks)
    r"|\x1b\[[0-?]*[ -/]*[@-~]"                  # CSI (colours, cursor, erase)
    r"|\x1b[()][A-Za-z0-9]|\x1b[=>78DEHMcNOZ]"   # charset / keypad / misc ESC
    r"|[\r\b\x7f]"
    r"|[\x00-\x08\x0b-\x1f]"                     # other C0 controls (bell ...)
    r"|[^\x00-\x1f\x7f\x1b]+",                   # printable run
    re.DOTALL,
)
_NEEDS_SIM = re.compile(r"[\r\b\x7f]|\x1b\[[0-9;]*[KCDGP]")

PEM_BEGIN = re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")
PEM_END = re.compile(r"-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")


def clean_line(line: str) -> str:
    """Return what a terminal would have displayed for one line (no newline).

    Without redraw characters the line keeps its colour codes and only loses
    non-colour escapes. With ``\\r``, backspace, erase-line or cursor moves the
    line is replayed on a simple cell buffer (colours are dropped then).
    """
    if not _NEEDS_SIM.search(line):
        out = []
        for m in _TOKEN.finditer(line):
            tok = m.group(0)
            if tok[0] == "\x1b":
                if tok.startswith("\x1b[") and tok.endswith("m"):
                    out.append(tok)        # keep SGR colours
            elif tok == "\t" or tok[0] >= " ":
                out.append(tok)
        return "".join(out)

    buf: list[str] = []
    cur = 0
    for m in _TOKEN.finditer(line):
        tok = m.group(0)
        if tok == "\r":
            cur = 0
        elif tok in ("\b", "\x7f"):
            cur = max(0, cur - 1)
        elif tok.startswith("\x1b["):
            final, params = tok[-1], tok[2:-1]
            n = int(params) if params.isdigit() else None
            if final == "K":                      # erase in line
                if params in ("", "0"):
                    del buf[cur:]
                elif params == "1":
                    buf[:cur] = [" "] * min(cur, len(buf))
                elif params == "2":
                    buf.clear()
            elif final == "C":                    # cursor forward
                cur += n or 1
            elif final == "D":                    # cursor back
                cur = max(0, cur - (n or 1))
            elif final == "G":                    # cursor to column
                cur = max(0, (n or 1) - 1)
            elif final == "P":                    # delete characters
                del buf[cur:cur + (n or 1)]
        elif tok[0] == "\x1b" or (tok[0] < " " and tok != "\t"):
            continue
        else:
            for ch in tok:
                while len(buf) < cur:
                    buf.append(" ")
                if cur < len(buf):
                    buf[cur] = ch
                else:
                    buf.append(ch)
                cur += 1
    return "".join(buf).rstrip()


class Assembler:
    """Group complete lines into redaction units; keep PEM keys whole."""

    def __init__(self, max_block_lines: int = 400):
        self.pending: list[str] = []
        self.max = max_block_lines

    def feed(self, lines: list[str]) -> list[str]:
        out: list[str] = []
        for line in lines:
            if self.pending:
                self.pending.append(line)
                if PEM_END.search(line) or len(self.pending) >= self.max:
                    out.append("".join(self.pending))
                    self.pending = []
            elif PEM_BEGIN.search(line) and not PEM_END.search(line):
                self.pending = [line]
            else:
                out.append(line)
        return out

    def flush(self) -> list[str]:
        out = ["".join(self.pending)] if self.pending else []
        self.pending = []
        return out


def _split(buf: bytes) -> tuple[list[bytes], bytes]:
    """Complete lines (with their newline) and the unfinished remainder."""
    if b"\n" not in buf:
        return [], buf
    head, _, rest = buf.rpartition(b"\n")
    return [ln + b"\n" for ln in head.split(b"\n")], rest


MAX_PARTIAL = 1 << 20  # a "line" this long without a newline is flushed anyway


def is_cast_header(line: bytes) -> bool:
    """True for an asciinema (asciicast v2/v3) header line."""
    try:
        h = json.loads(line)
    except ValueError:
        return False
    return isinstance(h, dict) and "version" in h and ("width" in h or "term" in h)


class CastDecoder:
    """asciicast event lines -> complete lines of terminal output.

    Only output events (``"o"``) are kept; input, resize and marker events and
    the header are dropped. An event can end mid-line, so output is buffered
    until its newline like any other stream.
    """

    def __init__(self):
        self.rem = b""

    def feed(self, lines: list[bytes]) -> list[bytes]:
        data = [self.rem]
        for ln in lines:
            s = ln.strip()
            if not s.startswith(b"["):
                continue
            try:
                ev = json.loads(s)
            except ValueError:
                continue
            if isinstance(ev, list) and len(ev) >= 3 and ev[1] == "o" and isinstance(ev[2], str):
                data.append(ev[2].encode("utf-8", "surrogateescape"))
        out, self.rem = _split(b"".join(data))
        return out

    def flush(self) -> list[bytes]:
        rem, self.rem = self.rem, b""
        return [rem] if rem else []


class Tail:
    """Incremental reader for one growing file, by path.

    The file is opened, read from *offset* and closed on every :meth:`read`,
    so many idle logs cost no descriptors. A shrinking file (truncation) or a
    new inode (replaced file) restarts at the top. asciicast files are decoded
    to their terminal output.
    """

    def __init__(self, path, offset: int = 0, ino: int | None = None):
        self.path = str(path)
        self.offset = offset
        self.ino = ino
        self.rem = b""
        self.cast: bool | None = None
        self.decoder: CastDecoder | None = None

    @property
    def consumed(self) -> int:
        """Bytes fully handed out; safe to resume from."""
        return self.offset - len(self.rem)

    def _decide(self, first: bytes | None) -> None:
        if first is None:
            with open(self.path, "rb") as f:
                first = f.readline()
        self.cast = is_cast_header(first)
        self.decoder = CastDecoder() if self.cast else None

    def read(self, limit: int = 1 << 22) -> list[bytes]:
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            return []
        if (self.ino is not None and st.st_ino != self.ino) or st.st_size < self.offset:
            self.offset, self.rem, self.cast, self.decoder = 0, b"", None, None
        self.ino = st.st_ino
        if st.st_size == self.offset:
            return []
        start = self.offset
        with open(self.path, "rb") as f:
            f.seek(self.offset)
            chunk = f.read(limit)
        self.offset += len(chunk)
        lines, self.rem = _split(self.rem + chunk)
        if len(self.rem) > MAX_PARTIAL:
            lines.append(self.rem)
            self.rem = b""
        if not lines:
            return []
        if self.cast is None:
            self._decide(lines[0] if start == 0 else None)
        return self.decoder.feed(lines) if self.cast else lines

    def flush(self) -> list[bytes]:
        rem, self.rem = self.rem, b""
        if self.cast is None and rem:
            self._decide(rem if self.offset == len(rem) else None)
        if self.cast:
            return self.decoder.feed([rem]) + self.decoder.flush()
        return [rem] if rem else []


def follow_file(path: str, on_lines, *, poll: float = 0.5, stop=lambda: False,
                on_idle=lambda: None, sleep=time.sleep) -> None:
    """Call ``on_lines(list[bytes])`` with each batch of complete lines of
    *path*, from its start, then as it grows - like ``tail -F``.

    Truncation and replacement restart from the top. The final partial line
    is passed when *stop* turns true.
    """
    open(path, "rb").close()   # fail early if unreadable
    tail = Tail(path)
    while True:
        lines = tail.read()
        if lines:
            on_lines(lines)
            continue
        if stop():
            break
        on_idle()
        sleep(poll)
    rest = tail.flush()
    if rest:
        on_lines(rest)


class DirFollower:
    """Follow every matching file in a folder (one log per terminal session).

    New files are picked up as they appear. *state* maps file name to
    ``{"offset", "ino"}`` so a restart resumes where it stopped. With
    *new_only*, files present at the first scan and absent from *state* start
    at their current end.
    """

    def __init__(self, root, pattern: str = "*", state: dict | None = None,
                 exclude=(), new_only: bool = False):
        self.root = Path(root)
        self.pattern = pattern
        self.state = dict(state or {})
        self.exclude = {str(Path(p).resolve()) for p in exclude}
        self.tails: dict[str, Tail] = {}
        self._first = True
        self.new_only = new_only

    def scan(self) -> list[str]:
        added = []
        for p in sorted(self.root.iterdir()):
            name = p.name
            if name in self.tails or name.startswith(".") or not fnmatch.fnmatch(name, self.pattern):
                continue
            if not p.is_file() or str(p.resolve()) in self.exclude:
                continue
            st = self.state.get(name)
            if st:
                tail = Tail(p, st.get("offset", 0), st.get("ino"))
            elif self._first and self.new_only:
                s = p.stat()
                tail = Tail(p, s.st_size, s.st_ino)
            else:
                tail = Tail(p)
            self.tails[name] = tail
            added.append(name)
        self._first = False
        return added

    def poll(self) -> list[tuple[str, list[bytes]]]:
        self.scan()
        out = []
        for name, tail in self.tails.items():
            lines = tail.read()
            if lines:
                out.append((name, lines))
        return out

    def flush(self) -> list[tuple[str, list[bytes]]]:
        return [(n, ls) for n, t in self.tails.items() if (ls := t.flush())]

    def snapshot(self) -> dict:
        for name, t in self.tails.items():
            self.state[name] = {"offset": t.consumed, "ino": t.ino}
        return self.state


def follow_stream(stream, on_lines, *, stop=lambda: False, on_idle=lambda: None) -> None:
    """Like :func:`follow_file` for a pipe (stdin): line by line until EOF."""
    while not stop():
        line = stream.readline()
        if not line:
            break
        on_lines([line])
        on_idle()
