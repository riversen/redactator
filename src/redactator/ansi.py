"""Detection of ANSI / VT escape sequences.

Color-coded terminal logs embed escape sequences such as ``\x1b[31;1m``. We
never want to redact inside those (or let a detector straddle one), so the
engine treats their spans as protected. Because redaction only rewrites the
spans a detector matched, leaving every other byte untouched, protecting the
escape spans is enough to keep colour codes perfectly intact.
"""
from __future__ import annotations

import re

# CSI sequences (ESC [ ... final), OSC sequences (ESC ] ... BEL/ST), and the
# simpler two-byte escapes. Good enough for real-world terminal logs.
_ANSI_RE = re.compile(
    r"""
    \x1b\[[0-?]*[ -/]*[@-~]            # CSI ... final byte
  | \x1b\][^\x07\x1b]*(?:\x07|\x1b\\)  # OSC ... BEL or ST
  | \x1b[PX^_][^\x1b]*\x1b\\           # DCS/PM/APC/SOS ... ST
  | \x1b[@-Z\\-_]                      # two-byte escape
    """,
    re.VERBOSE,
)


def ansi_spans(text: str) -> list[tuple[int, int]]:
    """Return ``(start, end)`` spans covering every escape sequence in *text*."""
    return [(m.start(), m.end()) for m in _ANSI_RE.finditer(text)]


def strip_ansi(text: str) -> str:
    """Return *text* with every escape sequence removed (handy for previews)."""
    return _ANSI_RE.sub("", text)
