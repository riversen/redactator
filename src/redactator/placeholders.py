"""Format-preserving placeholder generation.

Every unique sensitive value is swapped for a placeholder that *looks like* the
original (an IP maps to a reserved-range IP, a domain to a ``*.example`` domain,
a hash to a same-length hex string, ...) while being drawn from documentation /
reserved space so it is obviously synthetic and unlikely to collide with real
data. Generation is deterministic in the per-category index, so a given vault
always rebuilds the same placeholders.

The vault calls :func:`generate` with an increasing ``index`` until it gets a
string that does not collide, so these functions only need to be deterministic,
not globally unique on their own.
"""
from __future__ import annotations

import ipaddress
import random
import re
import string

from .constants import INTERNAL_TLDS

# IPv4 synthetic pools. Internal originals (RFC1918 + CGNAT + link-local +
# loopback) map into a private-looking 10.200.x block; external originals map
# into a public-looking reserved block starting 198.18. The two never share
# their first two octets, so internal vs external is obvious at a glance.
_INTERNAL_V4_NETS = [
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
              "100.64.0.0/10", "169.254.0.0/16", "127.0.0.0/8")
]
_INTERNAL_V4_BASE = int(ipaddress.ip_address("10.200.0.0"))
_INTERNAL_V4_TOP = int(ipaddress.ip_address("10.255.255.254"))
# External pool: RFC 2544 benchmarking block (large, non-routable) first, then
# RFC 5737 documentation ranges. None of these begin with 10.200.
_EXTERNAL_V4_POOLS = [
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
]
# IPv6 synthetic bases: internal (ULA fc00::/7, link-local, loopback) -> a
# ULA-looking fd00:: block; external (global) -> the 2001:db8::/32 doc range.
_INTERNAL_V6_NETS = [ipaddress.ip_network(n) for n in ("fc00::/7", "fe80::/10", "::1/128")]
_INTERNAL_V6_BASE = int(ipaddress.ip_address("fd00::"))
_EXTERNAL_V6_BASE = int(ipaddress.ip_address("2001:db8::"))


def _rng(category: str, index: int) -> random.Random:
    """Deterministic RNG seeded by (category, index) - never by the secret."""
    return random.Random(f"redactator::{category}::{index}")


def _is_internal_v4(ip: ipaddress.IPv4Address) -> bool:
    return any(ip in net for net in _INTERNAL_V4_NETS)


def _internal_v4(index: int) -> str:
    addr = _INTERNAL_V4_BASE + index
    if addr > _INTERNAL_V4_TOP:
        addr = _INTERNAL_V4_BASE + (index % (_INTERNAL_V4_TOP - _INTERNAL_V4_BASE))
    octets = [(addr >> 24) & 255, (addr >> 16) & 255, (addr >> 8) & 255, addr & 255]
    if octets[3] in (0, 255):
        octets[3] = 1
    return ".".join(str(o) for o in octets)


def _external_v4(index: int) -> str:
    offset = index
    for net in _EXTERNAL_V4_POOLS:
        hosts = int(net.num_addresses) - 2  # skip network + broadcast
        if offset < hosts:
            return str(net.network_address + 1 + offset)
        offset -= hosts
    addr = int(ipaddress.ip_address("240.0.0.1")) + offset  # reserved 240.0.0.0/4
    return str(ipaddress.ip_address(addr & 0xFFFFFFFF))


def _ipv4(original: str, index: int) -> str:
    try:
        internal = _is_internal_v4(ipaddress.ip_address(original))
    except ValueError:
        internal = False
    return _internal_v4(index) if internal else _external_v4(index)


def _is_internal_v6(ip: ipaddress.IPv6Address) -> bool:
    return any(ip in net for net in _INTERNAL_V6_NETS)


def _ipv6(original: str, index: int) -> str:
    try:
        internal = _is_internal_v6(ipaddress.ip_address(original))
    except ValueError:
        internal = False
    base = _INTERNAL_V6_BASE if internal else _EXTERNAL_V6_BASE
    return str(ipaddress.ip_address(base + index + 1))


def _cidr(original: str, index: int, v6: bool) -> str:
    try:
        net = ipaddress.ip_network(original, strict=False)
        prefix = net.prefixlen
        base_ip = str(net.network_address)
    except ValueError:
        prefix = 64 if v6 else 24
        base_ip = original
    base = _ipv6(base_ip, index) if v6 else _ipv4(base_ip, index)
    # Re-align to the network boundary so the result is a clean CIDR.
    try:
        out = ipaddress.ip_network(f"{base}/{prefix}", strict=False)
        return f"{out.network_address}/{prefix}"
    except ValueError:
        return f"{base}/{prefix}"


def _mac(original: str, index: int) -> str:
    sep = "-" if "-" in original else ":"
    upper = any(c in "ABCDEF" for c in original)
    r = _rng("mac", index)
    tail = [r.randint(0, 255) for _ in range(5)]
    # 02: locally-administered, unicast - an obviously synthetic OUI.
    octets = [0x02] + tail
    fmt = "{:02X}" if upper else "{:02x}"
    return sep.join(fmt.format(o) for o in octets)


def _hostname(original: str, index: int) -> str:
    n = index + 1
    letters = sum(c.isalpha() for c in original)
    uppers = sum(c.isupper() for c in original)
    if letters and uppers == letters:
        return f"HOST{n:02d}"
    return f"host{n:02d}"


def _netbios(original: str, index: int) -> str:
    return f"DOM{index + 1:02d}"


def _username(original: str, index: int) -> str:
    return f"user{index + 1}"


def _client(original: str, index: int) -> str:
    return f"Client{index + 1}"


def _term(original: str, index: int) -> str:
    return f"TERM{index + 1}"


def _domain(original: str, index: int) -> str:
    # Registered-domain placeholder; the engine prepends preserved subdomains.
    # Internal zones keep their suffix (acme.local -> client1.local).
    # "domainN" rather than "clientN": client names already use ClientN, and the
    # two must not read as the same organisation.
    tld = original.rsplit(".", 1)[-1].lower()
    if tld in INTERNAL_TLDS:
        return f"domain{index + 1}.{tld}"
    return f"domain{index + 1}.example"


def _person(original: str, index: int) -> str:
    return f"Person{index + 1}"


def _phone(original: str, index: int) -> str:
    """Same layout, fictional digits (NANP 555-01xx range where it applies)."""
    digits = [c for c in original if c.isdigit()]
    n = len(digits)
    if n == 10 or (n == 11 and digits[0] == "1"):
        lead = digits[:1] if n == 11 else []
        line = f"{100 + index:04d}"[-4:]
        new = lead + list("555555" + line)
    else:
        # keep the country code (digits before the first separator after '+')
        m = re.match(r"\+(\d{1,3})", original)
        keep = len(m.group(1)) if m else 0
        r = _rng("phone", index)
        new = digits[:keep] + [str(r.randint(0, 9)) for _ in range(n - keep)]
    it = iter(new)
    return "".join(next(it) if c.isdigit() else c for c in original)


_PW_CLASSES = [string.ascii_lowercase, string.ascii_uppercase, string.digits, "!@#$%^&*-_"]


def _password(original: str, index: int) -> str:
    r = _rng("password", index)
    n = max(8, min(len(original), 32))
    # Guarantee one of each class, then fill, so it still "looks like" a password.
    chars = [r.choice(c) for c in _PW_CLASSES]
    pool = string.ascii_letters + string.digits
    chars += [r.choice(pool) for _ in range(max(0, n - len(chars)))]
    r.shuffle(chars)
    return "".join(chars[:n])


def _hex_like(original: str, index: int) -> str:
    upper = any(c in "ABCDEF" for c in original)
    r = _rng("hash", index)
    digits = "0123456789" + ("ABCDEF" if upper else "abcdef")
    return "".join(r.choice(digits) for _ in original)


def _hash(original: str, index: int) -> str:
    s = original
    # LM:NT style pair of two hex halves.
    m = re.fullmatch(r"([0-9a-fA-F]+):([0-9a-fA-F]+)", s)
    if m:
        return f"{_hex_like(m.group(1), index)}:{_hex_like(m.group(2), index * 7 + 1)}"
    # crypt(3) style: $id$[rounds=..$]salt$hash
    if s.startswith("$"):
        parts = s.split("$")
        r = _rng("hash", index)
        b64 = string.ascii_letters + string.digits + "./"
        out = []
        for i, p in enumerate(parts):
            if i <= 1 or p.startswith("rounds="):
                out.append(p)  # keep "", id, and rounds= marker
            else:
                out.append("".join(r.choice(b64) for _ in p) if p else p)
        return "$".join(out)
    # pure hex digest
    if re.fullmatch(r"[0-9a-fA-F]+", s):
        return _hex_like(s, index)
    # anything else: same-length base64-ish
    r = _rng("hash", index)
    b64 = string.ascii_letters + string.digits
    return "".join(r.choice(b64) for _ in s)


def _awskey(original: str, index: int) -> str:
    prefix = original[:4] if len(original) >= 4 else "AKIA"
    r = _rng("awskey", index)
    body = "".join(r.choice(string.ascii_uppercase + string.digits) for _ in range(max(0, len(original) - len(prefix))))
    return prefix + body


def _b64url(r: random.Random, n: int) -> str:
    alpha = string.ascii_letters + string.digits + "-_"
    return "".join(r.choice(alpha) for _ in range(n))


def _jwt(original: str, index: int) -> str:
    r = _rng("jwt", index)
    segs = original.split(".")
    lens = [len(s) for s in segs] if len(segs) == 3 else [36, 120, 43]
    return ".".join(_b64url(r, max(8, n)) for n in lens)


def _token(original: str, index: int) -> str:
    r = _rng("token", index)
    if re.fullmatch(r"[0-9a-fA-F]+", original):
        return _hex_like(original, index)
    alpha = string.ascii_letters + string.digits
    body = "".join(r.choice(alpha) for _ in original.rstrip("="))
    return body + ("=" * (len(original) - len(original.rstrip("="))))


def _privkey(original: str, index: int) -> str:
    m = re.search(r"-----BEGIN ([A-Z0-9 ]+?)-----", original)
    label = m.group(1) if m else "PRIVATE KEY"
    r = _rng("privkey", index)
    lines = ["".join(r.choice(string.ascii_letters + string.digits + "+/") for _ in range(64)) for _ in range(4)]
    lines.append("".join(r.choice(string.ascii_letters + string.digits + "+/") for _ in range(32)) + "=")
    body = "\n".join(lines)
    return f"-----BEGIN {label}-----\n{body}\n-----END {label}-----"


def _uuid(original: str, index: int) -> str:
    r = _rng("uuid", index)
    hexd = "0123456789abcdef"
    raw = "".join(r.choice(hexd) for _ in range(32))
    out = f"{raw[:8]}-{raw[8:12]}-{raw[12:16]}-{raw[16:20]}-{raw[20:]}"
    if any(c in "ABCDEF" for c in original):
        out = out.upper()
    return out


def _sid(original: str, index: int) -> str:
    parts = original.split("-")
    r = _rng("sid", index)
    if len(parts) >= 5:
        head = parts[:4]          # S-1-5-21
        rid = parts[-1]           # keep the RID (often meaningful: 500, 1001)
        middle = parts[4:-1]
        new_middle = [str(r.randint(1000000000, 4000000000)) for _ in middle]
        return "-".join(head + new_middle + [rid])
    return original  # unusual shape - leave structurally alone


def _luhn_checksum_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _ccard(original: str, index: int) -> str:
    seps = [(i, c) for i, c in enumerate(original) if not c.isdigit()]
    digits = [c for c in original if c.isdigit()]
    r = _rng("ccard", index)
    body = [r.randint(0, 9) for _ in range(len(digits) - 1)]
    # choose last digit so the whole thing is Luhn-valid, like a real PAN
    for last in range(10):
        candidate = "".join(str(d) for d in body) + str(last)
        if _luhn_checksum_ok(candidate):
            digits = list(candidate)
            break
    out = list("".join(digits))
    # re-insert original separators at their positions
    for pos, ch in seps:
        out.insert(pos, ch)
    return "".join(out)


def _llm(original: str, index: int) -> str:
    return f"REDACTED{index + 1}"


_GENERATORS = {
    "ipv4": _ipv4,
    "ipv6": _ipv6,
    "ipv4_cidr": lambda o, i: _cidr(o, i, v6=False),
    "ipv6_cidr": lambda o, i: _cidr(o, i, v6=True),
    "mac": _mac,
    "hostname": _hostname,
    "netbios": _netbios,
    "username": _username,
    "client": _client,
    "person": _person,
    "phone": _phone,
    "term": _term,
    "domain": _domain,
    "password": _password,
    "hash": _hash,
    "awskey": _awskey,
    "jwt": _jwt,
    "token": _token,
    "privkey": _privkey,
    "uuid": _uuid,
    "sid": _sid,
    "ccard": _ccard,
    "llm": _llm,
}


def generate(category: str, original: str, index: int) -> str:
    """Return a deterministic placeholder for *original* in *category*.

    *index* is the per-category occurrence counter; the vault increments it on
    collision, so this only needs to be a deterministic function of the inputs.
    """
    gen = _GENERATORS.get(category)
    if gen is None:
        return f"REDACTED_{category.upper()}{index + 1}"
    return gen(original, index)
