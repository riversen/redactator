"""Subnet-consistent IP / CIDR placeholder mapping.

Each original *network* is mapped onto a placeholder block of the same size,
and addresses keep their host bits inside that block. That preserves the
topology a reader (or an LLM) needs to reason about scope:

* a host stays inside its subnet  (10.30.1.61 in 10.30.1.0/24),
* nested networks stay nested     (10.206.2.0/26 inside 10.206.0.0/16),
* unrelated networks never overlap,
* ranges stay valid               (192.0.2.208-214).

Addresses with no enclosing network in the text get an *implicit* one
(internal: /16, external: /24) so hosts that share a subnet keep sharing one.
Internal originals map into 10.x (IPv6: fd00::/16), external originals into
reserved, public-looking space (198.18.0.0/15, then the RFC 5737 ranges,
then 240.0.0.0/4; IPv6: 2001:db8::/32). Placeholder blocks are never
allocated on top of an original network the vault knows about.
"""
from __future__ import annotations

import ipaddress as ipa
from typing import Union

Network = Union[ipa.IPv4Network, ipa.IPv6Network]

_INTERNAL = {
    4: [ipa.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                                    "100.64.0.0/10", "169.254.0.0/16", "127.0.0.0/8")],
    6: [ipa.ip_network(n) for n in ("fc00::/7", "fe80::/10", "::1/128")],
}

# Whole private/special blocks carry no client information; they are left as-is.
GENERIC_NETWORKS = frozenset(ipa.ip_network(n) for n in (
    "0.0.0.0/0", "0.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
    "::/0", "fc00::/7", "fd00::/8", "fe80::/10", "ff00::/8",
))
GENERIC_ADDRESSES = frozenset(ipa.ip_address(a) for a in (
    "0.0.0.0", "255.255.255.255", "127.0.0.1", "::", "::1",
))

_POOLS = {
    (4, True): ["10.200.0.0/13", "10.208.0.0/12", "10.224.0.0/11", "10.192.0.0/13",
                "10.128.0.0/10", "10.64.0.0/10", "10.0.0.0/10"],
    (4, False): ["198.18.0.0/15", "203.0.113.0/24", "198.51.100.0/24", "192.0.2.0/24",
                 "240.0.0.0/4"],
    (6, True): ["fd00::/16", "fd00::/8"],
    (6, False): ["2001:db8::/32"],
}
_POOLS = {k: [ipa.ip_network(p) for p in v] for k, v in _POOLS.items()}

# Prefix of the implicit network created for an address/CIDR with no parent.
IMPLICIT_PREFIX = {(4, True): 16, (4, False): 24, (6, True): 64, (6, False): 64}

# Hard stop when scanning a pool for a free block (keeps IPv6 bounded).
_SCAN_LIMIT = 1 << 16


def is_internal(net: Network) -> bool:
    return any(net.subnet_of(n) for n in _INTERNAL[net.version])


def is_generic(token: str) -> bool:
    """True for values that identify nobody (0.0.0.0, 127.0.0.1, 10.0.0.0/8 ...)."""
    try:
        if "/" in token:
            return ipa.ip_network(token, strict=False) in GENERIC_NETWORKS
        return ipa.ip_address(token) in GENERIC_ADDRESSES
    except ValueError:
        return False


def _overlaps(block: Network, nets) -> bool:
    return any(block.version == n.version and block.overlaps(n) for n in nets)


class NetMap:
    """Original network -> placeholder network table with derivation rules."""

    def __init__(self, pairs=()):
        self.maps: list[tuple[Network, Network]] = []
        self.avoid: list[Network] = []
        for orig, ph in pairs:
            self.maps.append((ipa.ip_network(orig), ipa.ip_network(ph)))

    # -- persistence -----------------------------------------------------
    def to_list(self) -> list[dict]:
        return [{"original": str(o), "placeholder": str(p)} for o, p in self.maps]

    @classmethod
    def from_list(cls, data) -> "NetMap":
        return cls((d["original"], d["placeholder"]) for d in data or [])

    # -- inputs ----------------------------------------------------------
    def note_original(self, token: str) -> None:
        """Remember an original value so no placeholder block lands on it."""
        try:
            net = ipa.ip_network(token, strict=False)
        except ValueError:
            return
        if not any(net == a for a in self.avoid):
            self.avoid.append(net)

    def note_placeholder(self, token: str) -> None:
        """Reserve an already-issued (legacy) placeholder address."""
        self.note_original(token)

    # -- mapping ---------------------------------------------------------
    def map_address(self, token: str) -> str:
        addr = ipa.ip_address(token)
        net = ipa.ip_network((addr, addr.max_prefixlen))
        return str(self.map_network(net).network_address)

    def map_cidr(self, token: str) -> str:
        """Map 'a.b.c.d/p', keeping any host bits written in the original."""
        ip_txt, prefix = token.split("/", 1)
        addr = ipa.ip_address(ip_txt)
        net = ipa.ip_network(token, strict=False)
        ph = self.map_network(net)
        offset = int(addr) - int(net.network_address)
        return f"{ipa.ip_address(int(ph.network_address) + offset)}/{prefix}"

    def map_network(self, net: Network) -> Network:
        hit = self._lookup(net)
        if hit is not None:
            orig, ph = hit
            base = int(ph.network_address) + (int(net.network_address) - int(orig.network_address))
            return ipa.ip_network((base, net.prefixlen))
        key = (net.version, is_internal(net))
        implicit = IMPLICIT_PREFIX[key]
        if net.prefixlen > implicit:
            self.map_network(net.supernet(new_prefix=implicit))
            return self.map_network(net)
        self.note_original(str(net))
        ph = self._from_children(net, key) or self._allocate(net, key)
        self.maps.append((net, ph))
        return ph

    # -- reversal --------------------------------------------------------
    def _owner(self, net: Network):
        """(orig, ph) whose placeholder block contains *net*, most specific first."""
        best = None
        for orig, ph in self.maps:
            if ph.version == net.version and net.subnet_of(ph):
                if best is None or ph.prefixlen > best[1].prefixlen:
                    best = (orig, ph)
        return best

    def reverse(self, token: str) -> str | None:
        """Map a placeholder-space address/CIDR the vault never issued back to
        the original network (e.g. a host or subrange an LLM proposed)."""
        try:
            if "/" in token:
                ip_txt, prefix = token.split("/", 1)
                addr = ipa.ip_address(ip_txt)
                net = ipa.ip_network(token, strict=False)
            else:
                addr = ipa.ip_address(token)
                prefix = None
                net = ipa.ip_network((addr, addr.max_prefixlen))
        except ValueError:
            return None
        hit = self._owner(net)
        if hit is None:
            return None
        orig, ph = hit
        real = ipa.ip_address(int(orig.network_address) + (int(addr) - int(ph.network_address)))
        return f"{real}/{prefix}" if prefix is not None else str(real)

    # -- internals -------------------------------------------------------
    def _lookup(self, net: Network):
        best = None
        for orig, ph in self.maps:
            if orig.version == net.version and net.subnet_of(orig):
                if best is None or orig.prefixlen > best[0].prefixlen:
                    best = (orig, ph)
        return best

    def _in_pools(self, block: Network, key) -> bool:
        return any(block.subnet_of(p) for p in _POOLS[key] if p.prefixlen <= block.prefixlen)

    def _from_children(self, net: Network, key):
        """Reuse the block implied by already-mapped subnets, if they agree."""
        kids = [(o, p) for o, p in self.maps if o.version == net.version and o.subnet_of(net)]
        if not kids:
            return None
        bases = {int(p.network_address) - (int(o.network_address) - int(net.network_address))
                 for o, p in kids}
        if len(bases) != 1:
            return None
        base = bases.pop()
        try:
            cand = ipa.ip_network((base, net.prefixlen))  # raises if misaligned
        except ValueError:
            return None
        others = [p for o, p in self.maps if (o, p) not in kids]
        if _overlaps(cand, others) or not self._in_pools(cand, key):
            return None
        return cand

    def _allocate(self, net: Network, key) -> Network:
        used = [p for _, p in self.maps]
        for respect_avoid in (True, False):
            for pool in _POOLS[key]:
                if pool.prefixlen > net.prefixlen:
                    continue
                for i, cand in enumerate(pool.subnets(new_prefix=net.prefixlen)):
                    if i >= _SCAN_LIMIT:
                        break
                    if _overlaps(cand, used):
                        continue
                    if respect_avoid and _overlaps(cand, self.avoid):
                        continue
                    return cand
        # Pools exhausted (not reachable in practice): reuse the first pool block.
        pool = _POOLS[key][0]
        if pool.prefixlen <= net.prefixlen:
            return next(pool.subnets(new_prefix=net.prefixlen))
        return ipa.ip_network((int(pool.network_address), net.prefixlen), strict=False)
