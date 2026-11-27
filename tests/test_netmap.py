import ipaddress as ipa
import unittest

from redactator import Config, Vault, redact, unredact
from redactator.netmap import NetMap, is_generic


def net(t):
    return ipa.ip_network(t, strict=False)


class TestNetMap(unittest.TestCase):
    SCOPE = """
203.0.113.0/25 and 198.51.100.203, 198.51.100.130
10.30.1.61 10.30.1.182 in 10.30.1.0/24; Rubrik 10.30.150.0/24
Azure 10.206.0.0/16: 10.206.0.0/24 10.206.2.0/26 10.206.149.0/24
hub 172.16.82.0/20, AI 10.77.10.59, range 192.0.2.208-214
"""

    def _redact(self, text=SCOPE, vault=None):
        cfg = Config(); cfg.llm_enabled = False
        v = vault or Vault()
        return redact(text, v, cfg, None), v

    def test_containment_preserved(self):
        _res, v = self._redact()
        pairs = [(e.original, e.placeholder) for e in v.entries if e.category.startswith("ipv")]
        for o1, p1 in pairs:
            for o2, p2 in pairs:
                if "/" in o2:
                    self.assertEqual(net(o1).subnet_of(net(o2)), net(p1).subnet_of(net(p2)),
                                     f"{o1} in {o2} vs {p1} in {p2}")

    def test_unrelated_networks_do_not_overlap(self):
        _res, v = self._redact()
        a = net(v.get_or_create("10.30.1.0/24", "ipv4_cidr"))
        b = net(v.get_or_create("10.206.0.0/16", "ipv4_cidr"))
        self.assertFalse(a.overlaps(b))

    def test_internal_external_and_host_bits(self):
        res, v = self._redact()
        self.assertTrue(v.get_or_create("10.30.1.61", "ipv4").startswith("10."))
        self.assertTrue(v.get_or_create("198.51.100.203", "ipv4").startswith("198.18."))
        self.assertTrue(v.get_or_create("10.30.1.61", "ipv4").endswith(".1.61"))
        # a last-octet range stays meaningful because host bits are kept
        start = v.get_or_create("192.0.2.208", "ipv4")
        self.assertIn(f"{start}-214", res.text)

    def test_cidr_with_host_bits_keeps_them(self):
        _res, v = self._redact()
        ph = v.get_or_create("172.16.82.0/20", "ipv4_cidr")
        self.assertTrue(ph.endswith(".82.0/20"))

    def test_never_allocates_onto_an_original(self):
        # the client really uses 10.200/16 and 10.201/16: placeholders avoid them
        _res, v = self._redact("a 10.1.1.1 b 10.200.5.5 c 10.201.7.7")
        blocks = {net(e.placeholder).supernet(new_prefix=16) for e in v.entries}
        self.assertFalse(blocks & {net("10.200.0.0/16"), net("10.201.0.0/16")})

    def test_roundtrip_exact(self):
        res, v = self._redact()
        back, _ = unredact(res.text, v)
        self.assertEqual(back, self.SCOPE)

    def test_unredact_maps_new_hosts_and_subranges(self):
        _res, v = self._redact()
        host = v.get_or_create("10.30.1.61", "ipv4")
        sub = host.rsplit(".", 1)[0] + ".0/25"
        other = host.rsplit(".", 1)[0] + ".62"
        back, n = unredact(f"scan {sub} then {other}", v)
        self.assertEqual(back, "scan 10.30.1.0/25 then 10.30.1.62")
        self.assertEqual(n, 2)

    def test_unknown_ip_outside_blocks_untouched(self):
        _res, v = self._redact()
        back, n = unredact("see 8.8.8.8", v)
        self.assertEqual((back, n), ("see 8.8.8.8", 0))

    def test_parent_learned_after_children(self):
        m = NetMap()
        a = m.map_address("10.50.1.5")
        b = m.map_address("10.50.2.6")
        parent = net(m.map_cidr("10.50.0.0/16"))
        self.assertIn(ipa.ip_address(a), parent)
        self.assertIn(ipa.ip_address(b), parent)

    def test_persisted(self):
        import tempfile, os
        _res, v = self._redact()
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "v.json")
            v.save(p)
            v2 = Vault.load(p)
            self.assertEqual(v2.get_or_create("10.30.1.62", "ipv4"),
                             v.get_or_create("10.30.1.62", "ipv4"))

    def test_generic(self):
        for t in ("10.0.0.0/8", "0.0.0.0", "127.0.0.1", "192.168.0.0/16", "::1"):
            self.assertTrue(is_generic(t), t)
        for t in ("10.1.0.0/16", "8.8.8.8", "192.168.1.1"):
            self.assertFalse(is_generic(t), t)

    def test_ipv6_nesting(self):
        res, v = self._redact("net 2606:4700:10::/48 host 2606:4700:10::6814:1 ula fd12:3456::1")
        ph_net = net(v.get_or_create("2606:4700:10::/48", "ipv6_cidr"))
        ph_host = ipa.ip_address(v.get_or_create("2606:4700:10::6814:1", "ipv6"))
        self.assertIn(ph_host, ph_net)
        self.assertTrue(str(ph_net).startswith("2001:db8"))
        self.assertTrue(v.get_or_create("fd12:3456::1", "ipv6").startswith("fd00"))
        back, _ = unredact(res.text, v)
        self.assertIn("2606:4700:10::6814:1", back)


class TestCaseAndPeople(unittest.TestCase):
    def test_domain_case_variants_share_identity_and_reverse_exactly(self):
        cfg = Config(); cfg.llm_enabled = False
        v = Vault()
        text = "Morvex.com and a@morvex.com and MORVEX.COM"
        res = redact(text, v, cfg, None)
        self.assertIn("Domain1.example", res.text)
        self.assertIn("domain1.example", res.text)
        self.assertIn("DOMAIN1.EXAMPLE", res.text)
        self.assertEqual(unredact(res.text, v)[0], text)

    def test_config_term_inside_underscore_word(self):
        cfg = Config(client_names=["Globex"]); cfg.llm_enabled = False
        v = Vault()
        res = redact("db globex_prod on GLOBEX", v, cfg, None)
        self.assertNotIn("globex", res.text.lower())
        self.assertEqual(unredact(res.text, v)[0], "db globex_prod on GLOBEX")

    def test_people_and_phones(self):
        cfg = Config(people=["Dana Holt"]); cfg.llm_enabled = False
        v = Vault()
        text = "| Dana Holt | 312-555-0142 | (646) 555-0177 | +44 20 7946 0958 |"
        res = redact(text, v, cfg, None)
        for leak in ("Holt", "312-555-0142", "(646) 555-0177", "7946"):
            self.assertNotIn(leak, res.text)
        self.assertIn("Person1", res.text)
        self.assertIn("555-555-01", res.text)
        self.assertEqual(unredact(res.text, v)[0], text)

    def test_not_phones(self):
        from redactator.detectors import iter_matches
        got = iter_matches("NIST SP 800-115 on 2026-10-28, v1.2.3, 10.30.1.61, 192.0.2.208-214",
                           Config())
        self.assertFalse([m for m in got if m.category == "phone"])

    def test_related_client_names_share_a_base(self):
        cfg = Config(client_names=["Morvex", "Morvex Technologies", "Morvex Rubrik"]); cfg.llm_enabled = False
        v = Vault()
        text = "Morvex Technologies, Inc. (Morvex) and Morvex Rubrik"
        res = redact(text, v, cfg, None)
        self.assertIn("Client1 Technologies, Inc. (Client1)", res.text)
        self.assertNotIn("Rubrik", res.text)  # non-generic extra word: separate placeholder
        self.assertEqual(unredact(res.text, v)[0], text)

    def test_internal_tld_detected_and_kept(self):
        cfg = Config(); cfg.llm_enabled = False
        v = Vault()
        res = redact("dc01.globex-corp.local is up", v, cfg, None)
        self.assertNotIn("globex", res.text)
        self.assertTrue(res.text.split()[0].endswith(".local"))


if __name__ == "__main__":
    unittest.main()
