import ipaddress
import re
import unittest

from redactator import placeholders as ph


class TestPlaceholders(unittest.TestCase):
    def test_deterministic(self):
        for cat, orig in [("ipv4", "8.8.8.8"), ("domain", "acme.com"),
                          ("hash", "31d6cfe0d16ae931b73c59d7e0c089c0"),
                          ("username", "jsmith"), ("password", "Secret123!")]:
            self.assertEqual(ph.generate(cat, orig, 0), ph.generate(cat, orig, 0))

    def test_ipv4_is_valid_and_typed(self):
        pub = ph.generate("ipv4", "8.8.8.8", 0)
        prv = ph.generate("ipv4", "10.1.2.3", 0)
        self.assertTrue(ipaddress.ip_address(pub))
        self.assertTrue(ipaddress.ip_address(prv).is_private)

    def test_ipv4_internal_external_distinct(self):
        intern = ph.generate("ipv4", "10.1.2.3", 0)
        extern = ph.generate("ipv4", "8.8.8.8", 0)
        self.assertTrue(intern.startswith("10."))
        self.assertFalse(extern.startswith("10."))
        self.assertNotEqual(intern.split(".")[:2], extern.split(".")[:2])

    def test_ipv6_internal_external_distinct(self):
        intern = ph.generate("ipv6", "fc00::1", 0)
        extern = ph.generate("ipv6", "2606:4700::1111", 0)
        self.assertTrue(intern.startswith("fd"))
        self.assertTrue(extern.startswith("2001:db8"))

    def test_ipv6_valid(self):
        v = ph.generate("ipv6", "2606:4700::1", 3)
        self.assertEqual(ipaddress.ip_address(v).version, 6)

    def test_cidr_keeps_prefix(self):
        v = ph.generate("ipv4_cidr", "192.168.0.0/24", 0)
        self.assertTrue(v.endswith("/24"))
        net = ipaddress.ip_network(v, strict=True)  # network-aligned
        self.assertEqual(net.prefixlen, 24)

    def test_domain_shape(self):
        self.assertTrue(ph.generate("domain", "acme.com", 0).endswith(".example"))

    def test_hash_hex_same_length_and_case(self):
        orig = "31D6CFE0D16AE931B73C59D7E0C089C0"
        out = ph.generate("hash", orig, 0)
        self.assertEqual(len(out), len(orig))
        self.assertTrue(re.fullmatch(r"[0-9A-F]+", out))

    def test_hash_lmnt_pair(self):
        orig = "aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0"
        out = ph.generate("hash", orig, 0)
        self.assertRegex(out, r"^[0-9a-f]{32}:[0-9a-f]{32}$")

    def test_hash_crypt_prefix_kept(self):
        out = ph.generate("hash", "$6$salt$abcdefghij", 0)
        self.assertTrue(out.startswith("$6$"))

    def test_mac_format(self):
        out = ph.generate("mac", "00:11:22:33:44:55", 0)
        self.assertRegex(out, r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")

    def test_password_length_bounded(self):
        out = ph.generate("password", "short", 0)
        self.assertGreaterEqual(len(out), 8)

    def test_uuid_shape(self):
        out = ph.generate("uuid", "11111111-2222-3333-4444-555555555555", 0)
        self.assertRegex(out, r"^[0-9a-f-]{36}$")

    def test_ccard_luhn_valid(self):
        from redactator.detectors import _luhn_ok
        out = ph.generate("ccard", "4111111111111111", 0)
        self.assertTrue(_luhn_ok(re.sub(r"\D", "", out)))


if __name__ == "__main__":
    unittest.main()
