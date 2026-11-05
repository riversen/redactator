import os
import stat
import tempfile
import unittest
from pathlib import Path

from redactator.vault import Vault


class TestVault(unittest.TestCase):
    def test_consistency(self):
        v = Vault()
        a = v.get_or_create("10.0.0.1", "ipv4")
        b = v.get_or_create("10.0.0.1", "ipv4")
        self.assertEqual(a, b)

    def test_unique_per_original(self):
        v = Vault()
        a = v.get_or_create("10.0.0.1", "ipv4")
        b = v.get_or_create("10.0.0.2", "ipv4")
        self.assertNotEqual(a, b)

    def test_placeholder_never_equals_original(self):
        v = Vault()
        # Force a case where the natural placeholder equals the original.
        ph = v.get_or_create("10.200.0.0", "ipv4")  # private pool starts here
        self.assertNotEqual(ph, "10.200.0.0")

    def test_reverse_lookup(self):
        v = Vault()
        ph = v.get_or_create("jsmith", "username")
        self.assertEqual(v.original_for(ph), "jsmith")

    def test_alias(self):
        v = Vault()
        out = v.register_alias("dc01.acme.com", "host01.client1.example", "domain")
        self.assertEqual(v.original_for(out), "dc01.acme.com")

    def test_decisions_cache(self):
        v = Vault()
        v.remember_decision("DC01", True, "hostname")
        self.assertEqual(v.recall_decision("DC01"), {"sensitive": True, "category": "hostname"})

    def test_save_load_roundtrip_and_perms(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "sub" / "vault.json"
            v = Vault()
            v.get_or_create("10.0.0.1", "ipv4")
            v.get_or_create("jsmith", "username")
            v.remember_decision("DC01", True, "hostname")
            v.save(path)
            mode = stat.S_IMODE(os.stat(path).st_mode)
            self.assertEqual(mode, 0o600)
            v2 = Vault.load(path)
            self.assertEqual(v2.original_for(v.get_or_create("10.0.0.1", "ipv4")), "10.0.0.1")
            self.assertEqual(v2.recall_decision("DC01")["category"], "hostname")
            # counters preserved so new allocations don't collide
            self.assertEqual(v2.get_or_create("10.0.0.1", "ipv4"), v.get_or_create("10.0.0.1", "ipv4"))


if __name__ == "__main__":
    unittest.main()
