import unittest

from redactator.config import Config
from redactator.detectors import _luhn_ok, _valid_domain, iter_matches, llm_candidates


def cats(text, config=None):
    config = config or Config()
    return sorted({m.category for m in iter_matches(text, config)})


def spans_for(text, category, config=None):
    config = config or Config()
    return [m.text for m in iter_matches(text, config) if m.category == category]


class TestDetectors(unittest.TestCase):
    def test_ipv4(self):
        self.assertIn("ipv4", cats("ping 192.168.1.1"))

    def test_ipv4_cidr(self):
        got = iter_matches("route 10.20.0.0/16 dev eth0", Config())
        self.assertTrue(any(m.category == "ipv4_cidr" and m.text == "10.20.0.0/16" for m in got))

    def test_generic_private_blocks_and_addresses_kept(self):
        got = iter_matches("route 10.0.0.0/8 via 0.0.0.0, lo 127.0.0.1, 192.168.0.0/16", Config())
        self.assertEqual([m for m in got if m.category.startswith("ipv")], [])

    def test_ipv6(self):
        self.assertIn("ipv6", cats("addr 2001:db8::dead:beef"))

    def test_mac_not_ipv6(self):
        got = iter_matches("mac 00:11:22:33:44:55", Config())
        chosen = [m for m in got if m.text == "00:11:22:33:44:55"]
        # mac should be present and outrank ipv6 by priority
        self.assertTrue(any(m.category == "mac" for m in chosen))

    def test_email_splits(self):
        self.assertEqual(spans_for("x jane.doe@acme.com y", "username"), ["jane.doe"])
        self.assertEqual(spans_for("x jane.doe@acme.com y", "domain"), ["acme.com"])

    def test_domain_valid(self):
        self.assertTrue(_valid_domain("acme.com"))
        self.assertTrue(_valid_domain("dc01.corp.acme.co.uk"))
        self.assertFalse(_valid_domain("README.md"))
        self.assertFalse(_valid_domain("run.sh"))
        self.assertFalse(_valid_domain("single"))

    def test_domuser(self):
        got = iter_matches(r"login ACME\jsmith here", Config())
        self.assertTrue(any(m.category == "netbios" and m.text == "ACME" for m in got))
        self.assertTrue(any(m.category == "username" and m.text == "jsmith" for m in got))

    def test_unc_host(self):
        self.assertEqual(spans_for(r"copy \\FILESRV01\share\x", "hostname"), ["FILESRV01"])

    def test_password_kv(self):
        self.assertEqual(spans_for('password="hunter2!"', "password"), ["hunter2!"])
        self.assertEqual(spans_for("pwd=abc123", "password"), ["abc123"])

    def test_secret_token_kv(self):
        self.assertIn("api_key_val", "".join(spans_for('api_key=api_key_val', "token")) + "x")

    def test_user_kv_skips_allowlist(self):
        self.assertEqual(spans_for("user=root", "username"), [])
        self.assertEqual(spans_for("user=alice", "username"), ["alice"])

    def test_secretsdump_custom_user(self):
        line = "svc_sql:1150:aad3b435b51404eeaad3b435b51404ee:e19ccf75ee54e06b06a5907af13cef42:::"
        got = iter_matches(line, Config())
        hashes = [m.text for m in got if m.category == "hash"]
        users = [m.text for m in got if m.category == "username"]
        self.assertIn("e19ccf75ee54e06b06a5907af13cef42", hashes)       # real NT redacted
        self.assertNotIn("aad3b435b51404eeaad3b435b51404ee", hashes)    # blank LM kept
        self.assertIn("svc_sql", users)

    def test_default_accounts_exempt(self):
        # built-in / default account names are kept; their hashes still redacted
        for name in ("Administrator", "krbtgt", "Guest", "root", "_spotlight", "postgres"):
            line = f"{name}:500:aad3b435b51404eeaad3b435b51404ee:e19ccf75ee54e06b06a5907af13cef42:::"
            got = iter_matches(line, Config())
            users = [m.text for m in got if m.category == "username"]
            hashes = [m.text for m in got if m.category == "hash"]
            self.assertNotIn(name, users, f"{name} should be exempt")
            self.assertIn("e19ccf75ee54e06b06a5907af13cef42", hashes)

    def test_macos_service_account_pattern(self):
        # underscore-prefixed macOS daemon accounts are exempt generically
        got = iter_matches("user=_fakedaemon123 and user=realguy", Config())
        users = [m.text for m in got if m.category == "username"]
        self.assertIn("realguy", users)
        self.assertNotIn("_fakedaemon123", users)

    def test_default_account_forced_by_config(self):
        # an explicit config username overrides the default-account exemption
        cfg = Config(usernames=["Administrator"])
        got = iter_matches("Administrator logged in", cfg)
        self.assertIn("Administrator", [m.text for m in got if m.category == "username"])

    def test_default_hashes_exempt(self):
        # blank LM + empty-password NT are well-known constants -> not redacted
        line = "Administrator:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::"
        hashes = [m.text for m in iter_matches(line, Config()) if m.category == "hash"]
        self.assertEqual(hashes, [])

    def test_mixed_hashes_only_real_redacted(self):
        line = "svc:1103:aad3b435b51404eeaad3b435b51404ee:e19ccf75ee54e06b06a5907af13cef42:::"
        # (detectors may report the span more than once; the engine dedupes on
        # selection - here we only care which distinct hashes are flagged)
        hashes = {m.text for m in iter_matches(line, Config()) if m.category == "hash"}
        self.assertEqual(hashes, {"e19ccf75ee54e06b06a5907af13cef42"})

    def test_shadow(self):
        got = iter_matches("root:$6$abcd$efghijABCDEFmnop:19000:0:99999:7:::", Config())
        self.assertTrue(any(m.category == "hash" and m.text.startswith("$6$") for m in got))

    def test_aws_key(self):
        self.assertIn("awskey", cats("key AKIAIOSFODNN7EXAMPLE used"))

    def test_jwt(self):
        jwt = "eyJhbGciOiJIUzI1NiISInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTYifQ.abcDEF123_-xyz"
        self.assertIn("jwt", cats(jwt))

    def test_sid(self):
        self.assertIn("sid", cats("owner S-1-5-21-1004336348-1177238915-682003330-512"))

    def test_uuid(self):
        self.assertIn("uuid", cats("id 550e8400-e29b-41d4-a716-446655440000"))

    def test_ccard_luhn(self):
        self.assertIn("ccard", cats("card 4111 1111 1111 1111"))
        self.assertNotIn("ccard", cats("num 4111 1111 1111 1112"))  # fails Luhn

    def test_config_terms(self):
        cfg = Config(client_names=["Globex"], extra_terms=["ProjectZeus"])
        got = iter_matches("Globex runs ProjectZeus", cfg)
        self.assertTrue(any(m.category == "client" and m.text == "Globex" for m in got))
        self.assertTrue(any(m.category == "term" and m.text == "ProjectZeus" for m in got))

    def test_disabled_category(self):
        cfg = Config(disabled={"uuid"})
        self.assertNotIn("uuid", cats("id 550e8400-e29b-41d4-a716-446655440000", cfg))

    def test_luhn_helper(self):
        self.assertTrue(_luhn_ok("4111111111111111"))
        self.assertFalse(_luhn_ok("4111111111111112"))

    def test_llm_candidates_bare_hex_and_hostish(self):
        text = "checksum 9e107d9d372bb6826bd81d3542a419d6 on EXCH2016 box"
        cands = llm_candidates(text, taken=[], config=Config())
        self.assertIn("9e107d9d372bb6826bd81d3542a419d6", cands)
        self.assertIn("EXCH2016", cands)

    def test_llm_candidates_respect_taken(self):
        text = "EXCH2016"
        taken = [(0, len(text))]
        self.assertEqual(llm_candidates(text, taken=taken, config=Config()), {})


if __name__ == "__main__":
    unittest.main()
