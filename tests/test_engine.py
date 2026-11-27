import json
import unittest

from redactator import Config, Vault, redact, unredact


def rt(text, config=None, llm=None):
    config = config or Config()
    config.llm_enabled = llm is not None
    v = Vault()
    res = redact(text, v, config, llm)
    back, n = unredact(res.text, v)
    return res, back, n, v


class FakeLLM:
    """Duck-typed stand-in for LLMClient used to drive the fallback path."""
    def __init__(self, decisions):
        self.decisions = decisions
        self.last_error = None

    def classify(self, items):
        out = {}
        for it in items:
            tok = it["token"]
            if tok in self.decisions:
                cat = self.decisions[tok]
                out[tok] = {"sensitive": True, "category": cat}
            else:
                out[tok] = {"sensitive": False, "category": "term"}
        return out


class TestEngine(unittest.TestCase):
    def test_basic_roundtrip(self):
        text = "host 10.0.0.5 user ACME\\jsmith pass password=Hunter2!\n"
        res, back, n, _ = rt(text)
        self.assertEqual(back, text)
        self.assertGreater(res.num_replacements, 0)

    def test_consistency_same_value_same_placeholder(self):
        text = "a 10.0.0.9 b 10.0.0.9 c 10.0.0.10"
        res, _, _, _ = rt(text)
        # the two identical IPs must map to the same placeholder
        parts = res.text.split()
        self.assertEqual(parts[1], parts[3])
        self.assertNotEqual(parts[1], parts[5])

    def test_original_absent_after_redaction(self):
        text = "connect 203.0.113.9 to secret.acme-corp.com with password=p@ss"
        res, _, _, _ = rt(text)
        for leak in ("203.0.113.9", "acme-corp", "p@ss"):
            self.assertNotIn(leak, res.text)

    def test_ansi_preserved(self):
        text = "\x1b[31mERROR\x1b[0m host 10.0.0.1 down\x1b[0m"
        res, back, _, _ = rt(text)
        self.assertIn("\x1b[31m", res.text)
        self.assertIn("\x1b[0m", res.text)
        self.assertNotIn("10.0.0.1", res.text)
        self.assertEqual(back, text)

    def test_ansi_glued_token_detected_and_reversed(self):
        # token sits directly against the colour escape (no separating space)
        text = "\x1b[33m10.0.0.1\x1b[0m MAC \x1b[33m00:0C:29:AB:CD:EF\x1b[0m"
        res, back, _, _ = rt(text)
        self.assertNotIn("10.0.0.1", res.text)
        self.assertNotIn("00:0C:29:AB:CD:EF", res.text)
        self.assertIn("\x1b[33m", res.text)  # colour codes preserved
        self.assertEqual(back, text)          # exact round-trip incl. escapes

    def test_json_stays_valid_and_roundtrips(self):
        obj = {"ip": "10.1.2.3", "user": "jsmith", "note": "ok"}
        text = json.dumps(obj)
        res, back, _, _ = rt(text)
        reparsed = json.loads(res.text)  # still valid JSON
        self.assertEqual(set(reparsed.keys()), set(obj.keys()))
        self.assertEqual(back, text)

    def test_json_quoted_kv_detected(self):
        import json as _json
        obj = {"user": "jsmith", "password": "S3cr3t!", "nthash": "e19ccf75ee54e06b06a5907af13cef42", "domain": "ACME"}
        text = _json.dumps(obj)
        res, back, _, _ = rt(text)
        for leak in ("jsmith", "S3cr3t!", "e19ccf75ee54e06b06a5907af13cef42", '"ACME"'):
            self.assertNotIn(leak, res.text)
        self.assertEqual(set(_json.loads(res.text).keys()), set(obj.keys()))
        self.assertEqual(back, text)

    def test_unicode_preserved(self):
        text = "café 10.0.0.1 — naïve 日本語 user=józef"
        res, back, _, _ = rt(text)
        self.assertEqual(back, text)
        self.assertIn("café", res.text)
        self.assertIn("日本語", res.text)

    def test_cidr_beats_bare_ip(self):
        text = "subnet 10.0.0.0/24 only"
        res, back, _, _ = rt(text)
        self.assertNotIn("10.0.0.0/24", res.text)
        self.assertTrue(any(tok.endswith("/24") for tok in res.text.split()))
        self.assertEqual(back, text)

    def test_idempotent_with_same_vault(self):
        text = "host fs01.acme.com and user ACME\\jsmith"
        cfg = Config(); cfg.llm_enabled = False
        v = Vault()
        once = redact(text, v, cfg, None)
        twice = redact(once.text, v, cfg, None)
        self.assertEqual(once.text, twice.text)
        self.assertEqual(twice.num_replacements, 0)

    def test_alias_placeholders_follow_the_linked_name(self):
        cfg = Config(client_names=["Morvex", "Morvex Technologies", "MT", "MTI"],
                     aliases={"MT": "Morvex Technologies", "MTI": "Morvex Technologies"})
        cfg.llm_enabled = False
        v = Vault()
        text = "Morvex Technologies, Inc. (MT) and MTI; mt; Morvex HQ"
        res = redact(text, v, cfg, None)
        self.assertEqual(res.text, "Client1 Technologies, Inc. (C1T) and C1TI; c1t; Client1 HQ")
        self.assertEqual(unredact(res.text, v)[0], text)

    def test_alias_seen_before_its_target(self):
        cfg = Config(client_names=["Globex Industries", "GI"], aliases={"GI": "Globex Industries"})
        cfg.llm_enabled = False
        v = Vault()
        res = redact("GI first, then Globex Industries", v, cfg, None)
        self.assertEqual(res.text, "C1 first, then Client1")
        self.assertEqual(unredact(res.text, v)[0], "GI first, then Globex Industries")

    def test_real_ip_that_looks_like_a_placeholder_is_still_redacted(self):
        # IP placeholders are not protected: a real 10.200.x address in a later
        # file must not leak or reverse to someone else's original.
        cfg = Config(); cfg.llm_enabled = False
        v = Vault()
        first = redact("host 10.1.1.1 up", v, cfg, None)
        ph = first.text.split()[1]
        second = redact(f"pivot via {ph}", v, cfg, None)
        self.assertNotIn(ph, second.text)
        back, _ = unredact(second.text, v)
        self.assertEqual(back, f"pivot via {ph}")

    def test_subdomain_host_label_redacted(self):
        text = "DC01.acme-corp.com and mail.acme-corp.com"
        res, back, _, _ = rt(text)
        self.assertNotIn("DC01", res.text)
        self.assertIn("mail.", res.text)  # generic label kept
        self.assertEqual(back, text)

    def test_default_accounts_not_redacted(self):
        text = ("Administrator:500:aad3b435b51404eeaad3b435b51404ee:"
                "e19ccf75ee54e06b06a5907af13cef42:::\n"
                "pivot via ACME\\jdoe next\n")
        res, back, _, _ = rt(text)
        self.assertIn("Administrator", res.text)                        # built-in kept
        self.assertIn("aad3b435b51404eeaad3b435b51404ee", res.text)      # blank LM kept
        self.assertNotIn("e19ccf75ee54e06b06a5907af13cef42", res.text)   # real hash redacted
        self.assertNotIn("jdoe", res.text)                              # real user redacted
        self.assertEqual(back, text)

    def test_internal_external_ip_distinct(self):
        text = "internal 10.1.1.1 external 203.0.113.50 ok"
        res, back, _, _ = rt(text)
        toks = res.text.split()
        self.assertTrue(toks[1].startswith("10."))             # internal looks internal
        self.assertFalse(toks[3].startswith("10."))            # external does not
        self.assertNotEqual(toks[1].split(".")[:2], toks[3].split(".")[:2])
        self.assertEqual(back, text)

    def test_ipv6_roundtrip_internal_external(self):
        text = "ula fc00::1234 global 2606:4700::1111 end"
        res, back, _, _ = rt(text)
        self.assertNotIn("fc00::1234", res.text)
        self.assertNotIn("2606:4700::1111", res.text)
        self.assertEqual(back, text)

    def test_well_known_hash_preserved_roundtrip(self):
        text = "u:1103:aad3b435b51404eeaad3b435b51404ee:e19ccf75ee54e06b06a5907af13cef42:::"
        res, back, _, _ = rt(text)
        self.assertIn("aad3b435b51404eeaad3b435b51404ee", res.text)     # blank LM kept
        self.assertNotIn("e19ccf75ee54e06b06a5907af13cef42", res.text)  # real hash redacted
        self.assertEqual(back, text)

    def test_llm_flags_hostname(self):
        text = "pivot to EXCH2016 then dump"
        llm = FakeLLM({"EXCH2016": "hostname"})
        cfg = Config(); cfg.llm_enabled = True
        v = Vault()
        res = redact(text, v, cfg, llm)
        self.assertNotIn("EXCH2016", res.text)
        back, _ = unredact(res.text, v)
        self.assertEqual(back, text)

    def test_llm_decision_cached_in_vault(self):
        text = "box EXCH2016 here"
        llm = FakeLLM({"EXCH2016": "hostname"})
        cfg = Config(); cfg.llm_enabled = True
        v = Vault()
        redact(text, v, cfg, llm)
        self.assertIsNotNone(v.recall_decision("EXCH2016"))

    def test_llm_not_called_when_disabled(self):
        text = "box EXCH2016 here"
        cfg = Config(); cfg.llm_enabled = False
        v = Vault()
        res = redact(text, v, cfg, None)
        self.assertIn("EXCH2016", res.text)  # untouched without LLM/config


if __name__ == "__main__":
    unittest.main()
