import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from redactator import Config, Vault, redact, suggest, unredact
from redactator.suggest import _host_patterns


def cfg(**kw):
    c = Config.from_dict(kw)
    c.llm_enabled = False
    return c


class TestConfigPatterns(unittest.TestCase):
    def test_pattern_catches_unlisted_hosts(self):
        c = cfg(patterns={"hostname": ["MVX[A-Za-z0-9-]{2,}"]})
        v = Vault()
        text = "DCs MVXDC01 and mvxdc02; file server MVXFS03; MVX alone; xMVXDC01 not"
        res = redact(text, v, c, None)
        for leak in ("DCs MVXDC01", "mvxdc02", "MVXFS03"):
            self.assertNotIn(leak, res.text)
        self.assertIn("MVX alone", res.text)         # needs 2+ more chars
        self.assertIn("xMVXDC01", res.text)          # boundary: glued to a letter
        self.assertEqual(unredact(res.text, v)[0], text)

    def test_allow_beats_pattern(self):
        c = cfg(patterns={"hostname": ["MVX[A-Za-z0-9-]{2,}"]}, allow=["MVXPUBLIC"])
        self.assertIn("MVXPUBLIC", redact("MVXPUBLIC MVXDC01", Vault(), c, None).text)

    def test_bad_pattern_is_a_config_error(self):
        with self.assertRaises(ValueError):
            Config.from_dict({"patterns": {"hostname": ["MVX[("]}})


class TestPublicDomains(unittest.TestCase):
    TEXT = ("see https://wordpress.org/plugins/disable-wp-rest-api/ and "
            "https://learn.microsoft.com/kb and nvd.nist.gov; client www.morvex.com; "
            "tenant morvex.onmicrosoft.com; mail secure@microsoft.com")

    def test_public_kept_client_redacted(self):
        res = redact(self.TEXT, Vault(), cfg(), None)
        for kept in ("wordpress.org/plugins", "learn.microsoft.com", "nvd.nist.gov", "@microsoft.com"):
            self.assertIn(kept, res.text)
        for gone in ("morvex.com", "morvex.onmicrosoft.com", "secure@"):
            self.assertNotIn(gone, res.text)

    def test_switch_off(self):
        res = redact(self.TEXT, Vault(), cfg(keep_public_domains=False), None)
        self.assertNotIn("wordpress.org", res.text)

    def test_configured_domain_still_redacted(self):
        res = redact("ref cisco.com", Vault(), cfg(domains=["cisco.com"]), None)
        self.assertNotIn("cisco.com", res.text)


class FakeLLM:
    last_error = None

    def __init__(self, terms):
        self.terms = terms

    def suggest_terms(self, chunks):
        return self.terms


class TestSuggestPatternsAndVariants(unittest.TestCase):
    def test_host_patterns(self):
        self.assertEqual(_host_patterns(["MVXDC01", "MVXDC02"]),
                         {"MVX[A-Za-z0-9-]{2,}": ["MVXDC01", "MVXDC02"]})
        self.assertEqual(_host_patterns(["DESKTOP-ABC12", "DESKTOP-XYZ34"]), {})
        self.assertEqual(_host_patterns(["MVXDC01"]), {})
        self.assertEqual(_host_patterns(["MVXDC01", "MVXSQL02", "ACMEFS1"]),
                         {"MVX[A-Za-z0-9-]{2,}": ["MVXDC01", "MVXSQL02"]})

    def test_pattern_suggested_with_existing_hostname(self):
        text = "controllers MVXDC01 (10.1.1.10) and MVXDC02 (10.1.1.11); MVXSQL03\n"
        llm = FakeLLM([{"term": "MVXDC02", "category": "hostname"}])
        res = suggest.collect_suggestions(text, {"mvxdc01"}, llm, existing_hostnames=["MVXDC01"],
                                          product_check=False)
        pats = [it for it in res.items if it.cat_key == "patterns.hostname"]
        self.assertEqual([p.term for p in pats], ["MVX[A-Za-z0-9-]{2,}"])
        self.assertEqual(pats[0].count, 3)

    def test_apply_to_config_writes_patterns(self):
        with TemporaryDirectory() as d:
            path = Path(d) / "c.json"
            suggest.apply_to_config(path, {"patterns.hostname": ["MVX[A-Za-z0-9-]{2,}"],
                                           "hostnames": ["MVXDC01"]})
            data = json.loads(path.read_text())
            self.assertEqual(data["patterns"], {"hostname": ["MVX[A-Za-z0-9-]{2,}"]})
            self.assertIn("mvx[a-za-z0-9-]{2,}", suggest.existing_terms_lower(data))
            Config.from_dict(data)  # loads back fine

    def test_variants_of_known_names_dropped(self):
        text = ("Morvex runs Morvex-Guest and Morvex-Internal; Morvex’s report "
                "Morvex_TechnologiesInc_Pentest_Report; Morvex Technologies, Inc.\n")
        llm = FakeLLM([{"term": t, "category": c} for t, c in [
            ("Morvex", "client"), ("Morvex’s", "client"), ("Morvex-Guest", "hostname"),
            ("Morvex-Internal", "hostname"), ("Morvex_TechnologiesInc_Pentest_Report", "extra")]])
        terms = {it.term for it in suggest.collect_suggestions(text, set(), llm, product_check=False).items}
        self.assertIn("Morvex", terms)
        self.assertIn("Morvex Technologies", terms)  # generic extension kept
        for gone in ("Morvex’s", "Morvex-Guest", "Morvex-Internal",
                     "Morvex_TechnologiesInc_Pentest_Report"):
            self.assertNotIn(gone, terms)


if __name__ == "__main__":
    unittest.main()
