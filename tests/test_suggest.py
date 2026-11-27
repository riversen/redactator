import json
import os
import stat
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from redactator import suggest


class FakeLLM:
    def __init__(self, terms, error=None):
        self._terms = terms
        self.last_error = error

    def suggest_terms(self, chunks):
        return list(self._terms)


class TestChunkAndOccurrences(unittest.TestCase):
    def test_chunk_splits(self):
        text = "".join(f"line {i}\n" for i in range(2000))
        chunks = suggest._chunk(text, max_chars=500)
        self.assertGreater(len(chunks), 1)
        self.assertEqual("".join(suggest._chunk(text, max_chars=500, overlap=0)), text)  # lossless
        self.assertTrue(all(len(c) <= 500 for c in chunks))
        seen = set("".join(chunks).splitlines())
        self.assertEqual(seen, set(text.splitlines()))            # every line covered
        # consecutive chunks share context at the seam
        tail = chunks[0][-300:].split("\n", 1)[1]
        self.assertTrue(chunks[1].startswith(tail))

    def test_chunk_prefers_paragraph_break_and_cuts_long_lines(self):
        para = "x" * 60 + "\n"
        text = para * 5 + "\n" + para * 3
        chunks = suggest._chunk(text, max_chars=400, overlap=0)
        self.assertEqual(chunks[0], para * 5 + "\n")
        long = ("word " * 300).strip()
        parts = suggest._chunk(long, max_chars=200, overlap=0)
        self.assertEqual("".join(parts), long)
        self.assertTrue(all(len(p) <= 200 for p in parts))

    def test_chunk_small(self):
        self.assertEqual(suggest._chunk("hello"), ["hello"])

    def test_occurrences(self):
        text = "see Globex here and Globex there"
        n, sample = suggest._occurrences(text, "Globex")
        self.assertEqual(n, 2)
        self.assertIn("Globex", sample)

    def test_occurrences_absent(self):
        self.assertEqual(suggest._occurrences("nothing", "Globex"), (0, ""))

    def test_occurrences_case_insensitive(self):
        n, _ = suggest._occurrences("WELCOME TO GLOBEX", "Globex")
        self.assertEqual(n, 1)

    def test_occurrences_nonword_boundary_term(self):
        n, _ = suggest._occurrences("host is foo.internal here", ".internal")
        self.assertEqual(n, 1)


class TestCollect(unittest.TestCase):
    TEXT = "Acme Corp runs PROJECTZEUS on dc-fin; contact bob at 10.0.0.1\n"

    def test_llm_suggestions_normalized(self):
        llm = FakeLLM([
            {"term": "Acme Corp", "category": "client", "reason": "company"},
            {"term": "PROJECTZEUS", "category": "extra", "reason": "project"},
            {"term": "dc-fin", "category": "hostname", "reason": "host"},
        ])
        res = suggest.collect_suggestions(self.TEXT, set(), llm)
        items = res.items
        self.assertFalse(res.used_fallback)
        by_term = {it.term: it for it in items}
        self.assertEqual(by_term["Acme Corp"].cat_key, "client_names")
        self.assertEqual(by_term["PROJECTZEUS"].cat_key, "extra_terms")
        self.assertEqual(by_term["dc-fin"].cat_key, "hostnames")

    def test_case_variant_not_dropped(self):
        llm = FakeLLM([{"term": "Acme Corp", "category": "client", "reason": "c"}])
        items = suggest.collect_suggestions("acme corp runs here", set(), llm).items
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].term, "Acme Corp")

    def test_drops_hallucinated_term(self):
        llm = FakeLLM([{"term": "NotInText", "category": "client", "reason": "x"}])
        items = suggest.collect_suggestions(self.TEXT, set(), llm, heuristics=False).items
        self.assertEqual(items, [])

    def test_dedup_case_insensitive(self):
        llm = FakeLLM([
            {"term": "Acme Corp", "category": "client", "reason": "a"},
            {"term": "acme corp", "category": "client", "reason": "b"},
        ])
        items = suggest.collect_suggestions(self.TEXT, set(), llm, heuristics=False).items
        self.assertEqual(len(items), 1)

    def test_excludes_existing(self):
        llm = FakeLLM([{"term": "Acme Corp", "category": "client", "reason": "a"}])
        items = suggest.collect_suggestions(self.TEXT, {"acme corp"}, llm, heuristics=False).items
        self.assertEqual(items, [])

    def test_fallback_without_llm(self):
        text = "server DC01-FIN and EXCH2019 box\n"
        res = suggest.collect_suggestions(text, set(), llm=None)
        items = res.items
        self.assertTrue(res.used_fallback)
        terms = {it.term for it in items}
        self.assertIn("EXCH2019", terms)
        self.assertIn("DC01-FIN", terms)
        self.assertTrue(all(it.cat_key == "hostnames" for it in items))


class TestHeuristics(unittest.TestCase):
    ROE = (
        "**Morvex Technologies, Inc.**\n\n**To: Dana Holt**\n\n"
        "**From:** Lena Ward - CEO\n\nKestrel Security, LLC\n\n"
        "authorizes testing of Morvex Technologies, Inc.\u2019s (MT) systems\n\n"
        "## MTI\n\n| Name | Position | Phone | E-mail |\n"
        "| Mia Chen | XRT Team Director | 415.555.0188 | miachen@kestrelsecurity.com |\n"
        "| Raj Patel | Senior Systems Engineer |  | <rpatel@morvex.com> |\n"
        "<p>Jane Q. Public</p>\n<p>Manager \u2013 Information Security</p>\n"
        "# RULES OF ENGAGEMENT\nThe rules of engagement apply.\nSUBJECT: test\n"
        "BIOS/UEFI, NIST, CEO, QTD Toolkit\n"
    )

    def terms(self, text=ROE, llm=None):
        return {it.term: it for it in suggest.collect_suggestions(text, set(), llm).items}

    def test_org_short_form_and_initialisms(self):
        t = self.terms()
        for term in ("Morvex Technologies", "Morvex", "MT", "MTI", "Kestrel Security", "Kestrel"):
            self.assertIn(term, t)
            self.assertEqual(t[term].cat_key, "client_names")

    def test_people(self):
        t = self.terms()
        for term in ("Dana Holt", "Lena Ward", "Mia Chen", "Raj Patel", "Jane Q. Public"):
            self.assertIn(term, t)
            self.assertEqual(t[term].cat_key, "people")
        self.assertNotIn("Senior Systems Engineer", t)
        self.assertNotIn("Team Director", t)

    def test_fallback_noise_filtered(self):
        t = self.terms()
        for noise in ("ENGAGEMENT", "RULES", "SUBJECT", "BIOS", "UEFI", "NIST", "CEO"):
            self.assertNotIn(noise, t)
        self.assertIn("QTD", t)
        self.assertEqual(t["QTD"].cat_key, "extra_terms")

    def test_heuristics_added_alongside_llm(self):
        llm = FakeLLM([{"term": "QTD Toolkit", "category": "extra", "reason": "product"}])
        t = self.terms(llm=llm)
        self.assertIn("QTD Toolkit", t)
        self.assertIn("Morvex", t)
        self.assertNotIn("QTD", t)  # no pattern fallback when the LLM answered


class TestCleanLLMTerms(unittest.TestCase):
    def test_gpt_oss_cell_noise_cleaned(self):
        text = ("Morvex Technologies, Inc. HQ. Morvex UK, Morvex CN, Tech Center QLM Data, "
                "London Datacenter, Azure \u2013 IEC (India region), Microsoft Azure, "
                "M365 - Microsoft Teams, Kestrel XRT team, XRT, Rubrik on Prem, Rubrik, "
                "PureStorage Flash Array, morvex.com, Tech Center\n")
        llm = FakeLLM([
            {"term": "Morvex Technologies, Inc.", "category": "client"},
            {"term": "Tech Center", "category": "client"},
            {"term": "Morvex", "category": "client"},
            {"term": "XRT", "category": "client"},
            {"term": "Rubrik", "category": "extra"},
            {"term": "Morvex UK", "category": "domain"},
            {"term": "Morvex CN", "category": "domain"},
            {"term": "morvex.com", "category": "domain"},
            {"term": "Tech Center QLM Data", "category": "extra"},
            {"term": "London Datacenter", "category": "hostname"},
            {"term": "Azure \u2013 IEC (India region)", "category": "hostname"},
            {"term": "Microsoft Azure", "category": "extra"},
            {"term": "M365 - Microsoft Teams", "category": "extra"},
            {"term": "Kestrel XRT team", "category": "extra"},
            {"term": "Rubrik on Prem", "category": "client"},
            {"term": "PureStorage Flash Array", "category": "extra"},
        ])
        items = suggest.collect_suggestions(text, set(), llm, heuristics=False).items
        terms = {it.term for it in items}
        self.assertEqual(terms, {"Morvex", "Morvex Technologies", "Tech Center", "XRT", "Rubrik",
                                 "PureStorage Flash Array"})


class ProductLLM(FakeLLM):
    def __init__(self, terms, products):
        super().__init__(terms)
        self.products = set(products)
        self.sent = []

    def flag_products(self, items):
        self.sent = [it["term"] for it in items]
        return {it["term"] for it in items if it["term"] in self.products}


class TestProductPass(unittest.TestCase):
    TEXT = ("Morvex Technologies, Inc. uses Rubrik and PureStorage Flash Array; "
            "QTD Toolkit holds data. Contact Dana Holt at dholt@morvex.com\n")

    def test_flags_products_and_spares_structural_and_people(self):
        llm = ProductLLM([{"term": "Rubrik", "category": "extra"},
                          {"term": "PureStorage Flash Array", "category": "extra"},
                          {"term": "QTD Toolkit", "category": "extra"}],
                         products={"Rubrik", "PureStorage Flash Array", "Morvex"})
        res = suggest.collect_suggestions(self.TEXT, set(), llm)
        by = {it.term: it for it in res.items}
        self.assertTrue(by["Rubrik"].product)
        self.assertTrue(by["PureStorage Flash Array"].product)
        self.assertFalse(by["QTD Toolkit"].product)
        self.assertFalse(by["Morvex"].product)        # structural client: never sent
        self.assertNotIn("Morvex", llm.sent)
        self.assertNotIn("Morvex Technologies", llm.sent)
        self.assertNotIn("Dana Holt", llm.sent)     # people: never sent
        self.assertEqual(set(res.products), {"Rubrik", "PureStorage Flash Array"})

    def test_product_check_off(self):
        llm = ProductLLM([{"term": "Rubrik", "category": "extra"}], products={"Rubrik"})
        res = suggest.collect_suggestions(self.TEXT, set(), llm, product_check=False)
        self.assertFalse(any(it.product for it in res.items))
        self.assertEqual(llm.sent, [])


class TestAliasLinks(unittest.TestCase):
    TEXT = ("**Morvex Technologies, Inc.**\nauthorizes testing of Morvex Technologies, Inc.\u2019s (MT)"
            " systems\n## MTI\n")

    def test_links_from_initialisms(self):
        res = suggest.collect_suggestions(self.TEXT, set(), None)
        self.assertEqual(res.links, {"MT": "Morvex Technologies", "MTI": "Morvex Technologies"})

    def test_merge_links_needs_both_ends_configured(self):
        data = {"client_names": ["Morvex Technologies", "MT"]}
        new = suggest.merge_links(data, {"MT": "Morvex Technologies", "MTI": "Morvex Technologies"})
        self.assertEqual(new, {"MT": "Morvex Technologies"})
        self.assertEqual(data["aliases"], {"MT": "Morvex Technologies"})
        self.assertEqual(suggest.merge_links(data, {"MT": "Morvex Technologies"}), {})  # idempotent

    def test_apply_to_config_writes_links_not_marker(self):
        with TemporaryDirectory() as d:
            path = Path(d) / "c.json"
            data, _ = suggest.apply_to_config(
                path, {"client_names": ["Morvex Technologies", "MT", "MTI"]},
                {"MT": "Morvex Technologies", "MTI": "Morvex Technologies"})
            saved = json.loads(path.read_text())
            self.assertEqual(saved["aliases"], {"MT": "Morvex Technologies", "MTI": "Morvex Technologies"})
            self.assertNotIn("_new_links", saved)
            self.assertEqual(len(data["_new_links"]), 2)


class VendorLLM(ProductLLM):
    def flag_products(self, items):
        self.sent = [it["term"] for it in items]
        return {t: v for t, v in self.products.items() if t in self.sent}


class TestProductVendorGuard(unittest.TestCase):
    def test_vendor_that_is_a_party_is_rejected(self):
        text = ("Morvex Technologies, Inc. runs Tech Center and Rubrik backups.\n")
        llm = VendorLLM([{"term": "Tech Center", "category": "client"},
                         {"term": "Rubrik", "category": "extra"}], products={})
        llm.products = {"Tech Center": "Morvex Technologies", "Rubrik": "Rubrik, Inc."}
        res = suggest.collect_suggestions(text, set(), llm)
        by = {it.term: it for it in res.items}
        self.assertFalse(by["Tech Center"].product)
        self.assertTrue(by["Rubrik"].product)


class TestInteractiveReview(unittest.TestCase):
    def _items(self):
        return [
            suggest.SuggestItem("Globex", "client", "client_names", "co", 2, "x"),
            suggest.SuggestItem("dc-fin", "hostname", "hostnames", "host", 1, "y"),
            suggest.SuggestItem("zeus", "extra", "extra_terms", "proj", 1, "z"),
        ]

    def _run(self, answers):
        out = []
        it = iter(answers)
        def write(s): out.append(s)
        def read_line(p):
            out.append(p)
            try:
                return next(it)
            except StopIteration:
                return "q"
        accepted = suggest.interactive_review(self._items(), write, read_line)
        return accepted, out

    def test_yes_no_all(self):
        accepted, _ = self._run(["y", "n", "a"])
        self.assertEqual(accepted.get("client_names"), ["Globex"])
        self.assertNotIn("hostnames", accepted)       # dc-fin was 'n'
        self.assertEqual(accepted.get("extra_terms"), ["zeus"])  # 'a' accepted remaining

    def test_blank_line_is_yes(self):
        accepted, _ = self._run(["\n", "q"])
        self.assertEqual(accepted.get("client_names"), ["Globex"])

    def test_eof_aborts_without_accepting(self):
        accepted, _ = self._run([""])   # EOF on first prompt
        self.assertEqual(accepted, {})

    def test_recategorize(self):
        accepted, _ = self._run(["c", "6", "q"])  # send Globex to allow
        self.assertEqual(accepted.get("allow"), ["Globex"])

    def test_product_defaults_to_no_and_all_skips_it(self):
        items = [suggest.SuggestItem("Rubrik", "extra", "extra_terms", "llm", 1, "x", product=True),
                 suggest.SuggestItem("Globex", "client", "client_names", "co", 1, "y"),
                 suggest.SuggestItem("Azure", "extra", "extra_terms", "llm", 1, "z", product=True),
                 suggest.SuggestItem("zeus", "extra", "extra_terms", "proj", 1, "w")]
        answers = iter(["\n", "a"])
        out = []
        accepted = suggest.interactive_review(items, out.append, lambda p: (out.append(p), next(answers))[1])
        self.assertEqual(accepted, {"client_names": ["Globex"], "extra_terms": ["zeus"]})
        self.assertTrue(any("[N]o" in line for line in out))

    def test_recategorize_person(self):
        accepted, _ = self._run(["c", "7", "q"])
        self.assertEqual(accepted.get("people"), ["Globex"])

    def test_quit_immediately(self):
        accepted, _ = self._run(["q"])
        self.assertEqual(accepted, {})


class TestApplyToConfig(unittest.TestCase):
    def test_merge_preserve_and_perms(self):
        with TemporaryDirectory() as d:
            path = Path(d) / "cfg.json"
            path.write_text(json.dumps({"client_names": ["Existing"], "llm": {"enabled": True}}))
            data, added = suggest.apply_to_config(path, {"client_names": ["New"], "hostnames": ["DC01"]})
            self.assertEqual(added, 2)
            self.assertEqual(data["client_names"], ["Existing", "New"])
            self.assertEqual(data["hostnames"], ["DC01"])
            self.assertEqual(data["llm"], {"enabled": True})  # preserved
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_idempotent(self):
        with TemporaryDirectory() as d:
            path = Path(d) / "cfg.json"
            suggest.apply_to_config(path, {"hostnames": ["DC01"]})
            _data, added = suggest.apply_to_config(path, {"hostnames": ["DC01"]})
            self.assertEqual(added, 0)
            self.assertEqual(json.loads(path.read_text())["hostnames"], ["DC01"])


if __name__ == "__main__":
    unittest.main()
