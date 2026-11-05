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
        self.assertEqual("".join(chunks), text)  # lossless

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
        items = suggest.collect_suggestions(self.TEXT, set(), llm).items
        self.assertEqual(items, [])

    def test_dedup_case_insensitive(self):
        llm = FakeLLM([
            {"term": "Acme Corp", "category": "client", "reason": "a"},
            {"term": "acme corp", "category": "client", "reason": "b"},
        ])
        items = suggest.collect_suggestions(self.TEXT, set(), llm).items
        self.assertEqual(len(items), 1)

    def test_excludes_existing(self):
        llm = FakeLLM([{"term": "Acme Corp", "category": "client", "reason": "a"}])
        items = suggest.collect_suggestions(self.TEXT, {"acme corp"}, llm).items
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
