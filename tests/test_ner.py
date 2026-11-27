import io
import json
import unittest
import urllib.error
from unittest import mock

from redactator import suggest
from redactator.config import Config
from redactator.ner import NERClient


class FakeResp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


ENTITIES = [
    {"text": "Dana Holt", "label": "person", "start": 8, "end": 19, "score": 0.9997},
    {"text": "dholt@morvex.com", "label": "email", "start": 23, "end": 41, "score": 1.0},
    {"text": "Morvex Technologies, Inc.", "label": "organization", "start": 59, "end": 84, "score": 0.9997},
    {"text": "DC01", "label": "hostname", "start": 90, "end": 94, "score": 0.9999},
    {"text": "svc_rubrik", "label": "user_name", "start": 0, "end": 0, "score": 0.8},
    {"text": "Zeus", "label": "project_name", "start": 0, "end": 0, "score": 0.7},
]
TEXT = ("Contact Dana Holt at dholt@morvex.com or 312-555-0142. "
        "Morvex Technologies, Inc. owns DC01; svc_rubrik runs Zeus.")


def cfg(url="http://localhost:8090"):
    c = Config()
    c.ner_url = url
    return c


class TestNER(unittest.TestCase):
    def test_detect_posts_labels_and_threshold(self):
        seen = {}

        def _open(req, timeout=None):
            seen["url"] = req.full_url
            seen["body"] = json.loads(req.data)
            return FakeResp(json.dumps({"entities": ENTITIES}).encode())

        with mock.patch("urllib.request.urlopen", _open):
            ents = NERClient(cfg()).detect("x")
        self.assertEqual(seen["url"], "http://localhost:8090/v1/detect")
        self.assertIn("person", seen["body"]["labels"])
        self.assertEqual(seen["body"]["threshold"], 0.3)
        self.assertEqual(len(ents), len(ENTITIES))

    def test_suggest_terms_maps_and_trims(self):
        with mock.patch("urllib.request.urlopen",
                        lambda req, timeout=None: FakeResp(json.dumps({"entities": ENTITIES}).encode())):
            terms = {t["term"]: t["category"] for t in NERClient(cfg()).suggest_terms(TEXT)}
        self.assertEqual(terms["Dana Holt"], "person")
        self.assertEqual(terms["Morvex Technologies"], "client")   # legal suffix trimmed
        self.assertEqual(terms["DC01"], "hostname")
        self.assertEqual(terms["svc_rubrik"], "username")
        self.assertEqual(terms["Zeus"], "extra")
        self.assertNotIn("dholt@morvex.com", terms)              # regex already redacts e-mail

    def test_failsoft_with_hint(self):
        def boom(req, timeout=None):
            raise urllib.error.URLError(ConnectionRefusedError(61, "refused"))
        c = NERClient(cfg())
        with mock.patch("urllib.request.urlopen", boom):
            self.assertEqual(c.suggest_terms("x"), [])
        self.assertIn("nothing is listening", c.last_error)

    def test_collect_merges_ner_and_skips_pattern_fallback(self):
        with mock.patch("urllib.request.urlopen",
                        lambda req, timeout=None: FakeResp(json.dumps({"entities": ENTITIES}).encode())):
            res = suggest.collect_suggestions(TEXT + " QTD", set(), llm=None, ner=NERClient(cfg()))
        by = {it.term: it for it in res.items}
        self.assertEqual(by["Dana Holt"].cat_key, "people")
        self.assertTrue(by["Dana Holt"].reason.startswith("GLiNER"))
        self.assertEqual(by["DC01"].cat_key, "hostnames")
        self.assertIn("Morvex", by)            # structural heuristic still adds the short form
        self.assertNotIn("QTD", by)            # pattern fallback not needed when NER answered
        self.assertFalse(res.used_fallback)
        self.assertEqual(res.ner_count, 5)

    def test_noise_from_real_run_is_filtered(self):
        # what nvidia/gliner-pii returned on the Morvex RoE before filtering
        raw = [("XRT team", "organization"), ("Morvex", "organization"), ("Morvex UK", "organization"),
               ("Rubrik", "organization"), ("Rubrik on Prem", "organization"),
               ("Morvex Technologies, Inc.", "organization"), ("Morvex.com", "hostname"),
               ("10.30.1.184", "hostname"), ("646.555.0177", "hostname"),
               ("192.0.2.208-214", "hostname"), ("technical contact", "person"),
               ("Senior Security Engineer", "person"), ("CIO", "person"), ("CISO", "person"),
               ("Dana Holt", "user_name"), ("Mia Chen", "person"), ("EXCH2019", "hostname")]
        ents = [{"text": t, "label": l, "start": 0, "end": 0, "score": 0.8} for t, l in raw]
        text = " ".join(t for t, _ in raw) + " Morvex Technologies, Inc."
        with mock.patch("urllib.request.urlopen",
                        lambda req, timeout=None: FakeResp(json.dumps({"entities": ents}).encode())):
            res = suggest.collect_suggestions(text, set(), llm=None, ner=NERClient(cfg()),
                                              heuristics=False)
        by = {it.term: it.cat_key for it in res.items}
        self.assertEqual(by.get("Dana Holt"), "people")
        self.assertEqual(by.get("Mia Chen"), "people")
        self.assertEqual(by.get("XRT"), "client_names")           # "team" trimmed
        self.assertEqual(by.get("Morvex Technologies"), "client_names")
        self.assertEqual(by.get("EXCH2019"), "hostnames")
        for gone in ("Morvex UK", "Rubrik on Prem", "Morvex.com", "10.30.1.184", "646.555.0177",
                     "192.0.2.208-214", "technical contact", "Senior Security Engineer",
                     "CIO", "CISO", "XRT team"):
            self.assertNotIn(gone, by)

    def test_decoy_labels_sent(self):
        seen = {}

        def _open(req, timeout=None):
            seen["labels"] = json.loads(req.data)["labels"]
            return FakeResp(b'{"entities": []}')
        with mock.patch("urllib.request.urlopen", _open):
            NERClient(cfg()).detect("x")
        for lab in ("phone_number", "ip_address", "job_title", "person"):
            self.assertIn(lab, seen["labels"])

    def test_config_and_env(self):
        c = Config.from_dict({"ner": {"url": "http://h:1", "labels": ["person"], "threshold": 0.5}})
        self.assertEqual((c.ner_url, c.ner_labels, c.ner_threshold), ("http://h:1", ["person"], 0.5))
        with mock.patch.dict("os.environ", {"REDACTATOR_NER_URL": "http://env:2"}):
            c.apply_env()
        self.assertEqual(c.ner_url, "http://env:2")


if __name__ == "__main__":
    unittest.main()
