import io
import json
import unittest
from unittest import mock

from redactator.config import Config
from redactator.llm import LLMClient


class FakeResp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


def fake_urlopen_factory(content):
    body = json.dumps({"choices": [{"message": {"content": content}}]}).encode()

    def _open(req, timeout=None):
        return FakeResp(body)

    return _open


class TestLLMClient(unittest.TestCase):
    def test_parse_plain_array(self):
        c = LLMClient(Config())
        out = c._parse('[{"token":"DC01","sensitive":true,"category":"hostname"}]')
        self.assertEqual(out["DC01"], {"sensitive": True, "category": "hostname"})

    def test_parse_fenced(self):
        c = LLMClient(Config())
        out = c._parse('```json\n[{"token":"x","sensitive":false,"category":"none"}]\n```')
        self.assertFalse(out["x"]["sensitive"])
        self.assertEqual(out["x"]["category"], "term")  # none -> term, not sensitive

    def test_parse_unknown_category_maps_to_term(self):
        c = LLMClient(Config())
        out = c._parse('[{"token":"z","sensitive":true,"category":"spaceship"}]')
        self.assertEqual(out["z"]["category"], "term")

    def test_classify_success(self):
        c = LLMClient(Config())
        payload_content = '[{"token":"DC01","sensitive":true,"category":"hostname"}]'
        with mock.patch("urllib.request.urlopen", fake_urlopen_factory(payload_content)):
            out = c.classify([{"token": "DC01", "context": "line"}])
        self.assertTrue(out["DC01"]["sensitive"])
        self.assertIsNone(c.last_error)

    def test_classify_failsoft_on_error(self):
        c = LLMClient(Config())
        def boom(req, timeout=None):
            raise OSError("connection refused")
        with mock.patch("urllib.request.urlopen", boom):
            out = c.classify([{"token": "DC01", "context": "line"}])
        self.assertEqual(out, {})
        self.assertIsNotNone(c.last_error)

    def test_classify_empty_items(self):
        c = LLMClient(Config())
        self.assertEqual(c.classify([]), {})


if __name__ == "__main__":
    unittest.main()
