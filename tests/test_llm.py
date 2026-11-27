import io
import json
import urllib.error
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
    def setUp(self):
        # these tests exercise the chat path; the local-only guard has its own tests
        p = mock.patch.object(LLMClient, "_ensure_local", return_value=None)
        p.start()
        self.addCleanup(p.stop)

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

    def _raising(self, exc, calls):
        def _open(req, timeout=None):
            calls.append(req.full_url)
            raise exc
        return _open

    def test_auth_error_names_the_fix_and_stops(self):
        import urllib.error
        calls = []
        exc = urllib.error.HTTPError("http://x/api/chat/completions", 401, "Unauthorized", {}, None)
        c = LLMClient(Config())
        with mock.patch("urllib.request.urlopen", self._raising(exc, calls)):
            self.assertEqual(c.classify([{"token": "DC01", "context": ""}]), {})
        self.assertIn("OPENWEBUI_API_KEY", c.last_error)
        self.assertEqual(len(calls), 1)  # no point trying other paths

    def test_disconnect_hint(self):
        import http.client
        calls = []
        c = LLMClient(Config())
        exc = http.client.RemoteDisconnected("Remote end closed connection without response")
        with mock.patch("urllib.request.urlopen", self._raising(exc, calls)):
            c.classify([{"token": "DC01", "context": ""}])
        self.assertIn("closed the connection", c.last_error)
        self.assertIn("/health", c.last_error)
        self.assertEqual(len(calls), 1)

    def test_404_tries_next_path(self):
        import urllib.error
        calls = []
        exc = urllib.error.HTTPError("u", 404, "Not Found", {}, None)
        c = LLMClient(Config())
        with mock.patch("urllib.request.urlopen", self._raising(exc, calls)):
            c.classify([{"token": "DC01", "context": ""}])
        self.assertGreater(len(calls), 1)

    def test_check_ok(self):
        c = LLMClient(Config())
        with mock.patch("urllib.request.urlopen", fake_urlopen_factory("ok")):
            ok, detail = c.check()
        self.assertTrue(ok)
        self.assertIn("'ok'", detail)

    def _payload(self, model, effort):
        seen = {}
        def _open(req, timeout=None):
            seen["p"] = json.loads(req.data)
            return fake_urlopen_factory("[]")(req, timeout)
        c = Config(); c.llm_model = model; c.llm_reasoning = effort
        with mock.patch("urllib.request.urlopen", _open):
            LLMClient(c).classify([{"token": "DC01", "context": ""}])
        return seen["p"]

    def test_reasoning_low_for_gpt_oss(self):
        p = self._payload("gpt-oss:20b", "low")
        self.assertEqual(p["reasoning_effort"], "low")
        self.assertTrue(p["messages"][0]["content"].startswith("Reasoning: low"))

    def test_reasoning_none_for_other_models(self):
        p = self._payload("gemma4:12b", "none")
        self.assertEqual(p["reasoning_effort"], "none")
        self.assertFalse(p["messages"][0]["content"].startswith("Reasoning"))

    def test_reasoning_unset(self):
        p = self._payload("gpt-oss:20b", None)
        self.assertNotIn("reasoning_effort", p)

    def test_plaintext_remote(self):
        from redactator.llm import is_plaintext_remote
        self.assertTrue(is_plaintext_remote("http://manhattan.example.com:3000/"))
        self.assertFalse(is_plaintext_remote("http://localhost:3000"))
        self.assertFalse(is_plaintext_remote("http://127.0.0.1:3000"))
        self.assertFalse(is_plaintext_remote("https://manhattan.example.com"))

    def test_classify_empty_items(self):
        c = LLMClient(Config())
        self.assertEqual(c.classify([]), {})


OWUI_MODELS = {"data": [
    {"id": "gemma4:12b", "owned_by": "ollama", "connection_type": "local", "ollama": {"name": "gemma4:12b"}},
    {"id": "gpt-oss:120b-cloud", "owned_by": "ollama", "connection_type": "local",
     "ollama": {"name": "gpt-oss:120b-cloud", "remote_host": "https://ollama.com:443"}},
    {"id": "models/gemma-4-31b-it", "owned_by": "openai", "connection_type": "external"},
    {"id": "glm-53-online", "owned_by": "openai", "connection_type": None},
    {"id": "lan-vllm", "owned_by": "openai", "connection_type": "local"},
    {"id": "my-pipe", "owned_by": "openai", "pipe": {"type": "pipe"}},
]}


class TestLocalGuard(unittest.TestCase):
    def client(self, model, allow_remote=False):
        c = Config(); c.llm_model = model; c.llm_allow_remote = allow_remote
        return LLMClient(c)

    def run_with(self, client, models=OWUI_MODELS):
        calls = []

        def _open(req, timeout=None):
            url = req.full_url if hasattr(req, "full_url") else req
            calls.append(url)
            if "/api/models" in url:
                return FakeResp(json.dumps(models).encode())
            return FakeResp(json.dumps({"choices": [{"message": {"content": "[]"}}]}).encode())
        with mock.patch("urllib.request.urlopen", _open):
            client.classify([{"token": "DC01", "context": "ctx"}])
        return calls

    def test_local_ollama_allowed(self):
        c = self.client("gemma4:12b")
        calls = self.run_with(c)
        self.assertIsNone(c.last_error)
        self.assertTrue(any("chat/completions" in u for u in calls))

    def test_remote_models_refused_and_nothing_sent(self):
        for model in ("models/gemma-4-31b-it", "glm-53-online", "gpt-oss:120b-cloud", "my-pipe"):
            c = self.client(model)
            calls = self.run_with(c)
            self.assertIn("refused to send client text", c.last_error, model)
            self.assertFalse(any("chat/completions" in u for u in calls), model)

    def test_admin_marked_local_connection_allowed(self):
        c = self.client("lan-vllm")
        self.run_with(c)
        self.assertIsNone(c.last_error)

    def test_unknown_model_refused(self):
        c = self.client("gemma4:13b")
        calls = self.run_with(c)
        self.assertIn("not offered", c.last_error)
        self.assertTrue(any("refresh=true" in u for u in calls))

    def test_allow_remote_override(self):
        c = self.client("models/gemma-4-31b-it", allow_remote=True)
        calls = self.run_with(c)
        self.assertIsNone(c.last_error)
        self.assertFalse(any("/api/models" in u for u in calls))

    def test_plain_ollama_server(self):
        c = self.client("gemma4:12b")

        def _open(req, timeout=None):
            url = req.full_url
            if "/api/models" in url:
                raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)
            if url.endswith("/api/tags"):
                return FakeResp(json.dumps({"models": [{"name": "gemma4:12b"}]}).encode())
            return FakeResp(json.dumps({"choices": [{"message": {"content": "[]"}}]}).encode())
        import urllib.error
        with mock.patch("urllib.request.urlopen", _open):
            c.classify([{"token": "DC01", "context": ""}])
        self.assertIsNone(c.last_error)

    def test_flag_products_one_term_at_a_time_and_conservative(self):
        c = self.client("gemma4:12b", allow_remote=True)
        replies = {
            "Rubrik": '{"product": true, "vendor": "Rubrik, Inc."}',
            "Tech Center": '{"product": true, "vendor": ""}',          # no vendor: ignored
            "Morvex": '{"product": false, "vendor": ""}',
            "PureStorage Flash Array": 'Sure: {"product": true, "vendor": "Pure Storage"}',
        }
        asked = []

        def _open(req, timeout=None):
            body = json.loads(req.data)
            term = body["messages"][-1]["content"].split("'")[1]
            asked.append(term)
            return FakeResp(json.dumps({"choices": [{"message": {"content": replies[term]}}]}).encode())
        items = [{"term": t, "category": "extra", "context": ""}
                 for t in ("Rubrik", "QTD", "Tech Center", "Morvex", "PureStorage Flash Array", "XRT")]
        with mock.patch("urllib.request.urlopen", _open):
            got = c.flag_products(items)
        self.assertEqual(got, {"Rubrik": "Rubrik, Inc.", "PureStorage Flash Array": "Pure Storage"})
        self.assertNotIn("QTD", asked)   # acronyms never asked
        self.assertNotIn("XRT", asked)
        self.assertEqual(len(asked), 4)


if __name__ == "__main__":
    unittest.main()


class TestChunkedRequests(unittest.TestCase):
    def setUp(self):
        p = mock.patch.object(LLMClient, "_ensure_local", return_value=None)
        p.start()
        self.addCleanup(p.stop)

    @staticmethod
    def _user_text(req):
        return json.loads(req.data)["messages"][-1]["content"]

    def test_suggest_splits_a_chunk_that_times_out(self):
        sizes, events = [], []
        text = "".join(f"host MVXSRV{i:02d} is up\n" for i in range(80))   # ~1.8 KB

        def _open(req, timeout=None):
            body = self._user_text(req)
            sizes.append(len(body))
            if len(body) > 1200:
                raise TimeoutError("timed out")
            names = sorted({w for w in body.split() if w.startswith("MVX")})
            content = json.dumps([{"term": n, "category": "hostname"} for n in names])
            return FakeResp(json.dumps({"choices": [{"message": {"content": content}}]}).encode())

        c = LLMClient(Config())
        with mock.patch("urllib.request.urlopen", _open):
            out = c.suggest_terms([text, text.replace("MVXSRV", "MVXWKS")],
                                  progress=lambda *a: events.append(a[-1]))
        self.assertEqual({t["term"] for t in out},
                         {f"MVX{k}{i:02d}" for i in range(80) for k in ("SRV", "WKS")})
        self.assertEqual(events[0], "timeout, splitting")
        self.assertEqual(events.count("timeout, splitting"), 1)   # later chunks start smaller
        self.assertIn("ok", events)
        self.assertIsNone(c.last_error)

    def test_suggest_stops_when_unreachable(self):
        calls = []

        def _open(req, timeout=None):
            calls.append(1)
            raise urllib.error.URLError(ConnectionRefusedError(61, "refused"))

        c = LLMClient(Config())
        with mock.patch("urllib.request.urlopen", _open):
            self.assertEqual(c.suggest_terms(["a", "b", "c"]), [])
        self.assertEqual(len(calls), 1)
        self.assertIsNotNone(c.last_error)

    def test_classify_batches(self):
        batches = []

        def _open(req, timeout=None):
            toks = [ln.split("'")[1] for ln in self._user_text(req).splitlines() if ln.startswith("- token:")]
            batches.append(len(toks))
            content = json.dumps([{"token": t, "sensitive": True, "category": "hostname"} for t in toks])
            return FakeResp(json.dumps({"choices": [{"message": {"content": content}}]}).encode())

        c = LLMClient(Config(llm_batch_size=10))
        items = [{"token": f"T{i}", "context": ""} for i in range(25)]
        with mock.patch("urllib.request.urlopen", _open):
            out = c.classify(items)
        self.assertEqual(batches, [10, 10, 5])
        self.assertEqual(len(out), 25)
