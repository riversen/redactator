import io
import json
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from tempfile import TemporaryDirectory

from redactator import cli


class TestCLI(unittest.TestCase):
    def run_cli(self, argv):
        err = io.StringIO()
        with redirect_stderr(err):
            code = cli.main(argv)
        return code, err.getvalue()

    def test_redact_then_unredact_files(self):
        with TemporaryDirectory() as d:
            d = Path(d)
            inp = d / "in.txt"
            red = d / "red.txt"
            rest = d / "rest.txt"
            vault = d / "vault.json"
            original = "host 10.0.0.1 user ACME\\jsmith password=Hunter2!\n"
            inp.write_text(original)

            code, _ = self.run_cli(["--redact", str(inp), str(red), "--vault", str(vault), "--no-llm"])
            self.assertEqual(code, 0)
            redacted = red.read_text()
            self.assertNotIn("10.0.0.1", redacted)
            self.assertTrue(vault.exists())

            code, _ = self.run_cli(["--unredact", str(red), str(rest), "--vault", str(vault), "--no-llm"])
            self.assertEqual(code, 0)
            self.assertEqual(rest.read_text(), original)

    def test_unredact_missing_vault_errors(self):
        with TemporaryDirectory() as d:
            d = Path(d)
            inp = d / "in.txt"; inp.write_text("x")
            out = d / "o.txt"
            code, err = self.run_cli(["--unredact", str(inp), str(out), "--vault", str(d / "nope.json")])
            self.assertEqual(code, 2)
            self.assertIn("vault not found", err)

    def test_disable_category(self):
        with TemporaryDirectory() as d:
            d = Path(d)
            inp = d / "in.txt"; inp.write_text("id 550e8400-e29b-41d4-a716-446655440000\n")
            out = d / "o.txt"; vault = d / "v.json"
            self.run_cli(["--redact", str(inp), str(out), "--vault", str(vault), "--no-llm", "--disable", "uuid"])
            self.assertIn("550e8400", out.read_text())

    def test_suggest_config_no_llm_yes(self):
        with TemporaryDirectory() as d:
            d = Path(d)
            inp = d / "in.log"; inp.write_text("server DC01-FIN and EXCH2019 box\n")
            cfg = d / "cfg.json"
            code, _ = self.run_cli(["--suggest-config", str(inp), "--config", str(cfg), "--no-llm", "--yes"])
            self.assertEqual(code, 0)
            data = json.loads(cfg.read_text())
            self.assertIn("EXCH2019", data.get("hostnames", []))
            self.assertIn("DC01-FIN", data.get("hostnames", []))

    def test_suggest_config_rejects_toml(self):
        with TemporaryDirectory() as d:
            d = Path(d)
            inp = d / "in.log"; inp.write_text("EXCH2019\n")
            code, err = self.run_cli(["--suggest-config", str(inp), "--config", str(d / "c.toml"), "--no-llm", "--yes"])
            self.assertEqual(code, 2)
            self.assertIn("JSON", err)

    def test_reset_starts_fresh_vault(self):
        with TemporaryDirectory() as d:
            d = Path(d)
            inp = d / "in.txt"; inp.write_text("ip 10.0.0.1\n")
            out = d / "o.txt"; vault = d / "v.json"
            self.run_cli(["--redact", str(inp), str(out), "--vault", str(vault), "--no-llm"])
            first = out.read_text()
            # reset + same input -> counters restart so placeholder is identical
            self.run_cli(["--redact", str(inp), str(out), "--vault", str(vault), "--no-llm", "--reset"])
            self.assertEqual(out.read_text(), first)


if __name__ == "__main__":
    unittest.main()
