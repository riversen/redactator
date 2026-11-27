import json
import os
import signal
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from redactator.stream import Assembler, clean_line, follow_file

SRC = str(Path(__file__).resolve().parents[1] / "src")


class TestCleanLine(unittest.TestCase):
    def test_plain_and_colour_kept(self):
        self.assertEqual(clean_line("nmap -sV 10.0.0.1"), "nmap -sV 10.0.0.1")
        self.assertEqual(clean_line("\x1b[31mred\x1b[0m ok"), "\x1b[31mred\x1b[0m ok")

    def test_titles_and_modes_dropped(self):
        self.assertEqual(clean_line("\x1b]0;user@MVXDC01: ~\x07\x1b[?2004huser$ ls"), "user$ ls")

    def test_backspace_and_carriage_return(self):
        self.assertEqual(clean_line("abc\b\bXY"), "aXY")
        self.assertEqual(clean_line("ssh MVXDX\b \bC01"), "ssh MVXDC01")
        self.assertEqual(clean_line("progress 10%\rprogress 100%"), "progress 100%")

    def test_erase_line_and_cursor(self):
        self.assertEqual(clean_line("old prompt text\r\x1b[Knew"), "new")
        self.assertEqual(clean_line("abcdef\x1b[3D\x1b[KXYZ"), "abcXYZ")
        self.assertEqual(clean_line("ab\x1b[2Ccd"), "ab  cd")


class TestAssembler(unittest.TestCase):
    def test_pem_block_held_until_end(self):
        a = Assembler()
        self.assertEqual(a.feed(["x\n", "-----BEGIN RSA PRIVATE KEY-----\n", "MIIE\n"]), ["x\n"])
        self.assertEqual(a.feed(["-----END RSA PRIVATE KEY-----\n", "y\n"]),
                         ["-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----\n", "y\n"])

    def test_flush_and_cap(self):
        a = Assembler(max_block_lines=3)
        self.assertEqual(a.feed(["-----BEGIN PRIVATE KEY-----\n", "a\n", "b\n"]),
                         ["-----BEGIN PRIVATE KEY-----\na\nb\n"])
        a.feed(["-----BEGIN PRIVATE KEY-----\n"])
        self.assertEqual(a.flush(), ["-----BEGIN PRIVATE KEY-----\n"])


class TestFollowFile(unittest.TestCase):
    def test_partial_lines_wait_and_truncation_restarts(self):
        with TemporaryDirectory() as d:
            path = Path(d) / "s.log"
            path.write_bytes(b"one\ntw")
            got, stop = [], threading.Event()

            def writer():
                time.sleep(0.15)
                with open(path, "ab") as f:
                    f.write(b"o\nthree\n")
                time.sleep(0.15)
                with open(path, "wb") as f:      # copytruncate-style rotation
                    f.write(b"fresh\n")
                time.sleep(0.15)
                with open(path, "ab") as f:
                    f.write(b"tail-no-newline")
                time.sleep(0.15)
                stop.set()

            t = threading.Thread(target=writer)
            t.start()
            follow_file(str(path), lambda lines: got.extend(lines), poll=0.02, stop=stop.is_set)
            t.join()
            self.assertEqual(got, [b"one\n", b"two\n", b"three\n", b"fresh\n", b"tail-no-newline"])


def run_cli(args, **kw):
    env = dict(os.environ, PYTHONPATH=SRC)
    return subprocess.run([sys.executable, "-m", "redactator", *args], env=env,
                          capture_output=True, **kw)


class TestFollowCLI(unittest.TestCase):
    def test_stdin_mode(self):
        with TemporaryDirectory() as d:
            cfg = Path(d) / "c.json"
            cfg.write_text(json.dumps({"client_names": ["Morvex"],
                                       "patterns": {"hostname": ["MVX[A-Za-z0-9-]{2,}"]}}))
            vault = Path(d) / "v.json"
            feed = ("\x1b]0;root@MVXDC01\x07$ ssh MVXDX\b \bC01 -l admin\r\n"
                    "Connected to morvex corp 10.20.30.40\n"
                    "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n"
                    "-----END OPENSSH PRIVATE KEY-----\n"
                    "last line without newline MVXSQL02")
            r = run_cli(["--redact", "-", "-", "--follow", "--config", str(cfg),
                         "--vault", str(vault), "-q"], input=feed.encode())
            out = r.stdout.decode()
            self.assertEqual(r.returncode, 0, r.stderr)
            for leak in ("MVXDC01", "MVXSQL02", "morvex", "10.20.30.40", "b3BlbnNzaC1rZXk"):
                self.assertNotIn(leak, out)
            self.assertIn("$ ssh HOST01 -l admin\n", out)
            self.assertIn("-----BEGIN OPENSSH PRIVATE KEY-----", out)
            self.assertTrue(out.endswith("last line without newline HOST02"))
            # the saved vault reverses the output
            back = run_cli(["--unredact", "-", "-", "--vault", str(vault), "-q"], input=out.encode())
            self.assertIn("ssh MVXDC01 -l admin", back.stdout.decode())

    def test_file_mode_with_config_reload_and_sigterm(self):
        with TemporaryDirectory() as d:
            log, red = Path(d) / "s.log", Path(d) / "s.red"
            cfg, vault = Path(d) / "c.json", Path(d) / "v.json"
            cfg.write_text(json.dumps({"client_names": ["Morvex"]}))
            log.write_text("Morvex host 10.1.2.3\n")
            env = dict(os.environ, PYTHONPATH=SRC)
            p = subprocess.Popen([sys.executable, "-m", "redactator", "--redact", str(log), str(red),
                                  "--follow", "--config", str(cfg), "--vault", str(vault)],
                                 env=env, stderr=subprocess.PIPE)
            try:
                time.sleep(1.0)
                with open(log, "a") as f:
                    f.write("Kestrel tests Morvex\n")
                time.sleep(1.0)
                cfg.write_text(json.dumps({"client_names": ["Morvex", "Kestrel"]}))
                os.utime(cfg, (time.time() + 5, time.time() + 5))
                time.sleep(1.0)
                with open(log, "a") as f:
                    f.write("Kestrel again\n")
                time.sleep(1.2)
            finally:
                p.send_signal(signal.SIGTERM)
                _, err = p.communicate(timeout=10)
            self.assertEqual(p.returncode, 0, err)
            lines = red.read_text().splitlines()
            self.assertEqual(len(lines), 3, lines)
            self.assertNotIn("Morvex", red.read_text())
            self.assertIn("Kestrel tests", lines[1])   # before the reload: not a term yet
            self.assertNotIn("Kestrel", lines[2])      # after the reload
            self.assertIn(b"reloaded", err)
            self.assertTrue(json.loads(vault.read_text())["entries"])

    def test_refuses_same_file(self):
        with TemporaryDirectory() as d:
            log = Path(d) / "s.log"
            log.write_text("x\n")
            r = run_cli(["--redact", str(log), str(log), "--follow", "--vault", str(Path(d) / "v.json")])
            self.assertEqual(r.returncode, 2)


if __name__ == "__main__":
    unittest.main()


from redactator.stream import CastDecoder, DirFollower, Tail  # noqa: E402

CAST_HDR = b'{"version": 2, "width": 120, "height": 40, "timestamp": 1764230000}\n'


class TestCast(unittest.TestCase):
    def test_decoder_joins_events_into_lines(self):
        d = CastDecoder()
        self.assertEqual(d.feed([b'[0.1, "o", "ssh MVX"]\n', b'[0.2, "i", "x"]\n']), [])
        self.assertEqual(d.feed([b'[0.3, "o", "DC01\\r\\nok\\r\\npar"]\n']), [b"ssh MVXDC01\r\n", b"ok\r\n"])
        self.assertEqual(d.flush(), [b"par"])

    def test_tail_detects_cast_and_resumes(self):
        with TemporaryDirectory() as d:
            p = Path(d) / "s.cast"
            p.write_bytes(CAST_HDR + b'[0.1, "o", "one\\r\\n"]\n')
            t = Tail(p)
            self.assertEqual(t.read(), [b"one\r\n"])
            with open(p, "ab") as f:
                f.write(b'[0.2, "o", "two\\r\\n"]\n')
            t2 = Tail(p, t.consumed, t.ino)         # restart from saved state
            self.assertEqual(t2.read(), [b"two\r\n"])
            self.assertTrue(t2.cast)


class TestDirFollower(unittest.TestCase):
    def test_new_files_and_new_only(self):
        with TemporaryDirectory() as d:
            (Path(d) / "old.log").write_bytes(b"before\n")
            (Path(d) / ".hidden").write_bytes(b"x\n")
            f = DirFollower(d, new_only=True)
            self.assertEqual(f.poll(), [])
            with open(Path(d) / "old.log", "ab") as fh:
                fh.write(b"after\n")
            (Path(d) / "new.log").write_bytes(b"hello\n")
            self.assertEqual(sorted(f.poll()), [("new.log", [b"hello\n"]), ("old.log", [b"after\n"])])


class TestFollowFolderCLI(unittest.TestCase):
    def test_iterm_style_folder_with_restart(self):
        with TemporaryDirectory() as d:
            logs, red = Path(d) / "logs", Path(d) / "red"
            logs.mkdir()
            cfg, vault = Path(d) / "c.json", Path(d) / "v.json"
            cfg.write_text(json.dumps({"client_names": ["Morvex"]}))
            a = logs / "20261127_101500.Default.w0t0p0.A1.log"
            a.write_text("\x1b]1337;CurrentDir=/Users/r\x07Morvex 10.1.2.3\n")
            env = dict(os.environ, PYTHONPATH=SRC)
            cmd = [sys.executable, "-m", "redactator", "--redact", str(logs), str(red), "--follow",
                   "--config", str(cfg), "--vault", str(vault)]

            def run(actions):
                p = subprocess.Popen(cmd, env=env, stderr=subprocess.PIPE)
                try:
                    time.sleep(1.0)
                    actions()
                    time.sleep(1.2)
                finally:
                    p.send_signal(signal.SIGTERM)
                    _, err = p.communicate(timeout=10)
                self.assertEqual(p.returncode, 0, err)
                return err

            def first():
                (logs / "20261127_102000.Default.w0t1p0.B2.cast").write_bytes(
                    CAST_HDR + b'[0.1, "o", "morvex box\\r\\n"]\n[0.2, "o", "MORVEX par"]\n')
                with open(a, "a") as f:
                    f.write("second Morvex line\n")

            run(first)
            ra = (red / a.name).read_text()
            self.assertEqual(ra.count("\n"), 2)
            self.assertNotIn("Morvex", ra)
            self.assertNotIn("1337", ra)
            rb = (red / "20261127_102000.Default.w0t1p0.B2.txt").read_text()
            self.assertNotIn("idrex", rb.lower())
            self.assertTrue(rb.endswith(" par"))          # partial line written on stop

            def second():
                with open(a, "a") as f:
                    f.write("third Morvex line\n")

            run(second)                                    # restart resumes, no repeats
            ra = (red / a.name).read_text().splitlines()
            self.assertEqual(len(ra), 3, ra)
            self.assertTrue(ra[2].startswith("third "))
            self.assertEqual(oct((red / a.name).stat().st_mode & 0o777), "0o600")
